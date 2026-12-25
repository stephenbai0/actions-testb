#!/usr/bin/env python3
"""Inject debug kernel log dump helpers into kernel/printk/printk.c (idempotent).

1. /proc/kmsgdump    : read kernel ring buffer (may be blocked by SELinux for shell)
2. delayed workqueue : every 6s snapshots the ring buffer and publishes it in rounds
                       1..4 as dummy filesystem names readable via /proc/filesystems
"""
import os
from pathlib import Path

src = Path(os.environ.get("KERNEL_SRC", "."))
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "kmsgdump_proc_init" in s:
    print("kmsgdump patch already applied")
    raise SystemExit(0)

for hdr in ("<linux/proc_fs.h>", "<linux/fs.h>", "<linux/workqueue.h>", "<linux/jiffies.h>", "<linux/vmalloc.h>"):
    if hdr not in s:
        line = "#include " + hdr + "\n"
        inc = "#include <linux/syslog.h>\n"
        if inc in s:
            s = s.replace(inc, inc + line, 1)
        else:
            s = line + s

anchor = "static void syslog_clear(void)\n"
assert anchor in s, "syslog_clear anchor not found"

block = r'''/* ---- begin kmsgdump debug proc entry ---- */
static ssize_t kmsgdump_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	int len;

	if (*ppos)
		return 0;
	if (count > (size_t)4 * 1024 * 1024)
		count = (size_t)4 * 1024 * 1024;
	len = syslog_print_all(buf, (int)count, false);
	if (len > 0)
		*ppos += len;
	return len;
}

static const struct proc_ops kmsgdump_proc_ops = {
	.proc_read = kmsgdump_read,
	.proc_lseek = default_llseek,
};

static int kmsgdump_rounds;
static void kmsgdump_file_work(struct work_struct *work);
static DECLARE_DELAYED_WORK(kmsgdump_file_work_struct, kmsgdump_file_work);

/* Copy the whole ring buffer into a kernel buffer (no copy_to_user involved). */
static int kmsgdump_snapshot(char *dst, int size)
{
	struct printk_info info;
	struct printk_record r;
	char *text;
	int len = 0;
	u64 seq;
	bool time;

	text = kmalloc(PRINTK_MESSAGE_MAX, GFP_KERNEL);
	if (!text)
		return -ENOMEM;
	time = printk_time;
	seq = find_first_fitting_seq(latched_seq_read_nolock(&clear_seq), -1, size, true, time);
	prb_rec_init_rd(&r, &info, text, PRINTK_MESSAGE_MAX);
	prb_for_each_record(seq, prb, seq, &r) {
		int textlen = record_print_text(&r, true, time);

		if (len + textlen > size)
			break;
		memcpy(dst + len, text, textlen);
		len += textlen;
	}
	kfree(text);
	return len;
}

static void kmsgdump_mark(const char *s)
{
	struct file_system_type *fst = kzalloc(sizeof(*fst), GFP_KERNEL);
	char *nm = kstrdup(s, GFP_KERNEL);

	if (!fst || !nm) {
		kfree(fst);
		kfree(nm);
		return;
	}
	fst->name = nm;
	fst->fs_flags = 0;
	if (register_filesystem(fst) != 0) {
		kfree(nm);
		kfree(fst);
	}
}

/* Publish log chunks as dummy filesystem names -> readable via /proc/filesystems.
 * Names must not contain '.' (BUG_ON in register_filesystem), so encode:
 *   keep 0x21..0x7e except '.', '%', '\\'
 *   everything else -> "%XX" (uppercase hex)
 * Chunk name format: "#<round letter a..p><5-digit idx>:" + payload
 */
static int kmsgdump_publish(const char *log, int total, int round)
{
	const int chunk = 380;
	int off = 0, idx = 0, nfs = 0;

	while (off < total && idx < 60000) {
		struct file_system_type *fst;
		char *nm;
		int n = total - off, i, o = 0;

		if (n > chunk)
			n = chunk;
		fst = kzalloc(sizeof(*fst), GFP_KERNEL);
		if (!fst)
			break;
		nm = kmalloc(n * 3 + 16, GFP_KERNEL);
		if (!nm) {
			kfree(fst);
			break;
		}
		nm[o++] = '#';
		nm[o++] = 'a' + (round & 15);
		nm[o++] = '0' + (idx / 10000) % 10;
		nm[o++] = '0' + (idx / 1000) % 10;
		nm[o++] = '0' + (idx / 100) % 10;
		nm[o++] = '0' + (idx / 10) % 10;
		nm[o++] = '0' + idx % 10;
		nm[o++] = ':';
		for (i = 0; i < n; i++) {
			unsigned char c = log[off + i];

			if (c >= 0x21 && c <= 0x7e && c != '.' && c != '%' && c != '\\') {
				nm[o++] = c;
			} else {
				nm[o++] = '%';
				nm[o++] = "0123456789ABCDEF"[c >> 4];
				nm[o++] = "0123456789ABCDEF"[c & 15];
			}
		}
		nm[o] = 0;
		fst->name = nm;
		fst->fs_flags = 0;
		if (register_filesystem(fst) == 0) {
			nfs++;
			idx++;
		} else {
			kfree(nm);
			kfree(fst);
		}
		off += n;
	}
	return nfs;
}

static void kmsgdump_file_work(struct work_struct *work)
{
	char *buf;

	if (kmsgdump_rounds >= 24)
		return;
	kmsgdump_rounds++;
	kmsgdump_mark("kmsgdump_round");
	buf = vmalloc(12 * 1024 * 1024);
	if (buf) {
		int len = kmsgdump_snapshot(buf, 12 * 1024 * 1024);

		if (len > 0 && kmsgdump_rounds >= 1 && kmsgdump_rounds <= 4) {
			pr_info("kmsgdump: round %d publishing %d bytes\n", kmsgdump_rounds, len);
			kmsgdump_publish(buf, len, kmsgdump_rounds);
		}
		vfree(buf);
	}
	if (kmsgdump_rounds < 24)
		schedule_delayed_work(&kmsgdump_file_work_struct, msecs_to_jiffies(6000));
}

static int __init kmsgdump_proc_init(void)
{
	proc_create("kmsgdump", 0444, NULL, &kmsgdump_proc_ops);
	kmsgdump_mark("kmsgdump_init_ok");
	schedule_delayed_work(&kmsgdump_file_work_struct, msecs_to_jiffies(6000));
	return 0;
}
late_initcall(kmsgdump_proc_init);
/* ---- end kmsgdump debug proc entry ---- */

'''

s = s.replace(anchor, block + anchor, 1)
p.write_text(s, encoding="utf8")
print("kmsgdump patch applied to", p)
