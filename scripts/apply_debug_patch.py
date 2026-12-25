#!/usr/bin/env python3
"""Inject debug kernel log dump helpers into kernel/printk/printk.c (idempotent).

1. /proc/kmsgdump    : read kernel ring buffer (may be blocked by SELinux for shell)
2. delayed workqueue : copies ring buffer to /data/local/tmp/kmsg.txt every 15s (12 rounds)
"""
import os
from pathlib import Path

src = Path(os.environ.get("KERNEL_SRC", "."))
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "kmsgdump_proc_init" in s:
    print("kmsgdump patch already applied")
    raise SystemExit(0)

for hdr in ("<linux/proc_fs.h>", "<linux/fs.h>", "<linux/workqueue.h>", "<linux/jiffies.h>"):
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

static void kmsgdump_file_work(struct work_struct *work)
{
	static const char *const paths[] = {
		"/proc/1/root/metadata/kmsg.txt",
		"/metadata/kmsg.txt",
		"/proc/1/root/data/local/tmp/kmsg.txt",
		"/data/local/tmp/kmsg.txt",
	};
	char *buf;
	int len, i;
	struct file *f;
	loff_t pos;

	if (kmsgdump_rounds >= 24)
		return;
	kmsgdump_rounds++;
	if (kmsgdump_rounds >= 8)
		panic("kmsgdump: capture ring buffer into pstore");
	buf = kmalloc(2 * 1024 * 1024, GFP_KERNEL);
	if (buf) {
		len = kmsgdump_snapshot(buf, 2 * 1024 * 1024);
		if (len > 0) {
			for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {
				f = filp_open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
				if (IS_ERR(f))
					continue;
				pos = 0;
				if (kernel_write(f, buf, len, &pos) > 0) {
					filp_close(f, NULL);
					break;
				}
				filp_close(f, NULL);
			}
		}
		kfree(buf);
	}
	if (kmsgdump_rounds < 24)
		schedule_delayed_work(&kmsgdump_file_work_struct, msecs_to_jiffies(8000));
}

static int __init kmsgdump_proc_init(void)
{
	proc_create("kmsgdump", 0444, NULL, &kmsgdump_proc_ops);
	schedule_delayed_work(&kmsgdump_file_work_struct, msecs_to_jiffies(10000));
	return 0;
}
late_initcall(kmsgdump_proc_init);
/* ---- end kmsgdump debug proc entry ---- */

'''

s = s.replace(anchor, block + anchor, 1)
p.write_text(s, encoding="utf8")
print("kmsgdump patch applied to", p)
