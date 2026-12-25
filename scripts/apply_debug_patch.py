#!/usr/bin/env python3
"""Inject a /proc/kmsgdump debug entry into kernel/printk/printk.c (idempotent)."""
import os
from pathlib import Path

src = Path(os.environ.get("KERNEL_SRC", "."))
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "kmsgdump_proc_init" in s:
    print("kmsgdump patch already applied")
    raise SystemExit(0)

if "<linux/proc_fs.h>" not in s:
    inc = "#include <linux/syslog.h>\n"
    if inc in s:
        s = s.replace(inc, inc + "#include <linux/proc_fs.h>\n", 1)
    else:
        s = "#include <linux/proc_fs.h>\n" + s

anchor = "static void syslog_clear(void)\n"
assert anchor in s, "syslog_clear anchor not found"

block = '''/* ---- begin kmsgdump debug proc entry ---- */
static ssize_t kmsgdump_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
\tint len;

\tif (*ppos)
\t\treturn 0;
\tif (count > (size_t)4 * 1024 * 1024)
\t\tcount = (size_t)4 * 1024 * 1024;
\tlen = syslog_print_all(buf, (int)count, false);
\tif (len > 0)
\t\t*ppos += len;
\treturn len;
}

static const struct proc_ops kmsgdump_proc_ops = {
\t.proc_read = kmsgdump_read,
\t.proc_lseek = default_llseek,
};

static int __init kmsgdump_proc_init(void)
{
\tproc_create("kmsgdump", 0444, NULL, &kmsgdump_proc_ops);
\treturn 0;
}
late_initcall(kmsgdump_proc_init);
/* ---- end kmsgdump debug proc entry ---- */

'''

s = s.replace(anchor, block + anchor, 1)
p.write_text(s, encoding="utf8")
print("kmsgdump patch applied to", p)
