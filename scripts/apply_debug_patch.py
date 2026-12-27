#!/usr/bin/env python3
"""Inject debug/diagnostic patches into the DoraCore 6.6 kernel tree (idempotent).

1. kernel/printk/printk.c
   - /proc/kmsgdump   : read kernel ring buffer (may be blocked by SELinux)
   - delayed workqueue: every 6s, print heartbeat counters and snapshot the ring
                        buffer, publishing it in rounds 1..16 as dummy filesystem
                        names readable via /proc/filesystems
   - global counters  : unsigned long long wb_dbg[64] + char wb_bl_name[32]
2. drivers/gpu/drm/drm_atomic_uapi.c : atomic ioctl call/return counters
3. drivers/gpu/drm/drm_atomic.c     : drm_atomic_commit state + return counters
4. drivers/gpu/drm/drm_vblank.c     : vblank on/off/handle/enable/get counters
5. drivers/video/backlight/backlight.c : backlight register/set-brightness probes
6. drivers/gpu/drm/drm_property.c   : compat shim - expand 3104-byte legacy
   sixzone blob (5.10 HAL layout: u32 flags, 256 LUT) to the 6.6 layout
   (4648 bytes: u64 flags, 384 LUT, curve_p2[384]) on CREATE_BLOB
"""
import os
from pathlib import Path

src = Path(os.environ.get("KERNEL_SRC", "."))


def once(s, old, new, what):
    assert old in s, f"anchor not found: {what}"
    assert s.count(old) == 1, f"anchor not unique ({s.count(old)}): {what}"
    return s.replace(old, new)


def add_extern_top(s, decls):
    idx = s.find("\n#include ")
    assert idx > 0, "no include found"
    return s[:idx + 1] + decls + s[idx + 1:]


# --------------------------------------------------------------------------
# 1. printk.c : kmsgdump + heartbeat + global counters
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "kmsgdump_proc_init" not in s:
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
unsigned long long wb_dbg[64];
char wb_bl_name[32] = "none";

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

static void kmsgdump_heartbeat(int round)
{
	pr_info("wb0 r=%d ioctl=%llu t=%llu nb=%llu blk=%llu err=%llu dead=%llu last=%d flags=%llu nobjs=%llu\n",
		round, wb_dbg[0], wb_dbg[1], wb_dbg[2], wb_dbg[3], wb_dbg[4],
		wb_dbg[5], (int)wb_dbg[6], wb_dbg[7], wb_dbg[8]);
	pr_info("wb1 commit=%llu fail=%llu last=%d ncrtc=%llu nconn=%llu npl=%llu mask=%llx crtc=%llu act=%llu en=%llu mchg=%llu cchg=%llu hd=%llu vd=%llu clk=%llu con=%llu concrtc=%llu\n",
		wb_dbg[10], wb_dbg[11], (int)wb_dbg[12], wb_dbg[13], wb_dbg[14],
		wb_dbg[15], wb_dbg[16], wb_dbg[17], wb_dbg[18], wb_dbg[19],
		wb_dbg[20], wb_dbg[24], wb_dbg[21], wb_dbg[22], wb_dbg[23],
		wb_dbg[25], wb_dbg[26]);
	pr_info("wb2 vbon=%llu vboff=%llu vbh=%llu vbh1=%llu vben=%llu veret=%d vbdis=%llu vbev=%llu vbget=%llu vgetret=%d vbrawget=%llu pipes=%llu,%llu,%llu\n",
		wb_dbg[28], wb_dbg[29], wb_dbg[30], wb_dbg[39], wb_dbg[31],
		(int)wb_dbg[35], wb_dbg[32], wb_dbg[33], wb_dbg[34],
		(int)wb_dbg[40], wb_dbg[27], wb_dbg[36], wb_dbg[37], wb_dbg[38]);
	pr_info("wb3 blreg=%llu regok=%llu blset=%llu blpwrwr=%llu br=%llu max=%llu pwr=%llu st=%llu initbr=%llu blret=%d pwrval=%llu szconv=%llu name=%s\n",
		wb_dbg[45], wb_dbg[48], wb_dbg[46], wb_dbg[47], wb_dbg[49],
		wb_dbg[50], wb_dbg[51], wb_dbg[52], wb_dbg[54], (int)wb_dbg[53],
		wb_dbg[55], wb_dbg[57], wb_bl_name);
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

	if (kmsgdump_rounds >= 16)
		return;
	kmsgdump_rounds++;
	kmsgdump_mark("kmsgdump_round");
	kmsgdump_heartbeat(kmsgdump_rounds);
	buf = vmalloc(12 * 1024 * 1024);
	if (buf) {
		int len = kmsgdump_snapshot(buf, 12 * 1024 * 1024);

		if (len > 0) {
			int start = 0;

			if (len > 1500000)
				start = len - 1500000;
			kmsgdump_publish(buf + start, len - start, kmsgdump_rounds);
		}
		vfree(buf);
	}
	if (kmsgdump_rounds < 16)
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
    print("patched", p)
else:
    print("kmsgdump already present, skip printk.c")


# --------------------------------------------------------------------------
# 2. drm_atomic_uapi.c : wrap drm_mode_atomic_ioctl
# --------------------------------------------------------------------------
p = src / "drivers" / "gpu" / "drm" / "drm_atomic_uapi.c"
s = p.read_text(encoding="utf8")
if "wb_real_atomic_ioctl" not in s:
    a = "int drm_mode_atomic_ioctl(struct drm_device *dev,\n\t\t\t  void *data, struct drm_file *file_priv)\n{\n"
    w = r'''extern unsigned long long wb_dbg[64];
static int wb_real_atomic_ioctl(struct drm_device *dev, void *data,
				struct drm_file *file_priv);
int drm_mode_atomic_ioctl(struct drm_device *dev,
			  void *data, struct drm_file *file_priv)
{
	struct drm_mode_atomic *wb_arg = data;
	long long wb_r;

	wb_dbg[0]++;
	if (wb_arg->flags & DRM_MODE_ATOMIC_TEST_ONLY)
		wb_dbg[1]++;
	else if (wb_arg->flags & DRM_MODE_ATOMIC_NONBLOCK)
		wb_dbg[2]++;
	else
		wb_dbg[3]++;
	wb_dbg[7] = wb_arg->flags;
	wb_dbg[8] = wb_arg->count_objs;
	wb_r = wb_real_atomic_ioctl(dev, data, file_priv);
	wb_dbg[6] = (unsigned int)wb_r;
	if (wb_r < 0)
		wb_dbg[4]++;
	if (wb_r == -EDEADLK)
		wb_dbg[5]++;
	return wb_r;
}
static int wb_real_atomic_ioctl(struct drm_device *dev,
			  void *data, struct drm_file *file_priv)
{
'''
    s = once(s, a, w, "drm_mode_atomic_ioctl")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("atomic uapi already wrapped")


# --------------------------------------------------------------------------
# 3. drm_atomic.c : wrap drm_atomic_commit
# --------------------------------------------------------------------------
p = src / "drivers" / "gpu" / "drm" / "drm_atomic.c"
s = p.read_text(encoding="utf8")
if "wb_real_atomic_commit" not in s:
    a = "int drm_atomic_commit(struct drm_atomic_state *state)\n{\n"
    w = r'''extern unsigned long long wb_dbg[64];
static int wb_real_atomic_commit(struct drm_atomic_state *state);
int drm_atomic_commit(struct drm_atomic_state *state)
{
	struct drm_crtc *wb_crtc;
	struct drm_crtc_state *wb_cs;
	struct drm_connector *wb_conn;
	struct drm_connector_state *wb_cos;
	struct drm_plane *wb_plane;
	struct drm_plane_state *wb_ps;
	unsigned long long wb_mask = 0;
	unsigned int wb_ncrtc = 0, wb_nconn = 0, wb_nplane = 0;
	long long wb_r;
	int wb_k;

	wb_dbg[10]++;
	for_each_new_crtc_in_state(state, wb_crtc, wb_cs, wb_k) {
		wb_ncrtc++;
		wb_mask |= 1ULL << drm_crtc_index(wb_crtc);
		wb_dbg[17] = wb_crtc->base.id;
		wb_dbg[18] = wb_cs->active;
		wb_dbg[19] = wb_cs->enable;
		wb_dbg[20] = wb_cs->mode_changed;
		wb_dbg[21] = wb_cs->mode.hdisplay;
		wb_dbg[22] = wb_cs->mode.vdisplay;
		wb_dbg[23] = wb_cs->mode.clock;
		wb_dbg[24] = wb_cs->connectors_changed;
	}
	for_each_new_connector_in_state(state, wb_conn, wb_cos, wb_k) {
		wb_nconn++;
		wb_dbg[25] = wb_conn->base.id;
		wb_dbg[26] = wb_cos->crtc ? (drm_crtc_index(wb_cos->crtc) + 1) : 0;
	}
	for_each_new_plane_in_state(state, wb_plane, wb_ps, wb_k) {
		wb_nplane++;
	}
	wb_dbg[13] = wb_ncrtc;
	wb_dbg[14] = wb_nconn;
	wb_dbg[15] = wb_nplane;
	wb_dbg[16] = wb_mask;
	wb_r = wb_real_atomic_commit(state);
	wb_dbg[12] = (unsigned int)wb_r;
	if (wb_r)
		wb_dbg[11]++;
	return wb_r;
}
static int wb_real_atomic_commit(struct drm_atomic_state *state)
{
'''
    s = once(s, a, w, "drm_atomic_commit")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("drm_atomic already wrapped")


# --------------------------------------------------------------------------
# 4. drm_vblank.c : wrap several functions
# --------------------------------------------------------------------------
p = src / "drivers" / "gpu" / "drm" / "drm_vblank.c"
s = p.read_text(encoding="utf8")
if "wb_real_vblank_on" not in s:
    s = once(s,
        "\nvoid drm_crtc_vblank_off(struct drm_crtc *crtc)\n{\n",
        r'''static void wb_real_vblank_off(struct drm_crtc *crtc);
void drm_crtc_vblank_off(struct drm_crtc *crtc)
{
	wb_dbg[29]++;
	wb_dbg[38] = drm_crtc_index(crtc);
	wb_real_vblank_off(crtc);
}
static void wb_real_vblank_off(struct drm_crtc *crtc)
{
''', "drm_crtc_vblank_off")
    s = once(s,
        "\nvoid drm_crtc_vblank_on(struct drm_crtc *crtc)\n{\n",
        r'''static void wb_real_vblank_on(struct drm_crtc *crtc);
void drm_crtc_vblank_on(struct drm_crtc *crtc)
{
	wb_dbg[28]++;
	wb_dbg[36] = drm_crtc_index(crtc);
	wb_real_vblank_on(crtc);
}
static void wb_real_vblank_on(struct drm_crtc *crtc)
{
''', "drm_crtc_vblank_on")
    s = once(s,
        "\nbool drm_handle_vblank(struct drm_device *dev, unsigned int pipe)\n{\n",
        r'''static bool wb_real_handle_vblank(struct drm_device *dev, unsigned int pipe);
bool drm_handle_vblank(struct drm_device *dev, unsigned int pipe)
{
	bool wb_r;

	wb_dbg[30]++;
	wb_dbg[39] = pipe;
	wb_r = wb_real_handle_vblank(dev, pipe);
	if (wb_r)
		wb_dbg[41]++;
	return wb_r;
}
static bool wb_real_handle_vblank(struct drm_device *dev, unsigned int pipe)
{
''', "drm_handle_vblank")
    s = once(s,
        "\nstatic int drm_vblank_enable(struct drm_device *dev, unsigned int pipe)\n{\n",
        r'''static int wb_real_vblank_enable(struct drm_device *dev, unsigned int pipe);
static int drm_vblank_enable(struct drm_device *dev, unsigned int pipe)
{
	int wb_r;

	wb_dbg[31]++;
	wb_dbg[37] = pipe;
	wb_r = wb_real_vblank_enable(dev, pipe);
	wb_dbg[35] = (unsigned int)wb_r;
	return wb_r;
}
static int wb_real_vblank_enable(struct drm_device *dev, unsigned int pipe)
{
''', "drm_vblank_enable")
    s = once(s,
        "\nvoid drm_vblank_disable_and_save(struct drm_device *dev, unsigned int pipe)\n{\n",
        r'''static void wb_real_vblank_disable_and_save(struct drm_device *dev,
					   unsigned int pipe);
void drm_vblank_disable_and_save(struct drm_device *dev, unsigned int pipe)
{
	wb_dbg[32]++;
	wb_real_vblank_disable_and_save(dev, pipe);
}
static void wb_real_vblank_disable_and_save(struct drm_device *dev,
					   unsigned int pipe)
{
''', "drm_vblank_disable_and_save")
    s = once(s,
        "\nvoid drm_crtc_send_vblank_event(struct drm_crtc *crtc,\n\t\t\t\tstruct drm_pending_vblank_event *e)\n{\n",
        r'''static void wb_real_send_vblank_event(struct drm_crtc *crtc,
				struct drm_pending_vblank_event *e);
void drm_crtc_send_vblank_event(struct drm_crtc *crtc,
				struct drm_pending_vblank_event *e)
{
	wb_dbg[33]++;
	wb_real_send_vblank_event(crtc, e);
}
static void wb_real_send_vblank_event(struct drm_crtc *crtc,
				struct drm_pending_vblank_event *e)
{
''', "drm_crtc_send_vblank_event")
    s = once(s,
        "\nint drm_crtc_vblank_get(struct drm_crtc *crtc)\n{\n\treturn drm_vblank_get(crtc->dev, drm_crtc_index(crtc));\n}\n",
        r'''static int wb_real_crtc_vblank_get(struct drm_crtc *crtc);
int drm_crtc_vblank_get(struct drm_crtc *crtc)
{
	int wb_r;

	wb_dbg[34]++;
	wb_r = wb_real_crtc_vblank_get(crtc);
	wb_dbg[40] = (unsigned int)wb_r;
	return wb_r;
}
static int wb_real_crtc_vblank_get(struct drm_crtc *crtc)
{
	return drm_vblank_get(crtc->dev, drm_crtc_index(crtc));
}
''', "drm_crtc_vblank_get")
    s = once(s,
        "\nint drm_vblank_get(struct drm_device *dev, unsigned int pipe)\n{\n",
        r'''static int wb_real_vblank_get(struct drm_device *dev, unsigned int pipe);
int drm_vblank_get(struct drm_device *dev, unsigned int pipe)
{
	int wb_r;

	wb_dbg[27]++;
	wb_r = wb_real_vblank_get(dev, pipe);
	wb_dbg[43] = (unsigned int)wb_r;
	return wb_r;
}
static int wb_real_vblank_get(struct drm_device *dev, unsigned int pipe)
{
''', "drm_vblank_get")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("drm_vblank already wrapped")


# --------------------------------------------------------------------------
# 5. backlight.c : probes around register / set_brightness / bl_power_store
# --------------------------------------------------------------------------
p = src / "drivers" / "video" / "backlight" / "backlight.c"
s = p.read_text(encoding="utf8")
if "wb_real_bl_register" not in s:
    a = "\nstruct backlight_device *backlight_device_register(const char *name,\n\tstruct device *parent, void *devdata, const struct backlight_ops *ops,\n\tconst struct backlight_properties *props)\n{\n"
    w = r'''static struct backlight_device *wb_real_bl_register(const char *name,
	struct device *parent, void *devdata, const struct backlight_ops *ops,
	const struct backlight_properties *props);
struct backlight_device *backlight_device_register(const char *name,
	struct device *parent, void *devdata, const struct backlight_ops *ops,
	const struct backlight_properties *props)
{
	struct backlight_device *wb_bd;
	size_t wb_i;

	wb_dbg[45]++;
	if (name) {
		for (wb_i = 0; wb_i < 31 && name[wb_i]; wb_i++)
			wb_bl_name[wb_i] = name[wb_i];
		wb_bl_name[wb_i] = 0;
	}
	if (props) {
		wb_dbg[50] = props->max_brightness;
		wb_dbg[54] = props->brightness;
		wb_dbg[51] = props->power;
		wb_dbg[52] = props->state;
	}
	wb_bd = wb_real_bl_register(name, parent, devdata, ops, props);
	if (IS_ERR(wb_bd))
		wb_dbg[48] = 0xdead0000ULL | (unsigned int)(long)PTR_ERR(wb_bd);
	else
		wb_dbg[48] = 1;
	return wb_bd;
}
static struct backlight_device *wb_real_bl_register(const char *name,
	struct device *parent, void *devdata, const struct backlight_ops *ops,
	const struct backlight_properties *props)
{
'''
    s = once(s, a, w, "backlight_device_register")
    a2 = "\nint backlight_device_set_brightness(struct backlight_device *bd,\n\t\t\t\t    unsigned long brightness)\n{\n"
    w2 = r'''static int wb_real_bl_set_brightness(struct backlight_device *bd,
				    unsigned long brightness);
int backlight_device_set_brightness(struct backlight_device *bd,
				    unsigned long brightness)
{
	int wb_r;

	wb_dbg[46]++;
	wb_dbg[49] = brightness;
	if (bd) {
		wb_dbg[50] = bd->props.max_brightness;
		wb_dbg[51] = bd->props.power;
		wb_dbg[52] = bd->props.state;
	}
	wb_r = wb_real_bl_set_brightness(bd, brightness);
	wb_dbg[53] = (unsigned int)wb_r;
	return wb_r;
}
static int wb_real_bl_set_brightness(struct backlight_device *bd,
				    unsigned long brightness)
{
'''
    s = once(s, a2, w2, "backlight_device_set_brightness")
    a3 = "unsigned long power, old_power;\n\n\trc = kstrtoul(buf, 0, &power);\n\tif (rc)\n\t\treturn rc;\n"
    w3 = "unsigned long power, old_power;\n\n\trc = kstrtoul(buf, 0, &power);\n\tif (rc)\n\t\treturn rc;\n\twb_dbg[47]++;\n\twb_dbg[55] = power;\n"
    s = once(s, a3, w3, "bl_power_store")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\nextern char wb_bl_name[32];\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("backlight already wrapped")


# --------------------------------------------------------------------------
# 6. drm_property.c : legacy 3104-byte sixzone blob -> 4648-byte 6.6 layout
# --------------------------------------------------------------------------
p = src / "drivers" / "gpu" / "drm" / "drm_property.c"
s = p.read_text(encoding="utf8")
if "wb_sz_convert" not in s:
    if "<linux/slab.h>" not in s:
        s = s.replace("#include <linux/uaccess.h>\n", "#include <linux/uaccess.h>\n#include <linux/slab.h>\n", 1)
    helper = r'''struct wb_sz_curve {
	__u32 p1;
	__u32 p0;
};

/* Legacy (5.10 display HAL) sixzone blob: u32 flags, 256-point LUT */
struct wb_sz_old {
	__u32 flags;
	__u32 threshold;
	__u32 adjust_p0;
	__u32 adjust_p1;
	__u32 sat_hold;
	__u32 val_hold;
	struct wb_sz_curve curve[256];
	__u32 sat_adjust_p0;
	__u32 sat_adjust_p1;
	__u32 curve_p2[256];
};

/* 6.6 kernel / msm_drm layout (struct drm_msm_sixzone): u64 flags, 384-point LUT */
struct wb_sz_new {
	__u64 flags;
	__u32 threshold;
	__u32 adjust_p0;
	__u32 adjust_p1;
	__u32 sat_hold;
	__u32 val_hold;
	struct wb_sz_curve curve[384];
	__u32 sat_adjust_p0;
	__u32 sat_adjust_p1;
	__u32 curve_p2[384];
};

static void wb_sz_convert(const void *src, void *dst)
{
	const struct wb_sz_old *o = src;
	struct wb_sz_new *n = dst;
	int i;

	_Static_assert(sizeof(struct wb_sz_old) == 3104, "old sixzone size");
	_Static_assert(sizeof(struct wb_sz_new) == 4648, "new sixzone size");
	memset(n, 0, sizeof(*n));
	n->flags = o->flags;
	n->threshold = o->threshold;
	n->adjust_p0 = o->adjust_p0;
	n->adjust_p1 = o->adjust_p1;
	n->sat_hold = o->sat_hold;
	n->val_hold = o->val_hold;
	n->sat_adjust_p0 = o->sat_adjust_p0;
	n->sat_adjust_p1 = o->sat_adjust_p1;
	for (i = 0; i < 256; i++) {
		n->curve[i] = o->curve[i];
		n->curve_p2[i] = o->curve_p2[i];
	}
	for (i = 256; i < 384; i++) {
		n->curve[i] = o->curve[255];
		n->curve_p2[i] = o->curve_p2[255];
	}
}

'''
    a = "int drm_mode_createblob_ioctl(struct drm_device *dev,\n\t\t\t      void *data, struct drm_file *file_priv)\n{\n"
    s = once(s, a, helper + a, "drm_mode_createblob_ioctl header")
    old_body = "\tblob = drm_property_create_blob(dev, out_resp->length, NULL);\n\tif (IS_ERR(blob))\n\t\treturn PTR_ERR(blob);\n\n\tif (copy_from_user(blob->data,\n\t\t\t   u64_to_user_ptr(out_resp->data),\n\t\t\t   out_resp->length)) {\n\t\tret = -EFAULT;\n\t\tgoto out_blob;\n\t}\n"
    new_body = r'''	if (out_resp->length == 3104) {
		u8 *wb_tmp = kmalloc(3104, GFP_KERNEL);

		if (!wb_tmp)
			return -ENOMEM;
		if (copy_from_user(wb_tmp, u64_to_user_ptr(out_resp->data), 3104)) {
			kfree(wb_tmp);
			return -EFAULT;
		}
		blob = drm_property_create_blob(dev, 4648, NULL);
		if (IS_ERR(blob)) {
			kfree(wb_tmp);
			return PTR_ERR(blob);
		}
		wb_sz_convert(wb_tmp, blob->data);
		kfree(wb_tmp);
		wb_dbg[57]++;
	} else {
		blob = drm_property_create_blob(dev, out_resp->length, NULL);
		if (IS_ERR(blob))
			return PTR_ERR(blob);
		if (copy_from_user(blob->data,
				   u64_to_user_ptr(out_resp->data),
				   out_resp->length)) {
			ret = -EFAULT;
			goto out_blob;
		}
	}
'''
    s = once(s, old_body, new_body, "createblob body")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("drm_property sixzone compat already present")

# --------------------------------------------------------------------------
# 7. printk.c extras : wb_dbg2, GPIO sampling, input/SPI counters heartbeat
#    Runtime-gated via cmdline "wbdiag=<mask>" (bit0 gpio, bit1 spi,
#    bit2 input, bit3 proc/rebind); default 15 = all on.
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "wb_diag_mask" not in s:
    s = once(s, "unsigned long long wb_dbg[64];\n",
             "unsigned long long wb_dbg[64];\nunsigned long long wb_dbg2[32];\n"
             "int wb_diag_mask = 15;\nstatic int wb_touch_state;\n"
             "static int __init wbdiag_setup(char *str)\n{\n"
             "\tint v = 0;\n\n"
             "\tif (!str)\n\t\treturn 0;\n"
             "\twhile (*str >= '0' && *str <= '9') {\n"
             "\t\tv = v * 10 + (*str - '0');\n\t\tstr++;\n\t}\n"
             "\twb_diag_mask = v;\n\treturn 1;\n}\n"
             'early_param("wbdiag", wbdiag_setup);\n',
             "wb_diag_mask decl")
if "#include <linux/gpio.h>\n" not in s:
    marker = "/* ---- begin kmsgdump debug proc entry ---- */\n"
    s = once(s, marker,
             "#include <linux/gpio.h>\n#include <linux/delay.h>\n#include <linux/spi/spi.h>\n"
             "#include <linux/of.h>\n#include <linux/device.h>\n#include <linux/uaccess.h>\n" + marker,
             "printk extra includes")
if "wb4 inall=" not in s:
    old_hb = "\t\twb_dbg[55], wb_dbg[57], wb_bl_name);\n}\n"
    new_hb = (
        "\t\twb_dbg[55], wb_dbg[57], wb_bl_name);\n"
        "\tif (wb_diag_mask & 1) {\n"
        "\t\tint wb_i, wb_hi = 0, wb_n = 200;\n\n"
        "\t\tif (gpio_is_valid(533))\n"
        "\t\t\twb_dbg[60] = (int)gpio_get_value(533);\n"
        "\t\tif (gpio_is_valid(532))\n"
        "\t\t\twb_dbg[61] = (int)gpio_get_value(532);\n"
        "\t\tfor (wb_i = 0; wb_i < wb_n; wb_i++) {\n"
        "\t\t\tif (gpio_is_valid(533) && gpio_get_value(533))\n"
        "\t\t\t\twb_hi++;\n"
        "\t\t\tudelay(5);\n"
        "\t\t}\n"
        "\t\twb_dbg2[10] = wb_hi;\n"
        "\t\twb_dbg2[11] = wb_n;\n"
        "\t}\n"
        '\tpr_info("wb4 inall=%llu infts=%llu dispfts=%llu intlvl=%d rstlvl=%d hi=%llu/%llu\\n",\n'
        "\t\twb_dbg[59], wb_dbg[58], wb_dbg2[9], (int)wb_dbg[60], (int)wb_dbg[61],\n"
        "\t\twb_dbg2[10], wb_dbg2[11]);\n"
        '\tpr_info("wb5 spi=%llu spifts=%llu spierr=%llu f87=%llu f87nz=%llu f87last=%016llx sm=%llu smlast=%08llx state=%d\\n",\n'
        "\t\twb_dbg2[0], wb_dbg2[1], wb_dbg2[2], wb_dbg2[4], wb_dbg2[5],\n"
        "\t\twb_dbg2[6], wb_dbg2[7], wb_dbg2[8] & 0xffffffffULL, wb_touch_state);\n"
        "}\n"
    )
    s = once(s, old_hb, new_hb, "heartbeat tail")
if "wbtouch_proc_ops" not in s:
    anchor = "late_initcall(kmsgdump_proc_init);\n"
    code = r'''
/* ---- wbtouch diagnostic proc (/proc/wbtouch, 0666) ---- */
static int wb_match_fts_dev(struct device *dev, const void *data)
{
	return dev->of_node && of_device_is_compatible(dev->of_node, "st,spi");
}

static void wbtouch_work_fn(struct work_struct *work)
{
	struct device *d;
	int r;

	d = bus_find_device(&spi_bus_type, NULL, NULL, wb_match_fts_dev);
	if (!d) {
		wb_touch_state = 1;
		return;
	}
	wb_touch_state = 2;
	device_release_driver(d);
	wb_touch_state = 3;
	msleep(300);
	r = device_attach(d);
	wb_touch_state = 100 + r;
	put_device(d);
}
static DECLARE_WORK(wbtouch_work, wbtouch_work_fn);

static ssize_t wbtouch_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	char b[160];
	int n = snprintf(b, sizeof(b),
			 "state=%d int=%d rst=%d hi=%llu/%llu spi=%llu spifts=%llu err=%llu f87=%llu f87nz=%llu f87last=%016llx mask=%d\n",
			 wb_touch_state, (int)wb_dbg[60], (int)wb_dbg[61],
			 wb_dbg2[10], wb_dbg2[11], wb_dbg2[0], wb_dbg2[1],
			 wb_dbg2[2], wb_dbg2[4], wb_dbg2[5], wb_dbg2[6], wb_diag_mask);

	return simple_read_from_buffer(buf, count, ppos, b, n);
}

static ssize_t wbtouch_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	char c;

	if (count < 1)
		return count;
	if (copy_from_user(&c, buf, 1))
		return -EFAULT;
	if (c == 'r') {
		wb_touch_state = 0;
		schedule_work(&wbtouch_work);
	}
	return count;
}

static const struct proc_ops wbtouch_proc_ops = {
	.proc_read = wbtouch_read,
	.proc_write = wbtouch_write,
	.proc_lseek = default_llseek,
};

static int __init wbtouch_proc_init(void)
{
	if (wb_diag_mask & 8)
		proc_create("wbtouch", 0666, NULL, &wbtouch_proc_ops);
	return 0;
}
late_initcall(wbtouch_proc_init);
'''
    s = once(s, anchor, code + anchor, "late_initcall anchor")
p.write_text(s, encoding="utf8")
print("patched", p, "(extras)")

# --------------------------------------------------------------------------
# 8. drivers/spi/spi.c : trace FTS spi_sync (0x87 FIFO read, 0xA0 scan mode)
# --------------------------------------------------------------------------
p = src / "drivers" / "spi" / "spi.c"
s = p.read_text(encoding="utf8")
if "wb_spi_trace" not in s:
    helper = r'''extern unsigned long long wb_dbg[64];
extern unsigned long long wb_dbg2[32];
extern int wb_diag_mask;
static void wb_spi_trace(struct spi_device *spi, struct spi_message *msg, int ret)
{
	struct spi_transfer *xfer, *t1 = NULL, *t2 = NULL;
	int n = 0;
	const u8 *p;

	if (!(wb_diag_mask & 2))
		return;
	if (!msg)
		return;
	wb_dbg2[0]++;
	if (!spi->dev.of_node || !of_device_is_compatible(spi->dev.of_node, "st,spi"))
		return;
	wb_dbg2[1]++;
	if (ret)
		wb_dbg2[2]++;
	list_for_each_entry(xfer, &msg->transfers, transfer_list) {
		if (n == 0)
			t1 = xfer;
		else if (n == 1)
			t2 = xfer;
		n++;
	}
	if (!t1 || !t1->tx_buf || !t1->len)
		return;
	p = t1->tx_buf;
	if (p[0] == 0x87 && ret == 0) {
		wb_dbg2[4]++;
		if (t2 && t2->rx_buf && t2->len >= 8) {
			const u8 *q = t2->rx_buf;
			u64 v = 0;
			int i, nz = 0;

			for (i = 0; i < 8; i++) {
				v = (v << 8) | q[i];
				if (q[i])
					nz++;
			}
			if (nz)
				wb_dbg2[5]++;
			wb_dbg2[6] = v;
		}
	}
	if (p[0] == 0xA0 && t1->len >= 2) {
		wb_dbg2[7]++;
		wb_dbg2[8] = ((u64)p[0] << 16) | ((u64)p[1] << 8) |
			     (t1->len >= 3 ? p[2] : 0);
	}
}

'''
    a = ("int spi_sync(struct spi_device *spi, struct spi_message *message)\n{\n\tint ret;\n\n"
         "\tmutex_lock(&spi->controller->bus_lock_mutex);\n"
         "\tret = __spi_sync(spi, message);\n"
         "\tmutex_unlock(&spi->controller->bus_lock_mutex);\n\n"
         "\treturn ret;\n}\n")
    b = ("int spi_sync(struct spi_device *spi, struct spi_message *message)\n{\n\tint ret;\n\n"
         "\tmutex_lock(&spi->controller->bus_lock_mutex);\n"
         "\tret = __spi_sync(spi, message);\n"
         "\twb_spi_trace(spi, message, ret);\n"
         "\tmutex_unlock(&spi->controller->bus_lock_mutex);\n\n"
         "\treturn ret;\n}\n")
    s = once(s, a, b, "spi_sync body")
    s = once(s, "int spi_sync(struct spi_device *spi, struct spi_message *message)\n{",
             "#include <linux/of.h>\n" + helper +
             "int spi_sync(struct spi_device *spi, struct spi_message *message)\n{",
             "spi_sync header")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\nextern unsigned long long wb_dbg2[32];\nextern int wb_diag_mask;\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("spi.c already patched")

# --------------------------------------------------------------------------
# 9. drivers/input/input.c : count input events (all + fts)
# --------------------------------------------------------------------------
p = src / "drivers" / "input" / "input.c"
s = p.read_text(encoding="utf8")
if "wb_is_fts" not in s:
    a = ("void input_handle_event(struct input_dev *dev,\n"
         "\t\t\tunsigned int type, unsigned int code, int value)\n{\n"
         "\tint disposition;\n\n"
         "\tlockdep_assert_held(&dev->event_lock);\n\n"
         "\tdisposition = input_get_disposition(dev, type, code, &value);\n")
    b = ("void input_handle_event(struct input_dev *dev,\n"
         "\t\t\tunsigned int type, unsigned int code, int value)\n{\n"
         "\tint disposition;\n"
         "\tbool wb_is_fts = false;\n\n"
         "\tlockdep_assert_held(&dev->event_lock);\n"
         "\tif (wb_diag_mask & 4) {\n"
         "\t\twb_dbg[59]++;\n"
         "\t\tif (dev->name && strcmp(dev->name, \"fts\") == 0) {\n"
         "\t\t\twb_is_fts = true;\n"
         "\t\t\twb_dbg[58]++;\n"
         "\t\t}\n"
         "\t}\n\n"
         "\tdisposition = input_get_disposition(dev, type, code, &value);\n"
         "\tif (wb_is_fts && disposition != INPUT_IGNORE_EVENT)\n"
         "\t\twb_dbg2[9]++;\n")
    s = once(s, a, b, "input_handle_event body")
    if "#include <linux/string.h>\n" not in s:
        s = once(s, "#include <linux/module.h>\n",
                 "#include <linux/module.h>\n#include <linux/string.h>\n", "input string.h")
    s = add_extern_top(s, "extern unsigned long long wb_dbg[64];\nextern unsigned long long wb_dbg2[32];\nextern int wb_diag_mask;\n")
    p.write_text(s, encoding="utf8")
    print("patched", p)
else:
    print("input.c already patched")

# --------------------------------------------------------------------------
# 10. drivers/input/touchscreen/fts_spi/fts.c : runtime toggle module params
#     (default 0 = original behavior; flip at runtime via
#      /sys/module/fts_touch_spi/parameters/<name>)
# --------------------------------------------------------------------------
p = src / "drivers" / "input" / "touchscreen" / "fts_spi" / "fts.c"
if p.exists():
    s = p.read_text(encoding="utf8")
    if "wb_fts_nogesture" not in s:
        if "#include <linux/moduleparam.h>\n" not in s:
            s = s.replace("#include <linux/module.h>\n",
                          "#include <linux/module.h>\n#include <linux/moduleparam.h>\n", 1)
        anchor = "#ifdef CONFIG_TOUCHSCREEN_ST_FTS_V521_SPI_SECONDARY\nchar tag[12]"
        assert s.count(anchor) == 1, "fts tag anchor not unique/found"
        params = (
            "/* wb debug toggles (module params) */\n"
            "static int wb_fts_nogesture;\n"
            "module_param_named(nogesture, wb_fts_nogesture, int, 0644);\n"
            "static int wb_fts_spi4init;\n"
            "module_param_named(spi4init, wb_fts_spi4init, int, 0644);\n"
            "static int wb_fts_nofodtog;\n"
            "module_param_named(nofodtog, wb_fts_nofodtog, int, 0644);\n"
            "static int wb_fts_pwcyc;\n"
            "module_param_named(pwcyc, wb_fts_pwcyc, int, 0644);\n"
            "static int wb_fts_nocharge;\n"
            "module_param_named(nocharge, wb_fts_nocharge, int, 0644);\n"
            "static int wb_fts_edge;\n"
            "module_param_named(edge, wb_fts_edge, int, 0644);\n"
            "static int wb_fts_fifomode;\n"
            "module_param_named(fifomode, wb_fts_fifomode, int, 0644);\n"
            "static int wb_fts_errreset;\n"
            "module_param_named(errreset, wb_fts_errreset, int, 0644);\n"
            "static int wb_fts_thpoff = 1;\n"
            "module_param_named(thpoff, wb_fts_thpoff, int, 0644);\n"
            "\n")
        s = s.replace(anchor, params + anchor, 1)

        # (1) fts_init: optionally SPI4 HW-reg config before system reset
        old = ("static int fts_init(struct fts_ts_info *info)\n{\n\tint error, retry;\n"
               "\tu8 readData[2];\n\n\terror = fts_system_reset();")
        new = ("static int fts_init(struct fts_ts_info *info)\n{\n\tint error, retry;\n"
               "\tu8 readData[2];\n\n"
               "\tif (wb_fts_spi4init) {\n"
               "\t\tlogError(1, \"%s %s: wb spi4 mode set before reset\\n\", tag, __func__);\n"
               "\t\tfts_spi4_mode_set(info);\n"
               "\t\tmsleep(1);\n"
               "\t}\n"
               "\terror = fts_system_reset();")
        assert s.count(old) == 1, "fts_init anchor"
        s = s.replace(old, new, 1)

        # (2) fts_mode_handler (screen on): optionally skip gesture feature cmd
        old = ("\t\tinfo->sensor_scan = true;\n"
               "\t\tres = fts_write_dma_safe(gesture_cmd, ARRAY_SIZE(gesture_cmd));\n"
               "\t\tif (res < OK)\n\t\t\tlogError(\n\t\t\t\t1,\n"
               "\t\t\t\t\"%s %s: enter gesture and longpress failed! ERROR %08X recovery in senseOff...\\n\",\n"
               "\t\t\t\ttag, __func__, res);\n#else")
        new = ("\t\tinfo->sensor_scan = true;\n"
               "\t\tif (wb_fts_nogesture) {\n"
               "\t\t\tlogError(1, \"%s %s: wb skip gesture cmd\\n\", tag, __func__);\n"
               "\t\t\tres = OK;\n"
               "\t\t} else {\n"
               "\t\tres = fts_write_dma_safe(gesture_cmd, ARRAY_SIZE(gesture_cmd));\n"
               "\t\tif (res < OK)\n\t\t\tlogError(\n\t\t\t\t1,\n"
               "\t\t\t\t\"%s %s: enter gesture and longpress failed! ERROR %08X recovery in senseOff...\\n\",\n"
               "\t\t\t\ttag, __func__, res);\n"
               "\t\t}\n#else")
        assert s.count(old) == 1, "mode_handler gesture anchor"
        s = s.replace(old, new, 1)

        # (2b) fts_mode_handler (screen on): force THP OFF (0xC0 0x21 0x01)
        # after Sense ON. Without it the chip stays in THP mode, sets IER=0x42
        # and holds INT low -> interrupt storm / no touch events.
        old = ("\t\tMODE_ACTIVE(info->mode, settings[0]);\n#endif\n"
               "\t\tsetSystemResetedUp(0);\n\t\tbreak;")
        new = ("\t\tMODE_ACTIVE(info->mode, settings[0]);\n#endif\n"
               "\t\tif (wb_fts_thpoff) {\n"
               "\t\t\tu8 thp_off[3] = { 0xC0, 0x21, 0x01 };\n"
               "\t\t\tres |= fts_write_dma_safe(thp_off, ARRAY_SIZE(thp_off));\n"
               "\t\t}\n"
               "\t\tsetSystemResetedUp(0);\n\t\tbreak;")
        assert s.count(old) == 1, "mode_handler thpoff anchor"
        s = s.replace(old, new, 1)

        # (3) fts_init_sensing: optionally skip FOD sense-off/on toggle
        old = ("#ifdef FTS_FOD_AREA_REPORT\n"
               "\terror |= setScanMode(SCAN_MODE_ACTIVE, 0x00);\n"
               "\tmdelay(WAIT_AFTER_SENSEOFF);\n"
               "\terror |= setScanMode(SCAN_MODE_ACTIVE, 0x01);\n"
               "#endif\n\tif (error < OK) {")
        new = ("#ifdef FTS_FOD_AREA_REPORT\n"
               "\tif (!wb_fts_nofodtog) {\n"
               "\terror |= setScanMode(SCAN_MODE_ACTIVE, 0x00);\n"
               "\tmdelay(WAIT_AFTER_SENSEOFF);\n"
               "\terror |= setScanMode(SCAN_MODE_ACTIVE, 0x01);\n"
               "\t}\n"
               "#endif\n\tif (error < OK) {")
        assert s.count(old) == 1, "init_sensing fod anchor"
        s = s.replace(old, new, 1)

        # (4) fts_resume_work: optional regulator power cycle before reset
        old = ("\tinfo->resume_bit = 1;\n\n\tfts_disableInterrupt();\n"
               "#ifdef CONFIG_SECURE_TOUCH\n\tfts_secure_stop(info, true);\n#endif\n\n"
               "#ifdef FTS_FOD_AREA_REPORT\n\tif (!info->fod_pressed) {")
        new = ("\tinfo->resume_bit = 1;\n\n\tfts_disableInterrupt();\n"
               "#ifdef CONFIG_SECURE_TOUCH\n\tfts_secure_stop(info, true);\n#endif\n\n"
               "\tif (wb_fts_pwcyc) {\n"
               "\t\tlogError(1, \"%s %s: wb power cycle\\n\", tag, __func__);\n"
               "\t\tfts_enable_reg(info, false);\n"
               "\t\tmdelay(10);\n"
               "\t\tfts_enable_reg(info, true);\n"
               "\t\tmdelay(3);\n"
               "\t}\n\n"
               "#ifdef FTS_FOD_AREA_REPORT\n\tif (!info->fod_pressed) {")
        assert s.count(old) == 1, "resume_work anchor"
        s = s.replace(old, new, 1)

        # (5) fts_write_charge_status: optional skip
        old = ("\tint res;\n\n\tif (!fts_info) {\n"
               "\t\tlogError(1, \"%s %s touch no inited\\n\", tag, __func__);")
        new = ("\tint res;\n\n"
               "\tif (wb_fts_nocharge)\n\t\treturn 0;\n\n"
               "\tif (!fts_info) {\n"
               "\t\tlogError(1, \"%s %s touch no inited\\n\", tag, __func__);")
        assert s.count(old) == 1, "charge_status anchor"
        s = s.replace(old, new, 1)

        # (6) irq flags: optional falling-edge trigger override
        old = ("\tif (request_threaded_irq(info->client->irq, NULL, fts_event_handler,\n"
               "\t\t\t\t info->board->irq_flags, FTS_TS_DRV_NAME,\n"
               "\t\t\t\t info)) {")
        new = ("\tif (wb_fts_edge)\n"
               "\t\tinfo->board->irq_flags = (info->board->irq_flags & ~IRQF_TRIGGER_MASK) | IRQF_TRIGGER_FALLING;\n"
               "\tif (request_threaded_irq(info->client->irq, NULL, fts_event_handler,\n"
               "\t\t\t\t info->board->irq_flags, FTS_TS_DRV_NAME,\n"
               "\t\t\t\t info)) {")
        assert s.count(old) == 1, "irq install anchor"
        s = s.replace(old, new, 1)

        # (7) fts_event_handler: optional 5.10-style one-event-at-a-time FIFO drain
        old = ("#ifdef CONFIG_FTS_BOOST\n\tlpm_disable_for_dev(true, EVENT_INPUT);\n#endif\n"
               "\tinfo->temp_touch_id = 0;")
        new = ("\tif (wb_fts_fifomode) {\n"
               "\t\tfor (count = 0; count < FIFO_DEPTH; count++) {\n"
               "\t\t\tmemset(data, 0, FIFO_EVENT_SIZE);\n"
               "\t\t\terror = fts_writeReadU8UX(regAdd, 0, 0, data, FIFO_EVENT_SIZE, DUMMY_FIFO);\n"
               "\t\t\tif (error != OK || data[0] == EVT_ID_NOEVENT)\n"
               "\t\t\t\tbreak;\n"
               "\t\t\teventId = data[0] >> 4;\n"
               "\t\t\tif (eventId < NUM_EVT_ID) {\n"
               "\t\t\t\tevent_handler = info->event_dispatch_table[eventId];\n"
               "\t\t\t\tevent_handler(info, data);\n"
               "\t\t\t}\n"
               "\t\t}\n"
               "\t\tinput_sync(info->input_dev);\n"
               "\t\tpm_relax(info->dev);\n"
               "\t\treturn IRQ_HANDLED;\n"
               "\t}\n"
               "#ifdef CONFIG_FTS_BOOST\n\tlpm_disable_for_dev(true, EVENT_INPUT);\n#endif\n"
               "\tinfo->temp_touch_id = 0;")
        assert s.count(old) == 1, "event_handler fifomode anchor"
        s = s.replace(old, new, 1)

        # (8) fts_error_event_handler: optional dump+reset on any error event
        old = ("\tswitch (event[1]) {\n\tcase EVT_TYPE_ERROR_ESD: {")
        new = ("\tif (wb_fts_errreset) {\n"
               "\t\tlogError(1, \"%s %s: wb errreset type=%02x\\n\", tag, __func__, event[1]);\n"
               "\t\tdumpErrorInfo(NULL, 0);\n"
               "\t\trelease_all_touches(info);\n"
               "\t\tfts_system_reset();\n"
               "\t\tfts_mode_handler(info, 0);\n"
               "\t\tfts_enableInterrupt();\n"
               "\t\treturn;\n"
               "\t}\n"
               "\tswitch (event[1]) {\n\tcase EVT_TYPE_ERROR_ESD: {")
        assert s.count(old) == 1, "error_event_handler anchor"
        s = s.replace(old, new, 1)

        # (9) tp_debug: add debug commands fifo / hwreg / status
        old = ("\telse if (!strncmp(cmd, \"tp-suspend-off\", 14))\n"
               "\t\ttpdbg_suspend(info, false);\nout:")
        new = ("\telse if (!strncmp(cmd, \"tp-suspend-off\", 14))\n"
               "\t\ttpdbg_suspend(info, false);\n"
               "\telse if (!strncmp(cmd, \"fifo\", 4)) {\n"
               "\t\tu8 raw[24];\n"
               "\t\tint k, r;\n"
               "\t\tmemset(raw, 0, sizeof(raw));\n"
               "\t\tr = fts_writeReadU8UX(FIFO_CMD_READALL, 0, 0, raw, 24, 0);\n"
               "\t\tlogError(1, \"%s wb fifo nodummy ret=%d\\n\", tag, r);\n"
               "\t\tfor (k = 0; k < 24; k++)\n"
               "\t\t\tlogError(1, \"%s wb fn[%d]=%02x\\n\", tag, k, raw[k]);\n"
               "\t\tmemset(raw, 0, sizeof(raw));\n"
               "\t\tr = fts_writeReadU8UX(FIFO_CMD_READALL, 0, 0, raw, 24, DUMMY_FIFO);\n"
               "\t\tlogError(1, \"%s wb fifo dummy ret=%d\\n\", tag, r);\n"
               "\t\tfor (k = 0; k < 24; k++)\n"
               "\t\t\tlogError(1, \"%s wb fd[%d]=%02x\\n\", tag, k, raw[k]);\n"
               "\t} else if (!strncmp(cmd, \"hwreg\", 5)) {\n"
               "\t\tu64 addrs[8] = { ADDR_IER, ADDR_ICR, ADDR_GPIO_INPUT, ADDR_GPIO_DIRECTION, ADDR_GPIO_PULLUP, ADDR_GPIO_CONFIG_REG0, ADDR_GPIO_CONFIG_REG2, ADDR_CRC };\n"
               "\t\tu8 val[2];\n"
               "\t\tint k, r;\n"
               "\t\tfor (k = 0; k < 8; k++) {\n"
               "\t\t\tmemset(val, 0, sizeof(val));\n"
               "\t\t\tr = fts_writeReadU8UX(FTS_CMD_HW_REG_R, ADDR_SIZE_HW_REG, addrs[k], val, 1, DUMMY_HW_REG);\n"
               "\t\t\tlogError(1, \"%s wb hwreg %llx ret=%d val=%02x\\n\", tag, (unsigned long long)addrs[k], r, val[0]);\n"
               "\t\t}\n"
               "\t} else if (!strncmp(cmd, \"status\", 6)) {\n"
               "\t\tlogError(1, \"%s wb status sensor_sleep=%d resume_bit=%d pm_suspend=%d irq=%d\\n\", tag, info->sensor_sleep, info->resume_bit, info->tp_pm_suspend, info->client->irq);\n"
               "\t}\nout:")
        assert s.count(old) == 1, "tpdbg anchor"
        s = s.replace(old, new, 1)

        p.write_text(s, encoding="utf8")
        print("patched", p, "(wb fts toggles)")
    else:
        print("fts.c already patched")
else:
    print("fts.c NOT FOUND at", p)

# --------------------------------------------------------------------------
# 11. ftsHardware.h : lower SPI clock 12MHz (cupid driver) -> 7MHz (unicorn stock)
# --------------------------------------------------------------------------
p = src / "drivers" / "input" / "touchscreen" / "fts_spi" / "fts_lib" / "ftsHardware.h"
if p.exists():
    s = p.read_text(encoding="utf8")
    old = "#define SPI_CLOCK_FREQ 12000000"
    if old in s:
        s = s.replace(old, "#define SPI_CLOCK_FREQ 7000000", 1)
        p.write_text(s, encoding="utf8")
        print("patched", p, "(spi 7MHz)")
    else:
        print("ftsHardware.h: spi clock already 7MHz or pattern not found")
else:
    print("ftsHardware.h NOT FOUND at", p)

# --------------------------------------------------------------------------
# 12. fts.c : mi_display brightness_clone sysfs shim
#     Xiaomi vendor HWC/displayfeature write backlight via
#     /sys/class/mi_display/disp-DSI-0/brightness_clone (and read
#     max_brightness_clone). Mainline msm_drm lacks mi_disp, so expose
#     compatible nodes and forward to panel0-backlight.
# --------------------------------------------------------------------------
p = src / "drivers" / "input" / "touchscreen" / "fts_spi" / "fts.c"
if p.exists():
    s = p.read_text(encoding="utf8")
    if "wb_mi_disp_work_fn" not in s:
        if "#include <linux/fs.h>" not in s:
            anchor = "#include <linux/device.h>\n"
            assert s.count(anchor) == 1, "device.h include anchor"
            s = s.replace(anchor, anchor + "#include <linux/fs.h>\n", 1)

        shim = r'''
/* ---- wb mi_display brightness_clone shim ---- */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#include <linux/platform_device.h>
static struct class *wb_mi_disp_class;
static struct device *wb_mi_disp_dev;
static struct delayed_work wb_mi_disp_work;
static int wb_mi_disp_tries;
static int wb_mi_last_raw = -1;

static ssize_t brightness_clone_show(struct device *d,
				     struct device_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%d\n", wb_mi_last_raw < 0 ? 0 : wb_mi_last_raw);
}

static ssize_t brightness_clone_store(struct device *d,
				      struct device_attribute *a,
				      const char *buf, size_t count)
{
	int v, bl, len;
	char tmp[24];
	struct file *f;
	loff_t pos = 0;

	if (kstrtoint(buf, 10, &v))
		return -EINVAL;
	if (v < 0)
		v = 0;
	if (v > 16383)
		v = 16383;
	wb_mi_last_raw = v;
	bl = (v * 2047 + 8191) / 16383;
	len = scnprintf(tmp, sizeof(tmp), "%d\n", bl);
	f = filp_open("/sys/class/backlight/panel0-backlight/brightness",
		      O_WRONLY, 0);
	if (!IS_ERR(f)) {
		kernel_write(f, tmp, len, &pos);
		filp_close(f, NULL);
	}
	return count;
}

static ssize_t max_brightness_clone_show(struct device *d,
					 struct device_attribute *a, char *buf)
{
	return sysfs_emit(buf, "16383\n");
}

static ssize_t normal_max_brightness_clone_show(struct device *d,
						struct device_attribute *a,
						char *buf)
{
	return sysfs_emit(buf, "8191\n");
}

static DEVICE_ATTR_RW(brightness_clone);
static DEVICE_ATTR_RO(max_brightness_clone);
static DEVICE_ATTR_RO(normal_max_brightness_clone);

static int wb_mi_match_name_const(struct device *dev, const void *data)
{
	return !strcmp(dev_name(dev), (const char *)data);
}
static int wb_mi_match_name(struct device *dev, void *data)
{
	return wb_mi_match_name_const(dev, data);
}

/* Place the device under /sys/devices/platform/soc/ae00000.qcom,mdss_mdp/
 * backlight/panel0-backlight so vendor_file_contexts already assigns
 * u:object_r:vendor_sysfs_graphics:s0 to its attributes (required by
 * hal_graphics_composer_default).  msm_drm probes after this module.
 */
static void wb_mi_disp_work_fn(struct work_struct *work)
{
	struct device *mdss, *bl;

	if (wb_mi_disp_dev)
		return;
	if (!wb_mi_disp_class) {
		wb_mi_disp_class = class_create("mi_display");
		if (IS_ERR(wb_mi_disp_class)) {
			wb_mi_disp_class = NULL;
			return;
		}
	}
	mdss = bus_find_device(&platform_bus_type, NULL,
			       "ae00000.qcom,mdss_mdp", wb_mi_match_name_const);
	if (!mdss)
		goto retry;
	bl = device_find_child(mdss, "panel0-backlight", wb_mi_match_name);
	put_device(mdss);
	if (!bl)
		goto retry;
	wb_mi_disp_dev = device_create(wb_mi_disp_class, bl, 0, NULL,
				       "disp-DSI-0");
	put_device(bl);
	if (IS_ERR(wb_mi_disp_dev)) {
		wb_mi_disp_dev = NULL;
		goto retry;
	}
	device_create_file(wb_mi_disp_dev, &dev_attr_brightness_clone);
	device_create_file(wb_mi_disp_dev, &dev_attr_max_brightness_clone);
	device_create_file(wb_mi_disp_dev,
			   &dev_attr_normal_max_brightness_clone);
	pr_info("wb_mi_disp: created mi_display brightness_clone under mdss backlight\n");
	return;
retry:
	if (++wb_mi_disp_tries < 60)
		schedule_delayed_work(&wb_mi_disp_work, msecs_to_jiffies(500));
}

static void wb_mi_disp_exit(void)
{
	cancel_delayed_work_sync(&wb_mi_disp_work);
	if (wb_mi_disp_dev) {
		device_remove_file(wb_mi_disp_dev, &dev_attr_brightness_clone);
		device_remove_file(wb_mi_disp_dev, &dev_attr_max_brightness_clone);
		device_remove_file(wb_mi_disp_dev,
				   &dev_attr_normal_max_brightness_clone);
		device_unregister(wb_mi_disp_dev);
		wb_mi_disp_dev = NULL;
	}
	if (wb_mi_disp_class) {
		class_destroy(wb_mi_disp_class);
		wb_mi_disp_class = NULL;
	}
}
'''
        anchor = "static int __init fts_driver_init(void)\n"
        assert s.count(anchor) == 1, "fts_driver_init anchor"
        s = s.replace(anchor, shim + anchor, 1)

        old_init = ("static int __init fts_driver_init(void)\n{\n"
                    "#ifdef I2C_INTERFACE\n"
                    "\treturn i2c_add_driver(&fts_i2c_driver);\n"
                    "#else\n"
                    "\treturn spi_register_driver(&fts_spi_driver);\n"
                    "#endif\n}")
        new_init = ("static int __init fts_driver_init(void)\n{\n"
                    "\tINIT_DELAYED_WORK(&wb_mi_disp_work, wb_mi_disp_work_fn);\n"
                    "\tschedule_delayed_work(&wb_mi_disp_work, msecs_to_jiffies(2000));\n"
                    "#ifdef I2C_INTERFACE\n"
                    "\treturn i2c_add_driver(&fts_i2c_driver);\n"
                    "#else\n"
                    "\treturn spi_register_driver(&fts_spi_driver);\n"
                    "#endif\n}")
        assert s.count(old_init) == 1, "fts_driver_init body anchor"
        s = s.replace(old_init, new_init, 1)

        old_exit = ("static void __exit fts_driver_exit(void)\n{\n"
                    "#ifdef I2C_INTERFACE\n"
                    "\ti2c_del_driver(&fts_i2c_driver);\n"
                    "#else\n"
                    "\tspi_unregister_driver(&fts_spi_driver);\n"
                    "#endif\n}")
        new_exit = ("static void __exit fts_driver_exit(void)\n{\n"
                    "\twb_mi_disp_exit();\n"
                    "#ifdef I2C_INTERFACE\n"
                    "\ti2c_del_driver(&fts_i2c_driver);\n"
                    "#else\n"
                    "\tspi_unregister_driver(&fts_spi_driver);\n"
                    "#endif\n}")
        assert s.count(old_exit) == 1, "fts_driver_exit body anchor"
        s = s.replace(old_exit, new_exit, 1)

        p.write_text(s, encoding="utf8")
        print("patched", p, "(mi_display brightness_clone shim)")
    else:
        print("fts.c already has mi_display shim")
else:
    print("fts.c NOT FOUND for mi_display shim")

# --------------------------------------------------------------------------
# 9. printk.c : raw klog -> oops partition (sda15) dumper for stuck-boot debug
#    Every 10s (from t+15s) writes full ring buffer to raw blocks of sda15.
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "wb_klog_dump_init" not in s:
    for hdr in ("<linux/blkdev.h>", "<linux/blk_types.h>", "<linux/buffer_head.h>",
                "<linux/init.h>", "<linux/kmsg_dump.h>"):
        if hdr not in s:
            s = s.replace("#include <linux/proc_fs.h>\n",
                          "#include <linux/proc_fs.h>\n#include " + hdr + "\n", 1)

    anchor = "static void syslog_clear(void)\n"
    assert s.count(anchor) == 1, "syslog_clear anchor (klog dumper)"

    klog_block = r'''/* ---- begin wb klog raw dumper ---- */
#define WB_KLOG_BLOCKS 256
static struct delayed_work wb_klog_work;
static int wb_klog_round;

static void wb_klog_write_bdev(const char *buf, unsigned int len)
{
	struct bdev_handle *h;
	struct block_device *bdev;
	unsigned int bs, off = 0, blk = 0;

	h = bdev_open_by_dev(MKDEV(8, 15), BLK_OPEN_READ | BLK_OPEN_WRITE, NULL, NULL);
	if (IS_ERR(h)) {
		pr_err("WBDKLOG: open sda15 failed %ld\n", PTR_ERR(h));
		return;
	}
	bdev = h->bdev;
	bs = bdev_logical_block_size(bdev);
	if (bs != 4096)
		bs = 4096;
	while (off < len && blk < WB_KLOG_BLOCKS) {
		struct buffer_head *bh = __getblk(bdev, blk, bs);
		unsigned int n;

		if (!bh)
			break;
		n = (len - off < bs) ? (len - off) : bs;
		lock_buffer(bh);
		memset(bh->b_data, 0, bs);
		memcpy(bh->b_data, buf + off, n);
		set_buffer_uptodate(bh);
		mark_buffer_dirty(bh);
		unlock_buffer(bh);
		sync_dirty_buffer(bh);
		brelse(bh);
		off += n;
		blk++;
	}
	bdev_release(h);
}

static void wb_klog_work_fn(struct work_struct *work)
{
	const unsigned int cap = WB_KLOG_BLOCKS * 4096;
	char *buf;
	unsigned int hdr;
	size_t len = 0;
	struct kmsg_dump_iter iter;

	buf = vmalloc(cap);
	if (!buf)
		return;
	hdr = scnprintf(buf, 256, "WBDKLOG1 round=%d t=%lus\n",
			wb_klog_round,
			(unsigned long)(jiffies_to_msecs(jiffies) / 1000));
	kmsg_dump_rewind(&iter);
	if (!kmsg_dump_get_buffer(&iter, false, buf + hdr, cap - hdr, &len))
		len = 0;
	wb_klog_write_bdev(buf, hdr + (unsigned int)len);
	vfree(buf);
	wb_klog_round++;
	if (wb_klog_round < 30)
		schedule_delayed_work(&wb_klog_work, msecs_to_jiffies(10000));
}

static int __init wb_klog_dump_init(void)
{
	INIT_DELAYED_WORK(&wb_klog_work, wb_klog_work_fn);
	schedule_delayed_work(&wb_klog_work, msecs_to_jiffies(15000));
	return 0;
}
late_initcall(wb_klog_dump_init);
/* ---- end wb klog raw dumper ---- */
'''
    s = s.replace(anchor, klog_block + anchor, 1)
    p.write_text(s, encoding="utf8")
    print("patched", p, "(wb klog raw dumper to sda15)")
else:
    print("printk.c already has wb klog raw dumper")

print("ALL PATCHES APPLIED")
