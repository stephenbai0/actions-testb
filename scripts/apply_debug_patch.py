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

print("ALL PATCHES APPLIED")

# --------------------------------------------------------------------------
# 8. printk.c : RAM-backed klog dumper into ramoops pmsg zone (0xa7200000)
#    Uses the linear map (reserved mem is still mapped) + dcache clean.
#    Slots survive warm reset and are readable via /proc/wbklog0..3.
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "wb_pmsg_dump_init" not in s:
    for hdr in ("<linux/io.h>", "<asm/cacheflush.h>", "<linux/kmsg_dump.h>",
                "<linux/uaccess.h>", "<linux/mutex.h>", "<linux/string.h>",
                "<linux/proc_fs.h>"):
        inc = "#include " + hdr + "\n"
        if inc not in s:
            anchor_inc = "#include <linux/proc_fs.h>\n"
            assert anchor_inc in s, "proc_fs include anchor"
            s = s.replace(anchor_inc, anchor_inc + inc, 1)

    anchor = "static void syslog_clear(void)\n"
    assert s.count(anchor) == 1, "syslog_clear anchor (wb pmsg dumper)"

    block = r'''/* ---- begin wb pmsg-ram klog dumper ---- */
#define WB_PMSG_PHYS   0xa7200000UL
#define WB_SLOT_SIZE   0x40000UL
#define WB_SLOT_COUNT  4
#define WB_DATA_OFF    0x1000UL
#define WB_META_OFF    0x140000UL
#define WB_MIRROR_OFF  0x1c0000UL
#define WB_MIRROR_SIZE 0x20000UL
#define WB_MARK_OFF    0x1e0000UL
#define WB_META_MAGIC  0x314d4257U

static char *wb_pmsg;
static DEFINE_MUTEX(wb_pmsg_lock);
static char *wb_pmsg_buf;
static unsigned int wb_pmsg_boot;
static unsigned int wb_pmsg_round;
static struct delayed_work wb_pmsg_work;
static struct kmsg_dumper wb_pmsg_dumper;

static size_t wb_pmsg_capture(char *buf, size_t cap)
{
	struct kmsg_dump_iter iter;
	size_t len = 0;

	kmsg_dump_rewind(&iter);
	if (!kmsg_dump_get_buffer(&iter, false, buf, cap, &len))
		return 0;
	return len;
}

static void wb_pmsg_store(unsigned int round, int reason)
{
	unsigned int slot, maxbody;
	char hdr[128];
	size_t hlen, len;
	char *dst;
	static const char tail[] = "\nWBPMSG1-END\n";

	if (!wb_pmsg || !wb_pmsg_buf)
		return;
	if (!mutex_trylock(&wb_pmsg_lock))
		return;
	maxbody = WB_SLOT_SIZE - 512;
	len = wb_pmsg_capture(wb_pmsg_buf, maxbody);
	slot = wb_pmsg_boot & (WB_SLOT_COUNT - 1);
	hlen = scnprintf(hdr, sizeof(hdr),
			 "WBPMSG1 boot=%u round=%u t=%lus reason=%d\n",
			 wb_pmsg_boot, round,
			 (unsigned long)(jiffies_to_msecs(jiffies) / 1000),
			 reason);
	dst = wb_pmsg + WB_DATA_OFF + (size_t)slot * WB_SLOT_SIZE;
	memset(dst, 0, WB_SLOT_SIZE);
	memcpy(dst, hdr, hlen);
	if (len)
		memcpy(dst + hlen, wb_pmsg_buf, len);
	memcpy(dst + hlen + len, tail, sizeof(tail));
	dcache_clean_poc((unsigned long)dst, (unsigned long)dst + WB_SLOT_SIZE);
	{
		char *md = wb_pmsg + WB_MIRROR_OFF;
		size_t mlen = len;

		if (mlen > WB_MIRROR_SIZE - 512)
			mlen = WB_MIRROR_SIZE - 512;
		memset(md, 0, WB_MIRROR_SIZE);
		memcpy(md, hdr, hlen);
		if (mlen)
			memcpy(md + hlen, wb_pmsg_buf, mlen);
		memcpy(md + hlen + mlen, tail, sizeof(tail));
		dcache_clean_poc((unsigned long)md, (unsigned long)md + WB_MIRROR_SIZE);
	}
	{
		u32 *mk = (u32 *)(wb_pmsg + WB_MARK_OFF);

		mk[0] = 0x4b4d0000U | (round & 0xffffU);
		mk[1] = wb_pmsg_boot;
		dcache_clean_poc((unsigned long)mk, (unsigned long)mk + 64);
	}
	mutex_unlock(&wb_pmsg_lock);
}

static void wb_pmsg_scan(const char *tag)
{
	int i;
	u32 *h = (u32 *)wb_pmsg;
	u8 *m = (u8 *)(wb_pmsg + WB_MIRROR_OFF);
	u32 *mk = (u32 *)(wb_pmsg + WB_MARK_OFF);
	size_t j, mnz = 0, mfirst = 0;

	for (j = 0; j < WB_MIRROR_SIZE; j++) {
		if (m[j]) {
			mnz++;
			if (!mfirst)
				mfirst = j + 1;
		}
	}
	pr_info("wb_scan[%s]: hdr sig=%08x start=%u size=%u | mirror nz=%zu first=%zd w0=%08x | mark %08x %08x\n",
		tag, h[0], h[1], h[2], mnz, mfirst ? mfirst - 1 : 0,
		((u32 *)m)[0], mk[0], mk[1]);
	for (i = 0; i < WB_SLOT_COUNT; i++) {
		u8 *s = (u8 *)(wb_pmsg + WB_DATA_OFF + (size_t)i * WB_SLOT_SIZE);
		size_t first = 0, nz = 0;

		for (j = 0; j < WB_SLOT_SIZE; j++) {
			if (s[j]) {
				nz++;
				if (!first)
					first = j + 1;
			}
		}
		pr_info("wb_scan[%s]: slot%d nz=%zu first=%zd w0=%08x w1=%08x\n",
			tag, i, nz, first ? first - 1 : 0,
			((u32 *)s)[0], ((u32 *)s)[1]);
	}
}

static void wb_pmsg_work_fn(struct work_struct *work)
{
	int round = wb_pmsg_round;

	wb_pmsg_store((unsigned int)round, -1);
	if (round == 3 || round == 43)
		wb_pmsg_scan(round == 3 ? "r3" : "r43");
	wb_pmsg_round = (unsigned int)(round + 1);
	if (wb_pmsg_round < 45)
		schedule_delayed_work(&wb_pmsg_work, msecs_to_jiffies(1000));
}

static void wb_pmsg_dump_cb(struct kmsg_dumper *dumper,
			    enum kmsg_dump_reason reason)
{
	wb_pmsg_store(0x80000000U | wb_pmsg_round, (int)reason);
}

static ssize_t wb_pmsg_proc_read(struct file *file, char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	unsigned int slot = (unsigned int)(unsigned long)pde_data(file_inode(file));
	char kbuf[256];
	size_t done = 0;
	loff_t pos = *ppos;

	if (!wb_pmsg)
		return -ENODEV;
	while (done < count && pos < (loff_t)WB_SLOT_SIZE) {
		size_t n = 0;

		while (n < sizeof(kbuf) && pos < (loff_t)WB_SLOT_SIZE) {
			unsigned char c = (unsigned char)wb_pmsg[WB_DATA_OFF + (size_t)slot * WB_SLOT_SIZE + pos];

			if (c == 0)
				goto out;
			kbuf[n++] = (c == '\r') ? ' ' : (char)c;
			pos++;
		}
		if (n && copy_to_user(ubuf + done, kbuf, n))
			return -EFAULT;
		done += n;
	}
out:
	*ppos = pos;
	return (ssize_t)done;
}

static const struct proc_ops wb_pmsg_proc_ops = {
	.proc_read = wb_pmsg_proc_read,
	.proc_lseek = default_llseek,
};

static ssize_t wb_scan_proc_write(struct file *file, const char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	if (wb_pmsg)
		wb_pmsg_scan("man");
	return count;
}

static const struct proc_ops wb_scan_proc_ops = {
	.proc_write = wb_scan_proc_write,
};

static unsigned int wb_pmsg_meta_boot(void)
{
	u32 *meta = (u32 *)(wb_pmsg + WB_META_OFF);
	u32 magic = meta[0];
	u32 boot = meta[1];

	if (magic != WB_META_MAGIC || boot == 0 || boot > 0x7fffffffU)
		boot = 0;
	boot++;
	meta[0] = WB_META_MAGIC;
	meta[1] = boot;
	dcache_clean_poc((unsigned long)meta, (unsigned long)meta + 64);
	return boot;
}

static int __init wb_pmsg_dump_init(void)
{
	int i;

	wb_pmsg = (char *)phys_to_virt(WB_PMSG_PHYS);
	wb_pmsg_buf = vmalloc(WB_SLOT_SIZE);
	if (!wb_pmsg_buf)
		return 0;
	wb_pmsg_scan("init");
	wb_pmsg_boot = wb_pmsg_meta_boot();
	for (i = 0; i < WB_SLOT_COUNT; i++) {
		char name[16];

		snprintf(name, sizeof(name), "wbklog%d", i);
		proc_create_data(name, 0444, NULL, &wb_pmsg_proc_ops,
				 (void *)(unsigned long)i);
	}
	proc_create("wbscan", 0222, NULL, &wb_scan_proc_ops);
	wb_pmsg_dumper.dump = wb_pmsg_dump_cb;
	wb_pmsg_dumper.max_reason = KMSG_DUMP_MAX;
	kmsg_dump_register(&wb_pmsg_dumper);
	INIT_DELAYED_WORK(&wb_pmsg_work, wb_pmsg_work_fn);
	schedule_delayed_work(&wb_pmsg_work, msecs_to_jiffies(1000));
	pr_info("wb_pmsg_dump: ready boot=%u phys=%lx+%x\n",
		wb_pmsg_boot, (unsigned long)WB_PMSG_PHYS, (unsigned int)WB_DATA_OFF);
	return 0;
}
late_initcall(wb_pmsg_dump_init);
/* ---- end wb pmsg-ram klog dumper ---- */
'''
    s = s.replace(anchor, block + anchor, 1)
    p.write_text(s, encoding="utf8")
    print("patched", p, "(wb pmsg ram klog dumper)")
else:
    print("printk.c already has wb pmsg ram klog dumper")

print("ALL PATCHES APPLIED")


# --------------------------------------------------------------------------
# 9. fs/pstore/ram.c : keep the ramoops pmsg persistent_ram zone across boots
#    (WB_RAMC_NOZAP). The pmsg zone backs the wb_pmsg_dump klog snapshots, so
#    it must not be wiped by PRZ_FLAG_ZAP_OLD on every boot.
# --------------------------------------------------------------------------
p = src / "fs" / "pstore" / "ram.c"
s = p.read_text(encoding="utf8")
if "WB_RAMC_NOZAP" not in s:
    old = "\t\t\t    phys_addr_t *paddr, size_t sz, u32 sig)\n"
    new = "\t\t\t    phys_addr_t *paddr, size_t sz, u32 sig,\n\t\t\t    unsigned int flags) /* WB_RAMC_NOZAP */\n"
    assert s.count(old) == 1, "ramoops_init_prz signature anchor"
    s = s.replace(old, new, 1)

    old = "\t\t\t\t  cxt->memtype, PRZ_FLAG_ZAP_OLD, label);\n"
    new = "\t\t\t\t  cxt->memtype, flags, label);\n"
    assert s.count(old) == 1, "persistent_ram_new flags anchor"
    s = s.replace(old, new, 1)

    old = '\terr = ramoops_init_prz("console", dev, cxt, &cxt->cprz, &paddr,\n\t\t\t       cxt->console_size, 0);\n'
    new = '\terr = ramoops_init_prz("console", dev, cxt, &cxt->cprz, &paddr,\n\t\t\t       cxt->console_size, 0, 0); /* WB_RAMC_CONSOLEKEEP */\n'
    assert s.count(old) == 1, "console call anchor"
    s = s.replace(old, new, 1)

    old = '\terr = ramoops_init_prz("pmsg", dev, cxt, &cxt->mprz, &paddr,\n\t\t\t\tcxt->pmsg_size, 0);\n'
    new = '\terr = ramoops_init_prz("pmsg", dev, cxt, &cxt->mprz, &paddr,\n\t\t\t\tcxt->pmsg_size, 0, 0);\n'
    assert s.count(old) == 1, "pmsg call anchor"
    s = s.replace(old, new, 1)

    p.write_text(s, encoding="utf8")
    print("patched", p, "(pmsg zone kept across boots)")
else:
    print("ram.c already patched (WB_RAMC_NOZAP)")

print("ALL PATCHES APPLIED")


# --------------------------------------------------------------------------
# 10. printk.c : /proc/wbconsole -> raw dump of ramoops console zone
#     (0xa7000000, 2 MiB) so the log of a crashed recovery boot can be read
#     from the next boot even without pstore.
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "wb_console_proc_read" not in s:
    fn = r"""#define WB_CONSOLE_PHYS 0xa7000000UL
#define WB_CONSOLE_SIZE 0x200000UL

static ssize_t wb_console_proc_read(struct file *file, char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	char *base = (char *)phys_to_virt(WB_CONSOLE_PHYS);
	loff_t pos = *ppos;
	size_t done = 0;

	if (pos >= (loff_t)WB_CONSOLE_SIZE)
		return 0;
	if (count > (size_t)WB_CONSOLE_SIZE - (size_t)pos)
		count = (size_t)WB_CONSOLE_SIZE - (size_t)pos;
	while (done < count) {
		size_t chunk = min_t(size_t, count - done, 4096);

		if (copy_to_user(ubuf + done, base + pos + done, chunk))
			return done ? (ssize_t)done : -EFAULT;
		done += chunk;
	}
	*ppos = pos + done;
	return (ssize_t)done;
}

static const struct proc_ops wb_console_proc_ops = {
	.proc_read = wb_console_proc_read,
	.proc_lseek = default_llseek,
};

"""
    anc = "static int __init wb_pmsg_dump_init(void)\n"
    assert s.count(anc) == 1, "wb_pmsg_dump_init anchor"
    s = s.replace(anc, fn + anc, 1)
    anc2 = '\tproc_create("wbscan", 0222, NULL, &wb_scan_proc_ops);\n'
    assert s.count(anc2) == 1, "wbscan proc_create anchor"
    s = s.replace(anc2, anc2 + '\tproc_create("wbconsole", 0444, NULL, &wb_console_proc_ops);\n', 1)
    p.write_text(s, encoding="utf8")
    print("patched", p, "(wbconsole raw console dump)")
else:
    print("printk.c already has wbconsole")




# --------------------------------------------------------------------------
# 11. printk.c : dump kmsg snapshots to the oops partition (/dev/block/sda15)
#     so a hanging recovery boot leaves its kernel log in flash (RAM ramoops
#     is wiped by the bootloader on warm reboot on this device).
# --------------------------------------------------------------------------
p = src / "kernel" / "printk" / "printk.c"
s = p.read_text(encoding="utf8")
if "wb_oops_dump" not in s:
    inc = '#include <linux/blkdev.h>\n#include <linux/bio.h>\n'
    anc = '#include <linux/uaccess.h>\n'
    assert s.count(anc) == 1, "uaccess include anchor"
    s = s.replace(anc, anc + inc, 1)

    fn = r"""#define WB_OOPS_DEV          "/dev/block/sda15"
#define WB_OOPS_CHUNK        0x10000UL   /* 64 KiB per snapshot */
#define WB_OOPS_SEC_BASE     8192ULL     /* 4 MiB into sda15 */
#define WB_OOPS_SLOTS        48
static struct page *wb_oops_page;
static unsigned int wb_oops_seq;

static void wb_oops_dump(unsigned int round, int reason)
{
	struct block_device *bdev;
	struct bio *bio;
	char *p;
	size_t len, hlen;
	sector_t sec;
	unsigned int seq;

	if (!wb_oops_page || !wb_pmsg_buf || oops_in_progress)
		return;
	len = wb_pmsg_capture(wb_pmsg_buf, WB_OOPS_CHUNK - 256);
	p = page_address(wb_oops_page);
	memset(p, 0, WB_OOPS_CHUNK);
	seq = wb_oops_seq++;
	hlen = scnprintf(p, 256,
		"WBOOPS1 seq=%u round=%u t=%lus reason=%d len=%zu\n",
		seq, round, (unsigned long)(jiffies_to_msecs(jiffies) / 1000),
		reason, len);
	if (len)
		memcpy(p + hlen, wb_pmsg_buf, len);
	bdev = blkdev_get_by_path(WB_OOPS_DEV,
		BLK_OPEN_WRITE | BLK_OPEN_NDELAY, NULL, NULL);
	if (IS_ERR(bdev))
		return;
	sec = WB_OOPS_SEC_BASE +
		(sector_t)(seq % WB_OOPS_SLOTS) * (WB_OOPS_CHUNK / 512);
	bio = bio_alloc(bdev, 1, REQ_OP_WRITE | REQ_SYNC, GFP_NOIO);
	if (!bio) {
		blkdev_put(bdev, NULL);
		return;
	}
	bio_set_dev(bio, bdev);
	bio->bi_iter.bi_sector = sec;
	bio->bi_opf = REQ_OP_WRITE | REQ_SYNC;
	if (bio_add_page(bio, wb_oops_page, WB_OOPS_CHUNK, 0) != WB_OOPS_CHUNK) {
		bio_put(bio);
		blkdev_put(bdev, NULL);
		return;
	}
	submit_bio_wait(bio);
	bio_put(bio);
	blkdev_put(bdev, NULL);
}

static ssize_t wb_oops_proc_write(struct file *file, const char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	wb_oops_dump(0xfffffff0U, -2);
	return count;
}

static const struct proc_ops wb_oops_proc_ops = {
	.proc_write = wb_oops_proc_write,
};

"""
    anc2 = "static int __init wb_pmsg_dump_init(void)\n"
    assert s.count(anc2) == 1, "init anchor"
    s = s.replace(anc2, fn + anc2, 1)
    anc_w = "static void wb_pmsg_work_fn(struct work_struct *work)\n"
    assert s.count(anc_w) == 1, "work_fn decl anchor"
    s = s.replace(anc_w, "static void wb_oops_dump(unsigned int round, int reason);\n\n" + anc_w, 1)
    old = "\twb_pmsg_store((unsigned int)round, -1);\n"
    new = ("\twb_pmsg_store((unsigned int)round, -1);\n"
           "\tif (round == 1 || round == 2 || round == 3 || round == 5 ||\n"
           "\t    round == 8 || round == 12 || round == 18 || round == 25 ||\n"
           "\t    round == 35 || round == 44)\n"
           "\t\twb_oops_dump((unsigned int)round, -1);\n")
    assert s.count(old) == 1, "work_fn anchor"
    s = s.replace(old, new, 1)
    anc3 = '\tproc_create("wbconsole", 0444, NULL, &wb_console_proc_ops);\n'
    assert s.count(anc3) == 1, "wbconsole anchor"
    s = s.replace(anc3, anc3 + '\twb_oops_page = alloc_pages(GFP_KERNEL, 4);\n'
                  '\tproc_create("wboops", 0222, NULL, &wb_oops_proc_ops);\n', 1)
    p.write_text(s, encoding="utf8")
    print("patched", p, "(wb_oops_dump -> sda15)")
else:
    print("printk.c already has wb_oops_dump")

print("ALL PATCHES APPLIED (v7)")
