#!/usr/bin/env python3
"""Add a 5.10 downstream fastrpc ABI compatibility shim to the 6.6 DoraCore
frpc-adsprpc driver (idempotent).

Creates legacy misc device aliases (/dev/adsprpc-smd, /dev/adsprpc-smd-secure,
/dev/cdsprpc-smd, /dev/mdsprpc-smd, /dev/sdsprpc-smd and -secure variants)
which are domain-agnostic and translate the legacy 5.10 ioctl ABI
(INVOKE*/INIT/MMAP*/GETINFO/GET_DSP_INFO/CONTROL/...) into the 6.6 driver
internals.

Files touched (relative to $KERNEL_SRC):
  vendor/xiaomi/sm8450-modules/qcom/opensource/dsp-kernel/dsp/fastrpc.c
  vendor/xiaomi/sm8450-modules/qcom/opensource/dsp-kernel/dsp/fastrpc_rpmsg.c
  vendor/xiaomi/sm8450-modules/qcom/opensource/dsp-kernel/dsp/fastrpc_shared.h
"""
import os
import re
from pathlib import Path

src = Path(os.environ.get("KERNEL_SRC", "."))
dsp = src / "vendor/xiaomi/sm8450-modules/qcom/opensource/dsp-kernel/dsp"
fc = dsp / "fastrpc.c"
rp = dsp / "fastrpc_rpmsg.c"
fh = dsp / "fastrpc_shared.h"

MARK = "/* ===== 5.10 legacy fastrpc ABI compat (begin) ===== */"


def once(s, old, new, what, cnt=1):
    assert old in s, "anchor not found: " + what
    assert s.count(old) == cnt, "anchor count %d != %d: %s" % (s.count(old), cnt, what)
    return s.replace(old, new)


# ---------------------------------------------------------------------------
# fastrpc.c
# ---------------------------------------------------------------------------
s = fc.read_text(encoding="utf8")
if MARK not in s:
    # ---- 1. context_alloc: allow kernel-side args array (legacy shim) ----
    s = once(s, """		if (!kernel) {
			if (copy_from_user((void *)ctx->args,
					(void __user *)(uintptr_t)invoke->inv.args,
					ctx->nscalars * sizeof(*ctx->args))) {
				ret = -EFAULT;
				goto err_alloc;
			}
		} else {""", """		if (!kernel) {
			u64 src = invoke->inv.args;

			if (src >= PAGE_OFFSET) {
				/* Legacy shim passes a kernel-built args array */
				memcpy((void *)ctx->args,
				       (void *)(uintptr_t)src,
				       ctx->nscalars * sizeof(*ctx->args));
			} else if (copy_from_user((void *)ctx->args,
					(void __user *)(uintptr_t)src,
					ctx->nscalars * sizeof(*ctx->args))) {
				ret = -EFAULT;
				goto err_alloc;
			}
		} else {""", "context_alloc args copy")

    # ---- 2. create_maps: legacy DMA handle may carry length 0 yet be mapped ----
    s = once(s, """		if (ctx->args[i].fd == 0 || ctx->args[i].fd == -1 ||
		   (i >= ctx->nbufs && cctx->dsp_attributes[DMA_HANDLE_REVERSE_RPC_CAP]) ||
                    ctx->args[i].length == 0)
			continue;""", """		if (ctx->args[i].fd == 0 || ctx->args[i].fd == -1 ||
		   (i >= ctx->nbufs && cctx->dsp_attributes[DMA_HANDLE_REVERSE_RPC_CAP]) ||
                    (i < ctx->nbufs && ctx->args[i].length == 0))
			continue;""", "create_maps skip condition")

    # ---- 3. init_create_static_process: split into user wrapper + kern ----
    s = once(s, """static int fastrpc_init_create_static_process(struct fastrpc_user *fl,
					      char __user *argp)
{
	struct fastrpc_init_create_static init;""", """static int fastrpc_init_create_static_process_kern(struct fastrpc_user *fl,
					      struct fastrpc_init_create_static *pinit);

static int fastrpc_init_create_static_process(struct fastrpc_user *fl,
					      char __user *argp)
{
	struct fastrpc_init_create_static init;

	if (copy_from_user(&init, argp, sizeof(init)))
		return -EFAULT;
	return fastrpc_init_create_static_process_kern(fl, &init);
}

static int fastrpc_init_create_static_process_kern(struct fastrpc_user *fl,
					      struct fastrpc_init_create_static *pinit)
{
	struct fastrpc_init_create_static init = *pinit;""", "static process header")
    s = once(s, """	if (copy_from_user(&init, argp, sizeof(init)))
		return -EFAULT;

	if ((init.namelen > INIT_FILE_NAMELEN_MAX) || (!init.namelen))""", """	if ((init.namelen > INIT_FILE_NAMELEN_MAX) || (!init.namelen))""", "static process copy")

    # ---- 4. init_create_process: split into user wrapper + kern ----
    s = once(s, """static int fastrpc_init_create_process(struct fastrpc_user *fl,
					char __user *argp)
{
	struct fastrpc_init_create init;""", """static int fastrpc_init_create_process_kern(struct fastrpc_user *fl,
					struct fastrpc_init_create *pinit);

static int fastrpc_init_create_process(struct fastrpc_user *fl,
					char __user *argp)
{
	struct fastrpc_init_create init;

	if (copy_from_user(&init, argp, sizeof(init)))
		return -EFAULT;
	return fastrpc_init_create_process_kern(fl, &init);
}

static int fastrpc_init_create_process_kern(struct fastrpc_user *fl,
					struct fastrpc_init_create *pinit)
{
	struct fastrpc_init_create init = *pinit;""", "create process header")
    s = once(s, """	if (copy_from_user(&init, argp, sizeof(init)))
		return -EFAULT;

	if (init.filelen > INIT_FILELEN_MAX)""", """	if (init.filelen > INIT_FILELEN_MAX)""", "create process copy")

    # ---- 5. req_munmap: split ----
    s = once(s, """static int fastrpc_req_munmap(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_buf *buf = NULL, *iter, *b;
	struct fastrpc_req_munmap req;
	struct fastrpc_map *map = NULL, *iterm, *m;""", """static int fastrpc_req_munmap_kern(struct fastrpc_user *fl,
				  struct fastrpc_req_munmap *preq);

static int fastrpc_req_munmap(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_req_munmap req;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	return fastrpc_req_munmap_kern(fl, &req);
}

static int fastrpc_req_munmap_kern(struct fastrpc_user *fl,
				  struct fastrpc_req_munmap *preq)
{
	struct fastrpc_buf *buf = NULL, *iter, *b;
	struct fastrpc_req_munmap req = *preq;
	struct fastrpc_map *map = NULL, *iterm, *m;""", "req_munmap header")
    s = once(s, """	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;

	dev = fl->sctx->smmucb[DEFAULT_SMMU_IDX].dev;
	spin_lock(&fl->lock);
	list_for_each_entry_safe(iter, b, &fl->mmaps, node) {""", """	dev = fl->sctx->smmucb[DEFAULT_SMMU_IDX].dev;
	spin_lock(&fl->lock);
	list_for_each_entry_safe(iter, b, &fl->mmaps, node) {""", "req_munmap copy")

    # ---- 6. req_mmap: split ----
    s = once(s, """static int fastrpc_req_mmap(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_invoke_args args[3] = { [0 ... 2] = { 0 } };""", """static int fastrpc_req_mmap_kern(struct fastrpc_user *fl,
				struct fastrpc_req_mmap *preq);

static int fastrpc_req_mmap(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_req_mmap req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	err = fastrpc_req_mmap_kern(fl, &req);
	if (!err && copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return err;
}

static int fastrpc_req_mmap_kern(struct fastrpc_user *fl,
				struct fastrpc_req_mmap *preq)
{
	struct fastrpc_invoke_args args[3] = { [0 ... 2] = { 0 } };""", "req_mmap header")
    s = once(s, """	struct fastrpc_phy_page pages;
	struct fastrpc_req_mmap req;
	struct fastrpc_map *map = NULL;""", """	struct fastrpc_phy_page pages;
	struct fastrpc_req_mmap req = *preq;
	struct fastrpc_map *map = NULL;""", "req_mmap struct")
    s = once(s, """	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (!req.size)
		return -EFAULT;

	smmucb = &fl->sctx->smmucb[DEFAULT_SMMU_IDX];""", """	if (!req.size)
		return -EFAULT;

	smmucb = &fl->sctx->smmucb[DEFAULT_SMMU_IDX];""", "req_mmap copy")
    pat = re.compile(
        r"\t\tif \(copy_to_user\(\(void __user \*\)argp, &req, sizeof\(req\)\)\)\n"
        r"\t\t\t/\*\n(?:\t\t\t \*.*\n)+?\t\t\t \*/\n"
        r"\t\t\treturn -EFAULT;\n")
    n = len(pat.findall(s))
    assert n == 2, "req_mmap copy_to_user count %d" % n
    s = pat.sub("\t\t*preq = req;\n", s)

    # ---- 7. req_mem_map: split ----
    s = once(s, """static int fastrpc_req_mem_map(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_mem_map req = {0};
	struct device *dev = NULL;
	struct fastrpc_map *map = NULL;
	int err;""", """static int fastrpc_req_mem_map_kern(struct fastrpc_user *fl,
				   struct fastrpc_mem_map *preq);

static int fastrpc_req_mem_map(struct fastrpc_user *fl, char __user *argp)
{
	struct fastrpc_mem_map req = {0};
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	err = fastrpc_req_mem_map_kern(fl, &req);
	if (!err && copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return err;
}

static int fastrpc_req_mem_map_kern(struct fastrpc_user *fl,
				   struct fastrpc_mem_map *preq)
{
	struct fastrpc_mem_map req = *preq;
	struct device *dev = NULL;
	struct fastrpc_map *map = NULL;
	int err;""", "req_mem_map header")
    s = once(s, """	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	/*
	 * Prevent mapping backward compatible DMA handles here, as they are
	 * already mapped in the remote call.
	 */""", """	/*
	 * Prevent mapping backward compatible DMA handles here, as they are
	 * already mapped in the remote call.
	 */""", "req_mem_map copy")
    s = once(s, """	if (copy_to_user((void __user *)argp, &req, sizeof(req)))
		/*
		 * The usercopy failed, but we can't do much about it, as this
		 * map is already mapped in the DSP and accessible for the
		 * current process. Therefore "leak" the map and rely on the
		 * process exit path to do any required cleanup.
		 */
		return -EFAULT;

	return 0;
err_invoke:
	mutex_lock(&fl->map_mutex);
	fastrpc_map_put(map);
	mutex_unlock(&fl->map_mutex);

	return err;
}""", """	*preq = req;
	return 0;
err_invoke:
	mutex_lock(&fl->map_mutex);
	fastrpc_map_put(map);
	mutex_unlock(&fl->map_mutex);

	return err;
}""", "req_mem_map copy_to_user")

    # ---- 8. device_open: null cctx guard + legacy flags ----
    s = once(s, """	fdevice = miscdev_to_fdevice(filp->private_data);
	cctx = fdevice->cctx;

	if (atomic_read(&cctx->teardown))
		return -EPIPE;""", """	fdevice = miscdev_to_fdevice(filp->private_data);
	cctx = fdevice->cctx;
	if (!cctx)
		return -ENODEV;

	if (atomic_read(&cctx->teardown))
		return -EPIPE;""", "device_open cctx guard")
    s = once(s, """	fl->is_secure_dev = fdevice->secure;
	fl->sessionid = 0;""", """	fl->is_secure_dev = fdevice->secure;
	fl->legacy_abi = fdevice->legacy;
	fl->legacy_secure = fdevice->secure;
	fl->sessionid = 0;""", "device_open legacy flags")

    # ---- 9. move fops definition before legacy block & insert legacy block ----
    FOPS = """static const struct file_operations fastrpc_fops = {
	.open = fastrpc_device_open,
	.release = fastrpc_device_release,
	.unlocked_ioctl = fastrpc_device_ioctl,
	.compat_ioctl = fastrpc_device_ioctl,
};
"""
    s = once(s, FOPS + "\n", "", "remove original fops")

    LEGACY = "static long fastrpc_device_ioctl(struct file *file, unsigned int cmd,\n\t\t\t\t unsigned long arg);\n\n" + FOPS + r'''/* ===== 5.10 legacy fastrpc ABI compat (begin) ===== */
/*
 * 5.10 legacy fastrpc ABI compatibility layer.
 * The stock 5.10 vendor user space (libcdsprpc / libadsprpc, adsrpcd,
 * cdsprcd, sscrpcd, audioadsrpcd, camera/CDSP users) was built against the
 * 5.10 driver: it opens /dev/adsprpc-smd-secure (falling back to
 * /dev/adsprpc-smd, /dev/cdsprpc-smd, ...) and selects the DSP domain with
 * the GETINFO ioctl.  The 6.6 driver instead exposes per-domain
 * /dev/fastrpc-<dom>[-secure] nodes with a brand new ioctl ABI.
 */

#define LEGACY_IOCTL_INVOKE		0xc0105201
#define LEGACY_IOCTL_MMAP		0xc0205202
#define LEGACY_IOCTL_MUNMAP		0xc0105203
#define LEGACY_IOCTL_INVOKE_FD		0xc0185204
#define LEGACY_IOCTL_SETMODE		0xc0045205
#define LEGACY_IOCTL_INIT		0xc0285206
#define LEGACY_IOCTL_INVOKE_ATTRS	0xc0205207
#define LEGACY_IOCTL_GETINFO		0xc0045208
#define LEGACY_IOCTL_INIT_ATTRS		0xc030520a
#define LEGACY_IOCTL_INVOKE_CRC		0xc028520b
#define LEGACY_IOCTL_CONTROL		0xc00c520c
#define LEGACY_IOCTL_MUNMAP_FD		0xc018520d
#define LEGACY_IOCTL_MMAP_64		0xc020520e
#define LEGACY_IOCTL_MUNMAP_64		0xc010520f
#define LEGACY_IOCTL_GET_DSP_INFO_OLD	0xc0205210
#define LEGACY_IOCTL_GET_DSP_INFO	0xc00c5211
#define LEGACY_IOCTL_INVOKE2		0xc0185212
#define LEGACY_IOCTL_MEM_MAP		0xc0405213
#define LEGACY_IOCTL_MEM_UNMAP		0xc0305214
#define LEGACY_IOCTL_INVOKE_PERF	0xc0385215

#define LEGACY_ATTR_NOVA		0x1
#define LEGACY_ATTR_KEEP_MAP		0x8
#define LEGACY_ATTR_NOMAP		16
#define LEGACY_ASYNC_FASTRPC_CAP	9
#define LEGACY_MAX_ATTRIBUTES		261
#define LEGACY_MAX_SCALARS		64
#define LEGACY_NODE_COUNT		8

struct legacy_remote_buf {
	u64 pv;
	u64 len;
};

union legacy_remote_arg {
	struct legacy_remote_buf buf;
	struct {
		s32 fd;
		u32 offset;
	} dma;
	u32 h;
};

struct legacy_invoke_hdr {
	u32 handle;
	u32 sc;
	u64 pra;
	u64 fds;
	u64 attrs;
	u64 crc;
	u64 perf_kernel;
	u64 perf_dsp;
};

struct legacy_init {
	u32 flags;
	u32 pad;
	u64 file;
	u32 filelen;
	s32 filefd;
	u64 mem;
	u32 memlen;
	s32 memfd;
};

struct legacy_init_attrs {
	struct legacy_init init;
	s32 attrs;
	u32 siglen;
};

struct legacy_munmap_fd {
	s32 fd;
	u32 flags;
	u64 va;
	s64 len;
};

/*
 * 5.10 struct fastrpc_ioctl_mem_map:
 *   int version; union { struct fastrpc_mem_map m; int reserved[14]; };
 * The union is 8-byte aligned, so m starts at offset 8 (4 bytes padding
 * after version), and struct fastrpc_mem_map itself is {fd, offset,
 * flags, attrs, vaddrin, length, vaddrout}.
 */
struct legacy_mem_map {
	s32 version;
	u32 pad;
	s32 fd;
	s32 offset;
	u32 flags;
	s32 attrs;
	u64 vaddrin;
	u64 length;
	u64 vaddrout;
	u32 reserved[4];
};

/* 5.10 struct fastrpc_ioctl_mem_unmap: version @0, union @8 (8-byte aligned):
 * struct fastrpc_mem_unmap { int fd; u64 vaddr; size_t length; } */
struct legacy_mem_unmap {
	s32 version;
	u32 pad;
	s32 fd;
	u32 pad2;
	u64 vaddr;
	u64 length;
	u32 reserved[4];
};

struct legacy_invoke2 {
	u32 req;
	u32 pad;
	u64 invparam;
	u32 size;
	s32 err;
};

struct legacy_cap {
	u32 domain;
	u32 attribute_id;
	u32 capability;
};

struct legacy_cap_old {
	u32 domain;
	u32 dsp_attributes[7];
};

struct legacy_node_def {
	const char *name;
	bool secure;
};

static const struct legacy_node_def legacy_node_defs[LEGACY_NODE_COUNT] = {
	{ "adsprpc-smd", false },
	{ "adsprpc-smd-secure", true },
	{ "cdsprpc-smd", false },
	{ "cdsprpc-smd-secure", true },
	{ "mdsprpc-smd", false },
	{ "mdsprpc-smd-secure", true },
	{ "sdsprpc-smd", false },
	{ "sdsprpc-smd-secure", true },
};

static struct fastrpc_device_node legacy_nodes[LEGACY_NODE_COUNT];
static DEFINE_MUTEX(legacy_nodes_lock);
static bool legacy_nodes_registered;

static u32 legacy_attr_to_66(u32 attr)
{
	u32 out = attr & ~LEGACY_ATTR_NOVA;

	if (attr & LEGACY_ATTR_NOVA)
		out |= FASTRPC_ATTR_NOVA;
	return out;
}

/*
 * Move a legacy file from the initial holder channel context to the channel
 * context selected by the GETINFO domain id (mirrors the 5.10 fl->cid switch).
 */
static int fastrpc_legacy_bind(struct fastrpc_user *fl,
			       struct fastrpc_channel_ctx *new_cctx,
			       bool secure)
{
	struct fastrpc_channel_ctx *old = fl->cctx;
	unsigned long flags;
	int new_tgid;

	if (old == new_cctx) {
		fl->is_secure_dev = secure;
		return 0;
	}
	fastrpc_channel_ctx_get(new_cctx);
	new_tgid = get_unique_hlos_process_id(new_cctx);
	if (new_tgid == -1) {
		fastrpc_channel_ctx_put(new_cctx);
		return -EUSERS;
	}
	if (fl->sctx) {
		fastrpc_session_free(old, fl->sctx);
		fl->sctx = NULL;
	}
	spin_lock_irqsave(&old->lock, flags);
	list_del(&fl->user);
	spin_unlock_irqrestore(&old->lock, flags);
	spin_lock_irqsave(&new_cctx->lock, flags);
	list_add_tail(&fl->user, &new_cctx->users);
	spin_unlock_irqrestore(&new_cctx->lock, flags);
	if (fl->tgid_frpc != -1)
		ida_free(&old->tgid_frpc_ida,
			 fl->tgid_frpc - (old->domain_id * FASTRPC_UNIQUE_ID_CONST));
	fl->tgid_frpc = new_tgid;
	fl->cctx = new_cctx;
	fl->is_secure_dev = secure;
	fl->pd_type = DEFAULT_UNUSED;
	fl->sharedcb = false;
	fastrpc_channel_ctx_put(old);
	return 0;
}

static int fastrpc_legacy_get_info(struct fastrpc_user *fl, u32 domain)
{
	struct fastrpc_channel_ctx *cctx;

	if (domain >= FASTRPC_DEV_MAX)
		return -ECHRNG;
	if (fl->sctx && fl->cctx->domain_id == (int)domain)
		return 0;
	cctx = g_frpc.gctx[domain];
	if (!cctx)
		return -ENODEV;
	if (fl->legacy_secure) {
		if (!cctx->secure_fdevice)
			return -EACCES;
	} else if (!cctx->fdevice) {
		return -EACCES;
	}
	{
		int err = fastrpc_legacy_bind(fl, cctx, fl->legacy_secure);

		if (err)
			return err;
	}
	if (!fl->sctx) {
		fl->sctx = fastrpc_session_alloc(fl, false);
		if (!fl->sctx) {
			dev_err(fl->cctx->dev, "legacy: no fastrpc session available\n");
			return -EBUSY;
		}
	}
	return 0;
}

static int fastrpc_legacy_invoke(struct fastrpc_user *fl, unsigned long arg,
				 size_t sz)
{
	struct legacy_invoke_hdr h;
	struct fastrpc_enhanced_invoke enh = {0};
	struct fastrpc_invoke_args *args = NULL;
	union legacy_remote_arg *lpra = NULL;
	int *fds = NULL;
	u32 *attrs = NULL;
	u32 nscalars, nbufs;
	int i, err = 0;

	if (atomic_read(&fl->state) != DSP_CREATE_COMPLETE)
		return -EBADR;
	memset(&h, 0, sizeof(h));
	if (copy_from_user(&h, (void __user *)arg, sz))
		return -EFAULT;
	nscalars = REMOTE_SCALARS_LENGTH(h.sc);
	nbufs = REMOTE_SCALARS_INBUFS(h.sc) + REMOTE_SCALARS_OUTBUFS(h.sc);
	if (nscalars > LEGACY_MAX_SCALARS)
		return -EINVAL;
	if (nscalars && !h.pra)
		return -EINVAL;

	if (nscalars) {
		lpra = kcalloc(nscalars, sizeof(*lpra), GFP_KERNEL);
		args = kcalloc(nscalars, sizeof(*args), GFP_KERNEL);
		if (!lpra || !args) {
			err = -ENOMEM;
			goto out;
		}
		if (copy_from_user(lpra, (void __user *)(uintptr_t)h.pra,
				   nscalars * sizeof(*lpra))) {
			err = -EFAULT;
			goto out;
		}
	}
	if (h.fds) {
		fds = kcalloc(nscalars, sizeof(*fds), GFP_KERNEL);
		if (!fds) {
			err = -ENOMEM;
			goto out;
		}
		if (copy_from_user(fds, (void __user *)(uintptr_t)h.fds,
				   nscalars * sizeof(*fds))) {
			err = -EFAULT;
			goto out;
		}
	}
	if (h.attrs) {
		attrs = kcalloc(nscalars, sizeof(*attrs), GFP_KERNEL);
		if (!attrs) {
			err = -ENOMEM;
			goto out;
		}
		if (copy_from_user(attrs, (void __user *)(uintptr_t)h.attrs,
				   nscalars * sizeof(*attrs))) {
			err = -EFAULT;
			goto out;
		}
	}
	for (i = 0; i < (int)nscalars; i++) {
		if (i < (int)nbufs) {
			args[i].ptr = lpra[i].buf.pv;
			args[i].length = lpra[i].buf.len;
			args[i].fd = fds ? fds[i] : -1;
			args[i].attr = attrs ? legacy_attr_to_66(attrs[i]) : 0;
		} else if (fds) {
			/* handle slot: buf.pv = offset, buf.len = len */
			args[i].ptr = lpra[i].buf.pv;
			args[i].length = lpra[i].buf.len;
			args[i].fd = fds[i];
			args[i].attr = FASTRPC_ATTR_NOVA;
			if (attrs && (attrs[i] & LEGACY_ATTR_NOMAP))
				args[i].attr |= FASTRPC_ATTR_NOMAP;
		}
	}
	enh.inv.handle = h.handle;
	enh.inv.sc = h.sc;
	enh.inv.args = (u64)(uintptr_t)args;
	enh.crc = h.crc;
	enh.perf_kernel = h.perf_kernel;
	enh.perf_dsp = h.perf_dsp;
	err = fastrpc_internal_invoke(fl, USER_MSG, &enh);
out:
	kfree(lpra);
	kfree(args);
	kfree(fds);
	kfree(attrs);
	return err;
}

static int fastrpc_legacy_setmode(struct fastrpc_user *fl, unsigned long arg)
{
	u32 mode = (u32)arg;

	if (mode > 4) {
		u32 v = 0;

		if (!copy_from_user(&v, (void __user *)arg, sizeof(v)))
			mode = v;
	}
	switch (mode) {
	case 0:
	case 1:
		break;
	case 2:
		fl->profile = 2;
		break;
	case 4:
		if (!fl->legacy_secure)
			return -EPERM;
		fl->sessionid = 1;
		break;
	default:
		return -ENOTTY;
	}
	return 0;
}

static int fastrpc_legacy_init(struct fastrpc_user *fl, unsigned long arg,
			       bool with_attrs)
{
	struct legacy_init_attrs ia;
	struct legacy_init *init = &ia.init;
	int err;

	memset(&ia, 0, sizeof(ia));
	if (copy_from_user(&ia, (void __user *)arg,
			   with_attrs ? sizeof(ia) : sizeof(*init)))
		return -EFAULT;

	switch (init->flags) {
	case 0: /* FASTRPC_INIT_ATTACH */
		err = fastrpc_init_attach(fl, ROOT_PD);
		if (!err)
			fastrpc_send_cpuinfo_to_dsp(fl);
		break;
	case 3: /* FASTRPC_INIT_ATTACH_SENSORS */
		err = fastrpc_init_attach(fl, SENSORS_STATICPD);
		break;
	case 1: { /* FASTRPC_INIT_CREATE */
		struct fastrpc_init_create ic;

		memset(&ic, 0, sizeof(ic));
		ic.filelen = init->filelen;
		ic.filefd = init->filefd;
		ic.attrs = with_attrs ? (u32)ia.attrs : 0;
		ic.siglen = with_attrs ? ia.siglen : 0;
		ic.file = init->file;
		err = fastrpc_init_create_process_kern(fl, &ic);
		break;
	}
	case 2: { /* FASTRPC_INIT_CREATE_STATIC */
		struct fastrpc_init_create_static is;

		memset(&is, 0, sizeof(is));
		is.namelen = init->filelen;
		is.memlen = init->memlen;
		is.name = init->file;
		err = fastrpc_init_create_static_process_kern(fl, &is);
		break;
	}
	default:
		err = -EINVAL;
		break;
	}
	if (!err)
		err = fastrpc_device_create(fl);
	return err;
}

static int fastrpc_legacy_control(struct fastrpc_user *fl, unsigned long arg)
{
	struct fastrpc_internal_control cp;

	if (copy_from_user(&cp, (void __user *)arg, sizeof(cp)))
		return -EFAULT;
	if (cp.req == FASTRPC_CONTROL_KALLOC) {
		u32 one = 1;

		if (copy_to_user((void __user *)(arg + 4), &one, sizeof(one)))
			return -EFAULT;
		return 0;
	}
	return fastrpc_internal_control(fl, &cp);
}

static int fastrpc_legacy_mmap(struct fastrpc_user *fl, unsigned long arg)
{
	struct fastrpc_req_mmap req;
	int err;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	mutex_lock(&fl->remote_map_mutex);
	err = fastrpc_req_mmap_kern(fl, &req);
	mutex_unlock(&fl->remote_map_mutex);
	if (!err && copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return err;
}

static int fastrpc_legacy_munmap(struct fastrpc_user *fl, unsigned long arg)
{
	struct fastrpc_req_munmap req;
	int err;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	mutex_lock(&fl->remote_map_mutex);
	err = fastrpc_req_munmap_kern(fl, &req);
	mutex_unlock(&fl->remote_map_mutex);
	return err;
}

static int fastrpc_legacy_munmap_fd(struct fastrpc_user *fl, unsigned long arg)
{
	struct legacy_munmap_fd ud;
	struct fastrpc_map *map = NULL, *iter;
	unsigned long flags;
	int err = 0;

	if (atomic_read(&fl->state) != DSP_CREATE_COMPLETE)
		return -EHOSTDOWN;
	if (copy_from_user(&ud, (void __user *)arg, sizeof(ud)))
		return -EFAULT;
	mutex_lock(&fl->map_mutex);
	spin_lock_irqsave(&fl->lock, flags);
	list_for_each_entry(iter, &fl->maps, node) {
		if (iter->fd != ud.fd)
			continue;
		if (!map)
			map = iter;
		if ((u64)(uintptr_t)iter->va == ud.va && iter->len == (u64)ud.len) {
			map = iter;
			break;
		}
	}
	if (map && fastrpc_map_get(map))
		map = NULL;
	spin_unlock_irqrestore(&fl->lock, flags);
	if (!map) {
		err = -ENOENT;
	} else {
		if (map->attr & LEGACY_ATTR_KEEP_MAP) {
			map->attr &= ~LEGACY_ATTR_KEEP_MAP;
			fastrpc_map_put(map);
		}
		fastrpc_map_put(map);
	}
	mutex_unlock(&fl->map_mutex);
	return err;
}

static int fastrpc_legacy_mem_map(struct fastrpc_user *fl, unsigned long arg)
{
	struct legacy_mem_map m;
	struct fastrpc_mem_map kreq;
	int err;

	if (atomic_read(&fl->state) != DSP_CREATE_COMPLETE)
		return -EHOSTDOWN;
	if (copy_from_user(&m, (void __user *)arg, sizeof(m)))
		return -EFAULT;
	memset(&kreq, 0, sizeof(kreq));
	kreq.version = m.version;
	kreq.fd = m.fd;
	kreq.offset = m.offset;
	kreq.flags = m.flags;
	kreq.vaddrin = m.vaddrin;
	kreq.length = m.length;
	kreq.vaddrout = 0;
	kreq.attrs = legacy_attr_to_66((u32)m.attrs);
	err = fastrpc_req_mem_map_kern(fl, &kreq);
	if (err)
		return err;
	if (copy_to_user((void __user *)(arg + 40), &kreq.vaddrout,
			 sizeof(kreq.vaddrout)))
		return -EFAULT;
	return 0;
}

static int fastrpc_legacy_mem_unmap(struct fastrpc_user *fl, unsigned long arg)
{
	struct legacy_mem_unmap ud;
	struct fastrpc_mem_unmap req;

	if (atomic_read(&fl->state) != DSP_CREATE_COMPLETE)
		return -EHOSTDOWN;
	if (copy_from_user(&ud, (void __user *)arg, sizeof(ud)))
		return -EFAULT;
	memset(&req, 0, sizeof(req));
	req.vesion = ud.version;
	req.fd = ud.fd;
	req.vaddr = ud.vaddr;
	req.length = ud.length;
	return fastrpc_req_mem_unmap_impl(fl, &req);
}

static int fastrpc_legacy_get_dsp_info(struct fastrpc_user *fl,
				       unsigned long arg)
{
	struct legacy_cap lcap;
	struct fastrpc_ioctl_capability kcap;
	int err;

	if (copy_from_user(&lcap, (void __user *)arg, sizeof(lcap)))
		return -EFAULT;
	if (lcap.domain >= FASTRPC_DEV_MAX)
		return -ECHRNG;
	if (lcap.attribute_id >= LEGACY_MAX_ATTRIBUTES)
		return -EOVERFLOW;
	if (lcap.domain != (u32)fl->cctx->domain_id)
		return -ECHRNG;
	if (!fl->sctx)
		return -EINVAL;
	lcap.capability = 0;
	if (lcap.attribute_id >= FASTRPC_MAX_DSP_ATTRIBUTES) {
		/* 5.10 kernel-side capabilities: 256..260 */
		static const u32 legacy_kernel_caps[LEGACY_MAX_ATTRIBUTES -
						     FASTRPC_MAX_DSP_ATTRIBUTES] = {
			2, /* PERF_CAPABILITY_SUPPORT (1 << 1) */
			1, /* KERNEL_ERROR_CODE_V1_SUPPORT */
			1, /* USERSPACE_ALLOCATION_SUPPORT */
			0,
			1, /* NOTIF_V2_SUPPORT */
		};

		lcap.capability = legacy_kernel_caps[lcap.attribute_id -
						     FASTRPC_MAX_DSP_ATTRIBUTES];
	} else if (lcap.attribute_id != LEGACY_ASYNC_FASTRPC_CAP) {
		memset(&kcap, 0, sizeof(kcap));
		kcap.domain = lcap.domain;
		kcap.attribute_id = lcap.attribute_id;
		err = fastrpc_get_info_from_kernel(&kcap, fl);
		if (!err)
			lcap.capability = kcap.capability;
		else if (err != -EOPNOTSUPP)
			return err;
	}
	if (copy_to_user((void __user *)arg, &lcap, sizeof(lcap)))
		return -EFAULT;
	return 0;
}

static int fastrpc_legacy_get_dsp_info_old(struct fastrpc_user *fl,
					   unsigned long arg)
{
	struct legacy_cap_old old;
	struct fastrpc_ioctl_capability kcap;
	unsigned long flags;
	int i, err = 0;

	if (copy_from_user(&old, (void __user *)arg, sizeof(old)))
		return -EFAULT;
	if (old.domain >= FASTRPC_DEV_MAX)
		return -ECHRNG;
	if (old.domain != (u32)fl->cctx->domain_id)
		return -ECHRNG;
	if (!fl->cctx->valid_attributes) {
		if (!fl->sctx)
			return -EINVAL;
		memset(&kcap, 0, sizeof(kcap));
		kcap.domain = old.domain;
		kcap.attribute_id = 0;
		err = fastrpc_get_info_from_kernel(&kcap, fl);
		if (err && err != -EOPNOTSUPP)
			return err;
	}
	spin_lock_irqsave(&fl->cctx->lock, flags);
	for (i = 0; i < 7; i++)
		old.dsp_attributes[i] = fl->cctx->valid_attributes ?
					fl->cctx->dsp_attributes[i] : 0;
	spin_unlock_irqrestore(&fl->cctx->lock, flags);
	if (copy_to_user((void __user *)arg, &old, sizeof(old)))
		return -EFAULT;
	return 0;
}

static int fastrpc_legacy_invoke2(struct fastrpc_user *fl, unsigned long arg)
{
	struct legacy_invoke2 inv2;
	int err;

	if (atomic_read(&fl->state) != DSP_CREATE_COMPLETE)
		return -EBADR;
	if (copy_from_user(&inv2, (void __user *)arg, sizeof(inv2)))
		return -EFAULT;
	switch (inv2.req) {
	case 1: /* ASYNC */
	case 2: /* ASYNC_RESPONSE */
		/* 6.6 backend has no async queue; GET_DSP_INFO masks the cap */
		err = -EPROTONOSUPPORT;
		break;
	case 3: { /* KERNEL_OPTIMIZATIONS */
		u32 conc = 0;

		if (inv2.size != sizeof(conc)) {
			err = -EBADE;
			break;
		}
		if (copy_from_user(&conc,
				   (void __user *)(uintptr_t)inv2.invparam,
				   sizeof(conc))) {
			err = -EFAULT;
			break;
		}
		if (!fl->sctx) {
			err = -EINVAL;
			break;
		}
		if (fl->pers_hdr_buf)
			err = 0;
		else
			err = fastrpc_create_persistent_headers(fl);
		break;
	}
	case 4: { /* STATUS_NOTIF */
		struct fastrpc_internal_notif_rsp notif;

		if (inv2.size > sizeof(notif)) {
			err = -EBADE;
			break;
		}
		err = fastrpc_get_notif_response(&notif,
				(void *)(uintptr_t)inv2.invparam, fl);
		break;
	}
	default:
		err = -ENOTTY;
		break;
	}
	return err;
}

static int fastrpc_legacy_ioctl(struct fastrpc_user *fl, unsigned int cmd,
				unsigned long arg)
{
	int err;

	switch (cmd) {
	case LEGACY_IOCTL_INVOKE:
		err = fastrpc_legacy_invoke(fl, arg, 16);
		break;
	case LEGACY_IOCTL_INVOKE_FD:
		err = fastrpc_legacy_invoke(fl, arg, 24);
		break;
	case LEGACY_IOCTL_INVOKE_ATTRS:
		err = fastrpc_legacy_invoke(fl, arg, 32);
		break;
	case LEGACY_IOCTL_INVOKE_CRC:
		err = fastrpc_legacy_invoke(fl, arg, 40);
		break;
	case LEGACY_IOCTL_INVOKE_PERF:
		err = fastrpc_legacy_invoke(fl, arg, 56);
		break;
	case LEGACY_IOCTL_SETMODE:
		err = fastrpc_legacy_setmode(fl, arg);
		break;
	case LEGACY_IOCTL_INIT:
		err = fastrpc_legacy_init(fl, arg, false);
		break;
	case LEGACY_IOCTL_INIT_ATTRS:
		err = fastrpc_legacy_init(fl, arg, true);
		break;
	case LEGACY_IOCTL_GETINFO: {
		u32 domain = 0;
		u32 smmu = 1;

		if (copy_from_user(&domain, (void __user *)arg,
				   sizeof(domain))) {
			err = -EFAULT;
			break;
		}
		err = fastrpc_legacy_get_info(fl, domain);
		if (!err && copy_to_user((void __user *)arg, &smmu,
					 sizeof(smmu)))
			err = -EFAULT;
		break;
	}
	case LEGACY_IOCTL_CONTROL:
		err = fastrpc_legacy_control(fl, arg);
		break;
	case LEGACY_IOCTL_MMAP:
	case LEGACY_IOCTL_MMAP_64:
		err = fastrpc_legacy_mmap(fl, arg);
		break;
	case LEGACY_IOCTL_MUNMAP:
	case LEGACY_IOCTL_MUNMAP_64:
		err = fastrpc_legacy_munmap(fl, arg);
		break;
	case LEGACY_IOCTL_MUNMAP_FD:
		err = fastrpc_legacy_munmap_fd(fl, arg);
		break;
	case LEGACY_IOCTL_MEM_MAP:
		err = fastrpc_legacy_mem_map(fl, arg);
		break;
	case LEGACY_IOCTL_MEM_UNMAP:
		err = fastrpc_legacy_mem_unmap(fl, arg);
		break;
	case LEGACY_IOCTL_GET_DSP_INFO:
		err = fastrpc_legacy_get_dsp_info(fl, arg);
		break;
	case LEGACY_IOCTL_GET_DSP_INFO_OLD:
		err = fastrpc_legacy_get_dsp_info_old(fl, arg);
		break;
	case LEGACY_IOCTL_INVOKE2:
		err = fastrpc_legacy_invoke2(fl, arg);
		break;
	default:
		err = -ENOTTY;
		break;
	}
	return err;
}

static long fastrpc_legacy_device_ioctl(struct fastrpc_user *fl,
					unsigned int cmd, unsigned long arg)
{
	struct fastrpc_channel_ctx *cctx = fl->cctx;
	unsigned long flags;
	int err;

	fastrpc_channel_ctx_get(cctx);
	spin_lock_irqsave(&cctx->lock, flags);
	if (atomic_read(&cctx->teardown)) {
		spin_unlock_irqrestore(&cctx->lock, flags);
		fastrpc_channel_ctx_put(cctx);
		return -EPIPE;
	}
	fastrpc_channel_update_invoke_cnt(cctx, true);
	spin_unlock_irqrestore(&cctx->lock, flags);

	err = fastrpc_legacy_ioctl(fl, cmd, arg);

	spin_lock_irqsave(&cctx->lock, flags);
	fastrpc_channel_update_invoke_cnt(cctx, false);
	spin_unlock_irqrestore(&cctx->lock, flags);
	fastrpc_channel_ctx_put(cctx);
	return err;
}

int fastrpc_legacy_register(struct fastrpc_channel_ctx *cctx)
{
	int i, err = 0;

	mutex_lock(&legacy_nodes_lock);
	if (!legacy_nodes_registered) {
		for (i = 0; i < LEGACY_NODE_COUNT; i++) {
			struct fastrpc_device_node *n = &legacy_nodes[i];

			n->cctx = cctx;
			n->secure = legacy_node_defs[i].secure;
			n->legacy = true;
			n->miscdev.minor = MISC_DYNAMIC_MINOR;
			n->miscdev.fops = &fastrpc_fops;
			n->miscdev.name = legacy_node_defs[i].name;
			err = misc_register(&n->miscdev);
			if (err) {
				pr_err("fastrpc: failed to register legacy node %s ret %d\n",
				       legacy_node_defs[i].name, err);
				while (--i >= 0) {
					legacy_nodes[i].cctx = NULL;
					misc_deregister(&legacy_nodes[i].miscdev);
				}
				goto out;
			}
		}
		legacy_nodes_registered = true;
	} else {
		for (i = 0; i < LEGACY_NODE_COUNT; i++) {
			if (!legacy_nodes[i].cctx)
				legacy_nodes[i].cctx = cctx;
		}
	}
out:
	mutex_unlock(&legacy_nodes_lock);
	return err;
}

void fastrpc_legacy_disconnect(struct fastrpc_channel_ctx *cctx)
{
	int i;

	mutex_lock(&legacy_nodes_lock);
	for (i = 0; i < LEGACY_NODE_COUNT; i++) {
		if (legacy_nodes[i].cctx == cctx)
			legacy_nodes[i].cctx = NULL;
	}
	mutex_unlock(&legacy_nodes_lock);
}

/* ===== 5.10 legacy fastrpc ABI compat (end) ===== */

static long fastrpc_device_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	struct fastrpc_user *fl = (struct fastrpc_user *)file->private_data;
	struct fastrpc_channel_ctx *cctx = fl->cctx;
	char __user *argp = (char __user *)arg;
	int err;
	int process_init = 0;
	unsigned long flags = 0;

	if (fl->legacy_abi)
		return fastrpc_legacy_device_ioctl(fl, cmd, arg);

	fastrpc_channel_ctx_get(cctx);
'''
    anchor = """static long fastrpc_device_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	struct fastrpc_user *fl = (struct fastrpc_user *)file->private_data;
	struct fastrpc_channel_ctx *cctx = fl->cctx;
	char __user *argp = (char __user *)arg;
	int err;
	int process_init = 0;
	unsigned long flags = 0;

	fastrpc_channel_ctx_get(cctx);"""
    assert s.count(anchor) == 1, "ioctl prologue anchor count %d" % s.count(anchor)
    s = s.replace(anchor, LEGACY)
    fc.write_text(s, encoding="utf8")
    print("patched", fc)
else:
    print("fastrpc.c already has legacy compat")


# ---------------------------------------------------------------------------
# fastrpc_shared.h
# ---------------------------------------------------------------------------
h = fh.read_text(encoding="utf8")
if "bool legacy_abi;" not in h:
    h = once(h, """	bool exit_notif;
	struct kref refcount;
	struct work_struct put_work;
};""", """	bool exit_notif;
	struct kref refcount;
	struct work_struct put_work;
	bool legacy_abi;
	bool legacy_secure;
};""", "user struct legacy fields")
    h = once(h, """struct fastrpc_device_node {
	struct fastrpc_channel_ctx *cctx;
	struct miscdevice miscdev;
	bool secure;
};""", """struct fastrpc_device_node {
	struct fastrpc_channel_ctx *cctx;
	struct miscdevice miscdev;
	bool secure;
	bool legacy;
};""", "device node legacy field")
    h = once(h, """void fastrpc_file_put(struct fastrpc_user *fl, bool worker);

#endif /* __FASTRPC_SHARED_H__ */""", """void fastrpc_file_put(struct fastrpc_user *fl, bool worker);
int fastrpc_legacy_register(struct fastrpc_channel_ctx *cctx);
void fastrpc_legacy_disconnect(struct fastrpc_channel_ctx *cctx);

#endif /* __FASTRPC_SHARED_H__ */""", "legacy prototypes")
    fh.write_text(h, encoding="utf8")
    print("patched", fh)
else:
    print("fastrpc_shared.h already patched")


# ---------------------------------------------------------------------------
# fastrpc_rpmsg.c
# ---------------------------------------------------------------------------
r = rp.read_text(encoding="utf8")
if "fastrpc_legacy_register" not in r:
    r = once(r, """	fastrpc_update_gctx(data, 1);

	dev_info(rdev, "Opened rpmsg channel for %s", domain);""", """	if (fastrpc_legacy_register(data))
		dev_warn(rdev, "legacy fastrpc device registration failed\\n");
	fastrpc_update_gctx(data, 1);

	dev_info(rdev, "Opened rpmsg channel for %s", domain);""", "rpmsg probe register")
    r = once(r, """	fastrpc_update_gctx(cctx, 0);
	fastrpc_channel_ctx_put(cctx);
}""", """	fastrpc_legacy_disconnect(cctx);
	fastrpc_update_gctx(cctx, 0);
	fastrpc_channel_ctx_put(cctx);
}""", "rpmsg remove disconnect")
    rp.write_text(r, encoding="utf8")
    print("patched", rp)
else:
    print("fastrpc_rpmsg.c already patched")

print("ALL FASTRPC COMPAT PATCHES APPLIED")
