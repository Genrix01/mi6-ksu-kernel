#!/usr/bin/env python3
"""Minimal, transparent, auditable Linux 4.4 patcher for LineageOS 22.2 sagit + SukiSU-Nova (builtin)."""
import os
import sys


def patch_file(path: str, marker: str, target: str, replacement: str, desc: str):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    if marker in content:
        print(f"[SKIP already patched] {path} ({desc})")
        return
    if target not in content:
        sys.exit(f"[ERROR] Anchor not found in {path} for {desc}:\n{target}")
    new_content = content.replace(target, replacement, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_content)
    print(f"[PATCHED] {path} ({desc})")


def patch_file_optional(path: str, target: str, replacement: str, desc: str):
    if not os.path.exists(path):
        print(f"[SKIP missing] {path} ({desc})")
        return
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    if target not in content:
        print(f"[SKIP already updated] {path} ({desc})")
        return
    new_content = content.replace(target, replacement, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_content)
    print(f"[PATCHED] {path} ({desc})")


def patch_kernel(kdir: str):
    # 1. fs/internal.h: declare path_umount
    patch_file(
        os.path.join(kdir, "fs/internal.h"),
        "int path_umount(struct path *path, int flags);",
        "extern void __init mnt_init(void);\n",
        "extern void __init mnt_init(void);\nint path_umount(struct path *path, int flags);\n",
        "declare path_umount",
    )

    # 2. fs/namespace.c: implement can_umount + path_umount (for KSU automatic mount hiding)
    patch_file(
        os.path.join(kdir, "fs/namespace.c"),
        "int path_umount(struct path *path, int flags)",
        "static bool is_mnt_ns_file(struct dentry *dentry)",
        """static int can_umount(const struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);
\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
\t\treturn -EINVAL;
\tif (!may_mount())
\t\treturn -EPERM;
\tif (path->dentry != path->mnt->mnt_root)
\t\treturn -EINVAL;
\tif (!check_mnt(mnt))
\t\treturn -EINVAL;
\tif (mnt->mnt.mnt_flags & MNT_LOCKED)
\t\treturn -EINVAL;
\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
\t\treturn -EPERM;
\treturn 0;
}

int path_umount(struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);
\tint ret;
\tret = can_umount(path, flags);
\tif (!ret)
\t\tret = do_umount(mnt, flags);
\tdput(path->dentry);
\tmntput_no_expire(mnt);
\treturn ret;
}

static bool is_mnt_ns_file(struct dentry *dentry)""",
        "implement path_umount",
    )

    # 3. include/linux/seccomp.h: add atomic_t filter_count
    patch_file(
        os.path.join(kdir, "include/linux/seccomp.h"),
        "atomic_t filter_count;",
        "#include <linux/thread_info.h>\n#include <asm/seccomp.h>",
        "#include <linux/thread_info.h>\n#include <linux/atomic.h>\n#include <asm/seccomp.h>",
        "include atomic.h in seccomp.h",
    )
    patch_file(
        os.path.join(kdir, "include/linux/seccomp.h"),
        "atomic_t filter_count;",
        "struct seccomp {\n\tint mode;\n\tstruct seccomp_filter *filter;\n};",
        "struct seccomp {\n\tint mode;\n\tatomic_t filter_count;\n\tstruct seccomp_filter *filter;\n};",
        "add filter_count to struct seccomp",
    )

    # 4. security/selinux/include/objsec.h: selinux_inode & selinux_cred helpers for 4.4
    patch_file(
        os.path.join(kdir, "security/selinux/include/objsec.h"),
        "selinux_cred(const struct cred *cred)",
        "extern unsigned int selinux_checkreqprot;\n\n#endif /* _SELINUX_OBJSEC_H_ */",
        """extern unsigned int selinux_checkreqprot;

static inline struct inode_security_struct *selinux_inode(
\t\t\t\t\t\tconst struct inode *inode)
{
\treturn inode->i_security;
}

static inline struct task_security_struct *selinux_cred(const struct cred *cred)
{
\treturn cred->security;
}

#endif /* _SELINUX_OBJSEC_H_ */""",
        "add selinux_inode/selinux_cred helpers",
    )

    # 5. Manual hook: fs/exec.c -> ksu_handle_execveat
    patch_file(
        os.path.join(kdir, "fs/exec.c"),
        "ksu_handle_execveat(",
        """static int do_execveat_common(int fd, struct filename *filename,
\t\t\t      struct user_arg_ptr argv,
\t\t\t      struct user_arg_ptr envp,
\t\t\t      int flags)
{
\tchar *pathbuf = NULL;
\tstruct linux_binprm *bprm;
\tstruct file *file;
\tstruct files_struct *displaced;
\tint retval;

\tif (IS_ERR(filename))
\t\treturn PTR_ERR(filename);""",
        """#ifdef CONFIG_KSU
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags);
#endif

static int do_execveat_common(int fd, struct filename *filename,
\t\t\t      struct user_arg_ptr argv,
\t\t\t      struct user_arg_ptr envp,
\t\t\t      int flags)
{
\tchar *pathbuf = NULL;
\tstruct linux_binprm *bprm;
\tstruct file *file;
\tstruct files_struct *displaced;
\tint retval;

\tif (IS_ERR(filename))
\t\treturn PTR_ERR(filename);

#ifdef CONFIG_KSU
\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
#endif""",
        "hook do_execveat_common",
    )

    # 6. Manual hook: fs/open.c -> ksu_handle_faccessat
    patch_file(
        os.path.join(kdir, "fs/open.c"),
        "ksu_handle_faccessat(",
        """SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)
{
\tconst struct cred *old_cred;
\tstruct cred *override_cred;
\tstruct path path;
\tstruct inode *inode;
\tstruct vfsmount *mnt;
\tint res;
\tunsigned int lookup_flags = LOOKUP_FOLLOW;

\tif (mode & ~S_IRWXO)""",
        """#ifdef CONFIG_KSU
extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags);
#endif

SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)
{
\tconst struct cred *old_cred;
\tstruct cred *override_cred;
\tstruct path path;
\tstruct inode *inode;
\tstruct vfsmount *mnt;
\tint res;
\tunsigned int lookup_flags = LOOKUP_FOLLOW;

#ifdef CONFIG_KSU
\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);
#endif

\tif (mode & ~S_IRWXO)""",
        "hook faccessat",
    )

    # 7. Manual hook: fs/read_write.c -> ksu_handle_vfs_read
    patch_file(
        os.path.join(kdir, "fs/read_write.c"),
        "ksu_handle_vfs_read(",
        """ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
\tssize_t ret;

\tif (!(file->f_mode & FMODE_READ))
\t\treturn -EBADF;
\tif (!(file->f_mode & FMODE_CAN_READ))
\t\treturn -EINVAL;
\tif (unlikely(!access_ok(VERIFY_WRITE, buf, count)))
\t\treturn -EFAULT;""",
        """#ifdef CONFIG_KSU
extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr, size_t *count_ptr, loff_t **pos);
#endif

ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
\tssize_t ret;

\tif (!(file->f_mode & FMODE_READ))
\t\treturn -EBADF;
\tif (!(file->f_mode & FMODE_CAN_READ))
\t\treturn -EINVAL;
\tif (unlikely(!access_ok(VERIFY_WRITE, buf, count)))
\t\treturn -EFAULT;

#ifdef CONFIG_KSU
\tksu_handle_vfs_read(&file, &buf, &count, &pos);
#endif""",
        "hook vfs_read",
    )

    # 8. Manual hooks: fs/stat.c -> ksu_handle_vfs_fstat & ksu_handle_stat
    patch_file(
        os.path.join(kdir, "fs/stat.c"),
        "ksu_handle_vfs_fstat(",
        """int vfs_fstat(unsigned int fd, struct kstat *stat)
{
\tstruct fd f = fdget_raw(fd);
\tint error = -EBADF;

\tif (f.file) {
\t\terror = vfs_getattr(&f.file->f_path, stat);
\t\tfdput(f);
\t}
\treturn error;
}""",
        """#ifdef CONFIG_KSU
extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);
extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
#endif

int vfs_fstat(unsigned int fd, struct kstat *stat)
{
\tstruct fd f = fdget_raw(fd);
\tint error = -EBADF;

\tif (f.file) {
\t\terror = vfs_getattr(&f.file->f_path, stat);
#ifdef CONFIG_KSU
\t\tif (!error)
\t\t\tksu_handle_vfs_fstat(fd, &stat->size);
#endif
\t\tfdput(f);
\t}
\treturn error;
}""",
        "hook vfs_fstat",
    )

    patch_file(
        os.path.join(kdir, "fs/stat.c"),
        "ksu_handle_stat(&dfd",
        """SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,
\t\tstruct stat __user *, statbuf, int, flag)
{
\tstruct kstat stat;
\tint error;

\terror = vfs_fstatat(dfd, filename, &stat, flag);""",
        """SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,
\t\tstruct stat __user *, statbuf, int, flag)
{
\tstruct kstat stat;
\tint error;

#ifdef CONFIG_KSU
\tksu_handle_stat(&dfd, &filename, &flag);
#endif

\terror = vfs_fstatat(dfd, filename, &stat, flag);""",
        "hook newfstatat",
    )

    # 9. Manual hook: kernel/reboot.c -> ksu_handle_sys_reboot (supercall entrypoint)
    patch_file(
        os.path.join(kdir, "kernel/reboot.c"),
        "ksu_handle_sys_reboot(",
        """SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,
\t\tvoid __user *, arg)
{
\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);
\tchar buffer[256];
\tint ret = 0;

\t/* We only trust the superuser with rebooting the system. */""",
        """#ifdef CONFIG_KSU
extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);
#endif

SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,
\t\tvoid __user *, arg)
{
\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);
\tchar buffer[256];
\tint ret = 0;

#ifdef CONFIG_KSU
\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
#endif

\t/* We only trust the superuser with rebooting the system. */""",
        "hook sys_reboot",
    )

    # 10. Manual hook: drivers/input/input.c -> volume-down safe mode
    patch_file(
        os.path.join(kdir, "drivers/input/input.c"),
        "ksu_handle_input_handle_event(",
        """static void input_handle_event(struct input_dev *dev,
\t\t\t       unsigned int type, unsigned int code, int value)
{
\tint disposition;

\tdisposition = input_get_disposition(dev, type, code, &value);""",
        """#ifdef CONFIG_KSU
extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);
#endif

static void input_handle_event(struct input_dev *dev,
\t\t\t       unsigned int type, unsigned int code, int value)
{
\tint disposition;

#ifdef CONFIG_KSU
\tksu_handle_input_handle_event(&type, &code, &value);
#endif

\tdisposition = input_get_disposition(dev, type, code, &value);""",
        "hook input_handle_event for safe mode",
    )


def patch_sukisu_44(ksudir: str):
    # Minimal 4.4 compatibility fixes for SukiSU-Nova builtin branch
    patch_file_optional(
        os.path.join(ksudir, "kernel/kernel_compat.h"),
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)\n#define KSU_CAN_USE_KPM\n#endif",
        "#if defined(CONFIG_KPM) && LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)\n#define KSU_CAN_USE_KPM\n#endif",
        "disable KPM compile on 4.4 when CONFIG_KPM is off",
    )
    patch_file_optional(
        os.path.join(ksudir, "kernel/kernel_compat.h"),
        "#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 2, 0)",
        "/* 4.4 compat: kvcalloc exists since 4.18 */\n#ifndef kvcalloc\n#define kvcalloc(n, size, flags) kvmalloc((n) * (size), (flags) | __GFP_ZERO)\n#endif\n\n#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 2, 0)",
        "kvcalloc 4.4 compat",
    )
    patch_file_optional(
        os.path.join(ksudir, "kernel/kernel_includes.h"),
        "#include <linux/static_call.h>",
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n#include <linux/static_call.h>\n#endif",
        "guard static_call.h on 4.4",
    )
    patch_file_optional(
        os.path.join(ksudir, "kernel/infra/symbol_resolver.c"),
        "#include <linux/sched/signal.h>",
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)\n#include <linux/sched/signal.h>\n#else\n#include <linux/sched.h>\n#endif",
        "guard sched/signal.h on 4.4",
    )
    patch_file_optional(
        os.path.join(ksudir, "kernel/extension/kpm/kpm.c"),
        "if (!access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;",
        "if (!ksu_access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;",
        "access_ok 4.4 compat",
    )
    patch_file_optional(
        os.path.join(ksudir, "kernel/extension/kpm/super_access.c"),
        "#ifdef CONFIG_SECURITY\nDEFINE_MEMBER(task_struct, security)",
        "#if defined(CONFIG_SECURITY) && LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)\nDEFINE_MEMBER(task_struct, security)",
        "guard task_struct.security on 4.4",
    )
    # Keep init -> /data/adb/ksud root escape active after first zygote stops ksu_execveat_hook,
    # otherwise `ksud services` (module service.sh) and `ksud boot-completed` fail with EACCES (exit 127)
    # on Android 15 + Linux 4.4 non-SUSFS builds.
    patch_file(
        os.path.join(ksudir, "kernel/feature/sucompat.c"),
        "ksu_execveat_post_zygote_init_ksud",
        """    if (unlikely(ksu_execveat_hook)) {
        return ksu_handle_execveat_ksud(fd, filename_ptr, argv, envp, flags);
    }

    return ksu_handle_execveat_sucompat(fd, filename_ptr, argv, envp, flags);""",
        """    if (unlikely(ksu_execveat_hook)) {
        return ksu_handle_execveat_ksud(fd, filename_ptr, argv, envp, flags);
    }

    /* ksu_execveat_post_zygote_init_ksud: keep init executing /data/adb/ksud working for services & boot-completed */
    if (unlikely(current_uid().val == 0 && current->pid != 1 &&
                 filename_ptr && *filename_ptr && !IS_ERR(*filename_ptr) &&
                 is_init(get_current_cred()) &&
                 strcmp((*filename_ptr)->name, KSUD_PATH) == 0)) {
        pr_info("ksud: escape to root for init executing ksud: %d\\n", current->pid);
        escape_to_root_for_init();
        return 0;
    }

    return ksu_handle_execveat_sucompat(fd, filename_ptr, argv, envp, flags);""",
        "keep init->ksud root escape active for services & boot-completed",
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: patch_kernel_44_ksu.py <kernel_dir> <sukisu_dir>")
    patch_kernel(sys.argv[1])
    patch_sukisu_44(sys.argv[2])
    print("[ALL PATCHES APPLIED CLEANLY]")
