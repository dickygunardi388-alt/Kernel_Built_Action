#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
susfs_inline_hook.py - pasang inline hook KernelSU (mode "SUSFS inline hook")
ke source kernel.

Dibuat untuk : SukiSU-Nova (builtin) + SUSFS v2.4.0 yang sudah ada di source kernel
Target       : kernel 4.14 arm64 (selene). 4.9 / 4.19 / 5.4 best effort.
Dasar logika : susfs_inline_hook_patches.sh (simonpunk / backslashxx / JackA1ltman)

Beda dengan skrip sed aslinya:
  * deklarasi extern disamakan dengan API Nova
      (kernel/feature/sucompat.c, kernel/runtime/ksud_integration.c)
  * tiap hunk dicari DI DALAM fungsinya, bukan sed global, jadi tidak bisa
    menyisip ganda dan tidak salah fungsi
  * idempotent: hunk yang sudah ada dilewati
  * gagal keras (exit 1) kalau anchor tidak ketemu, jadi build berhenti di step ini
    dan bukan di menit ke-20 compile
  * bagian yang tidak dipakai Nova (security.c, selinux/hooks.c, seccomp.h,
    throne_tracker di namei.c) tidak dipasang

Pemakaian:
  python3 susfs_inline_hook.py [--check] [KERNEL_DIR]
    --check   dry-run: lapor apa yang akan diubah, tidak menulis file
"""
import os
import re
import sys


class PatchError(Exception):
    pass


# --------------------------------------------------------------------------
# helper
# --------------------------------------------------------------------------
def find(lines, pattern, start=0, end=None):
    rx = re.compile(pattern)
    end = len(lines) if end is None else end
    for i in range(start, end):
        if rx.search(lines[i]):
            return i
    return -1


def func_bounds(lines, def_pattern, what):
    """(awal, akhir) fungsi: baris definisi sampai '}' di kolom 0."""
    s = find(lines, def_pattern)
    if s < 0:
        raise PatchError("fungsi %s tidak ketemu (pola: %s)" % (what, def_pattern))
    e = find(lines, r"^\}", s)
    if e < 0:
        raise PatchError("akhir fungsi %s tidak ketemu" % what)
    return s, e


def need(idx, what):
    if idx < 0:
        raise PatchError("anchor tidak ketemu: %s" % what)
    return idx


def insert_before_def(lines, def_pattern, block, what):
    """Sisipkan block (list baris) tepat sebelum definisi fungsi.
    Kalau tepat di atasnya ada komentar blok, sisipkan sebelum komentar itu."""
    i = need(find(lines, def_pattern), "definisi " + what)
    if lines[i - 1].strip().endswith("*/"):
        j = i - 1
        while j > 0 and "/*" not in lines[j]:
            j -= 1
        i = j
    lines[i:i] = block + [""]


def indent_of(line):
    return re.match(r"\s*", line).group(0)


# --------------------------------------------------------------------------
# blok kode yang disisipkan
# --------------------------------------------------------------------------
TAG = " // SUSFS_INLINE_HOOK"

INC_SUSFS_DEF = [
    "#ifdef CONFIG_KSU_SUSFS",
    "#include <linux/susfs_def.h>",
    "#endif",
]

EXTERN_EXEC = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_su_compat_enabled;",
    "extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,",
    "\t\t\t\t\tvoid *argv, void *envp, int *flags);",
    "#endif",
]

HOOK_EXEC = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tif (!susfs_is_current_proc_no_su() &&",
    "\t    static_branch_likely(&ksu_su_compat_enabled))",
    "\t\tksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);",
    "#endif",
]

EXTERN_FACCESSAT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_su_compat_enabled;",
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);",
    "extern int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode,",
    "\t\t\t\tint *flags);",
    "extern int filename_lookup(int dfd, struct filename *name, unsigned flags,",
    "\t\t\t   struct path *path, struct path *root);",
    "#endif",
]

DECL_FNAME = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tstruct filename *fname = NULL;",
    "#endif",
    "",
]


def hook_lookup(indent, call, lookup_var):
    """Pengganti user_path_at() untuk faccessat / vfs_statx.
    lookup_var = nama variabel hasil (res / error)."""
    return [
        "#ifdef CONFIG_KSU_SUSFS" + TAG,
        indent + "fname = getname_flags(filename, lookup_flags, NULL);",
        indent + "if (!susfs_is_current_proc_no_su() &&",
        indent + "    static_branch_likely(&ksu_su_compat_enabled) &&",
        indent + "    unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))",
        indent + "\t" + call,
        indent + "/* filename_lookup() sudah putname(fname) sendiri */",
        indent + "%s = filename_lookup(dfd, fname, lookup_flags, &path, NULL);" % lookup_var,
        "#else",
    ]


EXTERN_STAT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_su_compat_enabled;",
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);",
    "extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);",
    "extern int filename_lookup(int dfd, struct filename *name, unsigned flags,",
    "\t\t\t   struct path *path, struct path *root);",
    "#endif",
]

EXTERN_FSTAT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_is_init_rc_hook_enabled;",
    "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);",
    "#endif",
]

EXTERN_READ = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_is_init_rc_hook_enabled;",
    "extern void ksu_handle_sys_read(unsigned int fd);",
    "#endif",
]

HOOK_READ = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))",
    "\t\tksu_handle_sys_read(fd);",
    "#endif",
]

EXTERN_INPUT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern struct static_key_true ksu_is_input_hook_enabled;",
    "extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);",
    "#endif",
]

HOOK_INPUT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tif (static_branch_unlikely(&ksu_is_input_hook_enabled))",
    "\t\tksu_handle_input_handle_event(&type, &code, &value);",
    "#endif",
]

EXTERN_REBOOT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);",
    "#endif",
]

HOOK_REBOOT = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tif (system_state == SYSTEM_RUNNING)",
    "\t\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);",
    "#endif",
]

EXTERN_SETRESUID = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "extern int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);",
    "#endif",
]

HOOK_SETRESUID = [
    "#ifdef CONFIG_KSU_SUSFS" + TAG,
    "\tif (ksu_handle_setresuid(ruid, euid, suid))",
    "\t\tpr_info(\"Something wrong with ksu_handle_setresuid()\\n\");",
    "#endif",
]


# --------------------------------------------------------------------------
# hunk per file
# Tiap fungsi: terima `lines`, ubah di tempat, return True kalau berubah.
# --------------------------------------------------------------------------
def first_code_line(lines):
    """Indeks baris kode pertama (bukan #preprocessor / komentar / kosong)."""
    for i, l in enumerate(lines):
        if re.match(r"[A-Za-z_]", l):
            return i
    return len(lines)


def add_include(lines):
    # Include yang sudah ada TAPI letaknya di bawah (mis. dari patch SUSFS di akhir
    # file) tidak dihitung: hook kita dipakai sebelum baris itu. Include ganda aman
    # karena susfs_def.h punya include guard (dicek di preflight).
    for i in range(first_code_line(lines)):
        if "susfs_def.h" in lines[i]:
            return False
    for pat in (r"^#include <asm/", r'^#include "'):
        i = find(lines, pat)
        if i >= 0:
            lines[i:i] = INC_SUSFS_DEF
            return True
    last = -1
    for i, l in enumerate(lines):
        if l.startswith("#include <"):
            last = i
    need(last, "baris #include")
    lines[last + 1:last + 1] = INC_SUSFS_DEF
    return True


def patch_exec(lines):
    changed = add_include(lines)
    if any("ksu_handle_execveat_sucompat" in l for l in lines):
        return changed
    defpat = r"^static int (do_execveat_common|__do_execve_file)\("
    s, e = func_bounds(lines, defpat, "do_execveat_common / __do_execve_file")
    r = need(find(lines, r"return PTR_ERR\(filename\);", s, e),
             "'return PTR_ERR(filename);' di do_execveat_common")
    lines[r + 1:r + 1] = HOOK_EXEC
    insert_before_def(lines, defpat, EXTERN_EXEC, "do_execveat_common")
    return True


def patch_open(lines):
    changed = add_include(lines)
    if any("ksu_handle_faccessat" in l for l in lines):
        return changed
    defpat = r"^(SYSCALL_DEFINE3\(faccessat,|long do_faccessat\()"
    s, e = func_bounds(lines, defpat, "faccessat")
    u = need(find(lines, r"^\s*res = user_path_at\(dfd, filename, lookup_flags, &path\);", s, e),
             "'res = user_path_at(...)' di faccessat")
    m = need(find(lines, r"^\s*if \(mode & ~S_IRWXO\)", s, e),
             "'if (mode & ~S_IRWXO)' di faccessat")
    if m > u:
        raise PatchError("urutan anchor faccessat tidak sesuai")
    ind = indent_of(lines[u])
    orig = lines[u]
    lines[u:u + 1] = (
        hook_lookup(ind, "ksu_handle_faccessat(&dfd, &fname, &mode, NULL);", "res")
        + [orig, "#endif"]
    )
    lines[m:m] = DECL_FNAME
    insert_before_def(lines, defpat, EXTERN_FACCESSAT, "faccessat")
    return True


def patch_stat(lines):
    changed = add_include(lines)

    # 1) su-compat di vfs_statx (4.9: vfs_fstatat)
    if not any("ksu_handle_stat" in l for l in lines):
        defpat = r"^int vfs_(statx|fstatat)\("
        s, e = func_bounds(lines, defpat, "vfs_statx / vfs_fstatat")
        f = need(find(lines, r"^\s*if \(\(flags? & ~\(AT_SYMLINK_NOFOLLOW", s, e),
                 "'if ((flags & ~(AT_SYMLINK_NOFOLLOW ...' di vfs_statx")
        flagvar = re.search(r"\((flags?) &", lines[f]).group(1)
        u = need(find(lines, r"^\s*error = user_path_at\(dfd, filename, lookup_flags, &path\);", s, e),
                 "'error = user_path_at(...)' di vfs_statx")
        if f > u:
            raise PatchError("urutan anchor vfs_statx tidak sesuai")
        ind = indent_of(lines[u])
        orig = lines[u]
        lines[u:u + 1] = (
            hook_lookup(ind, "ksu_handle_stat(&dfd, &fname, &%s);" % flagvar, "error")
            + [orig, "#endif"]
        )
        lines[f:f] = DECL_FNAME
        insert_before_def(lines, defpat, EXTERN_STAT, "vfs_statx")
        changed = True

    # 2) init.rc size hook di vfs_statx_fd (4.9: vfs_fstat)
    if not any("ksu_handle_vfs_fstat" in l for l in lines):
        defpat = r"^int vfs_(statx_fd|fstat)\("
        s, e = func_bounds(lines, defpat, "vfs_statx_fd / vfs_fstat")
        sig = " ".join(lines[s:s + 3])
        if "unsigned int fd" not in sig or "struct kstat *stat" not in sig:
            raise PatchError("signature vfs_statx_fd tidak sesuai (butuh 'unsigned int fd' dan "
                             "'struct kstat *stat')")
        d = need(find(lines, r"^\s*fdput\(f\);", s, e), "'fdput(f);' di vfs_statx_fd")
        ind = indent_of(lines[d])
        lines[d:d] = [
            "#ifdef CONFIG_KSU_SUSFS" + TAG,
            ind + "if (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))",
            ind + "\tksu_handle_vfs_fstat(fd, &stat->size);",
            "#endif",
        ]
        insert_before_def(lines, defpat, EXTERN_FSTAT, "vfs_statx_fd")
        changed = True
    return changed


def patch_read_write(lines):
    if any("ksu_handle_sys_read" in l for l in lines):
        return False
    defpat = r"^SYSCALL_DEFINE3\(read,"
    s, e = func_bounds(lines, defpat, "SYSCALL_DEFINE3(read)")
    a = find(lines, r"return ksys_read\(fd, buf, count\);", s, e)
    if a < 0:
        a = need(find(lines, r"^\s*if \(f\.file\) \{", s, e),
                 "'if (f.file) {' di SYSCALL_DEFINE3(read)")
    lines[a:a] = HOOK_READ
    insert_before_def(lines, defpat, EXTERN_READ, "SYSCALL_DEFINE3(read)")
    return True


def patch_namei(lines):
    if find(lines, r"^int filename_lookup\(") >= 0:
        return False
    i = need(find(lines, r"^static int filename_lookup\("),
             "'static int filename_lookup(' di fs/namei.c")
    lines[i] = lines[i].replace("static int filename_lookup(", "int filename_lookup(", 1)
    return True


def patch_input(lines):
    if any("ksu_handle_input_handle_event" in l for l in lines):
        return False
    defpat = r"^static void input_handle_event\("
    s, e = func_bounds(lines, defpat, "input_handle_event")
    a = need(find(lines, r"input_get_disposition\(dev, type, code, &value\);", s, e),
             "'input_get_disposition(...)' di input_handle_event")
    lines[a + 1:a + 1] = HOOK_INPUT
    insert_before_def(lines, defpat, EXTERN_INPUT, "input_handle_event")
    return True


def patch_reboot(lines):
    if any("ksu_handle_sys_reboot" in l for l in lines):
        return False
    defpat = r"^SYSCALL_DEFINE4\(reboot,"
    s, e = func_bounds(lines, defpat, "SYSCALL_DEFINE4(reboot)")
    a = need(find(lines, r"^\s*int ret = 0;", s, e), "'int ret = 0;' di sys_reboot")
    lines[a + 1:a + 1] = HOOK_REBOOT
    insert_before_def(lines, defpat, EXTERN_REBOOT, "SYSCALL_DEFINE4(reboot)")
    return True


def patch_sys(lines):
    if any("ksu_handle_setresuid" in l for l in lines):
        return False
    defpat = r"^SYSCALL_DEFINE3\(setresuid,"
    s, e = func_bounds(lines, defpat, "SYSCALL_DEFINE3(setresuid)")
    a = find(lines, r"return __sys_setresuid\(ruid, euid, suid\);", s, e)
    if a < 0:
        a = need(find(lines, r"^\s*if \(\(ruid != \(uid_t\) -1\) && !uid_valid\(kruid\)\)", s, e),
                 "'if ((ruid != (uid_t) -1) && !uid_valid(kruid))' di setresuid")
    lines[a:a] = HOOK_SETRESUID
    insert_before_def(lines, defpat, EXTERN_SETRESUID, "SYSCALL_DEFINE3(setresuid)")
    return True


def patch_services(lines, root):
    """Nova (kernel < 5.10) memakai `extern rwlock_t policy_rwlock __weak`.
    Kalau di source masih static dan kernel belum punya selinux_state,
    symbol-nya harus dibuka."""
    sec_h = os.path.join(root, "security/selinux/include/security.h")
    if os.path.exists(sec_h):
        with open(sec_h, encoding="utf-8", errors="replace") as fh:
            if "selinux_state" in fh.read():
                return False
    i = find(lines, r"^static DEFINE_RWLOCK\(policy_rwlock\);")
    if i < 0:
        return False
    lines[i] = lines[i].replace("static DEFINE_RWLOCK", "DEFINE_RWLOCK", 1)
    return True


# --------------------------------------------------------------------------
# daftar target + verifikasi akhir
# --------------------------------------------------------------------------
TARGETS = [
    ("fs/exec.c", patch_exec, True),
    ("fs/open.c", patch_open, True),
    ("fs/stat.c", patch_stat, True),
    ("fs/read_write.c", patch_read_write, True),
    ("fs/namei.c", patch_namei, True),
    ("drivers/input/input.c", patch_input, True),
    ("kernel/reboot.c", patch_reboot, True),
    ("kernel/sys.c", patch_sys, True),
    ("security/selinux/ss/services.c", None, False),  # opsional
]

VERIFY = [
    ("fs/exec.c", r"ksu_handle_execveat_sucompat\("),
    ("fs/open.c", r"ksu_handle_faccessat\("),
    ("fs/stat.c", r"ksu_handle_stat\("),
    ("fs/stat.c", r"ksu_handle_vfs_fstat\("),
    ("fs/read_write.c", r"ksu_handle_sys_read\("),
    ("fs/namei.c", r"^int filename_lookup\("),
    ("drivers/input/input.c", r"ksu_handle_input_handle_event\("),
    ("kernel/reboot.c", r"ksu_handle_sys_reboot\("),
    ("kernel/sys.c", r"ksu_handle_setresuid\("),
]

# hook manual lama yang TIDAK didefinisikan Nova di mode SUSFS inline -> undefined reference
OLD_STYLE_SYMBOLS = ("ksu_handle_vfs_read", "ksu_vfs_read_hook", "ksu_handle_execve_sucompat",
                     "ksu_handle_execve_ksud")

# file yang sudah memakai gaya hook SUSFS inline (static key / helper susfs) dianggap "milik kita"
TRUSTED_RX = re.compile(r"SUSFS_INLINE_HOOK|static_branch_(?:un)?likely\(&ksu_|susfs_is_current_proc_no_su")
# reboot.c / sys.c: signature hook manual = signature Nova, jadi tidak bentrok
NO_FOREIGN_CHECK = ("kernel/reboot.c", "kernel/sys.c", "fs/namei.c",
                    "security/selinux/ss/services.c")


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8", errors="surrogateescape", newline="") as fh:
        return fh.read()


def write(root, rel, text):
    with open(os.path.join(root, rel), "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(text)


def preflight(root):
    errs = []
    for rel in ("fs/susfs.c", "include/linux/susfs.h", "include/linux/susfs_def.h"):
        if not os.path.exists(os.path.join(root, rel)):
            errs.append("%s tidak ada - SUSFS belum terpasang di source ini" % rel)
    if errs:
        return errs, ""
    ver = ""
    m = re.search(r'^#define\s+SUSFS_VERSION\s+"?([^"\s]+)"?', read(root, "include/linux/susfs.h"), re.M)
    if m:
        ver = m.group(1)
    defh = read(root, "include/linux/susfs_def.h")
    if not re.search(r"^\s*#\s*pragma\s+once|^\s*#\s*ifndef\s+\w+\s*\n\s*#\s*define\s+\w+", defh, re.M):
        errs.append("susfs_def.h tidak punya include guard; include ganda akan error. "
                    "Tambahkan guard (#ifndef/#define/#endif) dulu.")
    blob = defh + read(root, "include/linux/susfs.h")
    if "susfs_is_current_proc_no_su" not in blob:
        hint = sorted(set(re.findall(r"susfs_\w*no_su\w*", blob)))
        errs.append("susfs_is_current_proc_no_su() tidak ada di SUSFS ini. Hook exec/faccessat/stat "
                    "memanggilnya. Kandidat nama di header: %s" % (", ".join(hint) or "(tidak ada)"))
    return errs, ver


def main(argv):
    check = "--check" in argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else ".")
    if not os.path.exists(os.path.join(root, "Makefile")) or not os.path.isdir(os.path.join(root, "fs")):
        print("[x] %s bukan root source kernel" % root)
        return 1

    mk = read(root, "Makefile")
    ver = re.search(r"^VERSION\s*=\s*(\d+)", mk, re.M)
    pl = re.search(r"^PATCHLEVEL\s*=\s*(\d+)", mk, re.M)
    print("[i] kernel %s.%s%s" % (ver.group(1) if ver else "?", pl.group(1) if pl else "?",
                                  "  (mode --check, tidak menulis file)" if check else ""))

    errs, susfs_ver = preflight(root)
    print("[i] SUSFS %s" % (susfs_ver or "(versi tidak terbaca)"))
    if errs:
        for e in errs:
            print("[x] " + e)
        return 1

    failures = []
    for rel, fn, required in TARGETS:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            if required:
                failures.append("%s: file tidak ada" % rel)
            continue
        text = read(root, rel)

        for sym in OLD_STYLE_SYMBOLS:
            if sym in text:
                failures.append("%s: ada hook manual lama '%s'. Nova mode SUSFS inline tidak "
                                "mendefinisikannya (undefined reference saat link). Hapus hook "
                                "manual lama dulu / jangan pakai KSU_HOOKS_PATCH." % (rel, sym))

        if rel not in NO_FOREIGN_CHECK and not TRUSTED_RX.search(text):
            foreign = [l.strip() for l in text.split("\n") if "ksu_handle_" in l]
            if foreign:
                failures.append("%s: sudah ada hook KSU gaya lain (signature beda dengan Nova SUSFS "
                                "inline): %s. Hapus dulu hook itu." % (rel, " | ".join(foreign[:3])))
                continue

        lines = text.split("\n")
        try:
            if rel == "security/selinux/ss/services.c":
                changed = patch_services(lines, root)
            else:
                changed = fn(lines)
        except PatchError as ex:
            failures.append("%s: %s" % (rel, ex))
            continue

        if changed:
            if not check:
                write(root, rel, "\n".join(lines))
            print("[+] %-34s dipatch" % rel)
        else:
            print("[=] %-34s sudah ada / tidak perlu" % rel)

    if failures:
        print("")
        for f in failures:
            print("[x] " + f)
        return 1

    if not check:
        bad = []
        for rel, pat in VERIFY:
            if not re.search(pat, read(root, rel), re.M):
                bad.append("%s: '%s' tidak ditemukan setelah patch" % (rel, pat))
        if bad:
            for b in bad:
                print("[x] " + b)
            return 1
        print("[ok] semua hook terpasang (%d cek lolos)" % len(VERIFY))
    else:
        print("[ok] semua anchor ketemu, patch bisa dipasang")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
