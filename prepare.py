#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare a fail-closed, local RPM build from reviewed source snapshots."""
import argparse
import difflib
import hashlib
import json
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
LOCK = json.loads((ROOT / "sources.lock.json").read_text())
KERNEL = LOCK["kernel"]["commit"]
OGC_PATH = LOCK["ogc"]["selected_path"]

def check(condition, message):
    if not condition:
        raise RuntimeError(message)

def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()

def run(*args, cwd=None, capture=False):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE if capture else None).stdout

def read_sources():
    result = {}
    for path, record in LOCK["files"].items():
        data = (ROOT / path).read_bytes()
        check(blob(data) == record["blob"], f"Git blob mismatch: {path}")
        result[path] = data
    return result

def replace_once(text, old, new):
    check(text.count(old) == 1, f"Spec anchor missing or ambiguous: {old}")
    return text.replace(old, new, 1)

def make_spec(source, profile):
    spec = source.decode("utf-8")
    version = re.fullmatch(r"(\d+\.\d+)\.(\d+)", LOCK["kernel"]["version"])
    check(version is not None, "Invalid locked kernel version")
    base, stable = version.groups()
    tag = re.fullmatch(r"cachyos-" + re.escape(LOCK["kernel"]["version"]) + r"-(\d+)", LOCK["kernel"]["ref"])
    check(tag is not None, "Invalid locked stable tag")
    for macro, value in (("_basekver", base), ("_stablekver", stable), ("_cachyos_release", tag[1])):
        check(re.findall(r"^%define[ \t]+" + macro + r"[ \t]+(.+)$", spec, re.M) == [value],
              "Spec version does not match lock: " + macro)
    rpm_release = LOCK.get("rpm_release", 1)
    check(type(rpm_release) is int and rpm_release > 0, "Invalid Yohaku RPM release")
    spec = replace_once(spec, "%define make_build make %{?_lto_args} %{?_smp_mflags}", "%define make_build make %{?_lto_args} %{?_yohaku_cc} %{?_smp_mflags}")
    spec = replace_once(spec, "%define _default_patch_fuzz 2", "%define _default_patch_fuzz 0")
    spec = replace_once(spec, "%define _build_lto 0", "%define _build_lto " + ("1" if profile == "thinlto" else "0"))
    spec = spec.replace("kernel-cachyos%{?_lto_args:-lto}", "kernel-yohaku%{?_lto_args:-lto}")
    release_line = re.findall(r"^Release:[ \t]+%\{_cachyos_release\}\.cachyos\d+%\{\?_lto_args:\.lto\}%\{\?dist\}$", spec, re.M)
    check(len(release_line) == 1, "Upstream RPM release format changed")
    spec = replace_once(spec, release_line[0], "Release:        " + str(rpm_release) + ".yohaku%{?_lto_args:.lto}%{?dist}")
    spec = replace_once(spec, "Source0:        https://github.com/CachyOS/linux/archive/refs/tags/%{_tag}.tar.gz", "Source0:        linux-source.tar.gz")
    spec = replace_once(spec, "Source1:        https://raw.githubusercontent.com/CachyOS/linux-cachyos/master/linux-cachyos/config", "Source1:        cachyos.config")
    spec = replace_once(spec, "Patch0:         %{_patch_src}/sched/0001-bore-cachy.patch", "Patch0:         bore.patch\nPatch2:         ogc-group-cpus.patch")
    spec = replace_once(spec, "Patch1:         %{_patch_src}/misc/dkms-clang.patch", "Patch1:         dkms-clang.patch")
    spec = replace_once(spec, "%setup -q %{?SOURCE10:-b 10} -n linux-%{_tag}", "%setup -q -n linux-" + KERNEL)
    # Preserve the source packaging structure and Fedora/SELinux support.
    # Require signed modules and integrity lockdown even before host validation.
    # The CI's built-in module key is disposable; it is not a production MOK.
    anchor = "    # Enable Secure boot support\n"
    config = """    # Yohaku: hardware-specific Zen 4 target, security and Atomic requirements.
    scripts/config -d GENERIC_CPU -e MZEN4
    scripts/config -e MODULE_SIG -e MODULE_SIG_ALL -e MODULE_SIG_FORCE
    scripts/config -e SECURITY_LOCKDOWN_LSM -e SECURITY_LOCKDOWN_LSM_EARLY
    scripts/config -d LOCK_DOWN_KERNEL_FORCE_NONE -e LOCK_DOWN_KERNEL_FORCE_INTEGRITY
    scripts/config -e SYSTEM_TRUSTED_KEYRING -e SECONDARY_TRUSTED_KEYRING
    scripts/config -e INTEGRITY_MACHINE_KEYRING -e LOAD_UEFI_KEYS
    scripts/config -e SECURITY_SELINUX -e SECURITY_LANDLOCK -e BPF_LSM
    scripts/config -e EFI -e EFI_STUB -e BTRFS_FS -m OVERLAY_FS -m DM_CRYPT
    scripts/config -e FS_VERITY -m DM_VERITY -m NTSYNC -e SCHED_CLASS_EXT
    scripts/config --set-str CONFIG_MODULE_SIG_KEY certs/signing_key.pem
"""
    spec = replace_once(spec, anchor, config + "\n" + anchor)
    assertions = """    for option in MZEN4 CACHY SCHED_BORE SCHED_CLASS_EXT EFI EFI_STUB BTRFS_FS SECURITY_SELINUX MODULE_SIG MODULE_SIG_ALL MODULE_SIG_FORCE SECURITY_LOCKDOWN_LSM LOCK_DOWN_KERNEL_FORCE_INTEGRITY SECONDARY_TRUSTED_KEYRING INTEGRITY_MACHINE_KEYRING LOAD_UEFI_KEYS FS_VERITY; do
        grep -qx "CONFIG_$option=y" .config || { echo "Required CONFIG_$option missing"; exit 1; }
    done
    for option in OVERLAY_FS DM_CRYPT DM_VERITY NTSYNC; do
        grep -Eq "^CONFIG_$option=(y|m)$" .config || { echo "Required CONFIG_$option missing"; exit 1; }
    done
"""
    if profile == "thinlto":
        assertions += '    grep -qx "CONFIG_LTO_CLANG_THIN=y" .config || exit 1\n'
    else:
        assertions += '    grep -qx "CONFIG_LTO_NONE=y" .config || exit 1\n'
    spec = replace_once(spec, "    diff -u %{SOURCE1} .config || :", assertions + "\n    diff -u %{SOURCE1} .config || :")
    # Keep the non-Atomic kernel-install path away from an offline rpm-ostree
    # build root. This is a candidate adjustment, tested only by CI initially.
    spec = replace_once(spec, "    if [ ! -e /run/ostree-booted ]; then\n        # rpm-ostree", "    if [ ! -e /run/ostree-booted ] && [ -d /run/systemd/system ]; then\n        # rpm-ostree")
    spec = replace_once(spec, "    /bin/kernel-install remove %{_kver} || exit $?", "    if [ ! -e /run/ostree-booted ] && [ -d /run/systemd/system ]; then\n        /bin/kernel-install remove %{_kver} || exit $?\n    fi")
    check("%define _build_nv 1" not in spec, "NVIDIA build must stay disabled until separate signed Open-module validation")
    return spec

def fetch_archive(out, preimage):
    with tempfile.TemporaryDirectory(prefix="yohaku-kernel-") as temp:
        tree = Path(temp)
        run("git", "init", "-q", cwd=tree)
        run("git", "fetch", "--depth=1", "--no-tags", LOCK["kernel"]["repository"], KERNEL, cwd=tree)
        got = run("git", "rev-parse", "FETCH_HEAD", cwd=tree, capture=True).decode().strip()
        check(got == KERNEL, f"Unexpected kernel commit: {got}")
        check(run("git", "show", f"{KERNEL}:{OGC_PATH}", cwd=tree, capture=True) == preimage, "Kernel preimage drift")
        for record in LOCK["shared_identical_files"]:
            data = run("git", "show", f"{KERNEL}:{record['path']}", cwd=tree, capture=True)
            check(blob(data) == record["blob"], "Shared-file fingerprint mismatch: " + record["path"])
        run("git", "archive", "--format=tar.gz", f"--prefix=linux-{KERNEL}/", "-o", str(out), KERNEL, cwd=tree)
        epoch = run("git", "show", "-s", "--format=%ct", KERNEL, cwd=tree, capture=True)
        (out.parent.parent / "source-date-epoch").write_bytes(epoch)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--topdir", required=True, type=Path)
    p.add_argument("--profile", choices=["gcc", "thinlto"], default="gcc")
    p.add_argument("--fetch-source", action="store_true")
    args = p.parse_args()
    top = args.topdir.resolve()
    for sub in ("SOURCES", "SPECS", "BUILD", "BUILDROOT", "RPMS", "SRPMS"):
        (top / sub).mkdir(parents=True, exist_ok=True)
    data = read_sources()
    before = data["sources/group_cpus.c.before"]
    after = data["sources/group_cpus.c.ogc"]
    check(before != after, "Empty OGC patch")
    check(before.endswith(b"\n") and after.endswith(b"\n"), "Unexpected source format")
    patch = "".join(difflib.unified_diff(before.decode().splitlines(keepends=True), after.decode().splitlines(keepends=True), fromfile="a/" + OGC_PATH, tofile="b/" + OGC_PATH)).encode()
    patch_path = top / "SOURCES/ogc-group-cpus.patch"
    patch_path.write_bytes(patch)
    # Apply to a byte-for-byte snapshot of the actual CachyOS 7.3.8 preimage.
    with tempfile.TemporaryDirectory(prefix="yohaku-patch-test-") as temp:
        path = Path(temp) / OGC_PATH
        path.parent.mkdir(parents=True)
        path.write_bytes(before)
        run("git", "apply", "--check", str(patch_path), cwd=temp)
        run("git", "apply", str(patch_path), cwd=temp)
        check(path.read_bytes() == after, "Applied patch differs from pinned OGC file")
    for name in ("cachyos.config", "bore.patch", "dkms-clang.patch"):
        (top / "SOURCES" / name).write_bytes(data["sources/" + name])
    spec = make_spec(data["sources/cachyos-kernel.spec"], args.profile)
    (top / "SPECS/kernel-yohaku.spec").write_text(spec)
    if args.fetch_source:
        fetch_archive(top / "SOURCES/linux-source.tar.gz", before)
    shutil.copyfile(ROOT / "sources.lock.json", top / "sources.lock.json")
    print("PASS: source blob checks, exact OGC patch application, spec generation")
    print("Profile:", args.profile, "| source:", KERNEL)
    print("Full RPM build and signed boot have not been validated by this command.")

if __name__ == "__main__":
    main()
