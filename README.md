# Yohaku Kernel | Fedora Atomic Zen 4

**0.1.0-dev — experimental candidate. The initial GCC kernel has passed a local Kinoite boot and short hardware tests; the new updater is not yet host-validated.**

Target: Fedora 45 Kinoite x86_64 on AMD Zen 4, including Ryzen 9 7945HX and NVIDIA RTX 4060 laptops. Main branch/profile is unchanged. No host configuration is modified by this repository.

## Current integration

- Base: CachyOS Linux 7.3.8, tag `cachyos-7.3.8-1` (exact commit locked).
- Fedora packaging: CachyOS COPR RPM spec, local snapshots with verified Git blob identifiers.
- Zen 4: `CONFIG_MZEN4=y` selects the kernel's actual `-march=znver4` implementation. Not merely x86-64-v3.
- BORE, 1000 Hz, sched_ext; default GCC candidate, optional LLVM ThinLTO profile.
- OGC: `v7.3.6-ogc5` CPU grouping / managed IRQ stability fix. The original `lib/group_cpus.c` blob is identical in the upstream 7.3.6 baseline and CachyOS 7.3.8. The selected OGC version is vendored as a byte-exact snapshot; CI constructs and tests a single patch against that preimage.
- Shared changes: the OGC and CachyOS versions of `arch/x86/kernel/tsc_sync.c` and `drivers/gpu/drm/drm_atomic_uapi.c` have identical Git blobs. They are already present; no second patch.
- Exclude unrelated handheld-specific patches. No wholesale DRM, USB, HID or IOMMU overwrite. In particular, Logitech G920 force-feedback has different implementations; the newer CachyOS xHCI core also has a different preimage. Those need independent review, not file replacement.
- SELinux, Btrfs, OverlayFS, dm-crypt, dm-verity, fs-verity, EFI, signed-module enforcement, integrity lockdown and trusted keyring configuration are explicit build gates.
- Keep NVIDIA driver integration out of the unsigned initial kernel artifacts. No Nouveau/Nova or proprietary NVIDIA module is installed by this repository. The full upstream kernel may contain unused in-tree drivers; final deployment must ensure only NVIDIA Open binds the discrete GPU.

## Audit and build

On a machine with Git and Python 3:

```bash
python3 prepare.py --topdir ./audit --profile gcc
python3 prepare.py --topdir ./audit-lto --profile thinlto
```

Full RPM build in disposable Fedora 45 container/VM (requires internet and substantial disk/CPU):

```bash
dnf -y install git python3 rpm-build rpmdevtools dnf5-plugins cpio zstd findutils diffutils patch curl
bash build.sh gcc ./out
```

GitHub Actions is configured to audit both profiles, then compile the GCC candidate on a push; ThinLTO is a manual choice. Before downloading the kernel source, the disposable build environment is synchronized with Fedora repositories and the installed ZSTD CLI, library and development package must match and pass both compression round-trips. CI caches compiler objects (up to 3 GiB per cache, isolated by profile and source lock), including after failed non-cancelled builds. The first build starts cold; later cache hits may shorten compilation. Set `CCACHE_DIR` to an external writable directory for optional local caching. Source and configuration checks, full compilation, module signing, and RPM packaging remain mandatory. Artifacts include RPMs/SRPMs, checksums, config, build-environment package versions and logs. A source audit is not a compile or boot test. No release publication or automatic host upgrade is enabled.

## AMD TSC synchronization

The locked CachyOS 7.3.8 source already includes the directsync path. For the Lenovo Ryzen 9 7945HX TSC warp/HPET fallback issue, see the machine-local kernel arguments in [UPDATE.md](UPDATE.md). No global forced clocksource or disabled watchdog. Future source refreshes check the directsync path and the updater checks preservation of explicitly enabled arguments.

## Update tools and validation status

See [UPDATE.md](UPDATE.md) for read-only upstream checks, reviewed source refresh, local signing, NVIDIA Open build, atomic staging and rollback. CI tests the updater separately; neither the CI build nor unit tests constitute an actual host upgrade test. The first 7.3.7 local deployment reached 5.4 GHz CPU boost and 138.81 W GPU draw with Secure Boot, module signature enforcement, Integrity lockdown, SELinux, and NVIDIA Open. Suspend/resume, long-run stability, comparisons with stock/upstreams and the new update path remain unvalidated. No automatic release or host installation is enabled.

## Release gates

1. All selected patches apply with zero fuzz; full Fedora 45 RPM build passes.
2. Compose the kernel and matching devel RPMs in a throwaway Kinoite deployment; test initramfs, OSTree/ComposeFS, LUKS, Btrfs, rollback and read-only /boot.
3. Locally sign the EFI kernel image with a trusted owner key, enroll its public certificate through MOK/shim as appropriate, and verify real Secure Boot + integrity lockdown. The CI-generated module-signing key is not a production identity. Never commit a private signing key or disable Secure Boot.
4. Build **NVIDIA Open GPU Kernel Modules** for the exact kernel release, using the exact matching NVIDIA userspace driver version. Sign modules with a trusted owner key, verify `modinfo -F license nvidia` reports `Dual MIT/GPL`, signer and vermagic, and confirm nvidia-smi/Vulkan/NVDEC/suspend-resume. Do not install a proprietary kernel module or blindly blacklist the current fallback before the candidate has passed.
5. Test the real Lenovo machine: AC and battery, sleep/resume, CPU/GPU thermals, Wi-Fi, external monitor, gaming 1% low and latency against pinned Fedora stock. Do not promise performance improvements without measurements.
6. Only then publish signed, version-matched packages and document an atomic installation/rollback procedure. Keep the current booted Fedora deployment pinned. Each upstream update must repeat the gates.

## Sources and licensing

Exact provenance and blob hashes: [sources.lock.json](sources.lock.json).
- [CachyOS Linux](https://github.com/CachyOS/linux/tree/d2e2a834539494377adfb9a0233624d9b6843946)
- [CachyOS Fedora packaging](https://github.com/CachyOS/copr-linux-cachyos/tree/f90c822a6ded376ec33652298e1840d8518047dd)
- [CachyOS kernel patches](https://github.com/CachyOS/kernel-patches)
- [OGC Linux](https://github.com/OpenGamingCollective/linux/tree/609324245eb59f1b43e91dfaffe47297caf65e41)
- [OGC packaging](https://github.com/OpenGamingCollective/kernel-packages)

Kernel code/patches retain their upstream GPL-2.0 and other original notices. The copied Fedora packaging recipe retains the upstream project's GPL-3.0 license; integration scripts are GPL-3.0-or-later. See licenses/. No upstream endorsement is implied.

## 中文状态

本分支已经选定 CachyOS 7.3.8 为基础，加入 OGC v7.3.6-ogc5 的 CPU 中断分组修复，配置 Zen 4、BORE 和签名强制校验。第一批只使用经过源文件哈希核对的改动；不把两套内核的大补丁叠加。GCC 用于首次构建，LLVM ThinLTO 保留为可选配置。首次实机已完成 Secure Boot 签名启动、NVIDIA Open 加载和短时 CPU/GPU 测试。更新工具仍待实机升级与回退验证，不能将候选构建当作正式发布。保留已验证的 Fedora 与 Yohaku 回退部署。
