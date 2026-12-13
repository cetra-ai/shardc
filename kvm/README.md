# Guest Kernel & Rootfs Builders (`kvm/`)

Reproducible containerized builders for Firecracker guest kernels (Linux `6.12.121` LTS) and minimal Ubuntu 22.04 LTS (`glibc 2.35`) read-only EROFS guest rootfs images.

## Directory Layout

- `kvm/kernel/` — Linux `6.12.121` LTS builder (`Dockerfile`, `build-kernel.sh`, and `config-{common,x86_64,aarch64}.fragment`).
- `kvm/rootfs/` — Two-image Ubuntu 22.04 (`glibc 2.35` + LLVM 19 + `gcc` + `bwrap` + multicall `shardc`) + Ubuntu 24.04 `erofs-utils` packer (`Dockerfile`, `build-rootfs.sh`).
- `kvm/verify-guest-artifacts.sh` — Verifies `SHA256SUMS`, kernel `.config` symbols, `vmlinux-x86_64` / `Image-aarch64` headers, `fsck.erofs`, `guest-manifest-<arch>.json`, and `dump.erofs` inode/directory layout.

## Build Guest Kernel

```bash
# Config-only Kconfig resolution & verification
./kvm/kernel/build-kernel.sh --arch aarch64 --out-dir /tmp/kvm-out --config-only

# Full kernel build (x86_64 -> vmlinux-x86_64, aarch64 -> Image-aarch64)
./kvm/kernel/build-kernel.sh --arch x86_64 --out-dir /tmp/kvm-out
```

Optional `--jobs <n>` (or `KBUILD_JOBS=<n>`) controls parallel `make` jobs (defaults to `nproc --ignore=4`).

Emitted artifacts:
- `vmlinux-x86_64` or `Image-aarch64` (omitted with `--config-only`)
- `kernel-<arch>.config`
- `SHA256SUMS` (atomically upserted by filename)

## Build Guest Rootfs & Stub Image

```bash
./kvm/rootfs/build-rootfs.sh \
  --shardc-bin /path/to/shardc \
  --arch x86_64 \
  --out-dir /tmp/kvm-out
```

Emitted artifacts:
- `rootfs-<arch>.erofs` (`0444`, LZ4HC, `-T 0 -U 00000000-0000-0000-0000-000000000000 --all-root`)
- `stub.erofs` (`0444`, empty EROFS drive for unused `/run/shardc-tc/tcN` slots)
- `guest-manifest-<arch>.json` (probed `glibc`, `gcc`, LLVM 19 tool versions, and SHA256/byte sizes)
- `SHA256SUMS` (atomically upserted alongside kernel artifacts)

## Verify Artifacts

```bash
./kvm/verify-guest-artifacts.sh \
  --arch x86_64 \
  --dir /tmp/kvm-out \
  --check-kernel-config \
  --check-kernel-bin \
  --check-rootfs
```
