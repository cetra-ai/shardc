ARG UBUNTU_BASE_IMAGE=ubuntu:22.04
ARG PACKER_BASE_IMAGE=ubuntu:24.04

FROM ${UBUNTU_BASE_IMAGE} AS rootfs

ARG DEBIAN_FRONTEND=noninteractive
ARG LLVM_VERSION=19

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        bubblewrap \
        ca-certificates \
        curl \
        gcc \
        libc6-dev \
    && install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o /etc/apt/keyrings/llvm-snapshot.asc \
    && chmod 0644 /etc/apt/keyrings/llvm-snapshot.asc \
    && echo "deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/jammy/ llvm-toolchain-jammy-${LLVM_VERSION} main" > /etc/apt/sources.list.d/llvm.list \
    && echo "deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/jammy/ llvm-toolchain-jammy-22 main" >> /etc/apt/sources.list.d/llvm.list \
    && echo "deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/jammy/ llvm-toolchain-jammy-23 main" >> /etc/apt/sources.list.d/llvm.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        "clang-${LLVM_VERSION}" \
        "lld-${LLVM_VERSION}" \
        "llvm-${LLVM_VERSION}" \
        clang-22 \
        clang-23 \
    && ln -sf "clang-${LLVM_VERSION}" /usr/bin/clang \
    && ln -sf "clang++-${LLVM_VERSION}" /usr/bin/clang++ \
    && ln -sf "ld.lld-${LLVM_VERSION}" /usr/bin/ld.lld \
    && ln -sf "ld64.lld-${LLVM_VERSION}" /usr/bin/ld64.lld \
    && ln -sf "lld-link-${LLVM_VERSION}" /usr/bin/lld-link \
    && ln -sf "dsymutil-${LLVM_VERSION}" /usr/bin/dsymutil \
    && ln -sf "llvm-ar-${LLVM_VERSION}" /usr/bin/llvm-ar \
    && /usr/bin/clang --version \
    && /usr/bin/clang-22 --version \
    && /usr/bin/clang-23 --version \
    && /usr/bin/clang++ --version \
    && /usr/bin/ld.lld --version \
    && /usr/bin/ld64.lld --version \
    && /usr/bin/lld-link --version \
    && /usr/bin/dsymutil --version \
    && /usr/bin/llvm-ar --version \
    && /usr/bin/gcc --version \
    && /usr/bin/bwrap --version \
    && groupadd --gid 1000 shardc-guest \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/shardc-guest --shell /usr/sbin/nologin shardc-guest \
    && install -d -m 0755 -o 0 -g 0 \
        /run \
        /run/shardc-tc \
        /run/shardc-tc/tc0 \
        /run/shardc-tc/tc1 \
        /run/shardc-tc/tc2 \
        /run/shardc-tc/tc3 \
        /mnt/scratch \
    && { \
        printf 'glibc=%s\n' "$(ldd --version | head -n1)"; \
        printf 'gcc=%s\n' "$(/usr/bin/gcc --version | head -n1)"; \
        printf 'clang=%s\n' "$(/usr/bin/clang --version | head -n1)"; \
        printf 'clang_22=%s\n' "$(/usr/bin/clang-22 --version | head -n1)"; \
        printf 'clang_23=%s\n' "$(/usr/bin/clang-23 --version | head -n1)"; \
        printf 'lld=%s\n' "$(/usr/bin/ld.lld --version | head -n1)"; \
        printf 'dsymutil=%s\n' "$(/usr/bin/dsymutil --version | head -n1)"; \
        printf 'llvm_ar=%s\n' "$(/usr/bin/llvm-ar --version | head -n1)"; \
        printf 'bwrap=%s\n' "$(/usr/bin/bwrap --version | head -n1)"; \
    } > /etc/shardc-guest-versions.raw \
    && rm -rf \
        /var/lib/apt/lists/* \
        /var/cache/apt/* \
        /usr/share/doc/* \
        /usr/share/man/* \
        /usr/share/info/* \
        /var/log/*

COPY --chown=0:0 --chmod=0755 shardc /usr/local/bin/shardc
RUN ln -sf /usr/local/bin/shardc /usr/local/bin/shardc-lld-driver \
    && ln -sf /usr/local/bin/shardc /usr/local/bin/shardc-guest-init

FROM ${PACKER_BASE_IMAGE} AS packer

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        erofs-utils \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && mkfs.erofs --help >/dev/null \
    && fsck.erofs --help >/dev/null
