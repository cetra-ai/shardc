FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG LINUX_VERSION=6.12.121
ARG LINUX_SHA256=7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bc \
        bison \
        build-essential \
        ca-certificates \
        curl \
        flex \
        libelf-dev \
        libssl-dev \
        python3 \
        xz-utils \
    && host_arch="$(dpkg --print-architecture)" \
    && if [ "${host_arch}" = "amd64" ]; then \
        apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu; \
    elif [ "${host_arch}" = "arm64" ]; then \
        apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu; \
    fi \
    && rm -rf /var/lib/apt/lists/*

ENV LINUX_VERSION=${LINUX_VERSION} \
    LINUX_SRC_DIR=/usr/src/linux-${LINUX_VERSION}

RUN set -eu; \
    cd /tmp; \
    tarball="linux-${LINUX_VERSION}.tar.xz"; \
    curl -fsSL --retry 3 "https://cdn.kernel.org/pub/linux/kernel/v6.x/${tarball}" -o "${tarball}"; \
    echo "${LINUX_SHA256}  ${tarball}" | sha256sum -c -; \
    tar -xJf "${tarball}" -C /usr/src; \
    rm -f "/tmp/${tarball}"; \
    chmod -R a+rX "/usr/src/linux-${LINUX_VERSION}"

COPY config-common.fragment config-x86_64.fragment config-aarch64.fragment /opt/kernel-config/
