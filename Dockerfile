FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# shellcheck via apt; node for the SARIF/comment scripts; php for PHPStan and Psalm;
# git for Trivy to fetch git:: Terraform module sources
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        shellcheck \
        nodejs \
        php-cli \
        php-mbstring \
        php-xml \
    && rm -rf /var/lib/apt/lists/*

# Every downloaded scanner is pinned to a version and a sha256 committed here.
# The digests are not fetched from the release at build time: a checksums file
# published next to a tampered release would vouch for the tampered binary.
# Trivy's digest comes from trivy_<v>_checksums.txt (Sigstore-signed by Aqua's
# release workflow), hadolint's from its checksums.sha256, PHPStan's from its
# GPG-signed release (PHPStan Bot, CA7C2C7A30C8E8E1274A847651C67305FFC2E5C0),
# Psalm's from its GPG-signed release (54F5DF0E979A94C40DEDE5E599BF4D9A33D65E1E).

ARG HADOLINT_VERSION=2.18.0
# Keep the existing SHA256 argument for AMD64 builds.
ARG HADOLINT_SHA256=5b4c1223c8490760ac79cc6993233a265c6f939ebd76c6abe86b4780b4753c68
ARG HADOLINT_ARM64_SHA256=61f3c19cecbc4f68966210e2af62add08648b7d321ef60e92f3710b8834cce3f
ARG TARGETARCH
RUN case "${TARGETARCH}" in \
        amd64) asset=x86_64; checksum="${HADOLINT_SHA256}" ;; \
        arm64) asset=arm64; checksum="${HADOLINT_ARM64_SHA256}" ;; \
        *) echo "Unsupported target architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /usr/local/bin/hadolint \
        "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-${asset}" \
    && echo "${checksum}  /usr/local/bin/hadolint" | sha256sum -c - \
    && chmod +x /usr/local/bin/hadolint

ARG PHPSTAN_VERSION=2.4.1
ARG PHPSTAN_SHA256=cffaef13a39181cf196706da6540a9a987430306716044860cb04677d5406690
RUN curl -fsSL -o /usr/local/bin/phpstan \
        "https://github.com/phpstan/phpstan/releases/download/${PHPSTAN_VERSION}/phpstan.phar" \
    && echo "${PHPSTAN_SHA256}  /usr/local/bin/phpstan" | sha256sum -c - \
    && chmod +x /usr/local/bin/phpstan

ARG PSALM_VERSION=7.0.0
ARG PSALM_SHA256=fdca509b0e35514d95cc4802c0165c6e499abe36ef5694bf8f254ae961fdae7f
RUN curl -fsSL -o /usr/local/bin/psalm \
        "https://github.com/vimeo/psalm/releases/download/${PSALM_VERSION}/psalm.phar" \
    && echo "${PSALM_SHA256}  /usr/local/bin/psalm" | sha256sum -c - \
    && chmod +x /usr/local/bin/psalm

ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_ARM64_SHA256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
RUN case "${TARGETARCH}" in \
        amd64) asset=64bit; checksum="${TRIVY_SHA256}" ;; \
        arm64) asset=ARM64; checksum="${TRIVY_ARM64_SHA256}" ;; \
        *) echo "Unsupported target architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/trivy.tar.gz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${asset}.tar.gz" \
    && echo "${checksum}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tar.gz

# Trivy's misconfiguration checks ship as a separate OCI bundle that it would
# otherwise pull from the floating :2 tag on every run. Bake trivy-checks 2.3.1
# in by digest so scans are reproducible and need no network. A bad digest makes
# Trivy fall back to its embedded checks with exit 0, hence the explicit check.
# GitHub runs actions with HOME=/github/home, so the cache cannot live under ~.
ARG TRIVY_CHECKS_DIGEST=sha256:bc3a6fe191ee7d2919fcf11bccaac75c3059fe8e21ddce47c8437da7e17605d4
ENV TRIVY_CACHE_DIR=/opt/trivy-cache
RUN mkdir /tmp/empty \
    && trivy config --quiet --disable-telemetry --skip-version-check \
        --checks-bundle-repository "mirror.gcr.io/aquasec/trivy-checks@${TRIVY_CHECKS_DIGEST}" /tmp/empty \
    && rmdir /tmp/empty \
    && if ! grep -q "\"Digest\":\"${TRIVY_CHECKS_DIGEST}\"" "${TRIVY_CACHE_DIR}/policy/metadata.json"; then \
        echo "trivy-checks bundle ${TRIVY_CHECKS_DIGEST} was not installed" >&2; exit 1; \
    fi

COPY entrypoint.sh /action/entrypoint.sh
COPY dist/src/ /action/src/
RUN chmod +x /action/entrypoint.sh

ENTRYPOINT ["/action/entrypoint.sh"]
