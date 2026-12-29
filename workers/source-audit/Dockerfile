# SENTRIQ Hardened Source Audit Passive Worker (E7-T04)
# Combines pinned Gitleaks v8.30.1 + Semgrep 1.188.0 in a single offline, read-only, non-root image.
FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks_src

FROM docker.io/semgrep/semgrep:1.188.0@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8

USER root

LABEL org.opencontainers.image.title="sentriq-source-audit" \
      org.opencontainers.image.description="Hardened offline read-only Gitleaks + Semgrep source audit worker for SENTRIQ" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="source-audit"

COPY --from=gitleaks_src --chmod=0555 /usr/bin/gitleaks /usr/local/bin/gitleaks

# Provision deterministic UID/GID 10001:10001 compatible with read-only rootfs and --network none.
RUN addgroup -g 10001 -S sentriq \
    && adduser -u 10001 -S -D -H -h /tmp -s /sbin/nologin -G sentriq sentriq \
    && mkdir -p /opt/sentriq/rules /work/repo /work/out \
    && chown root:sentriq /work /work/repo /work/out \
    && chmod 0555 /work /opt/sentriq /opt/sentriq/rules /work/repo \
    && chmod 0750 /work/out

COPY --chmod=0555 bin/source-audit-worker /opt/sentriq/source-audit-worker
COPY --chmod=0444 rules/ /opt/sentriq/rules/

ENV HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

USER 10001:10001
WORKDIR /work

ENTRYPOINT []
CMD ["/opt/sentriq/source-audit-worker", "--spec", "/work/spec.json", "--repo", "/work/repo", "--rules", "/opt/sentriq/rules"]
