# SENTRIQ Hardened OWASP ZAP Passive Security Worker (E7-T02)
# Pinned immutable base digest matching deploy/images.lock.
FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

USER root

LABEL org.opencontainers.image.title="sentriq-security-zap" \
      org.opencontainers.image.description="Hardened passive-only OWASP ZAP Automation Framework worker for SENTRIQ" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="security-zap"

# Provision deterministic UID/GID 10001:10001 matching SENTRIQ read-only rootfs runtime policy.
RUN groupadd --gid 10001 sentriq \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin sentriq \
    && mkdir -p /opt/sentriq /work/out /work/secrets \
    && chown root:sentriq /work /work/out /work/secrets \
    && chmod 0555 /work /opt/sentriq \
    && chmod 0750 /work/out /work/secrets \
    && chmod -R a+rX /zap

COPY --chmod=0555 zap_passive_worker.py /opt/sentriq/zap_passive_worker.py

ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
WORKDIR /work

ENTRYPOINT []
CMD ["python3", "/opt/sentriq/zap_passive_worker.py", "--spec", "/work/spec.json"]
