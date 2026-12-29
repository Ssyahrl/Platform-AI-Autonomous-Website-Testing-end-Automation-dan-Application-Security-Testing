# SENTRIQ Isolated Chromium PDF Renderer (--network=none, javaScriptEnabled=false)
# Uses pinned sentriq/automation-playwright base digest (includes playwright-core + Chromium).
FROM sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d

USER root

LABEL org.opencontainers.image.title="sentriq-pdf-renderer" \
      org.opencontainers.image.description="Isolated --network=none HTML-to-PDF renderer for SENTRIQ consolidated reports" \
      org.opencontainers.image.vendor="SENTRIQ" \
      sentriq.component="pdf-renderer"

RUN mkdir -p /opt/sentriq /work/in /work/out \
    && chown root:sentriq /work /work/in /work/out \
    && chmod 0555 /opt/sentriq /work /work/in \
    && chmod 0750 /work/out

COPY --chmod=0555 render.mjs /opt/sentriq/render.mjs

ENV HOME=/tmp \
    NODE_PATH=/app/node_modules

USER 10001:10001
WORKDIR /work

ENTRYPOINT []
CMD ["node", "/opt/sentriq/render.mjs", "--in", "/work/in/report.html", "--out", "/work/out/report.pdf"]
