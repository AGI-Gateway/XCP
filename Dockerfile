# XCP — one image for every role.
#
# One image with a role selector cannot leave one role without a module that another
# has. The surface it adds is a few hundred KB of Python.
#
#   docker run -e ROLE=gateway  -p 8080:8080 ghcr.io/agi-gateway/xcp
#   docker run -e ROLE=fast     -p 8080:8080 ghcr.io/agi-gateway/xcp
#   docker run -e ROLE=server   -p 9001:9001 ghcr.io/agi-gateway/xcp
#   docker run -e ROLE=verifier -p 8500:8500 ghcr.io/agi-gateway/xcp

# The compiled gateway. Its dependencies are in the repository, so this fetches nothing.
FROM --platform=$BUILDPLATFORM golang:1.27 AS fast
ARG TARGETOS TARGETARCH
WORKDIR /core/fastpath
COPY core/ /core/
# Then the sources go. The licences of what was compiled in have to stay.
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOPROXY=off \
    go build -trimpath -ldflags="-s -w" -o xcp-fast . \
 && find . -type f \( -name '*.go' -o -path './vendor/*' ! -iname 'LICENSE*' ! -iname 'PATENTS*' \) -delete \
 && find vendor -type d -empty -delete

FROM python:3.12-slim AS base

# Dependencies first so layer caching survives source edits.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm -rf /root/.cache

WORKDIR /app

# Everything the runtime actually imports. The gateway reaches into
# trustfirewall/ and security/, the verifier into core/contracts/, and the
# wrapper generator into vault/.
COPY --from=fast /core/ /app/core/
COPY trustfirewall/   /app/trustfirewall/
COPY protocol/        /app/protocol/
COPY engine/          /app/engine/
COPY policy/          /app/policy/
COPY telemetry/       /app/telemetry/
COPY ops/             /app/ops/
COPY security/        /app/security/
COPY vault/           /app/vault/
COPY trust/           /app/trust/
COPY federation/      /app/federation/
COPY connectors/      /app/connectors/
COPY receipts/        /app/receipts/
COPY providers/       /app/providers/
COPY discovery/       /app/discovery/
COPY directory/       /app/directory/
COPY entrypoint.sh    /app/entrypoint.sh

RUN chmod +x /app/entrypoint.sh \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin xcp \
 && chown -R xcp:xcp /app
USER 10001

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ROLE=gateway

EXPOSE 8080 9001 8500

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import os,ssl,urllib.request as u;e=os.getenv;r=e('ROLE','gateway');p=e('PORT') or {'gateway':8080,'fast':8080,'directory':8080,'server':9001,'verifier':8500}[r];t=e('XCP_TLS_CERT') and r in ('gateway','fast','directory');u.urlopen(f'http{\"s\" if t else \"\"}://127.0.0.1:{p}/health',timeout=2,context=ssl._create_unverified_context() if t else None)"

ENTRYPOINT ["/app/entrypoint.sh"]
