#!/bin/sh
# Role selector. Fails loudly on an unknown role rather than defaulting to
# something the operator did not ask for.
set -eu

case "${ROLE:-gateway}" in
  gateway)
    set -- core.gateway.xcp_gateway:app \
         --host "${HOST:-0.0.0.0}" --port "${PORT:-8080}" \
         --workers "${WORKERS:-1}"
    if [ -n "${XCP_TLS_CERT:-}" ]; then
      # Terminate TLS here and pass each caller's certificate to the gateway.
      # An unset key or CA stops the start: TLS that cannot check callers would
      # look like a control and not be one.
      set -- "$@" --http core.gateway.tls:PeerCertProtocol \
           --ssl-certfile "$XCP_TLS_CERT" \
           --ssl-keyfile "${XCP_TLS_KEY:?XCP_TLS_CERT needs XCP_TLS_KEY}" \
           --ssl-ca-certs "${XCP_CLIENT_CA_BUNDLE:?XCP_TLS_CERT needs XCP_CLIENT_CA_BUNDLE}" \
           --ssl-cert-reqs 1
    else
      set -- "$@" --http protocol.http_timeouts:TimedProtocol
    fi
    exec uvicorn "$@"
    ;;
  shipper)
    # Copies the journal to a security tool. Runs beside the gateway, on its volume.
    exec python -m telemetry.ship
    ;;
  server)
    exec uvicorn core.server.xcp_server:app --http protocol.http_timeouts:TimedProtocol \
         --host "${HOST:-0.0.0.0}" --port "${PORT:-9001}"
    ;;
  verifier)
    exec uvicorn core.verifier.xcp_verifier:app --http protocol.http_timeouts:TimedProtocol \
         --host "${HOST:-0.0.0.0}" --port "${PORT:-8500}"
    ;;
  *)
    echo "unknown ROLE '${ROLE}' — expected gateway, server, verifier or shipper" >&2
    exit 2
    ;;
esac
