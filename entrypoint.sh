#!/bin/sh
# Role selector. Fails loudly on an unknown role rather than defaulting to
# something the operator did not ask for.
set -eu

# Tool servers and verifiers are called by a few gateways, each from one address, so
# there a limit per address would stop honest traffic. The limit in total still holds.
case "${ROLE:-gateway}" in
  server|verifier)
    export XCP_MAX_CONNECTIONS_PER_ADDRESS="${XCP_MAX_CONNECTIONS_PER_ADDRESS:-0}" ;;
esac

# Read by OpenSSL before any of our code runs, so it is set here.
if [ "${XCP_PQ:-}" = require ]; then
  export OPENSSL_CONF="$(cd "$(dirname "$0")" && pwd)/protocol/openssl-pq.cnf"
fi

case "${ROLE:-gateway}" in
  gateway)
    set -- core.gateway.xcp_gateway:app \
         --host "${HOST:-0.0.0.0}" --port "${PORT:-8080}" \
         --workers "${WORKERS:-1}"
    if [ -n "${XCP_TLS_CERT:-}" ]; then
      # Terminate TLS here and pass each caller's certificate to the gateway.
      # An unset key or CA stops the start: TLS that cannot check callers would
      # look like a control and not be one.
      if [ -n "${XCP_OPEN_DOOR:-}" ]; then
        # Its own authority for strangers, beside the operator's for everyone else.
        XCP_CLIENT_CA_BUNDLE=$(python -m trust.door)
        export XCP_CLIENT_CA_BUNDLE
      fi
      set -- "$@" --http core.gateway.tls:PeerCertProtocol --loop core.gateway.tls:new_loop \
           --ssl-certfile "$XCP_TLS_CERT" \
           --ssl-keyfile "${XCP_TLS_KEY:?XCP_TLS_CERT needs XCP_TLS_KEY}" \
           --ssl-ca-certs "${XCP_CLIENT_CA_BUNDLE:?XCP_TLS_CERT needs XCP_CLIENT_CA_BUNDLE}" \
           --ssl-cert-reqs 1
    else
      set -- "$@" --http protocol.http_timeouts:TimedProtocol
    fi
    exec uvicorn "$@"
    ;;
  fast)
    # The compiled gateway: every core, no Python in the way of a call. It refuses to
    # start if the settings need something only the gateway above has.
    exec python -m core.fastpath.launch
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
  directory)
    # One process: it owns the list. TLS can end here, and no client certificate is asked for.
    set -- directory.app:app --http protocol.http_timeouts:TimedProtocol \
         --host "${HOST:-0.0.0.0}" --port "${PORT:-8080}"
    if [ -n "${XCP_TLS_CERT:-}" ]; then
      set -- "$@" --ssl-certfile "$XCP_TLS_CERT" \
           --ssl-keyfile "${XCP_TLS_KEY:?XCP_TLS_CERT needs XCP_TLS_KEY}"
    fi
    exec uvicorn "$@"
    ;;
  *)
    echo "unknown ROLE '${ROLE}' — expected gateway, fast, server, verifier, directory or shipper" >&2
    exit 2
    ;;
esac
