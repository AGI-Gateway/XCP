#!/bin/bash
# shellcheck disable=SC1091,SC2054,SC2206
# What an XCP server does when it starts, and twice a day to renew its certificate.
# Runs as root on the server, from /usr/local/sbin/xcp-node (see node.yaml).
#
#   start   wait for the disk, the files and the certificate, then run XCP
#   renew   renew the certificate if it is due, and restart XCP if it changed
#   names   get a certificate for each name the directory gives out, if it gives any
set -euo pipefail
shopt -s inherit_errexit             # a failure inside $(...) stops this too
. /etc/xcp.conf                         # ROLE DOMAIN REGION CONFIG LOGS
export AWS_DEFAULT_REGION=$REGION
XCP=10001                               # the user inside the image
DATA=/data

say() { echo "[xcp-node] $*"; }
setting() { aws ssm get-parameter --with-decryption --name "/xcp/$DOMAIN/$1" --query Parameter.Value --output text; }

mount_data() {
  mountpoint -q $DATA && return
  local dev=""
  for _ in $(seq 60); do
    # The one disk that is not the system's. Its name differs between server types.
    dev=$(lsblk -dnpo NAME,TYPE | awk '$2=="disk" && $1 ~ /nvme/{print $1}' | while read -r d; do
      [ -z "$(lsblk -nro MOUNTPOINT "$d" | tr -d '\n')" ] && echo "$d"; done | head -1)
    [ -n "$dev" ] && break
    sleep 5
  done
  [ -n "$dev" ] || { say "the data volume is not attached"; exit 1; }
  # blkid: 0 is a file system, 2 is none. Anything else is not a reason to format.
  local rc=0; blkid -p "$dev" >/dev/null || rc=$?
  case $rc in
    0) ;;
    2) say "formatting the new data volume"; mkfs.xfs -q "$dev" ;;
    *) say "cannot tell what is on $dev"; exit 1 ;;
  esac
  mkdir -p $DATA
  mount -o noatime,nodev,nosuid,noexec "$dev" $DATA
}

# A secret made once, here, and kept in Parameter Store. Only "there is none" makes one:
# any other failure stops, because a second node key would be a second identity.
secret() {
  local name=$1 make=$2 out
  if out=$(setting "$name" 2>/run/xcp/why); then echo "$out"; return; fi
  grep -q ParameterNotFound /run/xcp/why || { say "cannot read $name: $(cat /run/xcp/why)" >&2; exit 1; }
  out=$($make)
  [ -n "$out" ] || { say "could not make $name" >&2; exit 1; }
  # Through a file, so that the secret is not in the process list.
  ( umask 077; printf '{"Name":"/xcp/%s/%s","Type":"SecureString","Value":"%s"}' "$DOMAIN" "$name" "$out" > /run/xcp/new.json )
  aws ssm put-parameter --cli-input-json file:///run/xcp/new.json >/dev/null || { say "could not keep $name" >&2; exit 1; }
  rm -f /run/xcp/new.json
  say "made $name" >&2
  echo "$out"
}
new_node_key() {
  docker run --rm --network none --entrypoint python "$IMAGE" -c \
    'from federation.identity import NodeIdentity; print(NodeIdentity.generate().private_key)'
}
new_token() { openssl rand -hex 32; }

certbot() {
  docker run --rm -p 80:80 -v $DATA/letsencrypt:/etc/letsencrypt "$(setting certbot-image)" "$@"
}

# Copies for the XCP user. Succeeds only if they changed.
copy_cert() {
  local live=$DATA/letsencrypt/live/$DOMAIN
  cmp -s "$live/fullchain.pem" $DATA/tls/cert.pem && return 1
  install -d -o $XCP -g $XCP -m 0500 $DATA/tls &&
  install -o $XCP -g $XCP -m 0400 "$live/privkey.pem" $DATA/tls/key.pem &&
  install -o $XCP -g $XCP -m 0400 "$live/fullchain.pem" $DATA/tls/cert.pem
}

my_address() {
  local token
  token=$(curl -sf -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token)
  curl -sf -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/public-ipv4
}
points_to() { [ -n "$2" ] && grep -qxF "$2" <<<"$(getent ahostsv4 "$1" | awk '{print $1}')"; }

get_cert() {
  if [ ! -e "$DATA/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
    # Asking before the name points here only uses up the authority's allowance of failures.
    local mine; mine=$(my_address)
    points_to "$DOMAIN" "$mine" || { say "waiting for $DOMAIN to point to $mine"; exit 1; }
    [ "$(cat /run/xcp/config/acme-terms 2>/dev/null)" = agreed ] || {
      say "nobody has agreed to the certificate authority's terms; see README.md"; exit 1; }
    certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email \
      --key-type ecdsa -d "$DOMAIN"
  fi
  copy_cert || true
}

# The names a directory gives out (directory/book.py): a certificate for each, and none for
# a name that is gone. A few a day, because the authority allows 50 a week for one domain
# and the gateways under it need theirs. A name that fails waits for the next day.
NAMES=$DATA/xcp/nodes.json.names
NEW_NAMES_A_DAY=5
name_certs() {
  [ -f "$NAMES" ] && [ -f "$DATA/letsencrypt/live/$DOMAIN/fullchain.pem" ] || return 0
  local label live out=$DATA/tls/names tried=$DATA/names-tried mine=""
  mkdir -p "$tried"; install -d -o $XCP -g $XCP -m 0500 "$out"
  find "$tried" -type f -mmin +1440 -delete
  while read -r label; do
    [[ $label =~ ^[a-z0-9][a-z0-9-]{1,62}$ ]] || continue
    live=$DATA/letsencrypt/live/$label.$DOMAIN
    if [ ! -e "$live/fullchain.pem" ]; then
      [ ! -e "$tried/$label" ] || continue
      [ "$(find "$tried" -type f | wc -l)" -lt $NEW_NAMES_A_DAY ] || continue
      [ -n "$mine" ] || mine=$(my_address) || return 0
      points_to "$label.$DOMAIN" "$mine" || continue
      touch "$tried/$label"
      certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email \
        --key-type ecdsa --cert-name "$label.$DOMAIN" -d "$label.$DOMAIN" </dev/null || continue
    fi
    cmp -s "$live/fullchain.pem" "$out/$label/cert.pem" && continue
    # The key first: the directory looks at the certificate's time to see that both are new.
    install -d -o $XCP -g $XCP -m 0500 "$out/$label" &&
    install -o $XCP -g $XCP -m 0400 "$live/privkey.pem" "$out/$label/key.pem" &&
    install -o $XCP -g $XCP -m 0400 "$live/fullchain.pem" "$out/$label/cert.pem" &&
    say "$label.$DOMAIN has its certificate"
  done < "$NAMES"
  for live in "$out"/*/; do
    label=$(basename "$live")
    if [ ! -d "$live" ] || grep -qxF "$label" "$NAMES"; then continue; fi
    say "$label.$DOMAIN is no longer given"
    rm -rf "$live"
    certbot delete --non-interactive --cert-name "$label.$DOMAIN" </dev/null || true
  done
}

start() {
  mount_data
  rm -rf /run/xcp/config
  aws s3 cp --only-show-errors --recursive "$CONFIG/" /run/xcp/config/
  chmod -R u=rwX,go=rX /run/xcp/config
  chmod 0711 /run/xcp
  IMAGE=$(setting image)
  docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull -q "$IMAGE"
  get_cert
  install -d -o $XCP -g $XCP -m 0700 $DATA/xcp
  docker rm -f xcp >/dev/null 2>&1 || true

  # Later settings win, so node.env cannot turn off what is set below it.
  local -a run=(--rm --name xcp --stop-timeout 45 -p 443:8080
    --read-only --tmpfs /tmp:size=64m,noexec --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --ulimit nofile=65536:65536
    -v $DATA/tls:/tls:ro -v $DATA/xcp:/var/lib/xcp -v /run/xcp/config:/config:ro
    --log-driver awslogs --log-opt "awslogs-region=$REGION" --log-opt "awslogs-group=$LOGS"
    --env-file /run/xcp/config/node.env
    -e "ROLE=$ROLE" -e PORT=8080 -e XCP_TLS_CERT=/tls/cert.pem -e XCP_TLS_KEY=/tls/key.pem)
  if [ "$ROLE" = gateway ]; then
    XCP_NODE_KEY=$(secret node-key new_node_key)
    XCP_ADMIN_TOKEN=$(secret admin-token new_token)
    export XCP_NODE_KEY XCP_ADMIN_TOKEN             # named below without their values
    run+=(-e XCP_NODE_KEY -e XCP_ADMIN_TOKEN
      -e XCP_PROFILE=production -e XCP_POSTURE=enforce -e XCP_SECURITY=1 -e XCP_RATE_LIMIT=1
      -e XCP_LIMIT_FAIL_OPEN=0 -e XCP_ALLOW_INSECURE_PEERS=0
      -e "XCP_NODE_DOMAIN=$DOMAIN" -e "XCP_NODE_URL=https://$DOMAIN" -e "XCP_GATEWAY_ID=$DOMAIN"
      -e "XCP_NODE_SITE=$REGION" -e XCP_NODE_BINDINGS=/var/lib/xcp/bindings.json
      -e XCP_REGISTRAR=mtls
      -e XCP_JOURNAL=/var/lib/xcp/journal.jsonl -e XCP_BRAKES_DB=/var/lib/xcp/brakes.db
      -e XCP_STANDING_STATE=/var/lib/xcp/standing.json)
    # Who vouches for agents: your own authority, the open door, or both.
    [ ! -f /run/xcp/config/agents-ca.pem ] || run+=(-e XCP_CLIENT_CA_BUNDLE=/config/agents-ca.pem)
    [ ! -f /run/xcp/config/open-to-anyone ] || run+=(-e XCP_OPEN_DOOR=/var/lib/xcp/open)
  else
    run+=(-e XCP_DIRECTORY_FILE=/var/lib/xcp/nodes.json -e "XCP_DIRECTORY_URL=https://$DOMAIN")
    if [ -f /run/xcp/config/give-names ]; then
      run+=(-e "XCP_DIRECTORY_DOMAIN=$DOMAIN" -e XCP_DIRECTORY_NAME_CERTS=/tls/names)
      # Beside the directory, and stopped with it: systemd ends everything the service began.
      ( while sleep 60; do bash "$0" names || true; done ) &
    fi
  fi
  say "starting $ROLE $DOMAIN from $IMAGE"
  exec docker run "${run[@]}" "$IMAGE"
}

renew() {
  mountpoint -q $DATA && [ -d "$DATA/letsencrypt/live/$DOMAIN" ] || { say "no certificate yet"; exit 0; }
  certbot renew --non-interactive --no-random-sleep-on-renew
  # A gateway reads its certificate when it starts, and signs a binding for it.
  if copy_cert; then say "renewed; restarting"; systemctl restart --no-block xcp.service; fi
}

case ${1:-} in
  start|renew) "$1" ;;
  names) name_certs ;;
  *) echo "usage: node.sh start|renew|names" >&2; exit 2 ;;
esac
