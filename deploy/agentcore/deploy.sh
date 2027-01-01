#!/bin/bash
# Create or update the agents that check the integrations. Needs the AWS CLI and Python
# 3.11 or later with pip.
#
#   export AWS_PROFILE=...
#   deploy.sh keys   us-east-1 https://xcp.one                       prints agents-keys.json
#   deploy.sh up     us-east-1 https://xcp.one use1.xcp.one,usw1.xcp.one,eun1.xcp.one 900
#   deploy.sh status us-east-1
#   deploy.sh pause  us-east-1                                       stops the schedules
#   deploy.sh resume us-east-1                                       starts them again
#
# `up` asks first. It never reads a vendor's key: it only looks at which names exist.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
STACK=xcp-agents ROOT=/xcp/agents
die() { echo "$*" >&2; exit 2; }
usage() { sed -n '2,13p' "$0" >&2; exit 2; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
names() { aws ssm describe-parameters --region "$1" --output text --query 'Parameters[].Name' \
  --parameter-filters "Key=Path,Option=OneLevel,Values=$ROOT" | tr '\t' '\n' | sed "s|^$ROOT/||"; }

# The key all agents enter a gateway with. Made once. Only its public half is printed.
keys() {
  local region=$1
  python3 -m venv "$work/venv"; "$work/venv/bin/pip" -q install 'cryptography>=48'
  if names "$region" | grep -qx signing-key; then
    aws ssm get-parameter --region "$region" --name $ROOT/signing-key --with-decryption \
      --query Parameter.Value --output text > "$work/key.pem"
  else
    ( umask 077; "$work/venv/bin/python" - > "$work/key.pem" <<'PY'
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ed25519
print(ed25519.Ed25519PrivateKey.generate().private_bytes(
    s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode(), end="")
PY
    )
    aws ssm put-parameter --region "$region" --name $ROOT/signing-key --type SecureString \
      --value "file://$work/key.pem" >/dev/null
    echo "made $ROOT/signing-key" >&2
  fi
  PYTHONPATH="$here/../../trust" "$work/venv/bin/python" - "$work/key.pem" <<'PY'
import json, sys
from cryptography.hazmat.primitives import serialization as s
from vouch import _u64, thumbprint
pub = s.load_pem_private_key(open(sys.argv[1], "rb").read(), None).public_key().public_bytes(
    s.Encoding.Raw, s.PublicFormat.Raw)
jwk = {"kty": "OKP", "crv": "Ed25519", "x": _u64(pub)}
print(json.dumps({"keys": [{**jwk, "kid": thumbprint(jwk), "use": "sig"}]}, indent=2))
PY
}

up() {
  local region=$1 directory=$2 gateways=$3 every=$4 yes=${5:-} account bucket key with
  account=$(aws sts get-caller-identity --query Account --output text)
  bucket=xcp-agents-$account-$region
  names "$region" | grep -qx signing-key || die "make the agents' key first: $0 keys $region $directory"
  with=$(names "$region" | grep -vx signing-key | paste -sd, -) || true
  echo "account $account, region $region, stack $STACK, every $every seconds"
  echo "with a vendor's key: ${with:-none}. The others look whether the vendor answers; aws uses its own role"
  if [ "$yes" != --yes ]; then
    read -r -p "Create or update the 17 agents? They cost money while they run. [y/N] " a
    [ "$a" = y ] || exit 1
  fi

  mkdir "$work/pkg"
  # For the agents' machine and not this one: Linux on arm64. Only ready-made packages.
  python3 -m pip install -q --target "$work/pkg" --platform manylinux2014_aarch64 --platform manylinux_2_28_aarch64 \
    --implementation cp --python-version 3.13 --only-binary=:all: -r "$here/requirements.txt"
  cp "$here/main.py" "$here/probes.py" "$here/../../trust/vouch.py" "$work/pkg/"
  find "$work/pkg" -name __pycache__ -type d -prune -exec rm -rf {} +
  chmod -R u=rwX,go=rX "$work/pkg"
  ( cd "$work/pkg" && find . -type f | LC_ALL=C sort | xargs touch -t 202701010000 &&
    find . -type f | LC_ALL=C sort | zip -q -X -@ "$work/agents.zip" )
  key=agents/$(shasum -a 256 "$work/agents.zip" | cut -c1-32).zip

  if ! aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" 2>/dev/null; then
    if [ "$region" = us-east-1 ]; then aws s3api create-bucket --region "$region" --bucket "$bucket" >/dev/null
    else aws s3api create-bucket --region "$region" --bucket "$bucket" \
      --create-bucket-configuration "LocationConstraint=$region" >/dev/null; fi
  fi
  aws s3api put-public-access-block --bucket "$bucket" --expected-bucket-owner "$account" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3 cp --region "$region" --only-show-errors "$work/agents.zip" "s3://$bucket/$key"
  python3 "$here/template.py" --bucket "$bucket" --key "$key" --directory "$directory" \
    --gateways "$gateways" --every "$every" > "$work/template.json"
  aws cloudformation deploy --region "$region" --stack-name $STACK --template-file "$work/template.json" \
    --s3-bucket "$bucket" --s3-prefix templates --capabilities CAPABILITY_IAM \
    --no-fail-on-empty-changeset --tags xcp=monitor
  retain "$region"
  resume "$region"
  status "$region"
}

# AgentCore makes each runtime's log group itself, and would keep it for ever.
retain() {
  local id
  for id in $(aws cloudformation list-stack-resources --region "$1" --stack-name $STACK --output text \
      --query "StackResourceSummaries[?ResourceType=='AWS::BedrockAgentCore::Runtime'].PhysicalResourceId"); do
    aws logs put-retention-policy --region "$1" --retention-in-days 30 \
      --log-group-name "/aws/bedrock-agentcore/runtimes/${id##*/}-DEFAULT"
  done
}

status() {
  aws scheduler list-schedules --region "$1" --output text \
    --query "Schedules[?starts_with(Name,'$STACK-')].[State,Name]" | sort
}

# Nothing is deleted. CloudFormation doesn't see this, so `up` switches them on by itself too.
pause() { turn "$1" ENABLED DISABLED; }
resume() { turn "$1" DISABLED ENABLED; }
turn() {
  local name
  for name in $(aws scheduler list-schedules --region "$1" --output text \
      --query "Schedules[?starts_with(Name,'$STACK-') && State=='$2'].Name"); do
    aws scheduler get-schedule --region "$1" --name "$name" --output json |
      python3 -c 'import json,sys
d = json.load(sys.stdin)
print(json.dumps({k: d[k] for k in ("Name", "GroupName", "ScheduleExpression", "FlexibleTimeWindow", "Target", "Description") if k in d} | {"State": sys.argv[1]}))' "$3" > "$work/s.json"
    aws scheduler update-schedule --region "$1" --cli-input-json "file://$work/s.json" >/dev/null
    echo "$name: $3"
  done
}

case ${1:-} in
  keys) [ $# -eq 3 ] || usage; keys "$2" ;;
  up) [ $# -ge 5 ] || usage; shift; up "$@" ;;
  status|pause|resume) [ $# -eq 2 ] || usage; "$1" "$2" ;;
  *) usage ;;
esac
