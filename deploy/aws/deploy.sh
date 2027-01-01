#!/bin/bash
# Create or update one XCP node on AWS. Needs the AWS CLI and nothing else.
#
#   export AWS_PROFILE=...
#   deploy.sh up gateway us-east-1 use1.example.org ./config/gateway ghcr.io/agi-gateway/xcp@sha256:...
#   deploy.sh status us-east-1 use1.example.org
#   deploy.sh restart us-east-1 use1.example.org      after changing files or the image
#
# `up` shows what would change and asks. --yes skips the question.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "$*" >&2; exit 2; }
usage() { sed -n '2,11p' "$0" >&2; exit 2; }
stack_of() { echo "xcp-$(echo "$1" | tr . -)"; }
output() { aws cloudformation describe-stacks --region "$1" --stack-name "$2" \
  --query "Stacks[0].Outputs[?OutputKey=='$3'].OutputValue" --output text; }

restart() {
  local id; id=$(output "$1" "$(stack_of "$2")" Server)
  aws ssm send-command --region "$1" --instance-ids "$id" --document-name AWS-RunShellScript \
    --parameters 'commands=["systemctl restart --no-block xcp.service"]' \
    --query Command.CommandId --output text
}

up() {
  local role=$1 region=$2 domain=$3 files=$4 image=$5 yes=${6:-}
  local stack account bucket prefix vpc subnet ami existing type=t4g.small
  [ -f "$files/node.env" ] || die "$files/node.env is missing; start from config.example"
  [ "$role" = directory ] && type=t4g.micro
  if [ "$role" = gateway ]; then
    if [ ! -f "$files/open-to-anyone" ]; then
      [ -f "$files/agents-ca.pem" ] || die "add $files/agents-ca.pem, which vouches for your agents, or $files/open-to-anyone, which lets anyone into Hell"
      grep -q '^XCP_MANDATE_SIGNERS=0x' "$files/node.env" || die "node.env must set XCP_MANDATE_SIGNERS"
    fi
  fi
  if grep -rlE -e '-----BEGIN [A-Z ]*PRIVATE KEY' "$files" >&2; then die "that file is a private key; it must not leave your machine"; fi
  if grep -E '^(XCP_NODE_KEY|XCP_ADMIN_TOKEN|[A-Z_]*(SECRET|PASSWORD)[A-Z_]*)=' "$files/node.env" >&2; then die "node.env is for settings, not secrets"; fi

  stack=$(stack_of "$domain"); prefix=$domain
  account=$(aws sts get-caller-identity --query Account --output text)
  bucket=xcp-config-$account-$region
  echo "account $account, region $region, stack $stack, $role $domain"
  if [ "$yes" != --yes ]; then
    read -r -p "Create or update this node? It costs money while it runs. [y/N] " a
    [ "$a" = y ] || exit 1
  fi

  if ! aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" 2>/dev/null; then
    if [ "$region" = us-east-1 ]; then aws s3api create-bucket --region "$region" --bucket "$bucket" >/dev/null
    else aws s3api create-bucket --region "$region" --bucket "$bucket" \
      --create-bucket-configuration "LocationConstraint=$region" >/dev/null; fi
  fi
  aws s3api put-public-access-block --bucket "$bucket" --expected-bucket-owner "$account" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-versioning --bucket "$bucket" --expected-bucket-owner "$account" --versioning-configuration Status=Enabled
  aws s3 sync --region "$region" --only-show-errors --delete --exclude node.sh "$files" "s3://$bucket/$prefix/"
  aws s3 cp --region "$region" --only-show-errors "$here/node.sh" "s3://$bucket/$prefix/node.sh"

  # Kept as they are on an update: a new one of any of these would replace the server.
  existing=$(aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
    --query "Stacks[0].Parameters[?contains(['AmiId','VpcId','SubnetId'],ParameterKey)].[ParameterKey,ParameterValue]" \
    --output text 2>&1) || case $existing in
      *"does not exist"*) existing= ;;
      *) die "cannot tell whether $stack exists: $existing" ;;
    esac
  ami=$(echo "$existing" | awk '$1=="AmiId"{print $2}')
  vpc=$(echo "$existing" | awk '$1=="VpcId"{print $2}')
  subnet=$(echo "$existing" | awk '$1=="SubnetId"{print $2}')
  if [ -z "$ami" ]; then
    ami=$(aws ssm get-parameter --region "$region" --query Parameter.Value --output text \
      --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64)
    vpc=$(aws ec2 describe-vpcs --region "$region" --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)
    [ "$vpc" != None ] || die "no default VPC in $region"
    # Not every zone has every server type.
    local zone
    for zone in $(aws ec2 describe-instance-type-offerings --region "$region" --location-type availability-zone \
        --filters "Name=instance-type,Values=$type" --query 'sort_by(InstanceTypeOfferings,&Location)[].Location' --output text); do
      subnet=$(aws ec2 describe-subnets --region "$region" --query 'Subnets[0].SubnetId' --output text --filters \
        "Name=vpc-id,Values=$vpc" Name=default-for-az,Values=true "Name=availability-zone,Values=$zone")
      [ "$subnet" != None ] && break
    done
    [ -n "$subnet" ] && [ "$subnet" != None ] || die "no public subnet for $type in $region"
  fi
  aws cloudformation deploy --region "$region" --stack-name "$stack" --template-file "$here/node.yaml" \
    --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --tags "xcp=$role" --parameter-overrides \
    "Role=$role" "Domain=$domain" "Image=$image" "ConfigBucket=$bucket" "ConfigPrefix=$prefix" \
    "VpcId=$vpc" "SubnetId=$subnet" "AmiId=$ami" "InstanceType=$type"
  echo "DNS: $domain  A  $(output "$region" "$stack" Address)"
  [ -z "$existing" ] || echo "To use new files or a new image: $0 restart $region $domain"
}

case ${1:-} in
  up) [ $# -ge 6 ] || usage; shift; up "$@" ;;
  restart) [ $# -eq 3 ] || usage; restart "$2" "$3" ;;
  status) [ $# -eq 3 ] || usage
    echo "address $(output "$2" "$(stack_of "$3")" Address)"
    curl -fsS --max-time 10 "https://$3/health"; echo ;;
  *) usage ;;
esac
