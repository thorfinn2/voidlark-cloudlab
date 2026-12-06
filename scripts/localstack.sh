#!/usr/bin/env bash
# Start or stop the lab's LocalStack.
# Without LOCALSTACK_AUTH_TOKEN the pinned Community image is used.
# That image is the last release that boots with no account (4.14.0,
# February 2026). A token selects the licensed image instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

COMMUNITY_IMAGE="localstack/localstack:4.14.0"
LICENSED_IMAGE="${LOCALSTACK_LICENSED_IMAGE:-localstack/localstack-pro:latest}"

if [[ -z "${LOCALSTACK_IMAGE:-}" ]]; then
  if [[ -n "${LOCALSTACK_AUTH_TOKEN:-}" ]]; then
    LOCALSTACK_IMAGE="${LICENSED_IMAGE}"
  else
    LOCALSTACK_IMAGE="${COMMUNITY_IMAGE}"
  fi
fi
export LOCALSTACK_IMAGE

BASE_SERVICES="ec2,s3,kms,iam,sts,lambda,logs,events,sqs,sns"
if [[ "${TF_VAR_enable_cloudtrail:-false}" == "true" ]]; then
  export SERVICES="${SERVICES:-${BASE_SERVICES},cloudtrail}"
else
  export SERVICES="${SERVICES:-${BASE_SERVICES}}"
fi

# Docker 29 programs nftables, but a leftover iptables-legacy table with
# FORWARD DROP still discards packets between containers. Published ports
# keep working, so the failure looks like a Lambda that never becomes ready.
relax_legacy_forward() {
  command -v iptables-legacy >/dev/null 2>&1 || return 0
  local policy
  policy="$(sudo -n iptables-legacy -S FORWARD 2>/dev/null | awk '/^-P FORWARD/{print $3}')" || true
  if [[ "${policy}" == "DROP" ]]; then
    echo "iptables-legacy : politique FORWARD=DROP, le trafic entre conteneurs est jeté."
    if sudo -n iptables-legacy -P FORWARD ACCEPT; then
      echo "Politique FORWARD passée à ACCEPT."
    else
      echo "Relance avec sudo : sudo iptables-legacy -P FORWARD ACCEPT" >&2
    fi
  fi
}

usage() {
  echo "usage: $0 up|down|health" >&2
  exit 2
}

cmd="${1:-up}"
case "${cmd}" in
  up)
    relax_legacy_forward
    echo "Image LocalStack: ${LOCALSTACK_IMAGE}"
    if [[ -n "${LOCALSTACK_AUTH_TOKEN:-}" ]]; then
      echo "Jeton présent: image sous licence (Student, Pro ou Ultimate)."
    else
      echo "Pas de LOCALSTACK_AUTH_TOKEN: image Community ${COMMUNITY_IMAGE}."
      echo "CloudTrail n'est pas dans cette image. enable_cloudtrail reste false."
    fi
    docker compose up -d --wait --remove-orphans --force-recreate
    ;;
  down)
    docker compose down --remove-orphans
    ;;
  health)
    curl -fsS "http://localhost:4566/_localstack/health"
    echo
    ;;
  *)
    usage
    ;;
esac
