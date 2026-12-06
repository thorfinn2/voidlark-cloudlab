#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

python3 -m pip install --user -r requirements-dev.txt

if ! command -v tflint >/dev/null 2>&1; then
  archive="$(mktemp)"
  curl -fsSL -o "${archive}" https://github.com/terraform-linters/tflint/releases/download/v0.58.1/tflint_linux_amd64.zip
  sudo unzip -o "${archive}" -d /usr/local/bin
  rm -f "${archive}"
fi

echo "Terraform $(terraform version -json | python3 -c 'import json,sys; print(json.load(sys.stdin)["terraform_version"])')"
echo "tflint $(tflint --version | head -n 1)"
echo "awslocal et tflocal sont installés."
echo "Démarre l'émulateur avec: make up"
