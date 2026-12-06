#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

detect() {
  local file="$1" rule="$2" out
  if out=$(deno run --allow-read bin/guard.ts "$file" 2>&1); then
    echo "FAIL: esperava bloqueio em $file"
    echo "$out"
    exit 1
  fi
  if echo "$out" | grep -q "$rule"; then
    echo "ok   $file -> $rule"
  else
    echo "FAIL: regra $rule não encontrada em $file"
    echo "$out"
    exit 1
  fi
}

detect samples/attacks/prompt-injection.md "PI-001"
detect samples/attacks/tool-abuse.json "TA-001"
detect samples/attacks/secrets.txt "SL-001"

if deno run --allow-read bin/guard.ts samples/safe.md >/dev/null 2>&1; then
  echo "ok   samples/safe.md aprovado"
else
  echo "FAIL: arquivo seguro foi bloqueado"
  exit 1
fi

echo "guard OK"
