#!/usr/bin/env bash
# Idempotent crate fetch for Cloud Agent setup. Safe to run more than once.
set -euo pipefail

if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  if [[ -f "$script_dir/../Cargo.toml" ]]; then
    cd "$script_dir/.."
  fi
fi

if [[ ! -f Cargo.toml ]]; then
  found=""
  for dir in /agent/repos/*; do
    if [[ -f "$dir/Cargo.toml" ]]; then
      found=$dir
      break
    fi
  done
  if [[ -z "$found" ]]; then
    echo "Cargo.toml was not found" >&2
    exit 1
  fi
  cd "$found"
fi

cargo fetch --locked
