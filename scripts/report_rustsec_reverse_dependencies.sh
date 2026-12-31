#!/usr/bin/env bash
# Diagnostic only: show resolved reverse dependency paths for RustSec findings.
# This never suppresses cargo-audit failures or treats lockfile residue as remediation.
set -euo pipefail

packages=(
  "keyring@3.6.3"
  "secret-service@4.0.0"
  "zbus@4.4.0"
  "zbus_names@3.0.0"
  "zvariant@4.2.0"
  "zvariant_derive@4.2.0"
)

for manifest in Cargo.toml apps/control-plane/Cargo.toml; do
  lockfile="${manifest%Cargo.toml}Cargo.lock"
  if [[ ! -f "$manifest" || ! -f "$lockfile" ]]; then
    echo "Missing manifest or lockfile for $manifest" >&2
    exit 2
  fi

  echo "::group::Resolved dependency graph: $manifest"
  graph="$(cargo tree --manifest-path "$manifest" --locked --all-features --target all --prefix none)"
  for package in "${packages[@]}"; do
    name="${package%@*}"
    version="${package#*@}"
    echo "::group::Reverse dependency evidence: $manifest -> $package"
    if grep -Fqx "${name} v${version}" <<< "$graph"; then
      cargo tree --manifest-path "$manifest" --locked --all-features --target all --invert "$package"
    else
      locked="$(python3 -c '
import sys, tomllib
data = tomllib.loads(sys.stdin.read())
name, version = sys.argv[1:3]
print("yes" if any(
    item.get("name") == name and item.get("version") == version
    for item in data.get("package", [])
) else "no")
' "$name" "$version" < "$lockfile")"
      if [[ "$locked" == "yes" ]]; then
        echo "$package is present in Cargo.lock but not activated in this all-features/all-targets graph. This is not a remediation claim."
      else
        echo "$package is absent from this Cargo.lock."
      fi
    fi
    echo "::endgroup::"
  done
  echo "::endgroup::"
done
