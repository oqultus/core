#!/bin/sh
# Regenerate docs/dependency-inventory.md from the lockfile. Run from the repo root.
# Prints the dependency graph with licenses; the markdown is maintained by hand
# from this output plus `cargo deny list` so the provenance notes survive.
set -eu
cd "$(dirname "$0")/.."
echo "== cargo tree (runtime) =="
cargo tree --edges normal,build --format '{p} {l}'
echo
echo "== cargo deny list =="
cargo deny list --format human --layout license
