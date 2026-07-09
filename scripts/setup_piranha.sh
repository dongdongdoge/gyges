#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIRANHA_HOME="${PIRANHA_HOME:-$ROOT/third_party/piranha}"
PIRANHA_REPO="${PIRANHA_REPO:-https://github.com/ucbrise/piranha.git}"
PIRANHA_COMMIT="${PIRANHA_COMMIT:-dfbcb59d4e24ab69eb3606b49a102e602fdbee87}"

if [[ ! -d "$PIRANHA_HOME/.git" ]]; then
  mkdir -p "$(dirname "$PIRANHA_HOME")"
  git clone "$PIRANHA_REPO" "$PIRANHA_HOME"
fi

git -C "$PIRANHA_HOME" fetch --depth 1 origin "$PIRANHA_COMMIT"
git -C "$PIRANHA_HOME" checkout "$PIRANHA_COMMIT"
git -C "$PIRANHA_HOME" submodule update --init --recursive

PYTHONPATH="$ROOT/src" python3 -m gyges.cli gpu-install --piranha-home "$PIRANHA_HOME"

cat <<EOF
Piranha checkout prepared at:
  $PIRANHA_HOME

Build on a CUDA host with:
  cd "$PIRANHA_HOME"
  make -j8 PIRANHA_FLAGS="-DFLOAT_PRECISION=0 -DFOURPC"

Run the Gyges GPU integration from this artifact with:
  PYTHONPATH="$ROOT/src" python3 -m gyges.cli gpu-run --piranha-home "$PIRANHA_HOME" --require
EOF
