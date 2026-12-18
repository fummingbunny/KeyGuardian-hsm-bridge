#!/bin/bash
set -euo pipefail
d=$(mktemp -d)
lab=$d/.local/share/KeyGuardian-hsm-bridge
mkdir -p "$lab/tokens"
ln -s "$HOME/.local/share/KeyGuardian-hsm-bridge/build" "$lab/build"
export HOME=$d SOFTHSM2_CONF=$lab/softhsm.conf
echo "directories.tokendir = $lab/tokens" > "$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label KeyGuardian-hsm-bridge --pin 123456 --so-pin 789456
bash KeyGuardian-hsm-bridge serve 2 <<<123456 &
pid=$!
trap 'kill "$pid"; wait "$pid"; rm -rf -- "$d"' EXIT
sleep .4
bash KeyGuardian-hsm-bridge generate demo ecc
bash KeyGuardian-hsm-bridge sign demo README.md > "$d/sig"
bash KeyGuardian-hsm-bridge verify demo README.md "$d/sig"
