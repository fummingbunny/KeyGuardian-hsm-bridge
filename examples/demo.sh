#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
app=KeyGuardian-hsm-bridge
build="$HOME/.local/share/$app/build"
if [[ ! -x "$build/$app-server" || ! -f "$build/$app-client" ]]; then
  echo "Run bash $app build first." >&2
  exit 1
fi

# Only the compiled programs are shared with the regular lab.
tmp=$(mktemp -d /tmp/keyguardian.XXXXXXXX)
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
export HOME="$tmp"
lab="$HOME/.local/share/$app"
mkdir -p "$lab/tokens"
ln -s "$build" "$lab/build"
export SOFTHSM2_CONF="$lab/softhsm.conf"
echo "directories.tokendir = $lab/tokens" > "$SOFTHSM2_CONF"
# Public test PINs for this disposable token only.
softhsm2-util --init-token --free --label "$app" --pin 123456 --so-pin 987654
bash "$app" serve 2 <<<123456 2>"$tmp/server.log" &
pid=$!
for i in {1..100}; do
  [[ -S "$lab/$app.sock" ]] && break
  sleep 0.05
done
if [[ ! -S "$lab/$app.sock" ]]; then cat "$tmp/server.log" >&2; exit 1; fi
kg() { bash "$app" "$@"; }
doc=examples/sample_document.txt
kg generate signing ecc
kg inspect signing
kg sign signing "$doc" > "$tmp/signature"
test "$(wc -c < "$tmp/signature")" -eq 64
kg verify signing "$doc" "$tmp/signature"
kg generate storage aes
kg encrypt storage "$doc" > "$tmp/sealed"
kg decrypt storage "$tmp/sealed" > "$tmp/opened"
cmp "$doc" "$tmp/opened"
echo "AES round trip matched the original file."
echo "Demo passed."
