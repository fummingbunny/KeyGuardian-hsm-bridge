#!/bin/bash
set -euo pipefail
bin=$1
export LD_LIBRARY_PATH=/usr/lib/softhsm
dir=$(mktemp -d)
cd "$dir"
stop(){ kill "$pid"; wait "$pid"; unset pid; }
cleanup(){ if [[ -n ${pid:-} ]]; then stop; fi; rm -rf -- "$dir"; }
trap cleanup EXIT
mkdir tokens
export SOFTHSM2_CONF="$dir/config"
echo "directories.tokendir = $dir/tokens" > config
softhsm2-util --init-token --free --label KeyGuardian-hsm-bridge --pin 123456 --so-pin 987654
q(){ python3 "$bin/KeyGuardian-hsm-bridge-client" "$@"; }
reject(){ if "$@"; then echo "unexpected success"; exit 1; fi; }
start(){
"$bin/KeyGuardian-hsm-bridge-server" 4 <<<123456 2>>audit &
pid=$!
for i in {1..100}; do if [[ -S KeyGuardian-hsm-bridge.sock ]]; then return; fi; sleep .03; done
cat audit; exit 1
}
reject "$bin/KeyGuardian-hsm-bridge-server" <<<000000
start
q info
printf 'test\0message' > message
echo wrong > wrong
for key in ecc rsa hmac aes; do
q generate "$key" "$key"
q inspect "$key" | grep 'sensitive=1 extractable=0 value=blocked'
if [[ $key != aes ]]; then
q sign "$key" message > sig
q verify "$key" message sig
reject q verify "$key" wrong sig
fi
done
q list
reject q generate ecc ecc
q encrypt aes message > sealed
q decrypt aes sealed > opened
cmp message opened
printf X >> sealed
reject q decrypt aes sealed
q export ecc > pub.pem
q sign ecc message > raw
python3 - <<'PY'
def der(b):
    b = b.lstrip(b'\0') or b'\0'
    if b[0] >= 128:
        b = b'\0' + b
    return bytes([2,len(b)]) + b
raw=open('raw','rb').read()
assert len(raw)==64
body=der(raw[:32])+der(raw[32:])
open('sig.der','wb').write(bytes([48,len(body)])+body)
PY
openssl dgst -sha256 -verify pub.pem -signature sig.der message
stop
start
q verify ecc message raw
q rotate ecc next
q verify ecc message raw
reject q verify next message raw
q delete next
reject q inspect next
q benchmark ecc 4 100
test "$(q random 32 | wc -c)" = 32
test "$(q sha256 message)" = "$(sha256sum message | cut -d' ' -f1)"
test "$(q sha3 message)" = "$(openssl dgst -sha3-256 -r message | cut -d' ' -f1)"
stop
