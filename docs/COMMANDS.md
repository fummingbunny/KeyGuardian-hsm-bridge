# Command reference

Start the server and complete [the two-terminal walkthrough](../GUIDE.md#6-sign-and-verify-in-terminal-b). These examples assume the ECC key `signing` exists. In a new client shell, enter the project directory and restore the shortcuts.

```bash
kg() { bash KeyGuardian-hsm-bridge "$@"; }
out=$(mktemp -d)
doc=examples/sample_document.txt
```

Run the `doc=examples/sample_document.txt` assignment even if you kept the original shell. Use fresh output paths because `>` overwrites existing files. A successful command exits with zero. Check `echo "$?"` immediately after any command to read its status. Discard output from failed commands.

## Token and keys

| Command | Input and expected result |
| --- | --- |
| `kg info` | Slot number and hexadecimal PKCS#11 mechanism IDs supported by the token. The CLI exposes a subset. |
| `kg list` | One line per key object. A blank result can mean an empty token. |
| `kg generate signing ecc` | Creates a P-256 key pair and prints `created signing`. Skip if it already exists. |
| `kg inspect signing` | Shows both objects with this label and the private key policy. |
| `kg rotate signing signing_v2` | Creates a fresh key of the same type and prints `created signing_v2`. Existing signatures still require the old key. Update callers explicitly. |
| `kg delete LABEL` | Permanently destroys matching objects and prints `deleted` on success. Pair deletion can partially succeed. Only use disposable labels after verifying they are no longer needed. |

Labels are case-sensitive and unique per logical key. Use 1–64 ASCII letters, digits, underscores or hyphens. Types are `ecc`, `rsa`, `aes` and `hmac`.

In `inspect` output, `class=2` means public, `3` private and `4` secret. Key type codes are `0` for RSA, `3` for EC, `16` for generic secret (HMAC here) and `31` for AES. For private and secret objects, `sensitive=1` restricts reading sensitive attributes, `extractable=0` disallows key wrapping for export and `value=blocked` reports that the token refused the sensitive attribute query.

## Signatures and authentication

```bash
kg sign signing "$doc" > "$out/ecc.sig"
wc -c < "$out/ecc.sig"
kg verify signing "$doc" "$out/ecc.sig"
kg export signing > "$out/public.pem"
openssl pkey -pubin -in "$out/public.pem" -text -noout
```

Expect `64` bytes, `valid` and a description of a P-256 public key. Export supports ECC public keys only. ECDSA produces two 32-byte numbers concatenated as raw `r || s`. [The integration test](../tests/run.sh) converts this to DER for independent OpenSSL verification.

```bash
kg generate payments rsa
kg sign payments "$doc" > "$out/rsa.sig"
kg verify payments "$doc" "$out/rsa.sig"
kg generate mac hmac
kg sign mac "$doc" > "$out/tag.bin"
kg verify mac "$doc" "$out/tag.bin"
```

RSA-PSS uses a 2048-bit key and produces 256 bytes. Both RSA and ECC sign a SHA-256 digest. HMAC-SHA256 authenticates the original bytes with a shared secret and produces 32 bytes. Anyone who holds that secret can generate a tag. Each successful verification prints `valid`. Changing the message, key or signature should cause a nonzero exit.

## Encrypt and recover

```bash
kg generate storage aes
kg encrypt storage "$doc" > "$out/sealed.bin"
kg decrypt storage "$out/sealed.bin" > "$out/recovered.txt"
cmp "$doc" "$out/recovered.txt" && echo "Files match"
```

Expect `created storage` and `Files match`. AES-256-GCM accepts up to 1 MiB of plaintext. The sealed file contains a random 12-byte initialization vector, ciphertext and a 16-byte authentication tag. Keep the entire file and the original key. A changed tag or wrong key should cause decryption to fail. Never use the resulting output after an error.

## Hash and generate random bytes

```bash
kg sha256 "$doc"
sha256sum "$doc"
kg sha3 "$doc"
openssl dgst -sha3-256 "$doc"
kg random 32 > "$out/random.bin"
wc -c < "$out/random.bin"
```

Each digest is 64 hexadecimal characters. Compare each with the adjacent tool's digest, ignoring filenames and prefixes. Hashes detect changes when you have a trusted reference. They do not establish who created a file. `random` takes a byte count from 1 to 65,536. Expect `32` here and varying contents.

The client reads at most 1,048,604 bytes per input file. The server accepts up to 512 signature bytes. Binary operations write raw bytes to standard output. Use redirection for `sign`, `encrypt`, `decrypt` and `random`.

For `kg benchmark signing 4 1000` see [performance measurements](ENGINEERING.md#measure-signing-performance).
