# KeyGuardian-hsm-bridge

A single-user lab for studying token-backed cryptography. The original pkcs11_ecc.cpp and README describe an earlier prototype and are excluded from the build.

## Start on Debian WSL

From PowerShell in this directory enter `wsl.exe -d Debian`. Use the same Linux account in both terminals. Prefer an unprivileged account. Dependencies on a fresh Debian installation are g++, make, cmake, openssl, libssl-dev, softhsm2, libsofthsm2-dev and python3.

```bash
bash KeyGuardian-hsm-bridge build
bash KeyGuardian-hsm-bridge init
bash KeyGuardian-hsm-bridge serve 4
```

Initialize once in an interactive terminal. Choose distinct security officer and user PINs. Use the user PIN at server startup. The launcher keeps tokens, socket and build in ~/.local/share/KeyGuardian-hsm-bridge on Linux. Stop with Ctrl+C. If a crash leaves a stale socket, verify no server is running before removing that socket.

## In a second terminal from the same project directory

```bash
bash KeyGuardian-hsm-bridge info
bash KeyGuardian-hsm-bridge generate signing ecc
bash KeyGuardian-hsm-bridge inspect signing
bash KeyGuardian-hsm-bridge sign signing README.md > signature.bin
bash KeyGuardian-hsm-bridge verify signing README.md signature.bin
bash KeyGuardian-hsm-bridge export signing > public.pem
bash KeyGuardian-hsm-bridge benchmark signing 4 1000
bash KeyGuardian-hsm-bridge rotate signing signing_v2
bash KeyGuardian-hsm-bridge list
bash KeyGuardian-hsm-bridge generate storage aes
bash KeyGuardian-hsm-bridge encrypt storage README.md > sealed.bin
bash KeyGuardian-hsm-bridge decrypt storage sealed.bin > recovered.txt
cmp README.md recovered.txt
bash KeyGuardian-hsm-bridge generate mac hmac
bash KeyGuardian-hsm-bridge generate payments rsa
bash KeyGuardian-hsm-bridge sha256 README.md
bash KeyGuardian-hsm-bridge sha3 README.md
bash KeyGuardian-hsm-bridge random 32 > sample.bin
```

Use sign and verify with HMAC and RSA too. Redirect binary results to fresh paths. Check exit status before using output. Labels are unique, 1–64 ASCII letters, digits, underscores or hyphens. Rotation generates a fresh key under a new label. Switch clients explicitly and retain old keys until all dependent data is retired. `bash KeyGuardian-hsm-bridge delete LABEL` permanently destroys matching objects. Pair deletion is not transactional.

## Interview walkthrough

1. Read src/server.cpp. Authentication is shared across token sessions. Each worker owns a separate session. Linux queues connections and workers accept them directly. The server checks the peer UID, caps field sizes and times out idle socket operations. A shared mutex excludes lifecycle changes during cryptographic operations. Audit events on stderr include operation, failure status and elapsed microseconds.
2. Read src/token.hpp. Random IDs associate key pairs. Handles are looked up in each session. Sensitive and non-extractable attributes restrict disclosure and wrapping. Inspect checks the relevant secret attribute without requesting its contents. Buffer destructors cleanse live bytes, including the PIN on login exit. This cannot erase Python, OS or provider copies.
3. P-256 signs a 32-byte SHA-256 digest. The signature is raw r || s. See tests/run.sh for DER conversion and independent OpenSSL verification. RSA uses 2048-bit PSS with SHA-256, MGF1-SHA256 and 32 salt bytes. HMAC-SHA256 takes the original message. AES-256-GCM output is a random 12-byte IV, ciphertext and 16-byte tag. Limit plaintext to 1 MiB. Random IVs have collision risk and this demo has no usage counter.
4. Run `bash KeyGuardian-hsm-bridge build` for the disposable-token integration suite and `bash tests/launcher.sh` for an additional smoke test. Test PINs are for temporary tokens only. Compare benchmark results at 1, 4 and 8 clients. Timings include Python and socket overhead. Use `/usr/bin/time -v` if installed for process resource statistics.
5. For sanitizer checks run the following from the repository.

```bash
cmake -S . -B /tmp/KeyGuardian-hsm-bridge-san -DCMAKE_CXX_FLAGS=-fsanitize=address,undefined
cmake --build /tmp/KeyGuardian-hsm-bridge-san
ctest --test-dir /tmp/KeyGuardian-hsm-bridge-san --output-on-failure
```

## Trust boundary

Use synthetic data and a dedicated token. All processes under the same Linux UID can request operations including deletion while the service is unlocked. SoftHSM stores keys in software. This lab offers no hardware tamper resistance, certification, remote authentication, tenant isolation or tamper-proof audit trail. There is no TLS, PQC or firmware implementation.
