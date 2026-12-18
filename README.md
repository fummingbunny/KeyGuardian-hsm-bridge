# KeyGuardian-hsm-bridge

How can a build system sign a release without storing a private key in its project directory? This single-user lab lets a Python client ask a C++ service to sign a file using a key held by SoftHSM2. You can also verify signatures, encrypt and recover files, rotate keys and measure signing speed.

**Use synthetic data and disposable keys.** SoftHSM2 implements a software token. Any process running as your Linux user can request operations, including deletion, while the service is unlocked.

## First run

Use [the setup guide](GUIDE.md) for Windows, Debian, LinuxBox and package installation. Once the dependencies are installed, run these commands in Bash from the folder containing `CMakeLists.txt`.

```bash
bash KeyGuardian-hsm-bridge build
bash examples/demo.sh
```

The build runs the integration suite. Look for `100% tests passed`. The demo creates its own temporary token, supplies test PINs automatically and uses [a sample release note](examples/sample_document.txt). You do not need to initialize a persistent token or start a server.

After the slot initialization messages, expect output like this. Object order can vary.

```text
created signing
signing class=2 type=3
signing class=3 type=3 sensitive=1 extractable=0 value=blocked
valid
created storage
AES round trip matched the original file.
Demo passed.
```

- The two `signing` rows are the public and private halves of one elliptic curve key pair. SoftHSM2 blocked a request for the sensitive private attribute.
- `valid` means the signature verified against the sample's exact bytes and the corresponding public key.
- `storage` is a separate AES key. The demo encrypted the sample, decrypted it and compared the recovered bytes with the original.
- The [demo script](examples/demo.sh) stops its server and removes its temporary data on normal exit. Run it again for a fresh token.

## How a request works

```mermaid
flowchart LR
  A[Python CLI] -->|Local Unix socket| B[C++ worker]
  B -->|PKCS#11 session| C[SoftHSM2 token]
  C -->|Signature| B
  B -->|Result| A
  B -->|Hashing| D[OpenSSL]
```

A hardware security module (HSM) performs cryptographic operations for applications. PKCS#11 is the interface the service uses to talk to a token. Here SoftHSM2 plays that role in software. For an ECC signature the service hashes the file with SHA-256 and asks the token to sign the digest. The client gets the signature bytes. It never needs the private key bytes.

The same pattern is useful for exploring release signing, checking firmware integrity and protecting application data. The lab implements the cryptographic operations. Production deployment would also need controls such as independent client authorization, protected audit storage and a trusted way to distribute public keys.

## Where to go next

| Goal | Start here |
| --- | --- |
| Install dependencies, choose PINs and run a persistent lab | [Setup and manual walkthrough](GUIDE.md) |
| Understand command arguments, result files and errors | [Command reference](docs/COMMANDS.md) |
| Trace a request, run tests and interpret performance | [Engineering notes](docs/ENGINEERING.md) |
| Read the implementation | [Launcher](KeyGuardian-hsm-bridge), [client](client.py), [server](src/server.cpp), [token operations](src/token.hpp) |

[pkcs11_ecc.cpp](pkcs11_ecc.cpp) is an earlier standalone experiment. The [CMake build](CMakeLists.txt) uses the service under `src/`.
