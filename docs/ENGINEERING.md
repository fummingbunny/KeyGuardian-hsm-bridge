# Engineering notes

## Trace a signing request

1. The [Bash launcher](../KeyGuardian-hsm-bridge) locates the build and sets the SoftHSM configuration and socket path. The server logs in once with the user PIN. Authentication is shared across token sessions.
2. The [Python client](../client.py) reads the file and sends four length-prefixed fields over a Unix domain socket. These carry the operation, label, data and optional verification proof.
3. The [C++ server](../src/server.cpp) checks the peer's Linux user ID, limits field sizes and applies socket timeouts. Linux queues connections. Each worker accepts requests and owns a separate token session.
4. The [token layer](../src/token.hpp) looks up handles in that session. Random IDs associate the two halves of a key pair. A shared mutex lets ordinary operations overlap while creation, rotation and deletion take an exclusive lock.
5. For ECC, OpenSSL computes SHA-256 and the token signs the digest with P-256. For RSA the service uses PSS with SHA-256, MGF1-SHA256 and a 32-byte salt. The server returns a status and result or an error. It logs operation, failure status and duration on standard error.

## Test the implementation

Run these commands in Bash from the project root. No persistent token is needed.

```bash
bash KeyGuardian-hsm-bridge build
bash tests/launcher.sh
```

The build runs [the integration suite](../tests/run.sh) through CTest. Look for `100% tests passed`. It tests incorrect PINs, duplicate labels, key attributes, signing, altered messages, authenticated encryption, independent ECC verification, persistence across server restart, rotation, deletion, hashes and random output length. Expected failures are part of the suite.

The [launcher smoke test](../tests/launcher.sh) creates a disposable token and exercises the user-facing launcher. Expect `ready`, `created demo` and `valid` interleaved with timing messages. Test PINs are public and suitable only for disposable data.

For an optional AddressSanitizer and UndefinedBehaviorSanitizer build, use a separate directory.

```bash
build_dir=$(mktemp -d)
cmake -S . -B "$build_dir" -DCMAKE_CXX_FLAGS=-fsanitize=address,undefined
cmake --build "$build_dir"
ctest --test-dir "$build_dir" --output-on-failure
```

## Measure signing performance

With [the manual server and signing key](../GUIDE.md) active, run this in the client terminal.

```bash
for clients in 1 4 8; do
  bash KeyGuardian-hsm-bridge benchmark signing "$clients" 1000
done
```

Each run distributes 1,000 total signing requests across the specified number of client threads. The client signs decimal operation numbers. Keep the server worker count and key type fixed when comparing runs.

An illustrative run might print the following.

```text
1250.5 ops/s mean 3.12 ms p95 5.46 ms
```

- `ops/s` counts completed signatures per second over the run.
- `mean` is the average client request duration in milliseconds.
- `p95` means at least 95% of the measured requests finished within that duration.

Client timings include Python and socket overhead. Server logs use microseconds. If throughput flattens while p95 rises, more clients are waiting longer for little extra throughput. Repeat each run before drawing conclusions.

## Security and design review

- **Who can use an unlocked key?** Any process under the same Linux user can ask the service to use or delete keys. The user ID check provides no separation between those processes.
- **What does a blocked attribute prove?** The provider enforced the tested PKCS#11 restriction. SoftHSM2 stores keys in software and provides no hardware tamper resistance. The service cleanses live bytes in selected buffers, including the PIN buffer, but cannot erase all copies held by Python, the OS or the provider.
- **Why keep the old key after rotation?** Old signatures and encrypted files depend on it. Rotation creates a new label. It does not migrate existing data.
- **What would deployment require?** Evaluate per-client permissions, protected audit records, token backup and recovery, and provider-specific behavior. The lab has no remote authentication, TLS, tenant isolation or certification. Random GCM initialization vectors carry collision risk and this implementation has no usage counter. It does not implement firmware installation or post-quantum algorithms.
