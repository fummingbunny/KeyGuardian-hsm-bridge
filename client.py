#!/usr/bin/env python3
"""KeyGuardian-hsm-bridge commands (binary results go to stdout)
info | list | inspect LABEL | delete LABEL | random COUNT
generate LABEL ecc|rsa|aes|hmac | rotate LABEL NEW_LABEL
sign LABEL FILE | verify LABEL FILE SIGNATURE | export LABEL
encrypt LABEL FILE | decrypt LABEL FILE | sha256 FILE | sha3 FILE
benchmark LABEL THREADS OPERATIONS
"""
import base64, os
import concurrent.futures
import math
import socket
import struct
import sys
import time


def request(op, label="", data=b"", proof=b""):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(6)
        sock.connect(os.environ.get("KEYGUARDIAN_HSM_BRIDGE_SOCKET", "KeyGuardian-hsm-bridge.sock"))
        for field in (op.encode(), label.encode(), data, proof):
            sock.sendall(struct.pack("!I", len(field)) + field)
        with sock.makefile("rb") as stream:
            if stream.read(1) != b"\0":
                raise ValueError(stream.read().decode() or "server disconnected")
            size, = struct.unpack("!I", stream.read(4))
            result = stream.read(size)
            if len(result) != size:
                raise ValueError("incomplete response")
            return result


def read(path):
    with open(path, "rb") as src:
        data = src.read(1048605)
        if len(data) > 1048604:
            raise ValueError("file too large")
        return data


def main(op="", *args):
    if op == "benchmark":
        label, workers, count = args
        count = int(count)
        def sign(i):
            start = time.perf_counter()
            request("sign", label, str(i).encode())
            return 1000 * (time.perf_counter() - start)
        start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(int(workers)) as pool:
            times = sorted(pool.map(sign, range(count)))
        print(f"{count/(time.perf_counter()-start):.1f} ops/s "
              f"mean {sum(times)/count:.2f} ms p95 {times[math.ceil(.95*count)-1]:.2f} ms")
        return
    if op in ("generate", "rotate"):
        label, value = args
        result = request(op, label, value.encode())
    elif op in ("sign", "encrypt", "decrypt", "verify"):
        if len(args) != (3 if op == "verify" else 2):
            raise ValueError(__doc__)
        result = request(op, args[0], read(args[1]), read(args[2]) if op == "verify" else b"")
    elif op in ("sha256", "sha3"):
        path, = args
        print(request(op, data=read(path)).hex())
        return
    elif op in ("list", "info") and not args:
        result = request(op)
    elif op in ("export", "inspect", "delete", "random") and len(args) == 1:
        result = request(op, args[0])
    else:
        raise ValueError(__doc__)
    if op == "export":
        # DER SubjectPublicKeyInfo for a P-256 uncompressed point
        if len(result) != 67 or result[:3] != b"\x04\x41\x04":
            raise ValueError("unexpected EC point")
        prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
        print("-----BEGIN PUBLIC KEY-----")
        print(base64.encodebytes(prefix + result[2:]).decode(), end="")
        print("-----END PUBLIC KEY-----")
    elif op in ("sign", "random", "encrypt", "decrypt"):
        sys.stdout.buffer.write(result)
    else:
        print(result.decode().rstrip())


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (ValueError, OSError, struct.error) as error:
        sys.exit(str(error))

