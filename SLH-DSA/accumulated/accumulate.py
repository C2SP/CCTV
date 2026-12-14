#!/usr/bin/env python3
"""
Generate the accumulated SLH-DSA key generation and signature results.

For each parameter set, seeds are read from one SHAKE128 instance, and the
public key and the deterministic signature of the one byte message 0x00 with the
empty context are written to another. The 32 byte output of the second
instance after N iterations is the result.

This script drives the openssl command line tool (3.5 or later) as the
implementation under test, one key generation, signature and verification
per iteration.

Usage: ./accumulate.py N[,N...] [PARAMETER_SET ...]
"""

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

SETS = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
]


def openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def accumulate(name: str, counts: list[int]) -> dict[int, str]:
    n = int(name.split("-")[3].rstrip("sf")) // 8
    top = max(counts)
    stream = hashlib.shake_128(b"").digest(3 * n * top)
    acc = hashlib.shake_128()
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "msg").write_bytes(b"\x00")
        for i in range(1, top + 1):
            seed = stream[3 * n * (i - 1) : 3 * n * i]
            openssl(
                "genpkey",
                "-algorithm",
                name,
                "-pkeyopt",
                "hexseed:" + seed.hex(),
                "-out",
                "sk.der",
                "-outform",
                "DER",
                "-outpubkey",
                "pk.der",
                cwd=d,
            )
            openssl(
                "pkeyutl",
                "-sign",
                "-keyform",
                "DER",
                "-inkey",
                "sk.der",
                "-rawin",
                "-in",
                "msg",
                "-out",
                "sig",
                "-pkeyopt",
                "deterministic:1",
                cwd=d,
            )
            openssl(
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "pk.der",
                "-rawin",
                "-in",
                "msg",
                "-sigfile",
                "sig",
                cwd=d,
            )
            # The raw public key is the tail of the SubjectPublicKeyInfo.
            pk = (d / "pk.der").read_bytes()[-2 * n :]
            acc.update(pk)
            acc.update((d / "sig").read_bytes())
            if i in counts:
                results[i] = acc.copy().hexdigest(32)
    return results


def main() -> None:
    counts = [int(c) for c in sys.argv[1].split(",")]
    for name in sys.argv[2:] or SETS:
        for count, digest in accumulate(name, counts).items():
            print(f"{name} {count} {digest}", flush=True)


if __name__ == "__main__":
    main()
