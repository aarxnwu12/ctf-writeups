import argparse
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cadu_pbes2 import find_beacons, parameter_group, parse_der

SEQ = [1, 12, 24, 14, 19, 20, 6, 10, 1, 3, 21, 24, 19, 13, 10]
PASSWORD = "".join(chr(64 + n) for n in SEQ).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cadu", default="meteor_m2-x_lrpt.cadu")
    args = ap.parse_args()

    data = Path(args.cadu).read_bytes()
    beacons = find_beacons(data)
    groups = [b for b in beacons if parameter_group(data, b)]
    if not groups:
        return 1

    verified = 0
    plaintext = None
    for i, beacon in enumerate(groups):
        der = b"".join(g["payload"] for g in parameter_group(data, beacon))
        p = parse_der(der)
        key = hashlib.pbkdf2_hmac("sha256", PASSWORD, p["salt"], p["iterations"], 32)
        _, offset, length = p["attrs"]
        window = beacon["payload"][offset:offset + length]
        try:
            plaintext = AESGCM(key).decrypt(p["nonce"], window, p["meta"])
            verified += 1
        except Exception as exc:
            print(f"[-] group {i}: {type(exc).__name__}")

    if verified != len(groups) or plaintext is None:
        return 1
    print(f"[+] {verified}/{len(groups)} groups authenticated")
    print(f"[+] FLAG: {plaintext.decode()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
