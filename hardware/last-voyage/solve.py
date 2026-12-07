"""Solve script for Last_Voyage (bi0sCTF 2026).

Parses a SatDump Meteor-M LRPT CADU stream to:
1. Locate APID 70 beacon packets containing the "O7V3" marker.
2. Reassemble the three-packet APID 71 ASN.1 DER PBES2 parameter blocks.
3. Derive the 256-bit AES key via PBKDF2-HMAC-SHA256 using the A1Z26-decoded
   starfield passphrase and decrypt the AES-256-GCM payload inside the beacon.
"""

import argparse
import hashlib
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BEACON_APID = 70
PARAMS_APID = 71
BEACON_LEN = 62
MAGIC = b"O7V3"
MAGIC_AT = 12

OID_PBES2 = bytes.fromhex("2a864886f70d01050d")
OID_PBKDF2 = bytes.fromhex("2a864886f70d01050c")
OID_AES256_GCM = bytes.fromhex("60864801650304012e")

# Starfield overlay indices (SEQ I + SEQ II + SEQ III) decoded with A1Z26 -> ALXNSTFJACUXSMJ
SEQ = [1, 12, 24, 14, 19, 20, 6, 10, 1, 3, 21, 24, 19, 13, 10]
PASSWORD = "".join(chr(64 + n) for n in SEQ).encode()


# --- CCSDS Space Packet Helpers ----------------------------------------------

def packet_header(data: bytes, off: int) -> dict | None:
    """Parse a 6-byte CCSDS primary header at byte offset `off`."""
    if off < 0 or off + 6 > len(data):
        return None
    b0, b1, b2, b3, b4, b5 = data[off:off + 6]
    if b0 >> 5 != 0:  # version must be 0
        return None
    length = ((b4 << 8) | b5) + 1
    if length < 1 or off + 6 + length > len(data):
        return None
    return {
        "offset": off,
        "apid": ((b0 & 0x07) << 8) | b1,
        "sec": (b0 >> 3) & 1,
        "flags": b2 >> 6,
        "seq": ((b2 & 0x3F) << 8) | b3,
        "length": length,
        "payload": data[off + 6:off + 6 + length],
    }


def find_beacons(data: bytes) -> list[dict]:
    """Locate every APID 70 beacon packet by its `O7V3` payload marker."""
    out = []
    for m in re.finditer(re.escape(MAGIC), data):
        off = m.start() - 6 - MAGIC_AT
        h = packet_header(data, off)
        if h and (h["apid"], h["sec"], h["flags"], h["length"]) == (BEACON_APID, 1, 3, BEACON_LEN):
            out.append(h)
    return out


def parameter_group(data: bytes, beacon: dict) -> list[dict] | None:
    """Return the three segmented APID 71 packets immediately following a beacon."""
    pos = beacon["offset"] + 6 + beacon["length"]
    group = []
    for want_flags in (1, 0, 2):  # CCSDS segmentation: first (1), continuation (0), last (2)
        h = packet_header(data, pos)
        if not h or h["apid"] != PARAMS_APID or h["flags"] != want_flags:
            return None
        group.append(h)
        pos = h["offset"] + 6 + h["length"]
    return group


# --- ASN.1 DER PBES2 Parser --------------------------------------------------

def _tlv(buf: bytes, i: int) -> tuple[int, bytes, int]:
    tag = buf[i]
    first = buf[i + 1]
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(buf[i + 2:i + 2 + n], "big")
        header = 2 + n
    else:
        length = first
        header = 2
    end = i + header + length
    if end > len(buf):
        raise ValueError(f"TLV at {i} runs past buffer")
    return tag, buf[i + header:end], end


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(value):
        tag, val, i = _tlv(value, i)
        out.append((tag, val))
    return out


def parse_der(der: bytes) -> dict:
    """Extract PBKDF2 salt/iterations, AES-GCM nonce, AAD, and payload slice."""
    tag, body, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("Invalid outer DER SEQUENCE")

    top = _children(body)
    if [t for t, _ in top] != [0x02, 0x30, 0xA0, 0xA1]:
        raise ValueError("Unexpected top-level DER tags")

    algid = _children(top[1][1])
    if algid[0][0] != 0x06 or algid[0][1] != OID_PBES2:
        raise ValueError("Expected id-PBES2")

    pbes2 = _children(algid[1][1])
    kdf, enc = _children(pbes2[0][1]), _children(pbes2[1][1])
    if kdf[0][1] != OID_PBKDF2 or enc[0][1] != OID_AES256_GCM:
        raise ValueError("Expected PBKDF2 + AES-256-GCM")

    kdf_params = _children(kdf[1][1])
    enc_params = _children(enc[1][1])
    meta = _children(top[2][1])[0][1]
    attrs = [int.from_bytes(v, "big") for _, v in _children(_children(top[3][1])[0][1])]
    return {
        "salt": kdf_params[0][1],
        "iterations": int.from_bytes(kdf_params[1][1], "big"),
        "key_len": int.from_bytes(kdf_params[2][1], "big"),
        "nonce": enc_params[0][1],
        "meta": meta,
        "attrs": attrs,
    }


def main() -> int:
    default_cadu = Path(__file__).with_name("decoded_telemetry.cadu")
    ap = argparse.ArgumentParser()
    ap.add_argument("--cadu", default=str(default_cadu))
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
        key = hashlib.pbkdf2_hmac("sha256", PASSWORD, p["salt"], p["iterations"], p["key_len"])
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
