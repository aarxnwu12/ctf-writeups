"""Inspect CCSDS packets and ASN.1 DER PBES2 blocks in decoded_telemetry.cadu.

Usage:
    python inspect_packets.py [--cadu decoded_telemetry.cadu]
"""

import argparse
import collections
import re
from pathlib import Path

from solve import (
    BEACON_APID,
    MAGIC,
    PARAMS_APID,
    find_beacons,
    packet_header,
    parameter_group,
    parse_der,
)

SYNC = b"\x1a\xcf\xfc\x1d"
FRAME_SIZE = 1024


def main() -> int:
    default_cadu = Path(__file__).with_name("decoded_telemetry.cadu")
    ap = argparse.ArgumentParser()
    ap.add_argument("--cadu", default=str(default_cadu))
    args = ap.parse_args()

    data = Path(args.cadu).read_bytes()
    frames = len(data) // FRAME_SIZE
    syncs = [m.start() for m in re.finditer(re.escape(SYNC), data)]
    print(f"[+] Telemetry file: {Path(args.cadu).name} ({len(data)} bytes, {frames} frames, {len(syncs)} sync markers)")

    beacons = find_beacons(data)
    print(f"[+] Channel {BEACON_APID} beacon packets found: {len(beacons)}")
    if not beacons:
        return 1

    fields = collections.Counter(b["payload"][20:60] for b in beacons)
    _, common_count = fields.most_common(1)[0]
    print(f"    {common_count}/{len(beacons)} beacons share an identical 40-byte payload (others have minor link noise)")

    with_group = [b for b in beacons if parameter_group(data, b)]
    print(f"[+] Beacons followed by a 3-packet Channel {PARAMS_APID} parameter block: {len(with_group)}")
    if not with_group:
        return 1

    group = parameter_group(data, with_group[0])
    der = b"".join(g["payload"] for g in group)
    parsed = parse_der(der)

    print("\n=== Reassembled ASN.1 DER PBES2 Parameters ===")
    print(f"  Fragment lengths : {[len(g['payload']) for g in group]} -> {len(der)} bytes total")
    print(f"  KDF              : PBKDF2-HMAC-SHA256, {parsed['iterations']} iterations, {parsed['key_len']}-byte key")
    print(f"  Salt (16 bytes)  : {parsed['salt'].hex()}")
    print(f"  Nonce (12 bytes) : {parsed['nonce'].hex()}")
    print(f"  AAD metadata     : {parsed['meta']!r}")
    print(f"  Cipher slice ptr : channel={parsed['attrs'][0]}, offset={parsed['attrs'][1]}, length={parsed['attrs'][2]}")

    after = group[-1]["offset"] + 6 + group[-1]["length"]
    nxt = packet_header(data, after)
    if nxt:
        print(f"\n[+] Packet immediately following parameter block: channel {nxt['apid']} (image stream), length {nxt['length']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
