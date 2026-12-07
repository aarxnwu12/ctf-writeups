"""Capture one session from the Weeping Trees TCP service.

Usage:
    python fetch_challenge_data.py HOST PORT [output.json]
"""

import json
import socket
import sys


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: python fetch_challenge_data.py HOST PORT [output.json]")
        return 1

    host = sys.argv[1]
    port = int(sys.argv[2])
    out = sys.argv[3] if len(sys.argv) > 3 else "captured_session.json"

    # Send all menu requests in one batch (72 keys, 24 tokens, encrypted vault, quit)
    cmds = [f"2 {i}" for i in range(72)] + [f"3 {i}" for i in range(24)] + ["4", "0"]
    payload = ("\n".join(cmds) + "\n").encode()

    with socket.create_connection((host, port), timeout=30) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)

    text = b"".join(chunks).decode("utf-8", errors="replace")
    tokens, keys, enc = [], {}, None
    for line in text.splitlines():
        idx = line.find("{")
        if idx < 0:
            continue
        try:
            obj = json.loads(line[idx:])
        except json.JSONDecodeError:
            continue
        if "key" in obj:
            keys[obj["voice"]] = obj["key"]
        elif "token" in obj:
            tokens.append((obj["voice"], int(obj["token"], 16)))
        elif "SEALED" in obj:
            enc = obj["SEALED"]

    ordered_tokens = [t for _, t in sorted(tokens)]
    print(f"Captured {len(ordered_tokens)} tokens, {len(keys)} keys, vault={'yes' if enc else 'NO'}")
    if len(ordered_tokens) != 24 or len(keys) != 72 or not enc:
        return 1

    with open(out, "w", encoding="utf-8") as fh:
        json.dump(
            {"tokens": ordered_tokens, "keys": [keys[i] for i in range(72)], "enc": enc},
            fh,
        )
    print(f"Saved session to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
