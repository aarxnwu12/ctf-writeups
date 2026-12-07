"""Part 1 of Blinds (bi0sCTF 2026): Reverse the Frida QuickJS hook.

Inverts the 5x10 row/column grid permutation and signed-byte feedback mask
against the hardcoded Java target array (RAW_KEY_SEED) to recover the first
16 bytes of the flag.
"""

RAW_KEY_SEED = bytes.fromhex(
    "5dc859ba6544081fd15a9eb73d2459b48ce41fc3135e468fbac5cbc1f16a1f23"
    "eb46b661e31ccd7d0974c32cb6430089d5aa"
)
MASK_TABLE = bytes.fromhex(
    "490610c8abb16bf3ba2461c4b9865b3b4b4793b55b82cb4f8d4c6b9a6e44e7"
    "d8c6b70b30041e4a8c69bda691dfb219520750"
)
ROWS = [2, 4, 1, 3, 0]
COLS = [7, 2, 9, 0, 5, 1, 8, 4, 6, 3]
N = 50


def mix_inverse(data: bytes) -> bytes:
    """Undo the 5x10 row/column grid permutation."""
    out = [0] * N
    for i in range(N):
        out[ROWS[i % 5] * 10 + COLS[i // 5]] = data[i]
    return bytes(out)


def mask_inverse(data: bytes) -> bytes:
    """Undo the signed-byte feedback addition and lookup-table XOR."""
    prev = 57
    out = [0] * N
    for i in range(N):
        u = data[i] & 0xFF
        mixed = (u - prev) & 0xFF
        out[i] = mixed ^ MASK_TABLE[(17 * i + 9) % N]
        prev = u if u <= 127 else u - 256
    return bytes(out)


def recover_prefix() -> str:
    return mix_inverse(mask_inverse(RAW_KEY_SEED)).rstrip(b"\0").decode()


if __name__ == "__main__":
    print(f"First half (JavaScript hook): {recover_prefix()}")
