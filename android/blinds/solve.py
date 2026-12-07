"""Solve script for Blinds (bi0sCTF 2026).

Recovers both halves of the flag statically from blinds.apk:
1. Prefix half: inverts the QuickJS Frida gadget overrides (5x10 row/column
   permutation + signed-byte feedback mask) against VaultEngine.RAW_KEY_SEED.
2. Suffix half: parses lib/x86_64/libblinds.so from the APK, models the
   JNI_OnLoad PLT hooks on rand/random/memcmp, and inverts the 5-step native
   cipher pipeline.
"""

import io
import struct
import sys
import zipfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

# Constants from Java VaultEngine / KeySchedule and the QuickJS gadget override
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

# Virtual addresses of the hooked tables and target inside libblinds.so (.rodata)
KEY_ADDR = 0xDC40
RAND_TABLE_ADDR = 0xDC50
RANDOM_TABLE_ADDR = 0xDD20
TARGET_ADDR = 0xDDF0


# --- Layer 1: Frida QuickJS Gadget Inverse -----------------------------------

def mix_inverse(data: bytes) -> bytes:
    """Undo the 5x10 row/column grid permutation."""
    out = [0] * N
    for i in range(N):
        out[ROWS[i % 5] * 10 + COLS[i // 5]] = data[i]
    return bytes(out)


def mask_inverse(data: bytes) -> bytes:
    """Undo the signed-byte feedback addition and MASK_TABLE XOR."""
    prev = 57
    out = [0] * N
    for i in range(N):
        u = data[i] & 0xFF
        mixed = (u - prev) & 0xFF
        out[i] = mixed ^ MASK_TABLE[(17 * i + 9) % N]
        prev = u if u <= 127 else u - 256
    return bytes(out)


# --- Layer 2: Native JNI_OnLoad PLT Hook Model & Inverse ---------------------

def read_addr(img: ELFFile, data: bytes, addr: int, n: int) -> bytes:
    """Read n bytes from a loadable ELF section by virtual address."""
    for sec in img.iter_sections():
        start = sec["sh_addr"]
        end = start + sec["sh_size"]
        if (sec["sh_flags"] & 2) and start <= addr and addr + n <= end:
            off = sec["sh_offset"] + addr - start
            return data[off:off + n]
    raise ValueError(f"Address {addr:#x} not in loadable section")


class NativeModel:
    """Models the hooked rand/random/memcmp tables and inverts run()."""

    def __init__(self, img: ELFFile, data: bytes):
        self.key = read_addr(img, data, KEY_ADDR, 16)
        self.rand_tab = list(
            struct.unpack("<49I", read_addr(img, data, RAND_TABLE_ADDR, 49 * 4))
        )
        self.random_tab = list(
            struct.unpack("<50I", read_addr(img, data, RANDOM_TABLE_ADDR, 50 * 4))
        )
        ct = read_addr(img, data, TARGET_ADDR, N)
        self.target = bytes(ct[i] ^ self.key[i & 15] for i in range(N))

    def _key_dword(self, i: int) -> int:
        sh = (i * 4) & 15
        return (
            self.key[sh & 15]
            | (self.key[(sh + 1) & 15] << 8)
            | (self.key[(sh + 2) & 15] << 16)
            | (self.key[(sh + 3) & 15] << 24)
        )

    def rand(self, i: int) -> int:
        return (self._key_dword(i) ^ self.rand_tab[i]) & 0x7FFFFFFF if i < 0x31 else 0

    def random(self, i: int) -> int:
        return (self._key_dword(i) ^ self.random_tab[i]) & 0x7FFFFFFF if i < 0x32 else 0

    def invert(self, target: bytes, validate: int = 0x13370000) -> bytes:
        buf = bytearray(target)

        # 5. Undo backward and forward prefix sums
        for i in range(49):
            buf[i] = (buf[i] - buf[i + 1]) & 0xFF
        for i in range(49, 0, -1):
            buf[i] = (buf[i] - buf[i - 1]) & 0xFF

        # 4. Undo affine byte transform: x * (-0x69) + (i ^ 0xA5) mod 256
        inv = pow((-0x69) & 0xFF, -1, 256)
        for i in range(N):
            buf[i] = ((buf[i] - (i ^ 0xA5)) * inv) & 0xFF

        # 3. Undo hooked random() keystream XOR
        for i in range(N):
            buf[i] ^= self.random(i) & 0xFF

        # 2. Undo Fisher-Yates shuffle driven by hooked rand()
        swaps = [(i - 1, self.rand(k) % i) for k, i in enumerate(range(N, 1, -1))]
        for i, j in reversed(swaps):
            buf[i], buf[j] = buf[j], buf[i]

        # 1. Undo validation result bit-shift XOR
        for i in range(N):
            buf[i] ^= ((validate & 0xFF) >> (i & 3)) & 0xFF
        return bytes(buf)


def main() -> int:
    apk = Path(sys.argv[1] if len(sys.argv) > 1 else "blinds.apk")
    with zipfile.ZipFile(apk) as z:
        so_bytes = z.read("lib/x86_64/libblinds.so")
    model = NativeModel(ELFFile(io.BytesIO(so_bytes)), so_bytes)

    prefix = mix_inverse(mask_inverse(RAW_KEY_SEED)).rstrip(b"\0")
    suffix = model.invert(model.target).rstrip(b"\0")
    print((prefix + suffix).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
