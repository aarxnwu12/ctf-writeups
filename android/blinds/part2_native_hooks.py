"""Part 2 of Blinds (bi0sCTF 2026): Reverse the native C library PLT hooks.

Models the hooked rand(), random(), and memcmp() tables inside
native_library.so (or extracted from blinds.apk) and inverts the 5-step
native cipher pipeline to recover the last 28 bytes of the flag.

Usage:
    python part2_native_hooks.py [native_library.so | blinds.apk]
"""

import io
import struct
import sys
import zipfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

N = 50
KEY_ADDR = 0xDC40
RAND_TABLE_ADDR = 0xDC50
RANDOM_TABLE_ADDR = 0xDD20
TARGET_ADDR = 0xDDF0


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


def load_so_bytes(path: Path) -> bytes:
    if path.suffix.lower() == ".apk":
        with zipfile.ZipFile(path) as z:
            return z.read("lib/x86_64/libblinds.so")
    return path.read_bytes()


def recover_suffix(path: Path) -> str:
    so_bytes = load_so_bytes(path)
    model = NativeModel(ELFFile(io.BytesIO(so_bytes)), so_bytes)
    return model.invert(model.target).rstrip(b"\0").decode()


if __name__ == "__main__":
    default_so = Path(__file__).with_name("native_library.so")
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else default_so
    print(f"Second half (native C hooks): {recover_suffix(target)}")
