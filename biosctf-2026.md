# bi0sCTF 2026

- **Event:** bi0sCTF 2026
- **Rank:** 86th globally (14 solves)
- **Team:** [Your Team Name]

---

## 1. Weeping Trees (Crypto)

**What it was:** A cryptographic oracle challenge issued 72 two-party Distributed Point Function (DPF) keys alongside 24 noisy hidden-multiplier tokens derived from a 64-bit LFSR stream, sealing the flag under the SHAKE-256 hash of the 48 hidden DPF messages.

**How we broke it:** Modeling the 24 tokens ($t_i = M \cdot q_i + r_i$ with 1016-bit noise) as a Simultaneous Diophantine Approximation (SDA) lattice in LLL recovered the exact 128-bit multipliers and 32-bit PRNG echoes, letting Z3 solve for the 64-bit LFSR seed; replaying the PRNG rebuilt every root seed, and walking the DPF prefix oracle located each hidden slot to decrypt the vault.

```python
import hashlib
import json
import sys

from sympy import Matrix
from z3 import BitVec, BitVecVal, Concat, Extract, LShR, Solver, ZeroExt, sat

import dpf
from prng import F_TT, PRNG, W

LAM = dpf.Λ
D = dpf.D
QBITS = 128
BUCKET = 32
NONCE = QBITS - 1 - BUCKET
RHO = 1016
N_FLAGGED = 24
N_HIDDEN = 48


def G(seed: bytes):
    out = hashlib.shake_256(seed).digest(2 * LAM + 2)
    return out[:LAM], out[2 * LAM] & 1, out[LAM : 2 * LAM], out[2 * LAM + 1] & 1


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(u ^ v for u, v in zip(a, b))


def parse_key(k: dict):
    cws = [(bytes.fromhex(c), int(a), int(b)) for c, a, b in k["cws"]]
    return cws, bytes.fromhex(k["cw_last"])


def coeff_candidates(tokens: list[int], ref: int, R: int):
    n = len(tokens)
    order = [ref] + [j for j in range(n) if j != ref]
    y = [tokens[j] for j in order]
    M = Matrix.zeros(n, n)
    M[0, 0] = R
    for i in range(1, n):
        M[0, i] = y[i]
        M[i, i] = -y[0]
    L = M.lll()

    out = []
    for i in range(n):
        row = [int(L[i, j]) for j in range(n)]
        if row[0] == 0 or row[0] % R:
            continue
        b0 = row[0] // R
        for sign in (1, -1):
            b0s = sign * b0
            coeff = [0] * n
            coeff[ref] = b0s
            ok = True
            for k in range(1, n):
                num = b0s * y[k] - sign * row[k]
                if num % y[0]:
                    ok = False
                    break
                coeff[order[k]] = num // y[0]
            if ok and all(
                abs(v).bit_length() == QBITS and (abs(v) >> (QBITS - 1)) == 1
                for v in coeff
            ):
                cand = [abs(v) for v in coeff]
                if cand not in out:
                    out.append(cand)
    return out


def echoes_from_qs(qs: list[int]) -> list[int]:
    return [(q >> NONCE) & ((1 << BUCKET) - 1) for q in qs]


def recover_seed(partial_echoes: list[int], maxbits: int = 256, timeout_ms: int = 20000):
    known = {}
    t = 0
    for e in partial_echoes:
        for i in range(32):
            known[t + i] = (e >> (31 - i)) & 1
        t += 40

    S = BitVec("S", W)
    LUT = BitVecVal(F_TT, 32)
    s = Solver()
    s.set(timeout=timeout_ms)
    cur = S
    used = 0
    for t in range(24 * 40):
        if t in known:
            idx5 = Concat(
                Extract(63, 63, cur),
                Extract(50, 50, cur),
                Extract(36, 36, cur),
                Extract(21, 21, cur),
                Extract(5, 5, cur),
            )
            z = Extract(0, 0, LShR(LUT, ZeroExt(27, idx5)))
            s.add(z == BitVecVal(known[t], 1))
            used += 1
            if used >= maxbits:
                break
        fb = Extract(63, 63, cur) ^ Extract(62, 62, cur) ^ Extract(60, 60, cur) ^ Extract(59, 59, cur)
        cur = Concat(Extract(62, 0, cur), fb)

    if s.check() != sat:
        return None
    return s.model()[S].as_long()


def roots_from_seed(seed: int):
    rng = PRNG([(seed >> i) & 1 for i in reversed(range(W))])
    echoes = [rng.getint(40) for _ in range(N_FLAGGED)]
    roots = []
    for _ in range(N_FLAGGED + N_HIDDEN):
        r0 = hashlib.shake_256(rng.getbytes(LAM)).digest(LAM)
        r1 = hashlib.shake_256(rng.getbytes(LAM)).digest(LAM)
        roots.append((r0, r1))
    return echoes, roots


def recover_q_and_roots(tokens: list[int]):
    seen = set()
    for rbits in (RHO, RHO - 6, RHO + 6, RHO - 12, RHO + 12):
        R = 1 << rbits
        for ref in range(len(tokens)):
            for qs in coeff_candidates(tokens, ref, R):
                key = tuple(qs)
                if key in seen:
                    continue
                seen.add(key)
                echoes32 = echoes_from_qs(qs)
                seed = recover_seed(echoes32)
                if seed is None:
                    continue
                stream_echoes, roots = roots_from_seed(seed)
                if [e >> 8 for e in stream_echoes] == echoes32:
                    return qs, seed, roots
    raise RuntimeError("SDA lattice failed to match PRNG output")


def step_dpf(st, bit: int, cws, level: int):
    s, t = st
    sL, tL, sR, tR = G(s)
    s_cw, tL_cw, tR_cw = cws[level]
    ns, nt, tcw = (sR, tR, tR_cw) if bit else (sL, tL, tL_cw)
    return (xor(ns, s_cw) if t else ns), nt ^ (t & tcw)


def recover_alpha(cws, root0: bytes, root1: bytes, depth: int = D) -> int:
    st0, st1 = (root0, 0), (root1, 1)
    alpha = 0
    for i in range(depth):
        branches = []
        for b in (0, 1):
            n0 = step_dpf(st0, b, cws, i)
            n1 = step_dpf(st1, b, cws, i)
            if n0[0] != n1[0]:
                branches.append((b, n0, n1))
        if len(branches) != 1:
            raise RuntimeError(f"Ambiguous branch at level {i}")
        b, st0, st1 = branches[0]
        alpha = (alpha << 1) | b
    return alpha


def evaluate_dpf(party: int, root: bytes, cws, cw_final: bytes, inp: int) -> bytes:
    s, t = root, party
    for i in range(D):
        bit = (inp >> (D - 1 - i)) & 1
        s, t = step_dpf((s, t), bit, cws, i)
    return xor(s, cw_final) if t else s


def solve(capture: dict) -> bytes:
    tokens = [int(x) for x in capture["tokens"]]
    keys = [parse_key(k) for k in capture["keys"]]
    enc = bytes.fromhex(capture["enc"])

    _, _, roots = recover_q_and_roots(tokens)
    msgs = []
    for (cws, cw_final), (r0, r1) in zip(keys[N_FLAGGED:], roots[N_FLAGGED:]):
        alpha = recover_alpha(cws, r0, r1)
        m0 = evaluate_dpf(0, r0, cws, cw_final, alpha)
        m1 = evaluate_dpf(1, r1, cws, cw_final, alpha)
        msgs.append(xor(m0, m1))

    seal = hashlib.sha256(b"".join(msgs)).digest()
    keystream = hashlib.shake_256(seal).digest(len(enc))
    return bytes(a ^ b for a, b in zip(enc, keystream))


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        capture = json.load(fh)
    print(solve(capture).decode())
```

---

## 2. Blinds (Android)

**What it was:** An Android vault APK hid the flag across two runtime-hooked layers: a QuickJS Frida gadget overriding Java shuffling/masking and a native library (`libblinds.so`) installing PLT hooks on `srand`, `rand`, `srandom`, `random`, and `memcmp` in `JNI_OnLoad`.

**How we broke it:** Inverting the QuickJS gadget's row/column permutation and signed-byte feedback mask against `RAW_KEY_SEED` yielded the 16-byte prefix, while feeding `checksum ^ 0x5eed1234` (`0x616700F1`) into the hooked PRNG unlocked fixed `.rodata` tables whose affine transform, Fisher–Yates shuffle, and bidirectional prefix sums inverted directly into the 28-byte suffix.

```python
import io
import struct
import sys
import zipfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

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

KEY_ADDR = 0xDC40
RAND_TABLE_ADDR = 0xDC50
RANDOM_TABLE_ADDR = 0xDD20
TARGET_ADDR = 0xDDF0


def mix_inverse(data: bytes) -> bytes:
    out = [0] * N
    for i in range(N):
        out[ROWS[i % 5] * 10 + COLS[i // 5]] = data[i]
    return bytes(out)


def mask_inverse(data: bytes) -> bytes:
    prev = 57
    out = [0] * N
    for i in range(N):
        u = data[i] & 0xFF
        mixed = (u - prev) & 0xFF
        out[i] = mixed ^ MASK_TABLE[(17 * i + 9) % N]
        prev = u if u <= 127 else u - 256
    return bytes(out)


def read_addr(img: ELFFile, data: bytes, addr: int, n: int) -> bytes:
    for sec in img.iter_sections():
        start = sec["sh_addr"]
        end = start + sec["sh_size"]
        if (sec["sh_flags"] & 2) and start <= addr and addr + n <= end:
            off = sec["sh_offset"] + addr - start
            return data[off : off + n]
    raise ValueError(f"Address {addr:#x} not in loadable section")


class NativeModel:
    def __init__(self, img: ELFFile, data: bytes):
        self.key = read_addr(img, data, KEY_ADDR, 16)
        self.rand_tab = list(struct.unpack("<49I", read_addr(img, data, RAND_TABLE_ADDR, 49 * 4)))
        self.random_tab = list(struct.unpack("<50I", read_addr(img, data, RANDOM_TABLE_ADDR, 50 * 4)))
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
        for i in range(49):
            buf[i] = (buf[i] - buf[i + 1]) & 0xFF
        for i in range(49, 0, -1):
            buf[i] = (buf[i] - buf[i - 1]) & 0xFF

        inv = pow((-0x69) & 0xFF, -1, 256)
        for i in range(N):
            buf[i] = ((buf[i] - (i ^ 0xA5)) * inv) & 0xFF

        for i in range(N):
            buf[i] ^= self.random(i) & 0xFF

        swaps = [(i - 1, self.rand(k) % i) for k, i in enumerate(range(N, 1, -1))]
        for i, j in reversed(swaps):
            buf[i], buf[j] = buf[j], buf[i]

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
```

---

## 3. Last_Voyage (Hardware)

**What it was:** A satellite LRPT CADU recording interleaved APID 70 telemetry beacons (each holding a 39-byte `O7V3` sealed payload) with three-packet APID 71 ASN.1 DER PBES2 parameter blocks.

**How we broke it:** Reassembling the APID 71 DER payloads without clipping across packet boundaries preserved the full 16-byte PBKDF2 salt (`...16f4` rather than a bogus `...1600`), allowing the A1Z26-decoded passphrase (`ALXNSTFJACUXSMJ`) and 600,000-iteration PBKDF2-SHA256 key to authenticate and decrypt the beacon payload via AES-256-GCM.

```python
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
        window = beacon["payload"][offset : offset + length]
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
```
