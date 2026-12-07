"""Solve script for Weeping Trees (bi0sCTF 2026).

Stages:
1. Use LLL on a Simultaneous Diophantine Approximation (SDA) lattice to recover
   the 128-bit multipliers q_i from the 24 noisy tokens.
2. Extract the 32-bit PRNG echo prefixes from each q_i and solve for the 64-bit
   LFSR seed using Z3.
3. Replay the PRNG to reconstruct (root0, root1) for all 72 DPF instances.
4. Walk each hidden voice's DPF tree from root to leaf by comparing Party 0 and
   Party 1 states, recovering its secret slot alpha and message share XOR.
5. Hash the 48 hidden messages and XOR the SHAKE-256 stream with the vault.
"""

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
    return out[:LAM], out[2 * LAM] & 1, out[LAM:2 * LAM], out[2 * LAM + 1] & 1


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(u ^ v for u, v in zip(a, b))


def parse_key(k: dict):
    cws = [(bytes.fromhex(c), int(a), int(b)) for c, a, b in k["cws"]]
    return cws, bytes.fromhex(k["cw_last"])


# --- Stage 1: LLL Simultaneous Diophantine Approximation ---------------------

def coeff_candidates(tokens: list[int], ref: int, R: int):
    """Build an SDA lattice around tokens[ref] and extract 128-bit q_i candidates."""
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
            # True q_i values are 128-bit integers with MSB = 1
            if ok and all(
                abs(v).bit_length() == QBITS and (abs(v) >> (QBITS - 1)) == 1
                for v in coeff
            ):
                cand = [abs(v) for v in coeff]
                if cand not in out:
                    out.append(cand)
    return out


def echoes_from_qs(qs: list[int]) -> list[int]:
    """Extract the 32-bit PRNG echo prefix stored in bits 95..126 of each q_i."""
    return [(q >> NONCE) & ((1 << BUCKET) - 1) for q in qs]


# --- Stage 2: Z3 LFSR Seed Recovery ------------------------------------------

def recover_seed(partial_echoes: list[int], maxbits: int = 256, timeout_ms: int = 20000):
    """Solve for the 64-bit initial LFSR state given 32-bit echo prefixes."""
    known = {}
    t = 0
    for e in partial_echoes:
        for i in range(32):
            known[t + i] = (e >> (31 - i)) & 1
        t += 40  # each echo consumes 40 PRNG bits, top 32 are stored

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
        fb = (
            Extract(63, 63, cur)
            ^ Extract(62, 62, cur)
            ^ Extract(60, 60, cur)
            ^ Extract(59, 59, cur)
        )
        cur = Concat(Extract(62, 0, cur), fb)

    if s.check() != sat:
        return None
    return s.model()[S].as_long()


# --- Stage 3: PRNG Replay & Candidate Validation -----------------------------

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


# --- Stage 4: DPF Tree Walk & Vault Decryption -------------------------------

def step_dpf(st, bit: int, cws, level: int):
    s, t = st
    sL, tL, sR, tR = G(s)
    s_cw, tL_cw, tR_cw = cws[level]
    ns, nt, tcw = (sR, tR, tR_cw) if bit else (sL, tL, tL_cw)
    return (xor(ns, s_cw) if t else ns), nt ^ (t & tcw)


def recover_alpha(cws, root0: bytes, root1: bytes, depth: int = D) -> int:
    """Walk both DPF parties down the tree; only the active path to alpha diverges."""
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


from pathlib import Path

if __name__ == "__main__":
    default_capture = Path(__file__).with_name("captured_session.json")
    capture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else default_capture
    with open(capture_path, encoding="utf-8") as fh:
        capture = json.load(fh)
    print(solve(capture).decode())
