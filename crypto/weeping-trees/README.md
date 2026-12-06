# Weeping Trees (Crypto)

**What it was:** A cryptographic oracle challenge issued 72 two-party Distributed Point Function (DPF) keys alongside 24 noisy hidden-multiplier tokens derived from a 64-bit LFSR stream, sealing the flag under the SHAKE-256 hash of the 48 hidden DPF messages.

**How we broke it:** Modeling the 24 tokens ($t_i = M \cdot q_i + r_i$ with 1016-bit noise) as a Simultaneous Diophantine Approximation (SDA) lattice in LLL recovered the exact 128-bit multipliers and 32-bit PRNG echoes, letting Z3 solve for the 64-bit LFSR seed; replaying the PRNG rebuilt every root seed, and walking the DPF prefix oracle located each hidden slot to decrypt the vault.

## Usage

Place the challenge-provided `dpf.py` and `prng.py` modules in the same directory alongside a captured session JSON (`tokens`, `keys`, `enc`), then run:

```bash
python solve.py capture.json
```
