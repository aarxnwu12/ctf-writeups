# Weeping Trees

- **Category:** Crypto
- **Points:** 100
- **Flag:** `bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}`

---

## Overview

When connecting to the challenge server, an interactive menu gives you:
- **72 keys** for a cryptographic primitive called a **Distributed Point Function (DPF)**.
- **24 large integer "tokens"** (for keys `0..23`).
- **One encrypted flag**, locked using the hidden messages inside keys `24..71`.

> **What is a DPF?** Think of a DPF as a way to split a secret `(slot, message)` pair between two parties. Each party gets a key share that looks completely random on its own—neither party can even tell which `slot` holds the secret message. Only by evaluating both parties' keys at that exact `slot` and XORing the results do you recover the message.

At first glance, the server only gives us the public parts of each key and keeps both parties' starting seeds secret. **The flaw:** all 24 tokens and all 72 pairs of secret seeds are generated from a **single 64-bit PRNG seed**. If we can recover that 64-bit seed from the 24 tokens, we can replay the PRNG locally, reconstruct every secret seed, and unlock all 48 hidden messages.

```text
  64-bit PRNG Seed
         │
         ├──► 24 PRNG outputs ──► hidden inside 24 noisy tokens ──► (1) Lattice reduction (LLL)
         │                                                      ──► (2) Constraint solver (Z3)
         │
         └──► 72 pairs of DPF root seeds
                                  ──► (3) Replay PRNG locally
                                  ──► (4) Walk each DPF tree to find its secret slot & message
                                  ──► (5) Hash messages to decrypt the flag
```

---

## Step-by-Step Walkthrough

### 1. Recovering the Hidden Multipliers with Lattice Reduction

Each of the 24 tokens hides a secret 128-bit integer $q_i$ inside a much larger number:

$$\text{token}_i = M \cdot q_i + r_i$$

Here, $M$ is a shared unknown 1024-bit number, and $r_i$ is random 1016-bit noise. Even though the noise looks huge, it is much smaller than $M \cdot q_i$ (roughly $2^{1016}$ vs. $2^{1152}$). That means dividing any two tokens cancels out $M$ up to a tiny error:

$$\frac{\text{token}_i}{\text{token}_0} \approx \frac{q_i}{q_0} \implies q_0 \cdot \text{token}_i - q_i \cdot \text{token}_0 \text{ is unusually small}$$

Finding a list of small integers $(q_0, q_1, \dots, q_{23})$ that satisfy all 24 equations at once is a classic problem called **Simultaneous Diophantine Approximation**. By placing the tokens into a $24 \times 24$ integer grid (a lattice) and running the **LLL** algorithm, we ask LLL to find the shortest integer combination—which directly reveals all 24 secret $q_i$ values at once.

Since we know from the challenge code that every true $q_i$ is an exact 128-bit number starting with a `1` bit, we can immediately verify we found the right vector.

---

### 2. Solving for the 64-bit PRNG Seed with Z3

Inside each recovered 128-bit $q_i$, bits `95..126` store the top **32 bits** of a 40-bit PRNG output (the other 8 bits are discarded). Across 24 tokens, that gives us $24 \times 32 = 768$ known output bits—more than enough to uniquely pin down a 64-bit seed.

Looking at the PRNG implementation, it is a **64-bit shift register (LFSR)**:
- On every clock tick, it reads 5 fixed bit positions from the 64-bit state, looks up 1 output bit in a small nonlinear truth table, and then shifts the register by 1 bit using an XOR of 4 taps.

Trying to invert that nonlinear lookup table by hand would be tedious. Instead, we represent the 64-bit starting seed as a symbolic variable in the **Z3** constraint solver, simulate the bit shifts and table lookups symbolically, and require every known output bit to match. Z3 solves for the exact 64-bit starting seed in a few seconds, which we confirm by replaying the PRNG and checking all 24 tokens.

---

### 3. Breaking the Hidden DPF Keys

With the 64-bit PRNG seed in hand, we can replay the generator from the start and recover **both** parties' secret root seeds (`root0` and `root1`) for all 72 keys.

Why does having both root seeds break a DPF?
- A 32-bit DPF key defines a binary tree of depth 32 leading to one secret target slot $\alpha$.
- At each level of the tree, the public key contains "correction words" designed so that on the **wrong** branch ($b \neq \alpha_i$), both parties' states cancel out to the exact same value.
- Only on the **correct** branch ($b = \alpha_i$) do the two parties' states stay different.

So instead of guessing among $2^{32}$ possible slots, we start at the root with both `(root0, root1)` and test `0` vs. `1` at each of the 32 levels. Following whichever branch produces different states for the two parties recovers the secret slot $\alpha$ in just 32 steps.

---

### 4. Decrypting the Flag

For each of the 48 hidden keys (`24..71`):
1. Walk the DPF tree with both recovered root seeds to find its secret slot $\alpha$.
2. Evaluate both parties at $\alpha$ and XOR their outputs together to recover the 16-byte secret message.
3. Concatenate all 48 messages, hash them with `SHA-256`, expand that digest into a `SHAKE-256` keystream, and XOR it with the encrypted flag:

```text
bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}
```

---

## Files

- [solve.py](solve.py) — Full solver (runs lattice reduction, Z3 seed recovery, and DPF tree walk).
- [captured_session.json](captured_session.json) — Saved session data captured from the live challenge server.
- [fetch_challenge_data.py](fetch_challenge_data.py) — Helper script used to query the live server and save a session JSON.
- [challenge_server.py](challenge_server.py), [dpf.py](dpf.py), [prng.py](prng.py) — Original challenge server, DPF, and PRNG modules.

## Usage

Run the solver directly against the included [captured_session.json](captured_session.json):

```bash
python solve.py
```

Or capture a fresh instance and solve it:

```bash
python fetch_challenge_data.py HOST PORT my_capture.json
python solve.py my_capture.json
```

---

## Takeaways

- **Shared moduli amplify small approximations:** Even with 1016 bits of noise per sample, 24 samples sharing the same hidden modulus give lattice reduction enough structure to recover every multiplier cleanly.
- **Never share a weak PRNG across independent secrets:** Reusing one 64-bit generator for both public hints and private DPF root seeds meant breaking the hints immediately compromised every hidden key.
