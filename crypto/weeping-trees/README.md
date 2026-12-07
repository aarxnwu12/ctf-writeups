# Weeping Trees

- **Category:** Crypto
- **Points:** 100
- **Flag:** `bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}`

---

## Overview

We are given the source code of a remote service (`chall.py`, `dpf.py`, `prng.py`) that exposes an interactive menu with **72 Distributed Point Function (DPF) keys**, **24 noisy integer tokens**, and an **encrypted flag**.

The service splits the 72 DPF instances ("voices") into two groups:
- **Voices `0..23` ("flagged"):** we are given both their DPF keys and 24 noisy tokens derived from the PRNG.
- **Voices `24..71` ("silenced"):** we are given only their DPF keys, and the SHA-256 hash of their 48 hidden messages seals the flag.

At first glance, each DPF key only exposes the public correction words (`cws`, `cw_last`) and hides both parties' secret root seeds (`root0`, `root1`). However, all 72 root seeds and all 24 tokens are generated from a **single 64-bit PRNG seed**. If we can work backwards from the 24 noisy tokens to that 64-bit seed, we can replay the entire PRNG locally and unlock every hidden DPF message.

```text
  64-bit PRNG Seed
         │
         ├──► 24 echoes ──► hidden inside 24 noisy tokens ──► (1) LLL recovers q_i
         │                                                 ──► (2) Z3 recovers seed
         │
         └──► 72 DPF root pairs (root0, root1)
                                                           ──► (3) Replay PRNG
                                                           ──► (4) Walk DPF trees for alpha & msg
                                                           ──► (5) SHA-256 + SHAKE-256 decrypts flag
```

---

## Step-by-Step Walkthrough

### 1. Recovering the Hidden Multipliers (`q_i`) with Lattice Reduction

For each of the 24 flagged voices, the service builds a secret 128-bit integer $q_i$ and hides it inside a public token:

$$\text{token}_i = M \cdot q_i + r_i$$

Here:
- $M$ is a fixed, unknown 1024-bit odd modulus shared across all 24 tokens.
- $q_i$ is 128 bits long, with its highest bit set to `1` and the next 32 bits carrying an output ("echo") from the PRNG.
- $r_i$ is random 1016-bit noise ($r_i < 2^{1016}$).

Because the noise $r_i$ is much smaller than $M \cdot q_i$ (roughly $2^{1016}$ vs. $2^{1152}$), the ratio between any two tokens closely approximates the ratio between their multipliers:

$$\frac{\text{token}_i}{\text{token}_0} \approx \frac{q_i}{q_0} \implies q_0 \cdot \text{token}_i - q_i \cdot \text{token}_0 = q_0 r_i - q_i r_0$$

Notice how small the right-hand side is (~1144 bits) compared to the individual products (~1280 bits). Finding small integers $(q_0, q_1, \dots, q_{23})$ that make those combinations small is a classic **Simultaneous Diophantine Approximation (SDA)** problem.

By constructing a $24 \times 24$ integer lattice scaled by $R \approx 2^{1016}$ and running **LLL** (`sympy.Matrix.lll()`), a short basis vector directly reveals all 24 multipliers $q_i$. Since we know every true $q_i$ must be exact 128-bit numbers (`bit_length == 128`), we can immediately filter out spurious lattice vectors.

---

### 2. Recovering the 64-bit PRNG Seed with Z3

From each recovered $q_i$, we extract bits `95..126` — the top **32 bits** of a 40-bit PRNG output `echo_i = rng.getint(40)`. (The remaining 8 bits are discarded by the server, so each token gives us 32 consecutive keystream bits spaced 40 clocks apart.)

Looking at `prng.py`, the generator is a **64-bit LFSR** filtered through a nonlinear 5-bit boolean lookup table (`F_TT`):
- Each clock outputs 1 bit from 5 tapped positions of the 64-bit state.
- Then the state shifts and feeds back a linear XOR of 4 taps.

Because the state transition is purely linear over $\text{GF}(2)$ and the output filter only looks at 5 bits at a time, we can model the 64-bit initial state as a symbolic `BitVec("S", 64)` in **Z3** and add constraints for the known output bits across the 24 echoes (`24 * 32 = 768` bits of information for a 64-bit unknown). Z3 solves for the exact 64-bit seed in a few seconds, which we double-check by replaying `PRNG` and confirming all 24 truncated echoes match.

---

### 3. Breaking the Hidden DPF Keys

Once we know the PRNG seed, we can replay the exact sequence of `rng.getint(40)` and `rng.getbytes(16)` calls to reconstruct **both** root seeds `(root0, root1)` for all 72 DPF keys.

Normally, a 2-party Distributed Point Function keeps the target index $\alpha \in [0, 2^{32})$ secret because each party only holds *one* root seed (`root0` or `root1`), and every tree node looks pseudorandom on its own.

However, holding **both** `root0` and `root1` breaks that privacy completely:
1. A DPF encodes a binary tree of depth $D = 32$ leading to the secret index $\alpha$.
2. At each level $i$, the correction words (`cws[i]`) are constructed so that for the **wrong** child bit $b \neq \alpha_i$, both parties' next seeds cancel out to the exact same value (`n0[0] == n1[0]`).
3. For the **correct** child bit $b = \alpha_i$, the two parties stay different (`n0[0] != n1[0]`).

So instead of brute-forcing $2^{32}$ inputs, we simply step both parties down both branches (`0` and `1`) at each of the 32 levels and follow whichever branch diverges. That recovers each hidden voice's slot $\alpha$ in just $2 \times 32 = 64$ evaluations.

---

### 4. Decrypting the Flag

For each of the 48 hidden voices (`24..71`):
1. Walk the DPF tree with `(root0, root1)` to recover its target slot $\alpha_i$.
2. Evaluate Party 0 and Party 1 at $\alpha_i$, then XOR their shares (`m0 ^ m1`) to recover the 16-byte message.
3. Concatenate all 48 messages, hash with `SHA-256`, expand a `SHAKE-256` keystream, and XOR with the sealed ciphertext to recover the flag:

```text
bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}
```

---

## Usage

Place the challenge-provided `dpf.py` and `prng.py` modules in the same directory alongside a captured session JSON (`tokens`, `keys`, `enc`), then run:

```bash
python solve.py capture.json
```

---

## Takeaways

- **Approximation attacks on shared-modulus multiples:** Even when noise is huge (1016 bits), having dozens of samples sharing the same hidden modulus lets LLL recover all small multipliers simultaneously.
- **Keep PRNG streams isolated:** Reusing one PRNG for both leaked hints and DPF root seeds meant recovering the seed immediately collapsed the secrecy of the DPF keys.
