# Blinds

- **Category:** Android
- **Points:** 100
- **Flag:** `bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}`

---

## Overview

> *"Clown blinds, jokers lie, fools follow."*

We are given a single Android package, `blinds.apk`. At first glance it looks like a standard key-checking vault app, but as the description hints, almost everything on the surface lies:
- The Java UI ignores whether your input is right or wrong and always shows the same decoy message.
- Reversing the Java validator produces a **fake flag** (`bios{th1s_w4s_diff1cult}`).
- Even the unhooked path inside the native library is a decoy.

Looking deeper into the APK's `lib/` folder reveals that the real flag is split across **two runtime-hooked layers** — neither half works on its own, and concatenating them forms the complete flag.

```text
  blinds.apk
    ├── Java (VaultEngine)           ──► decoy flag (bios{th1s_w4s_diff1cult})
    ├── Frida Gadget (QuickJS script)──► overrides Java check ──► first 16 bytes
    └── Native (libblinds.so)        ──► JNI_OnLoad PLT hooks ──► last 28 bytes
```

---

## Step-by-Step Walkthrough

### 1. Recon & Spotting the Decoys

Decompiling `classes*.dex` shows `VaultEngine.validateBuffer`, which pads a 50-byte buffer, shuffles it with `ShuffleCore.mix_bytes` using a fixed `java.util.Random` seed, masks it with `Sealer.apply_mask`, and compares the result against a hardcoded 50-byte array (`RAW_KEY_SEED`).

If you invert those Java methods directly, you get `bios{th1s_w4s_diff1cult}` — which the platform rejects. Checking the APK's native libraries explains why: alongside `libblinds.so`, the APK bundles **Frida Gadget** (`libfridagadget.config.so` and `libfridagadget.script.so`) configured to execute a QuickJS bytecode payload at startup.

---

### 2. First Half — Reversing the Frida QuickJS Gadget

`libfridagadget.config.so` loads `libfridagadget.script.so` using Frida's QuickJS runtime (`qjs`). Disassembling the 971-byte QuickJS bytecode reveals that it hooks `ShuffleCore.mix_bytes` and `Sealer.apply_mask` before the Java code ever runs, completely ignoring their `Random` seed arguments:

1. **`mix_bytes` override:** Treats the 50-byte buffer as a $5 \times 10$ grid and permutes its rows and columns using fixed lookup orders (`ROWS = [2, 4, 1, 3, 0]`, `COLS = [7, 2, 9, 0, 5, 1, 8, 4, 6, 3]`).
2. **`apply_mask` override:** Walks each byte $i = 0 \dots 49$, XORs it with a permuted entry of `KeySchedule.MASK_TABLE` at index `(17 * i + 9) % 50`, and adds the previous output byte (interpreted as a signed 8-bit integer, starting from `57`) modulo 256.

Both steps are straightforward to invert against `RAW_KEY_SEED`:
- Subtract `prev` modulo 256 and XOR with `MASK_TABLE[(17 * i + 9) % 50]` to undo `apply_mask`.
- Route each byte back to its original `(row, col)` index to undo `mix_bytes`.

Trimming trailing null bytes gives the **first 16 bytes** of the flag:

```text
bi0s{ly1ng_ey3s_
```

Notice there is no closing brace `}` — this is only the prefix.

---

### 3. Second Half — Unraveling the Native `JNI_OnLoad` PLT Hooks

Next, we inspect `lib/x86_64/libblinds.so`. In `JNI_OnLoad`, the library XOR-decodes several function and class names (`srand`, `rand`, `srandom`, `random`, `memcmp`, and `MainActivity.run`), registers the native `run(String, int, int)` method, and installs **PLT hooks** on those five libc functions.

Here is how the trap works:
1. Java calls `run()` with an application checksum (`0x3F8A12C5`) and the validation result (`0x13370000` on success).
2. Inside `run()`, the native code calls `srand(checksum ^ 0x5eed1234)`.
3. Normally, `srand`/`rand`/`srandom`/`random`/`memcmp` would execute standard bionic libc code — which uses a decoy `.rodata` target. **However**, when the hooked `srand` sees that exact trigger seed (`0x616700F1`), it enables a hidden **"special mode"**:
   - `rand()` and `random()` stop returning libc PRNG values and instead return deterministic values derived from a 16-byte `.rodata` key XORed with fixed `.rodata` tables.
   - `memcmp()` ignores the normal comparison target and compares the 50-byte buffer against an XOR-encrypted target in `.rodata` (`ct[i] ^ key[i & 15]`).

With the hook behavior modeled, the forward transformation inside `run()` on the 50-byte input buffer consists of five invertible steps:
1. XOR each byte `i` with `(validateResult & 0xFF) >> (i & 3)` (all zero when `validateResult == 0x13370000`).
2. Fisher–Yates shuffle across `i = 50..2` using `rand() % i`.
3. XOR each byte with `random() & 0xFF`.
4. Byte-wise affine map modulo 256: `x -> (x * (-0x69) + (i ^ 0xA5)) mod 256`.
5. Forward prefix sums (`buf[i] += buf[i - 1]`), followed by backward prefix sums (`buf[i] += buf[i + 1]`).

Running those five operations in reverse against the hooked `memcmp` target recovers the **remaining 28 bytes** of the flag:

```text
ly1ng_n4t1v3_plt_1n_4ndr01d}
```

---

### 4. Putting Both Halves Together

Concatenating the QuickJS gadget prefix and the native hook suffix yields the full 44-byte flag:

```text
bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}
```

---

## Usage

Requires `blinds.apk` from the challenge handout (`solve.py` extracts `lib/x86_64/libblinds.so` directly from the APK):

```bash
python solve.py blinds.apk
```

---

## Takeaways

- **Watch out for decoy layers:** When an Android challenge includes a Frida gadget or native hooks, the clean Java code is often a deliberate distraction.
- **Check `.rodata` and `JNI_OnLoad` early:** Runtime PLT hooks on standard libc functions like `srand`/`rand`/`memcmp` can completely change program behavior based on a single trigger seed.
