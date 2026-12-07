# Blinds

- **Category:** Android
- **Points:** 100
- **Flag:** `bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}`

---

## Overview

> *"Clown blinds, jokers lie, fools follow."*

We are given a single Android app (`blinds.apk`) that looks like a simple password vault. However, as the prompt hints, the obvious code paths are decoys:
- The UI ignores whether your input passes and always displays the same dummy message.
- Reversing the Java password checker produces a **fake flag** (`bios{th1s_w4s_diff1cult}`).
- Even the default code path inside the app's native C library is a decoy.

When you inspect the app's native libraries folder, you discover why: the real flag is split into **two halves** hidden behind two runtime hooking mechanisms—a **Frida Gadget** (JavaScript hooks) and **native PLT hooks** inside C code. Neither half is valid alone; joining them gives the flag.

```text
  blinds.apk
    ├── Java validator              ──► decoy flag (bios{th1s_w4s_diff1cult})
    ├── Bundled Frida JavaScript    ──► overrides Java check ──► first 16 bytes
    └── Native C library hooks      ──► overrides C functions ──► last 28 bytes
```

---

## Step-by-Step Walkthrough

### 1. Recon & Spotting the Decoys

If you decompile the Android app's Java code, you find a straightforward checker: it pads your input to 50 bytes, shuffles it with `java.util.Random`, applies a byte mask, and compares the result to a hardcoded 50-byte target array. Inverting that Java code gives `bios{th1s_w4s_diff1cult}`, which is rejected by the scoreboard.

Checking the native library folder inside the APK reveals two surprises:
1. Alongside the app's own native library (`libblinds.so`), the APK bundles **Frida Gadget**—a runtime toolkit configured to execute a compiled JavaScript (QuickJS) script automatically when the app starts.
2. The native library itself installs runtime hooks when loaded.

---

### 2. First Half — Reversing the Hidden JavaScript Hook

On startup, the bundled Frida Gadget loads a small compiled JavaScript payload that silently replaces the Java shuffle and mask methods before they ever run, completely ignoring their `Random` seeds:

1. **Grid permutation:** It treats the 50-byte input as a $5 \times 10$ grid and rearranges the bytes using a fixed row order and column order.
2. **Feedback mask:** For each byte, it XORs with an entry from a 50-byte lookup table and adds the previous output byte (treated as a signed 8-bit integer, starting at `57`) modulo 256.

Both steps are completely reversible. Walking backwards from the hardcoded Java target array undoes the feedback mask and puts every byte back into its original grid cell, revealing the **first 16 bytes** of the real flag:

```text
bi0s{ly1ng_ey3s_
```

Notice there is no closing `}`—that means the second half lives somewhere else.

---

### 3. Second Half — Unraveling the Native C Hooks

Next, we disassemble the app's native library (`libblinds.so`).

> **What is a PLT hook?** When compiled C/C++ code calls standard library functions like `rand()` or `memcmp()`, it jumps through a lookup table called the **Procedure Linkage Table (PLT)**. By overwriting entries in that table when the library first loads (`JNI_OnLoad`), a program can quietly redirect standard functions to its own custom wrappers.

That is exactly what happens here:
1. The Java layer computes an app checksum and passes it into the native checker, which seeds the C random generator with `srand(checksum ^ 0x5eed1234)`.
2. Normally, `rand()`, `random()`, and `memcmp()` would use standard Android libc behavior—which compares against a decoy array.
3. **However**, the library's PLT hooks watch for that exact `srand()` seed. When triggered, they switch into a hidden mode:
   - `rand()` and `random()` stop generating normal random numbers and instead return deterministic values read from secret tables stored inside the binary's read-only data.
   - `memcmp()` ignores the decoy array and compares against an encrypted 50-byte target instead.

With the hooked behavior modeled, the native checker runs five invertible steps on the 50-byte buffer:
1. XOR each byte with a bit-shifted validation flag (all zeros on a valid run).
2. Fisher–Yates shuffle using the hooked `rand()`.
3. XOR each byte with the hooked `random()`.
4. Multiply-and-add modulo 256 (`x -> x * (-0x69) + (i ^ 0xA5) mod 256`).
5. Two passes of cumulative byte sums (forward, then backward).

Reversing those five steps against the hooked `memcmp()` target recovers the **remaining 28 bytes**:

```text
ly1ng_n4t1v3_plt_1n_4ndr01d}
```

---

### 4. Combining Both Halves

Joining the JavaScript hook prefix and the native hook suffix gives the full 44-byte flag:

```text
bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}
```

---

## Files

- [solve.py](solve.py) — Full solver combining both halves.
- [part1_javascript_hook.py](part1_javascript_hook.py) — Recovers the first half by reversing the Frida QuickJS hook.
- [part2_native_hooks.py](part2_native_hooks.py) — Recovers the second half by reversing the native C PLT hooks.
- [native_library.so](native_library.so) — Extracted x86_64 native library (`libblinds.so`) from the APK.
- [quickjs_hook_disassembly.txt](quickjs_hook_disassembly.txt) — Disassembly of the bundled QuickJS hook script.

## Usage

Run the full solver directly using the included [native_library.so](native_library.so) (or pass your own `blinds.apk`):

```bash
python solve.py
```

You can also inspect each layer separately:

```bash
python part1_javascript_hook.py
python part2_native_hooks.py
```

---

## Takeaways

- **Don't trust the first decompiled check:** Always inspect the APK's native libraries folder—bundled Frida gadgets can silently rewrite Java logic at runtime.
- **Watch `JNI_OnLoad` and `memcmp`:** Overwriting PLT entries for standard C functions like `srand`, `rand`, and `memcmp` is a common way to hide real verification logic behind an innocent-looking binary.
