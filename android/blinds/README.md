# Blinds (Android)

**What it was:** An Android vault APK hid the flag across two runtime-hooked layers: a QuickJS Frida gadget overriding Java shuffling/masking and a native library (`libblinds.so`) installing PLT hooks on `srand`, `rand`, `srandom`, `random`, and `memcmp` in `JNI_OnLoad`.

**How we broke it:** Inverting the QuickJS gadget's row/column permutation and signed-byte feedback mask against `RAW_KEY_SEED` yielded the 16-byte prefix, while feeding `checksum ^ 0x5eed1234` (`0x616700F1`) into the hooked PRNG unlocked fixed `.rodata` tables whose affine transform, Fisher–Yates shuffle, and bidirectional prefix sums inverted directly into the 28-byte suffix.

## Usage

Requires the challenge-provided `blinds.apk` (from which `lib/x86_64/libblinds.so` is read directly):

```bash
python solve.py blinds.apk
```
