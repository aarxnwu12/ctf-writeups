# Last_Voyage

- **Category:** Hardware
- **Points:** 100
- **Flag:** `bi0sctf{r37urn_t0_er1d}`

---

## Overview

We are given a 180 MB stereo `.wav` recording (`last_voyage.wav`) described as an intercepted deep-space transmission whose contents are fragmented and unreadable.

Playing the file sounds like broadband static — because it isn't audio at all. It is a **raw SDR complex-baseband IQ recording** of a weather-satellite-style **Meteor-M LRPT** downlink. Inside the demodulated telemetry stream lie both a visual clue (for the passphrase) and an encrypted payload protected with **PBKDF2-SHA256 + AES-256-GCM**.

```text
  last_voyage.wav (288 kSa/s IQ baseband)
         │
         ▼  SatDump (Meteor-M2-x LRPT demodulator)
         ├──► MSU-MR images   ──► starfield overlay + A1Z26 sequences ──► passphrase
         └──► LRPT CADU stream
                ├──► APID 70 beacons (magic "O7V3") ──► ciphertext + GCM tag
                └──► APID 71 packets (3-part DER)   ──► salt, nonce, AAD, slice pointer
                                                             │
                                                             ▼
                                                PBKDF2-SHA256 + AES-256-GCM ──► flag
```

---

## Step-by-Step Walkthrough

### 1. Recognizing the Signal as SDR IQ Baseband

Inspecting `last_voyage.wav` reveals why treating it as audio fails:
- **Sample rate & channels:** 288,000 Hz, 16-bit stereo PCM. The left and right channels are uncorrelated but have identical power — classic **I/Q (In-phase / Quadrature)** baseband samples.
- **Metadata (`auxi` chunk):** The WAV header embeds an SDR center frequency around `137.8–137.9 MHz`, right in the 137 MHz weather-satellite VHF band.
- **Spectrum & modulation:** A flat ~96 kHz complex baseband with constant-envelope QPSK diagonals — the exact footprint of **72 kbaud Meteor-M LRPT** (`RRC α ≈ 0.35`).

---

### 2. Demodulating with SatDump & Decoding the Starfield Passphrase

Running [SatDump](https://www.satdump.org/) against the baseband recording decodes both the raw CCSDS CADU frame stream (`meteor_m2-x_lrpt.cadu`) and the `MSU-MR` image channels:

```bash
satdump meteor_m2-x_lrpt baseband last_voyage.wav out \
  --samplerate 288000 --baseband_format s16 --fill_missing
```

Instead of Earth clouds, the decoded `MSU-MR` images show a synthetic starfield with an overlay:

```text
ORION-7 · IDX SEQ
LAST KNOWN FIX
ANOMALY: ORION-7
KEY = I+II+III

SEQ I:   1, 12, 24, 14, 19, 20, 6, 10, 1
SEQ II:  3, 21, 24
SEQ III: 19, 13, 10
```

All 15 numbers fall in `1..24`. Concatenating `I + II + III` and applying a standard **A1Z26** substitution (`1 -> A`, `2 -> B`, ...) yields the passphrase:

```text
ALXNSTFJACUXSMJ
```

---

### 3. Parsing the CCSDS Stream & Avoiding a Framing Pitfall

The `meteor_m2-x_lrpt.cadu` file consists of 1024-byte CADU frames carrying multiplexed **CCSDS space packets** (each prefixed by a 6-byte primary header encoding the packet's `APID`, sequence flags, and payload length):

- **APID 64:** Normal MSU-MR image data.
- **APID 70 (Beacons):** Repeated 62-byte telemetry packets marked with the magic bytes `O7V3`. Each clean copy holds the exact same encrypted payload.
- **APID 71 (Parameter blocks):** Four times during the pass, a beacon is immediately followed by **three APID 71 packets** (`53 + 53 + 51 = 157` bytes total) carrying an **ASN.1 DER-encoded PBES2** structure.

Parsing the DER block extracts everything needed for decryption:
- **KDF:** PBKDF2-HMAC-SHA256, `600,000` iterations, 16-byte salt, 32-byte output key.
- **Cipher:** AES-256-GCM with a 12-byte nonce and 16-byte authentication tag.
- **AAD (Associated Data):** `ORION-7|LAST-VOYAGE|V3.1|APID=70`.
- **Payload pointer:** `(APID=70, offset=21, length=39)`, telling us that bytes `[21:60]` of the APID 70 beacon hold the 23-byte ciphertext plus 16-byte GCM tag.

> **Watch out for packet boundaries:** Because the 157-byte DER structure is split across three APID 71 packets, each fragment is preceded by a 6-byte CCSDS header. Splicing raw bytes from the CADU file using hardcoded offsets can easily clip a header byte into the 16-byte PBKDF2 salt (silently breaking key derivation), or mistake the next APID 64 image packet for ciphertext. Parsing each CCSDS packet header explicitly avoids both errors.

---

### 4. Deriving the Key & Decrypting

With the passphrase `ALXNSTFJACUXSMJ` and the properly reassembled DER parameters, PBKDF2-HMAC-SHA256 derives the 256-bit key and AES-256-GCM authenticates and decrypts all four beacon/parameter groups cleanly:

```text
bi0sctf{r37urn_t0_er1d}
```

---

## Usage

First demodulate `last_voyage.wav` into `meteor_m2-x_lrpt.cadu` using SatDump (see Step 2), then run the self-contained solver:

```bash
python solve.py --cadu meteor_m2-x_lrpt.cadu
```

---

## Takeaways

- **Check WAV headers and IQ statistics early:** An unfamiliar `.wav` in a hardware/RF challenge is often an SDR baseband capture rather than audio.
- **Respect protocol framing:** Always parse packet headers (`APID`, flags, length) instead of slicing multi-packet payloads by hand — a single off-by-one byte in a PBKDF2 salt invalidates every derived key.
