# Last_Voyage

- **Category:** Hardware
- **Points:** 100
- **Flag:** `bi0sctf{r37urn_t0_er1d}`

---

## Overview

We are given a 180 MB stereo audio file (`last_voyage.wav`) described as a fragmented transmission intercepted from an unidentified spacecraft.

Playing it sounds like pure static—because it is not audio at all. It is a **raw radio recording (SDR I/Q baseband)** from a weather-satellite-style downlink. Decoding the radio signal produces both a **starfield image** carrying the passphrase and a **packetized telemetry stream** containing the encrypted flag.

```text
  last_voyage.wav (radio I/Q recording)
         │
         ▼  Demodulate with SatDump (Meteor-M LRPT)
         ├──► Decoded image        ──► starfield clue + number list ──► passphrase
         └──► Telemetry stream     ──► Beacon packets (channel 70)  ──► ciphertext + tag
                                   └──► Parameter packets (channel 71) ──► salt, nonce, AAD
                                                                               │
                                                                               ▼
                                                                 PBKDF2 + AES-GCM ──► flag
```

---

## Step-by-Step Walkthrough

### 1. Recognizing the WAV File as Radio Data

A few quick checks show why `last_voyage.wav` is radio baseband data rather than sound:
- **Stereo I/Q format:** Software-Defined Radios (SDRs) save radio waves in standard stereo `.wav` files by storing the **In-phase (I)** signal on the left channel and the **Quadrature (Q)** signal on the right channel—essentially the $(x, y)$ coordinates of a rotating radio carrier sampled at 288,000 samples per second.
- **Header & spectrum clues:** Metadata inside the WAV header points to a center frequency around `137.8–137.9 MHz` (the VHF weather-satellite band), and the signal's ~96 kHz-wide QPSK spectrum matches a **Meteor-M LRPT** satellite downlink.

---

### 2. Demodulating the Signal & Finding the Passphrase

Running the open-source satellite decoder [SatDump](https://www.satdump.org/) on the recording recovers both the raw telemetry stream (a `.cadu` file) and the satellite's camera images:

```bash
satdump meteor_m2-x_lrpt baseband last_voyage.wav out \
  --samplerate 288000 --baseband_format s16 --fill_missing
```

Instead of clouds, the decoded images show a synthetic starfield with an overlay:

```text
ORION-7 · IDX SEQ
LAST KNOWN FIX
ANOMALY: ORION-7
KEY = I+II+III

SEQ I:   1, 12, 24, 14, 19, 20, 6, 10, 1
SEQ II:  3, 21, 24
SEQ III: 19, 13, 10
```

All 15 numbers lie between `1` and `24`. Concatenating sequences `I + II + III` and mapping each number to its alphabet letter (`1 -> A`, `2 -> B`, ..., `26 -> Z`) gives the passphrase:

```text
ALXNSTFJACUXSMJ
```

---

### 3. Parsing the Telemetry Packets (and Avoiding a Framing Trap)

Inside the decoded `.cadu` telemetry file, data is multiplexed into **CCSDS packets**. Each packet starts with a 6-byte header specifying a channel ID (**APID**), sequence flags, and payload length:

- **Channel 64:** Normal image pixels.
- **Channel 70 (Beacons):** Repeated 62-byte packets tagged with `O7V3` that carry the encrypted flag.
- **Channel 71 (Encryption parameters):** Four times during the pass, a beacon packet is followed immediately by **three channel-71 packets** (`53 + 53 + 51 = 157` bytes total) holding an ASN.1 DER structure with all the decryption settings:
  - **Key derivation:** `PBKDF2-HMAC-SHA256`, `600,000` iterations, a 16-byte salt, and a 32-byte key length.
  - **Cipher:** `AES-256-GCM` with a 12-byte nonce, associated data (`ORION-7|LAST-VOYAGE|V3.1|APID=70`), and a slice pointer `(70, 21, 39)` pointing to bytes `[21:60]` of the channel-70 beacon (23 bytes of ciphertext + 16-byte authentication tag).

> **Important Pitfall — Respect Packet Boundaries:** Because the 157-byte parameter block is split across three separate packets, each chunk is preceded by its own 6-byte packet header. Splicing bytes out of the raw file using guessed offsets can accidentally pull a header byte into the 16-byte PBKDF2 salt (corrupting every derived key) or misread the start of the next image packet as ciphertext. Parsing each 6-byte packet header cleanly keeps every byte intact.

---

### 4. Deriving the Key & Decrypting the Flag

Feeding the A1Z26 passphrase (`ALXNSTFJACUXSMJ`), the reassembled salt, and the AES-GCM parameters into `PBKDF2-HMAC-SHA256` and `AES-256-GCM` authenticates all four beacon/parameter groups and reveals the flag:

```text
bi0sctf{r37urn_t0_er1d}
```

---

## Usage

First demodulate `last_voyage.wav` into `meteor_m2-x_lrpt.cadu` using SatDump (Step 2), then run [solve.py](solve.py):

```bash
python solve.py --cadu meteor_m2-x_lrpt.cadu
```

---

## Takeaways

- **Unexplained `.wav` files in hardware challenges are often SDR captures:** Checking the sample rate, channel correlation, and WAV metadata quickly distinguishes I/Q radio data from audio.
- **Always parse protocol headers:** Never carve multi-packet data structures with hardcoded byte offsets—even a 1-byte framing error in a PBKDF2 salt invalidates the entire decryption key.
