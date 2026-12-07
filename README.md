# bi0sCTF 2026 Writeups

Writeups, supporting artifacts, and runnable solve scripts from **bi0sCTF 2026** (Team **Azezify** — 86th globally, 14 solves).

Each challenge folder includes a beginner-friendly walkthrough, clearly named helper scripts, and the extracted data needed to run `python solve.py` directly out of the box.

## Challenges

| Challenge | Category | Key Concepts | Writeup |
|---|---|---|---|
| **Weeping Trees** | Crypto | Lattice reduction (LLL), LFSR state recovery (Z3), Distributed Point Function (DPF) inversion | [crypto/weeping-trees/](crypto/weeping-trees/) |
| **Blinds** | Android | Frida QuickJS bytecode reversing, JNI `PLT` hooking, invertible cipher pipeline | [android/blinds/](android/blinds/) |
| **Last_Voyage** | Hardware | SDR baseband demodulation (Meteor-M LRPT), CCSDS packet parsing, PBKDF2 + AES-GCM | [hardware/last-voyage/](hardware/last-voyage/) |

## Setup

All solve scripts target Python 3.10+. Install the shared dependencies once from the repository root:

```bash
pip install -r requirements.txt
```

Then run any challenge's solver from its folder:

```bash
python solve.py
```

## Repository Layout

```text
.
├── README.md
├── requirements.txt
├── android/
│   └── blinds/
│       ├── README.md
│       ├── solve.py
│       ├── part1_javascript_hook.py
│       ├── part2_native_hooks.py
│       ├── native_library.so
│       └── quickjs_hook_disassembly.txt
├── crypto/
│   └── weeping-trees/
│       ├── README.md
│       ├── solve.py
│       ├── fetch_challenge_data.py
│       ├── captured_session.json
│       ├── challenge_server.py
│       ├── dpf.py
│       └── prng.py
└── hardware/
    └── last-voyage/
        ├── README.md
        ├── solve.py
        ├── inspect_packets.py
        ├── decoded_telemetry.cadu
        ├── decoded_starfield.png
        └── signal_spectrogram.png
```

## Commands

Run everything directly from the repository root after installing `requirements.txt`:

```bash
# Install dependencies
pip install -r requirements.txt

# Weeping Trees (Crypto)
python crypto/weeping-trees/solve.py

# Blinds (Android)
python android/blinds/part1_javascript_hook.py   # First half
python android/blinds/part2_native_hooks.py      # Second half
python android/blinds/solve.py                   # Full flag

# Last_Voyage (Hardware)
python hardware/last-voyage/inspect_packets.py   # Inspect packet structure
python hardware/last-voyage/solve.py             # Decrypt flag
```
