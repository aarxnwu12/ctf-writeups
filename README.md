# bi0sCTF 2026 Writeups

Writeups and standalone solve scripts from **bi0sCTF 2026** (Team **Azezify** — 86th globally, 14 solves).

Each folder contains a step-by-step writeup explaining how the challenge works, how we analyzed it from first principles, and a Python script to reproduce the flag.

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

Individual challenge READMEs list any challenge-provided files (such as APKs, captures, or handout modules) needed to run each script.

## Repository Layout

```text
.
├── README.md
├── requirements.txt
├── android/
│   └── blinds/
│       ├── README.md
│       └── solve.py
├── crypto/
│   └── weeping-trees/
│       ├── README.md
│       └── solve.py
└── hardware/
    └── last-voyage/
        ├── README.md
        └── solve.py
```
