# Last_Voyage (Hardware)

**What it was:** A satellite LRPT CADU recording interleaved APID 70 telemetry beacons (each holding a 39-byte `O7V3` sealed payload) with three-packet APID 71 ASN.1 DER PBES2 parameter blocks.

**How we broke it:** Reassembling the APID 71 DER payloads without clipping across packet boundaries preserved the full 16-byte PBKDF2 salt (`...16f4` rather than a bogus `...1600`), allowing the A1Z26-decoded passphrase (`ALXNSTFJACUXSMJ`) and 600,000-iteration PBKDF2-SHA256 key to authenticate and decrypt the beacon payload via AES-256-GCM.

## Usage

Requires the CADU parser helper `cadu_pbes2.py` in the working directory and the decoded LRPT CADU stream (for example, `meteor_m2-x_lrpt.cadu` produced from the challenge audio/baseband):

```bash
python solve.py --cadu meteor_m2-x_lrpt.cadu
```
