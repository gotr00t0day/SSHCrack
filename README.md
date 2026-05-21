# ssh_crack.py

SSH private key passphrase cracker that uses **paramiko** to test passphrases directly against the key file — no hash extraction step, no format conversion, no cipher compatibility issues.

Works where `ssh2john` + `john`/`hashcat` fail (e.g. `aes256-ctr` cipher returning "Token length exception" or "cipher value not supported").

**Author:** c0d3Ninja

---

## Why this instead of john/hashcat?

| Tool | Approach | Fails on |
|------|----------|----------|
| ssh2john + john | Extracts hash, cracks offline | Unsupported cipher types (`aes256-ctr`, newer formats) |
| hashcat -m 22921 | Hash-based cracking | Token length exceptions, format mismatches |
| **ssh_crack.py** | Passes passphrase directly to OpenSSH parser | Nothing — cipher is handled by the library |

---

## Requirements

```bash
pip3 install paramiko
```

Python 3.8+

---

## Usage

```bash
python3 ssh_crack.py <key> <wordlist> [options]
```

### Arguments

| Argument | Description |
|----------|-------------|
| `key` | Path to the encrypted SSH private key |
| `wordlist` | Path to wordlist file (one passphrase per line) |
| `--threads N` | Number of worker threads (default: `8`) |
| `--encoding` | Wordlist encoding (default: `utf-8`) |

---

## Examples

**Basic usage:**
```bash
python3 ssh_crack.py id_rsa ~/Downloads/rockyou.txt
```

**Increase threads for faster cracking (recommended on modern hardware):**
```bash
python3 ssh_crack.py id_rsa ~/Downloads/rockyou.txt --threads 32
```

**Non-UTF-8 wordlist:**
```bash
python3 ssh_crack.py id_rsa wordlist.txt --encoding latin-1
```

---

## Output

```
  SSH Key Cracker

[*] Key    : id_rsa
[*] List   : /Downloads/rockyou.txt  (14,344,391 words)
[*] Threads: 32

  12.5%  'password123'

[+] Passphrase found: s3cr3tpassword
[+] SSH command     : ssh -i id_rsa user@target
```

Progress is printed every 5,000 attempts. Once found, cracking stops immediately across all threads.

If the key has **no passphrase**, it reports that instantly without touching the wordlist.

---

## Supported Key Types

Automatically detects and tries all available key types in your paramiko version:

- RSA (`id_rsa`)
- Ed25519 (`id_ed25519`)
- ECDSA (`id_ecdsa`)
- DSA/DSS (`id_dsa`)

---

## Tips

- Use `--threads 32` or higher on multi-core machines — paramiko's key parsing releases the GIL so threading scales well
- `rockyou.txt` covers most CTF/HTB passphrases; if it misses, try rules-based mutations with `hashcat --stdout -r best64.rule wordlist.txt > mutated.txt` then feed that to this tool
- Combine with `camaleon_lfi.py` to pull the key off the target first, then crack locally
