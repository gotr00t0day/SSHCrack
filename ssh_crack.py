#!/usr/bin/env python3
"""
SSH Private Key Passphrase Cracker
Uses paramiko to test passphrases directly — no hash extraction needed,
works regardless of cipher type (aes256-ctr, aes128-cbc, etc.)

Author: c0d3Ninja
Usage:
    python3 ssh_crack.py id_rsa ~/Downloads/rockyou.txt
    python3 ssh_crack.py id_rsa ~/Downloads/rockyou.txt --threads 16
    python3 ssh_crack.py id_rsa ~/Downloads/rockyou.txt --threads 16 --keytype ed25519
"""

import argparse
import io
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

banner = """
  ██████   ██████  ██░ ██     ▄████▄   ██▀███   ▄▄▄       ▄████▄   ██ ▄█▀
▒██    ▒ ▒██    ▒ ▓██░ ██▒   ▒██▀ ▀█  ▓██ ▒ ██▒▒████▄    ▒██▀ ▀█   ██▄█▒ 
░ ▓██▄   ░ ▓██▄   ▒██▀▀██░   ▒▓█    ▄ ▓██ ░▄█ ▒▒██  ▀█▄  ▒▓█    ▄ ▓███▄░ 
  ▒   ██▒  ▒   ██▒░▓█ ░██    ▒▓▓▄ ▄██▒▒██▀▀█▄  ░██▄▄▄▄██ ▒▓▓▄ ▄██▒▓██ █▄ 
▒██████▒▒▒██████▒▒░▓█▒░██▓   ▒ ▓███▀ ░░██▓ ▒██▒ ▓█   ▓██▒▒ ▓███▀ ░▒██▒ █▄
▒ ▒▓▒ ▒ ░▒ ▒▓▒ ▒ ░ ▒ ░░▒░▒   ░ ░▒ ▒  ░░ ▒▓ ░▒▓░ ▒▒   ▓▒█░░ ░▒ ▒  ░▒ ▒▒ ▓▒
░ ░▒  ░ ░░ ░▒  ░ ░ ▒ ░▒░ ░     ░  ▒     ░▒ ░ ▒░  ▒   ▒▒ ░  ░  ▒   ░ ░▒ ▒░
░  ░  ░  ░  ░  ░   ░  ░░ ░   ░          ░░   ░   ░   ▒   ░        ░ ░░ ░ 
      ░        ░   ░  ░  ░   ░ ░         ░           ░  ░░ ░      ░  ░   
                             ░                           ░           
                                                                c0d3Ninja
"""

try:
    import paramiko
except ImportError:
    print("[-] paramiko not installed. Run: pip3 install paramiko")
    sys.exit(1)


C = type("C", (), {
    "R": "\033[0m", "B": "\033[1m", "G": "\033[32m",
    "Y": "\033[33m", "r": "\033[91m", "C": "\033[36m", "D": "\033[2m",
})()

def _c(code, text):
    return f"{code}{text}{C.R}" if sys.stdout.isatty() else text

def ok(msg):   print(_c(C.G, "[+]") + " " + msg)
def bad(msg):  print(_c(C.r, "[-]") + " " + msg)
def info(msg): print(_c(C.C, "[*]") + " " + msg)
def warn(msg): print(_c(C.Y, "[!]") + " " + msg)


_candidates = ["RSAKey", "Ed25519Key", "ECDSAKey", "DSSKey", "DSAKey"]
KEY_TYPES = [getattr(paramiko, k) for k in _candidates if hasattr(paramiko, k)]


def try_passphrase(key_data: str, passphrase: bytes) -> bool:
    for klass in KEY_TYPES:
        try:
            klass.from_private_key(io.StringIO(key_data), password=passphrase)
            return True
        except paramiko.ssh_exception.SSHException:
            continue
        except Exception:
            continue
    return False


def crack(key_path: str, wordlist_path: str, threads: int, encoding: str):
    key_data = open(key_path).read()

    if try_passphrase(key_data, b""):
        ok("Key has NO passphrase!")
        return ""

    total = 0
    try:
        with open(wordlist_path, "rb") as f:
            for _ in f:
                total += 1
    except Exception:
        total = 0

    info(f"Key    : {key_path}")
    info(f"List   : {wordlist_path}" + (f"  ({total:,} words)" if total else ""))
    info(f"Threads: {threads}")
    print()

    found      = threading.Event()
    result     = [None]
    counter    = [0]
    counter_lk = threading.Lock()

    def worker(passphrase: bytes):
        if found.is_set():
            return None
        with counter_lk:
            counter[0] += 1
            n = counter[0]
        if n % 5000 == 0:
            pct = f"{n/total*100:.1f}%" if total else f"{n:,} tried"
            print(f"  {_c(C.D, pct)}  {passphrase.decode(encoding, errors='replace')!r:30s}",
                  end="\r")
        if try_passphrase(key_data, passphrase):
            found.set()
            result[0] = passphrase
            return passphrase
        return None

    with open(wordlist_path, "rb") as wf:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {}
            for raw in wf:
                if found.is_set():
                    break
                pw = raw.rstrip(b"\r\n")
                futures[pool.submit(worker, pw)] = pw

            for fut in as_completed(futures):
                if found.is_set():
                    break

    print()  

    if result[0] is not None:
        cracked = result[0].decode(encoding, errors="replace")
        ok(f"Passphrase found: {_c(C.B + C.G, cracked)}")
        ok(f"SSH command     : ssh -i {key_path} user@target")
        return cracked
    else:
        bad("Passphrase not found in wordlist.")
        warn("Try: --threads 32, a bigger wordlist, or rules-based mutation.")
        return None


def main():
    print(banner)
    ap = argparse.ArgumentParser(
        description="SSH private key passphrase cracker (paramiko-based)"
    )
    ap.add_argument("key",      help="Path to the encrypted SSH private key")
    ap.add_argument("wordlist", help="Path to wordlist (e.g. rockyou.txt)")
    ap.add_argument("--threads", type=int, default=8,
                    help="Worker threads (default: 8)")
    ap.add_argument("--encoding", default="utf-8",
                    help="Wordlist encoding (default: utf-8)")
    args = ap.parse_args()

    if not os.path.isfile(args.key):
        bad(f"Key file not found: {args.key}")
        sys.exit(1)
    if not os.path.isfile(args.wordlist):
        bad(f"Wordlist not found: {args.wordlist}")
        sys.exit(1)

    print(_c(C.B, "\n  SSH Key Cracker\n"))
    crack(args.key, args.wordlist, args.threads, args.encoding)


if __name__ == "__main__":
    main()
