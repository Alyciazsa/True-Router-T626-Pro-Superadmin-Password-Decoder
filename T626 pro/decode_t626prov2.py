#!/usr/bin/env python3
"""
T626 Pro V2 (FW V1.0.12+ "AES:" Format) Config Decoder & Encoder
Algorithm reverse-engineered from /lib/libcfg_clisvc.so (romfile_crypto.c):
  - Header: 4 bytes "AES:" + 16-byte IV + AES-256-CBC (PKCS#7) ciphertext
  - Key (32 bytes): MD5(mac_no_colon + sn) || MD5(sn + mac_no_colon)
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys


def derive_aes256_key(mac_clean: str, sn_clean: str) -> bytes:
    """Derive 32-byte AES-256 key as MD5(mac + sn) || MD5(sn + mac)."""
    h1 = hashlib.md5((mac_clean + sn_clean).encode("utf-8")).digest()
    h2 = hashlib.md5((sn_clean + mac_clean).encode("utf-8")).digest()
    return h1 + h2


def aes256_cbc_crypt(key: bytes, iv: bytes, data: bytes, encrypt: bool = False) -> bytes:
    """AES-256-CBC PKCS#7 using cryptography, pycryptodome, or openssl CLI fallback."""
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        if encrypt:
            padder = padding.PKCS7(128).padder()
            padded = padder.update(data) + padder.finalize()
            enc = cipher.encryptor()
            return enc.update(padded) + enc.finalize()
        dec = cipher.decryptor()
        padded = dec.update(data) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ImportError:
        pass

    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad, unpad

        cipher = AES.new(key, AES.MODE_CBC, iv)
        if encrypt:
            return cipher.encrypt(pad(data, 16))
        return unpad(cipher.decrypt(data), 16)
    except ImportError:
        pass

    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        cmd = [
            openssl_bin,
            "enc",
            "-aes-256-cbc",
            "-e" if encrypt else "-d",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
        ]
        res = subprocess.run(cmd, input=data, capture_output=True)
        if res.returncode == 0:
            return res.stdout
        raise RuntimeError(res.stderr.decode("utf-8", errors="replace").strip() or "openssl failed")

    raise RuntimeError("Install 'cryptography' or 'pycryptodome', or ensure 'openssl' is in PATH.")


def clean_mac(mac: str) -> str:
    return re.sub(r"[:\-\s]", "", mac.strip())


def decode_v2(raw: bytes, mac: str, sn: str) -> tuple[str, str, str]:
    if len(raw) < 36 or raw[:4] != b"AES:":
        raise ValueError("Input file does not start with 'AES:' header (not T626 Pro V2 V1.0.12 format).")
    iv = raw[4:20]
    ct = raw[20:]
    mc = clean_mac(mac)
    sc = sn.strip() or "T3THAB112233"

    for m_try in dict.fromkeys((mc.upper(), mc.lower())):
        for s_try in dict.fromkeys((sc, sc.upper(), sc.lower())):
            key = derive_aes256_key(m_try, s_try)
            try:
                pt = aes256_cbc_crypt(key, iv, ct, encrypt=False)
                xml = pt.decode("utf-8", errors="replace")
                if "<ROMFILE" in xml or "<?xml" in xml:
                    return xml, m_try, s_try
            except Exception:
                continue
    raise ValueError("Decryption failed. Verify MAC Address and GPON Serial Number from Device Information.")


def encode_v2(xml_str: str, mac: str, sn: str) -> bytes:
    mc = clean_mac(mac).upper()
    sc = sn.strip() or "T3THAB112233"
    key = derive_aes256_key(mc, sc)
    iv = os.urandom(16)
    ct = aes256_cbc_crypt(key, iv, xml_str.encode("utf-8"), encrypt=True)
    return b"AES:" + iv + ct


def print_summary(xml: str) -> None:
    print("\n=== T626 Pro V2 (V1.0.12 AES) Extracted Credentials ===")
    for m in re.finditer(r'<Entry\d+\b[^>]*username="([^"]+)"[^>]*web_passwd="([^"]*)"', xml):
        print(f"  Account : {m.group(1)}  |  Password : {m.group(2)}")
    for m in re.finditer(r'username="([^"]*)"[^>]*password="([^"]*)"', xml):
        if m.group(1) or m.group(2):
            print(f"  PPPoE   : {m.group(1)}  |  Password : {m.group(2)}")
    for m in re.finditer(r'SSID="([^"]+)"[^>]*KeyPassphrase="([^"]*)"', xml):
        print(f"  Wi-Fi   : {m.group(1)}  |  Key      : {m.group(2)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Decode/Encode T626 Pro V2 (V1.0.12 AES:) romfile.cfg")
    parser.add_argument("input_file", help="Path to romfile.cfg (or XML when using --encode)")
    parser.add_argument("--mac", required=True, help="Router MAC address (e.g. AA:BB:CC:DD:EE:FF)")
    parser.add_argument("--sn", default="T3THAB112233", help="Router GPON/Device SN (e.g. T3TH00112233)")
    parser.add_argument("-o", "--output", help="Optional output file path")
    parser.add_argument("--encode", action="store_true", help="Encrypt XML back into V2 AES: romfile.cfg")
    args = parser.parse_args()

    raw = open(args.input_file, "rb").read()
    if args.encode:
        out_bytes = encode_v2(raw.decode("utf-8"), args.mac, args.sn)
        out_path = args.output or "unlocked_romfile.cfg"
        open(out_path, "wb").write(out_bytes)
        print(f"Encoded {len(out_bytes)} bytes -> {out_path}")
        return 0

    xml, m_used, s_used = decode_v2(raw, args.mac, args.sn)
    print(f"Decrypted OK (MAC={m_used}, SN={s_used}, XML={len(xml)} bytes)")
    print_summary(xml)
    if args.output:
        open(args.output, "w", encoding="utf-8", newline="\n").write(xml)
        print(f"\nSaved XML -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
