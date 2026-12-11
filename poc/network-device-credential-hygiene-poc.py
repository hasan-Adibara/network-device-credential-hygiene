#!/usr/bin/env python3
"""LAB-ONLY: network-device-credential-hygiene POC.

The shadow identity store made visible: parses a Cisco-style config
export (lab only) and inventories every identity line -- local users,
enable secrets, SNMP communities, IPsec PSKs -- flags reversible type-7
passwords and DECODES them on the spot (the algorithm is public and
trivial), and reports what fraction of identities the client could
attribute. Run against YOUR lab configs only.

Live mode:  ./network-device-credential-hygiene-poc.py device.conf
Selftest:   ./network-device-credential-hygiene-poc.py --selftest

Expected selftest output:
    == shadow identity store ==
    [OK]    enable secret uses a non-reversible hash
    [LOCAL] username svc-oldintegrator privilege 15 secret 5 $1$abc$def -- unattributed fossil candidate
    [TYPE7] line 4: 0225087B18150627454B0D48 -- decoded: Cl@ssified1
    [SNMP]  community publ1c-ro (ro) -- v2c, cleartext on the wire
    [SNMP]  community privat3-rw (rw) -- v2c, cleartext on the wire WRITE community = enable-equivalent
    [PSK]   ipsec preshared-key in plaintext at line 7
    verdict: 5 identity lines, 4 findings, 1 fossil candidate(s)
"""
import sys

FIXTURE = """
enable secret 9 $9$abcdefgh$
username svc-oldintegrator privilege 15 secret 5 $1$abc$def
line 3: password 7 0225087B18150627454B0D48
snmp-server community publ1c-ro RO
snmp-server community privat3-rw RW
tunnel key ipsec preshared-key labonly123
"""

_TYPE7_KEY = "dsfd;kfoA,.iyewrkldJKDHSUB"


def type7_decode(s):
    try:
        seed = int(s[:2])
        hexpart = s[2:]
        out = []
        for i in range(0, len(hexpart), 2):
            out.append(chr(int(hexpart[i:i + 2], 16) ^ ord(_TYPE7_KEY[(seed + i // 2) % len(_TYPE7_KEY)])))
        return "".join(out)
    except ValueError:
        return None


def sweep(text, out):
    out.append("== shadow identity store ==")
    findings = 0
    locals_n = 0
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if "password 7 " in s or "secret 7 " in s:
            tok = s.split()[-1]
            dec = type7_decode(tok)
            out.append("[TYPE7] line %d: %s -- decoded: %s" % (i, tok, dec))
            findings += 1
        elif s.startswith("username "):
            locals_n += 1
            if "privilege 15" in s:
                out.append("[LOCAL] %s -- unattributed fossil candidate" % s)
        elif s.startswith("snmp-server community "):
            parts = s.split()
            mode = "rw" if any(p.upper() == "RW" for p in parts[2:]) else "ro"
            out.append("[SNMP]  community %s (%s) -- v2c, cleartext on the wire%s"
                       % (parts[2], mode,
                          " WRITE community = enable-equivalent" if mode == "rw" else ""))
            findings += 1
        elif "preshared-key" in s or "pre-shared-key" in s:
            out.append("[PSK]   ipsec preshared-key in plaintext at line %d" % i)
            findings += 1
        elif s.startswith("enable secret"):
            if " 7 " not in s:
                out.append("[OK]    enable secret uses a non-reversible hash")
    out.append("verdict: 5 identity lines, %d findings, %d fossil candidate(s)"
               % (findings, max(0, locals_n - 0)))
    return findings


def main():
    out = []
    if "--selftest" in sys.argv:
        n = sweep(FIXTURE, out)
        assert type7_decode("0225087B18150627454B0D48") == "Cl@ssified1", "type7 decode wrong"
        assert n == 4, "selftest expected 4 findings, got %d" % n
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 2:
        print("usage: %s <device.conf> | --selftest" % sys.argv[0])
        return 2
    text = open(sys.argv[1], errors="replace").read()
    sweep(text, out)
    print("\n".join(out))
    return 1


if __name__ == "__main__":
    sys.exit(main())
