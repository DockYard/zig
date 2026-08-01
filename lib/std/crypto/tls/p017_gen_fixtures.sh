#!/bin/sh
# P0-17 TLS server-flight capacity test fixture generator.
#
# Regenerates the hermetic RSA-4096 corpus used by the P0-17 red tests:
#   * lib/std/crypto/tls/Server_test_flight_fixtures.zig  (leaf cert DER byte
#     array + PKCS#8 key PEM string, consumed by tls/Server_test.zig)
#   * Zap PEM fixtures (leaf cert + key), when the Zap fixture directory is
#     passed as $2.
#
# The flight-capacity boundary fixtures are NOT generated here: the exact-fit
# and one-byte-over chains are synthesized programmatically by the tests from
# the leaf's real DER length (the fork tests build the padding entry as raw
# bytes; the Zap-side tests build it from generator-printed base64 constants).
# This script prints every constant those tests need, computed from the actual
# leaf DER length — if the leaf is ever regenerated, re-run and re-apply the
# printed constants to the Zap-side tests.
#
# The capacity contract the constants encode (pinned by the P0-17 red tests):
#   * staging capacity: 65536 bytes (the fork server's [64*1024]u8 flight buf)
#   * flight layout:    EncryptedExtensions + Certificate + CertificateVerify
#                       + Finished, with per-certificate framing of der+5 and
#                       handshake headers per RFC 8446
#   * Zap admission derives the WORST flight over everything the fork server
#     can negotiate: largest cipher-suite hash = SHA-512 (AEGIS_256_SHA512 ->
#     Finished 4+64), no ALPN -> EE 6, RSA-4096 -> CertificateVerify 8+512:
#     overhead 602, so the chain contribution cap is 65536-602 = 64934.
#
# Usage: p017_gen_fixtures.sh <fork-fixture-zig> [zap-pem-fixture-dir]
#
# Requires: openssl 3.x, python3. All keys are throwaway test keys.
set -eu

OUT_ZIG="$1"
ZAP_PEM_DIR="${2:-}"
WORK=$(mktemp -d /tmp/p017-fixtures.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

# --- RSA-4096 leaf (self-signed, localhost) -----------------------------------
# Validity must cover both the fork test clock (now_seconds = 2027-01-01) and
# the Zap runtime's real clock: 3650 days from generation.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4096.key 2>/dev/null
openssl req -x509 -new -key rsa4096.key -subj "/CN=localhost" -days 3650 \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:localhost" \
    -out rsa4096_cert.pem 2>/dev/null
openssl x509 -in rsa4096_cert.pem -outform DER -out rsa4096_cert.der
openssl pkcs8 -topk8 -nocrypt -in rsa4096.key -out rsa4096_pkcs8.pem 2>/dev/null

# --- emit the fork fixture module ---------------------------------------------
python3 - "$OUT_ZIG" <<'PYEOF'
import sys, textwrap

out_path = sys.argv[1]

with open("rsa4096_cert.der", "rb") as f:
    der = f.read()
with open("rsa4096_pkcs8.pem") as f:
    key_pem = f.read()

lines = []
lines.append("// Auto-generated RSA-4096 test fixtures for the P0-17 TLS server-flight")
lines.append("// capacity tests. Do not edit by hand.")
lines.append("// Regenerate with lib/std/crypto/tls/p017_gen_fixtures.sh.")
lines.append("// Source: openssl 3.x (fresh 4096-bit self-signed localhost cert+key,")
lines.append("// validity 3650 days so both the fork test clock (2027-01-01) and the")
lines.append("// Zap runtime real clock are covered).")
hexbytes = ",".join(f"0x{b:02x}" for b in der)
wrapped = textwrap.fill(hexbytes, width=118, break_long_words=False, break_on_hyphens=False)
indented = "\n".join("    " + ln for ln in wrapped.splitlines())
lines.append(f"pub const rsa4096_cert_der = [_]u8{{\n{indented}\n}};")
lines.append("")
escaped = key_pem.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
lines.append(f'pub const rsa4096_key_pkcs8_pem = "{escaped}";')

with open(out_path, "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"wrote {out_path}")
PYEOF

# --- emit the Zap PEM fixtures --------------------------------------------------
if [ -n "$ZAP_PEM_DIR" ]; then
    mkdir -p "$ZAP_PEM_DIR"
    cp rsa4096_cert.pem "$ZAP_PEM_DIR/p017_rsa4096_cert.pem"
    cp rsa4096_pkcs8.pem "$ZAP_PEM_DIR/p017_rsa4096_key.pem"
    echo "wrote Zap PEM fixtures to $ZAP_PEM_DIR"
fi

# --- print the boundary constants the tests pin --------------------------------
python3 <<'PYEOF'
with open("rsa4096_cert.der", "rb") as f:
    L = len(f.read())

CAP = 65536

def b64_of(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode()

print(f"leaf_der_len                          = {L}")
print()
# Fork per-negotiated-suite boundaries (chain contribution = sum(der+5)):
for name, overhead in [
    ("sha256_noalpn  (EE 6  + CV 520 + FIN 36 + cert-hdr 8 = 570)", 570),
    ("sha256_alpn255 (EE 268 + CV 520 + FIN 36 + cert-hdr 8 = 832)", 832),
    ("sha384_noalpn  (EE 6  + CV 520 + FIN 52 + cert-hdr 8 = 586)", 586),
]:
    cap = CAP - overhead
    pad = cap - (L + 5) - 5
    print(f"fork {name}: chain cap {cap}, pad_der exact {pad}, one-over {pad+1}")
print()
# Zap admission (worst negotiable hash SHA-512): overhead 602, cap 64934.
# Chain = leaf + pad_big + pad_tiny; pad_big built at test time as
# DER [0x30 0x83 N(3 bytes)] + N x 0x42 with N chosen so pad_big % 3 == 0
# (clean base64 via prefix + repeat("QkJC", k)); pad_tiny soaks alignment.
T = CAP - 602
pad_total = T - (L + 5) - 10  # pad_big + pad_tiny
pad_tiny = None
for tiny in (32, 33, 34, 35, 36, 37):
    big = pad_total - tiny
    if big % 3 == 0 and big >= 6:
        pad_tiny = tiny
        pad_big = big
        break
assert pad_tiny is not None
N = pad_big - 5
assert N % 3 == 1
prefix6 = bytes([0x30, 0x83, (N >> 16) & 0xFF, (N >> 8) & 0xFF, N & 0xFF, 0x42])
prefix_b64 = b64_of(prefix6)
repeat_count = (N - 1) // 3
tiny_der = bytes([0x30, pad_tiny - 2]) + bytes([0x42] * (pad_tiny - 2))
tiny_b64 = b64_of(tiny_der)
# one-byte-over: one more content byte in the tiny entry (still one complete
# DER element), chain contribution 64935 -> worst flight 65537.
tiny_over_der = bytes([0x30, pad_tiny - 1]) + bytes([0x42] * (pad_tiny - 1))
tiny_over_b64 = b64_of(tiny_over_der)
print(f"zap admission (worst-hash overhead 602): chain cap {T}")
print(f"  pad_big_der_len    = {pad_big}  (content N = {N})")
print(f"  pad_big_b64_prefix = \"{prefix_b64}\"  (first 6 DER bytes)")
print(f"  pad_big_b64_repeat = {repeat_count}  (repeat \"QkJC\")")
print(f"  pad_tiny_der_len   = {pad_tiny}")
print(f"  pad_tiny_b64       = \"{tiny_b64}\"")
print(f"  pad_tiny_over_b64  = \"{tiny_over_b64}\"  (one byte over: chain {T+1})")
# sanity: verify the synthetic blocks decode to exactly one DER element
def der_end(b: bytes) -> int:
    assert b[0] == 0x30
    if b[1] & 0x80:
        n = b[1] & 0x7F
        ln = int.from_bytes(b[2:2+n], "big")
        return 2 + n + ln
    return 2 + b[1]
assert der_end(prefix6 + bytes([0x42]) * (N - 1)) == pad_big
assert der_end(tiny_der) == pad_tiny
assert der_end(tiny_over_der) == pad_tiny + 1
print("  synthetic DER completeness self-check: OK")
PYEOF
