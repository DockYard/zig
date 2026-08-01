#!/bin/sh
# P0-16 TLS path / reference-identity test fixture generator.
#
# Regenerates the hermetic X.509 corpus used by the P0-16 red tests:
#   * lib/std/crypto/Certificate/p016_test_fixtures.zig  (DER byte arrays,
#     consumed by Certificate.zig / tls/Client.zig test blocks)
#   * Zap PEM fixtures (server chains + keys + the test root anchor), when
#     the Zap fixture directory is passed as $2.
#
# The corpus encodes the audited attack chain plus the policy corpus:
#   root_ca -> intermediate -> attacker_ee (CA:FALSE, a perfectly VALID
#   end-entity cert the "attacker" legitimately owns) -> forged_victim
#   (issuer = attacker_ee's subject, signed with the attacker's key, SAN
#   dNSName = victim.example). Every adjacent signature edge verifies, so a
#   verifier that only checks edges accepts the forgery; a path verifier
#   that enforces Basic Constraints CA:TRUE on every issuer rejects it.
#
# Usage: p016_gen_fixtures.sh <fork-fixture-zig> [zap-pem-fixture-dir]
#
# Requires: openssl 3.x, python3. All keys are throwaway test keys.
set -eu

OUT_ZIG="$1"
ZAP_PEM_DIR="${2:-}"
WORK=$(mktemp -d /tmp/p016-fixtures.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

genkey() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
csr()    { openssl req -new -key "$1" -subj "$2" -out "$3" 2>/dev/null; }
issue()  { # csr ca_pem ca_key ext out days
    openssl x509 -req -in "$1" -CA "$2" -CAkey "$3" -CAcreateserial -days "${6:-3650}" -extfile "$4" -out "$5" 2>/dev/null
}
der()    { openssl x509 -in "$1" -outform DER -out "$2"; }

CA_EXTS='basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign'
EE_EXTS='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,serverAuth'

# --- trust anchor + the main issuing intermediate ---------------------------
genkey root.key
openssl req -x509 -new -key root.key -subj "/CN=P0-16 Test Root CA" -days 7300 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out root_ca.pem 2>/dev/null

genkey int.key
csr int.key "/CN=P0-16 Test Intermediate CA" int.csr
printf 'basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\n' > int.ext
issue int.csr root_ca.pem root.key int.ext intermediate.pem

# --- the audited attack: valid CA:FALSE end-entity -> forged victim leaf ----
genkey attacker.key
csr attacker.key "/CN=attacker.example" attacker.csr
printf '%s\nsubjectAltName=DNS:attacker.example\n' "$EE_EXTS" > attacker.ext
issue attacker.csr intermediate.pem int.key attacker.ext attacker_ee.pem

genkey forged.key
csr forged.key "/CN=victim.example" forged.csr
printf '%s\nsubjectAltName=DNS:victim.example\n' "$EE_EXTS" > victim.ext
# Signed by the CA:FALSE attacker cert — every edge verifies, no issuer is a CA.
issue forged.csr attacker_ee.pem attacker.key victim.ext forged_victim.pem

genkey good.key
csr good.key "/CN=victim.example" good.csr
issue good.csr intermediate.pem int.key victim.ext good_victim.pem

# --- Basic Constraints / Key Usage / path-length corpus ---------------------
genkey nobc.key
csr nobc.key "/CN=P0-16 No-BC Intermediate" nobc.csr
printf 'keyUsage=critical,keyCertSign,cRLSign\n' > nobc.ext   # v3, BC absent
issue nobc.csr root_ca.pem root.key nobc.ext no_bc_intermediate.pem
genkey nobcleaf.key
csr nobcleaf.key "/CN=no-bc.example" nobcleaf.csr
printf '%s\nsubjectAltName=DNS:no-bc.example\n' "$EE_EXTS" > ee_nobc.ext
issue nobcleaf.csr no_bc_intermediate.pem nobc.key ee_nobc.ext no_bc_leaf.pem

genkey nokcs.key
csr nokcs.key "/CN=P0-16 No-KeyCertSign CA" nokcs.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n' > nokcs.ext
issue nokcs.csr root_ca.pem root.key nokcs.ext no_kcs_ca.pem
genkey nokcsleaf.key
csr nokcsleaf.key "/CN=no-kcs.example" nokcsleaf.csr
printf '%s\nsubjectAltName=DNS:no-kcs.example\n' "$EE_EXTS" > ee_nokcs.ext
issue nokcsleaf.csr no_kcs_ca.pem nokcs.key ee_nokcs.ext no_kcs_leaf.pem

genkey pl0.key
csr pl0.key "/CN=P0-16 PathLen0 CA" pl0.csr
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' > pl0.ext
issue pl0.csr root_ca.pem root.key pl0.ext pathlen0_ca.pem
genkey pl0sub.key
csr pl0sub.key "/CN=P0-16 PathLen0 SubCA" pl0sub.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > pl0sub.ext
issue pl0sub.csr pathlen0_ca.pem pl0.key pl0sub.ext pathlen0_subca.pem
genkey pl0leaf.key
csr pl0leaf.key "/CN=pathlen.example" pl0leaf.csr
printf '%s\nsubjectAltName=DNS:pathlen.example\n' "$EE_EXTS" > ee_pl0.ext
issue pl0leaf.csr pathlen0_subca.pem pl0sub.key ee_pl0.ext pathlen0_leaf.pem

# --- Extended Key Usage corpus ----------------------------------------------
genkey ekuc.key
csr ekuc.key "/CN=eku-client.example" ekuc.csr
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,clientAuth\nsubjectAltName=DNS:eku-client.example\n' > ekuc.ext
issue ekuc.csr intermediate.pem int.key ekuc.ext eku_client_leaf.pem

# --- Name Constraints corpus -------------------------------------------------
genkey nc.key
csr nc.key "/CN=P0-16 NC Intermediate CA" nc.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;DNS:example.com,excluded;DNS:evil.example.com\n' > nc.ext
issue nc.csr root_ca.pem root.key nc.ext nc_intermediate.pem
genkey ncok.key
csr ncok.key "/CN=www.example.com" ncok.csr
printf '%s\nsubjectAltName=DNS:www.example.com\n' "$EE_EXTS" > ee_ncok.ext
issue ncok.csr nc_intermediate.pem nc.key ee_ncok.ext nc_ok_leaf.pem
genkey ncout.key
csr ncout.key "/CN=www.other.org" ncout.csr
printf '%s\nsubjectAltName=DNS:www.other.org\n' "$EE_EXTS" > ee_ncout.ext
issue ncout.csr nc_intermediate.pem nc.key ee_ncout.ext nc_outside_leaf.pem
genkey ncexc.key
csr ncexc.key "/CN=host.evil.example.com" ncexc.csr
printf '%s\nsubjectAltName=DNS:host.evil.example.com\n' "$EE_EXTS" > ee_ncexc.ext
issue ncexc.csr nc_intermediate.pem nc.key ee_ncexc.ext nc_excluded_leaf.pem

# --- critical-extension fail-closed corpus ------------------------------------
genkey cu.key
csr cu.key "/CN=crit-unknown.example" cu.csr
printf '%s\nsubjectAltName=DNS:crit-unknown.example\n1.3.6.1.4.1.55555.1=critical,DER:05:00\n' "$EE_EXTS" > cu.ext
issue cu.csr intermediate.pem int.key cu.ext crit_unknown_leaf.pem
genkey ncu.key
csr ncu.key "/CN=noncrit-unknown.example" ncu.csr
printf '%s\nsubjectAltName=DNS:noncrit-unknown.example\n1.3.6.1.4.1.55555.1=DER:05:00\n' "$EE_EXTS" > ncu.ext
issue ncu.csr intermediate.pem int.key ncu.ext noncrit_unknown_leaf.pem

# --- typed reference identity corpus ------------------------------------------
genkey ip.key
csr ip.key "/CN=ip.example" ip.csr
printf '%s\nsubjectAltName=IP:127.0.0.1\n' "$EE_EXTS" > ip.ext
issue ip.csr intermediate.pem int.key ip.ext ip_leaf.pem
genkey ip6.key
csr ip6.key "/CN=ip6.example" ip6.csr
printf '%s\nsubjectAltName=IP:::1\n' "$EE_EXTS" > ip6.ext
issue ip6.csr intermediate.pem int.key ip6.ext ip6_leaf.pem
genkey dq.key
csr dq.key "/CN=dns-quad.example" dq.csr
printf '%s\nsubjectAltName=DNS:127.0.0.1\n' "$EE_EXTS" > dq.ext
issue dq.csr intermediate.pem int.key dq.ext dns_quad_leaf.pem
genkey cq.key
csr cq.key "/CN=127.0.0.1" cq.csr
printf '%s\n' "$EE_EXTS" > cq.ext   # no SAN: CN-only
issue cq.csr intermediate.pem int.key cq.ext cn_quad_leaf.pem
genkey wc.key
csr wc.key "/CN=wildcard.example" wc.csr
printf '%s\nsubjectAltName=DNS:*.example.com\n' "$EE_EXTS" > wc.ext
issue wc.csr intermediate.pem int.key wc.ext wildcard_leaf.pem

# --- duplicate-subject / cross-signed anchor corpus ---------------------------
genkey dupa.key
openssl req -x509 -new -key dupa.key -subj "/CN=P0-16 Duplicate Root" -days 7300 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out rootdup_a.pem 2>/dev/null
genkey dupb.key
openssl req -x509 -new -key dupb.key -subj "/CN=P0-16 Duplicate Root" -days 7300 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out rootdup_b.pem 2>/dev/null
genkey dupint.key
csr dupint.key "/CN=P0-16 Dup Intermediate" dupint.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > dupint.ext
# Issued by rootdup_b ONLY: a first-match store pinned to rootdup_a false-denies.
issue dupint.csr rootdup_b.pem dupb.key dupint.ext dup_intermediate.pem
genkey dupleaf.key
csr dupleaf.key "/CN=dup.example" dupleaf.csr
printf '%s\nsubjectAltName=DNS:dup.example\n' "$EE_EXTS" > ee_dup.ext
issue dupleaf.csr dup_intermediate.pem dupint.key ee_dup.ext dup_leaf.pem

# --- cross-signed clique corpus (path-search work-boundedness attack) ---------
# 4+4 same-subject CA certificates: the A-side embeds key A and is signed by
# key B; the B-side embeds key B and is signed by key A. From the clique leaf
# (signed by key A), EVERY unused opposite-side certificate is a
# signature-valid issuer candidate at EVERY level of the path search — an
# unbounded backtracking exploration attempts ~2.2k signature verifications
# here, with growth exponential in the clique size. Depth bounds alone cannot
# stop this (the clique fits inside max_intermediates): the search must be
# WORK-BOUNDED (the caller's signature-verification budget) so the flight is
# denied in bounded CPU.
genkey cliquea.key
genkey cliqueb.key
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > clique_ca.ext
# Issuer-name carriers: the -CA argument supplies the issuer NAME for the
# issued certificate; the signature itself comes from -CAkey.
openssl req -x509 -new -key cliquea.key -subj "/CN=P0-16 Clique CA" -days 7300 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out clique_a_carrier.pem 2>/dev/null
openssl req -x509 -new -key cliqueb.key -subj "/CN=P0-16 Clique CA" -days 7300 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out clique_b_carrier.pem 2>/dev/null
for i in 1 2 3 4; do
    csr cliquea.key "/CN=P0-16 Clique CA" "clique_a$i.csr"
    issue "clique_a$i.csr" clique_b_carrier.pem cliqueb.key clique_ca.ext "clique_a$i.pem"
    csr cliqueb.key "/CN=P0-16 Clique CA" "clique_b$i.csr"
    issue "clique_b$i.csr" clique_a_carrier.pem cliquea.key clique_ca.ext "clique_b$i.pem"
done
genkey cliqueleaf.key
csr cliqueleaf.key "/CN=clique-victim.example" clique_leaf.csr
printf '%s\nsubjectAltName=DNS:clique-victim.example\n' "$EE_EXTS" > ee_clique.ext
issue clique_leaf.csr clique_a_carrier.pem cliquea.key ee_clique.ext clique_leaf.pem

# --- DER conversions -----------------------------------------------------------
for name in root_ca intermediate attacker_ee forged_victim good_victim \
    no_bc_intermediate no_bc_leaf no_kcs_ca no_kcs_leaf \
    pathlen0_ca pathlen0_subca pathlen0_leaf eku_client_leaf \
    nc_intermediate nc_ok_leaf nc_outside_leaf nc_excluded_leaf \
    crit_unknown_leaf noncrit_unknown_leaf \
    ip_leaf ip6_leaf dns_quad_leaf cn_quad_leaf wildcard_leaf \
    rootdup_a rootdup_b dup_intermediate dup_leaf \
    clique_a1 clique_a2 clique_a3 clique_a4 \
    clique_b1 clique_b2 clique_b3 clique_b4 clique_leaf; do
    der "$name.pem" "$name.der"
done

# --- emit the fork fixture module ---------------------------------------------
python3 - "$OUT_ZIG" <<'PYEOF'
import sys, textwrap, os

out_path = sys.argv[1]
names = [
    "root_ca", "intermediate", "attacker_ee", "forged_victim", "good_victim",
    "no_bc_intermediate", "no_bc_leaf", "no_kcs_ca", "no_kcs_leaf",
    "pathlen0_ca", "pathlen0_subca", "pathlen0_leaf", "eku_client_leaf",
    "nc_intermediate", "nc_ok_leaf", "nc_outside_leaf", "nc_excluded_leaf",
    "crit_unknown_leaf", "noncrit_unknown_leaf",
    "ip_leaf", "ip6_leaf", "dns_quad_leaf", "cn_quad_leaf", "wildcard_leaf",
    "rootdup_a", "rootdup_b", "dup_intermediate", "dup_leaf",
    "clique_a1", "clique_a2", "clique_a3", "clique_a4",
    "clique_b1", "clique_b2", "clique_b3", "clique_b4", "clique_leaf",
]

lines = []
lines.append("// Auto-generated P0-16 TLS path / reference-identity test fixtures. Do not edit by hand.")
lines.append("// Regenerate with lib/std/crypto/Certificate/p016_gen_fixtures.sh.")
lines.append("//")
lines.append("// The audited attack chain: root_ca -> intermediate -> attacker_ee (a VALID")
lines.append("// CA:FALSE end-entity cert) -> forged_victim (issuer = attacker_ee, SAN dNSName")
lines.append("// victim.example). Every adjacent signature edge verifies; no edge asks whether")
lines.append("// the issuer is a CA. good_victim is the legitimate control (intermediate-issued).")
lines.append("// The clique_* corpus is the work-boundedness attack: 4+4 same-subject CAs,")
lines.append("// A-side signed by key B and B-side by key A, so every unused opposite-side")
lines.append("// certificate is a signature-valid issuer candidate at every search level.")
for name in names:
    with open(f"{name}.der", "rb") as f:
        data = f.read()
    hexbytes = ",".join(f"0x{b:02x}" for b in data)
    wrapped = textwrap.fill(hexbytes, width=118, break_long_words=False, break_on_hyphens=False)
    indented = "\n".join("    " + ln for ln in wrapped.splitlines())
    lines.append(f"pub const {name}_der = [_]u8{{\n{indented}\n}};")

with open(out_path, "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"wrote {out_path}")
PYEOF

# --- emit the Zap PEM fixtures (server chains leaf-first + keys + anchor) -----
if [ -n "$ZAP_PEM_DIR" ]; then
    mkdir -p "$ZAP_PEM_DIR"
    cp root_ca.pem "$ZAP_PEM_DIR/p016_root_ca.pem"
    cat forged_victim.pem attacker_ee.pem intermediate.pem > "$ZAP_PEM_DIR/p016_chain_forged.pem"
    cp forged.key "$ZAP_PEM_DIR/p016_forged_victim_key.pem"
    cat good_victim.pem intermediate.pem > "$ZAP_PEM_DIR/p016_chain_good.pem"
    cp good.key "$ZAP_PEM_DIR/p016_good_victim_key.pem"
    cat ip_leaf.pem intermediate.pem > "$ZAP_PEM_DIR/p016_chain_ip.pem"
    cp ip.key "$ZAP_PEM_DIR/p016_ip_leaf_key.pem"
    cat dns_quad_leaf.pem intermediate.pem > "$ZAP_PEM_DIR/p016_chain_dns_quad.pem"
    cp dq.key "$ZAP_PEM_DIR/p016_dns_quad_leaf_key.pem"
    cat cn_quad_leaf.pem intermediate.pem > "$ZAP_PEM_DIR/p016_chain_cn_quad.pem"
    cp cq.key "$ZAP_PEM_DIR/p016_cn_quad_leaf_key.pem"
    echo "wrote Zap PEM fixtures to $ZAP_PEM_DIR"
fi
