//! A parsed TLS server private key.
//!
//! Supports the key types used by the pure-Zig TLS 1.3 server handshake
//! (`std.crypto.tls.Server`): ECDSA over NIST P-256 and P-384, Ed25519, and
//! RSA (RSASSA-PSS signing). Keys may be supplied either DER-encoded or
//! PEM-wrapped, in one of:
//!
//! * PKCS#8 `PrivateKeyInfo` (RFC 5958) — `-----BEGIN PRIVATE KEY-----`
//! * SEC1 `ECPrivateKey` (RFC 5915)     — `-----BEGIN EC PRIVATE KEY-----`
//! * PKCS#1 `RSAPrivateKey` (RFC 8017)  — `-----BEGIN RSA PRIVATE KEY-----`
//!
//! ASN.1/DER decoding uses the bounds-checked `Certificate.der` element
//! decoder. RSA signing (RSASSA-PSS per RFC 8017 §9.1) is built on the
//! constant-time modular exponentiation in `std.crypto.ff`; see `signRsaPss`
//! for the constant-time and blinding argument.

const std = @import("../../std.zig");
const crypto = std.crypto;
const ff = crypto.ff;
const mem = std.mem;
const tls = crypto.tls;
const Certificate = crypto.Certificate;
const der = Certificate.der;

const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = crypto.sign.Ed25519;

/// The largest RSA modulus (in bits) accepted for a server private key. Matches
/// the verify-side limit in `std.crypto.Certificate.rsa`.
pub const rsa_max_modulus_bits = 4096;
/// A finite-field modulus wide enough for any accepted RSA key, providing the
/// constant-time modular exponentiation used for signing.
const RsaModulus = ff.Modulus(rsa_max_modulus_bits);
const RsaFe = RsaModulus.Fe;
/// The byte length of the widest accepted modulus (and therefore the largest
/// possible RSA signature).
const rsa_max_modulus_bytes = RsaModulus.Fe.encoded_bytes;

const PrivateKey = @This();

/// The TLS 1.3 signature scheme this key announces in a CertificateVerify
/// message by default. For ECDSA/Ed25519 it is the only scheme the key can
/// produce; for RSA it is the server-preferred `rsa_pss_rsae_sha256`, but the
/// handshake may negotiate `rsa_pss_rsae_sha384`/`_sha512` instead (see
/// `Server.zig`), and `sign` is told which one to use.
scheme: tls.SignatureScheme,
/// The parsed key material, ready to sign.
key: Key,

pub const Key = union(enum) {
    ecdsa_p256: EcdsaP256.KeyPair,
    ecdsa_p384: EcdsaP384.KeyPair,
    ed25519: Ed25519.KeyPair,
    rsa: RsaKey,
};

/// A parsed RSA private key sufficient for RSASSA-PSS signing.
///
/// Only the public modulus `n`, public exponent `e`, and private exponent `d`
/// are retained: the signing path is the non-CRT `s = m^d mod n`, blinded (see
/// `signRsaPss`). The CRT parameters (p, q, dP, dQ, qInv) carried by a PKCS#1
/// key are still structurally validated during parsing, but a CRT-accelerated
/// path is intentionally not used, because the plain non-CRT exponentiation is
/// simpler to keep correct, constant-time, and blinded.
const RsaKey = struct {
    /// Public modulus, as a finite-field modulus enabling constant-time modexp.
    n: RsaModulus,
    /// Private exponent d, reduced into the field (0 < d < n). Secret.
    d: RsaFe,
    /// Public exponent e (odd, 3 <= e < 2^32).
    e: u32,
    /// Byte length of the modulus, i.e. the fixed length of every signature.
    modulus_len: usize,
};

/// The category of a private key, used to select the CertificateVerify
/// signature scheme independently of the (large) `Key` payload.
pub const Category = enum { ecdsa_p256, ecdsa_p384, ed25519, rsa };

/// The category of this key.
pub fn category(pk: *const PrivateKey) Category {
    return switch (pk.key) {
        .ecdsa_p256 => .ecdsa_p256,
        .ecdsa_p384 => .ecdsa_p384,
        .ed25519 => .ed25519,
        .rsa => .rsa,
    };
}

/// Maximum length of a public key returned by `publicKeyBytes` (uncompressed
/// SEC1 P-384 point). RSA keys do not use `publicKeyBytes`; they are matched to
/// a certificate via `matchesCertificatePublicKey`.
pub const max_public_key_len = EcdsaP384.PublicKey.uncompressed_sec1_encoded_length;

/// Maximum length of a signature produced by `sign`: the larger of a
/// DER-encoded ECDSA P-384 signature and a maximum-size RSA signature.
pub const max_signature_len = @max(EcdsaP384.Signature.der_encoded_length_max, rsa_max_modulus_bytes);

/// The largest CertificateVerify signature THIS key can produce: the modulus
/// byte length for RSA, the maximum DER-encoded signature for ECDSA, and the
/// fixed 64-byte encoding for Ed25519. Server-flight capacity derivations use
/// this to size the CertificateVerify message for the actual configured key.
pub fn maxSignatureLen(pk: *const PrivateKey) usize {
    return switch (pk.key) {
        .ecdsa_p256 => EcdsaP256.Signature.der_encoded_length_max,
        .ecdsa_p384 => EcdsaP384.Signature.der_encoded_length_max,
        .ed25519 => Ed25519.Signature.encoded_length,
        .rsa => |*rsa_key| rsa_key.modulus_len,
    };
}

pub const SignError = error{SignatureFailed};

/// Options controlling a signing operation.
pub const SignOptions = struct {
    /// Cryptographically secure RNG used for the RSASSA-PSS salt and the
    /// signing-time blinding factor. Required for RSA keys; ignored for the
    /// deterministic ECDSA/Ed25519 schemes.
    random: ?std.Random = null,
    /// TEST/KAT USE ONLY: force the PSS salt instead of sampling it from
    /// `random`. MUST be null in production — a fixed or attacker-known salt
    /// removes the randomization RSASSA-PSS depends on. When set, its length
    /// must equal the scheme's salt length.
    pss_salt_override: ?[]const u8 = null,
};

/// Signs `msg` for a TLS 1.3 CertificateVerify, writing the wire-format
/// signature into `out` and returning the written slice.
///
/// `scheme` selects the concrete algorithm; it must be one this key can
/// produce. For ECDSA/Ed25519 keys it equals the key's only scheme and the
/// signature is deterministic (ECDSA is RFC 6979, keeping the operation
/// constant-time and independent of nonce quality; Ed25519 is the raw 64-byte
/// encoding). For an RSA key `scheme` selects the RSASSA-PSS hash
/// (`rsa_pss_rsae_sha256`/`_sha384`/`_sha512`) and `sign_options.random` must
/// be a CSPRNG (see `signRsaPss`).
pub fn sign(
    pk: *const PrivateKey,
    msg: []const u8,
    out: []u8,
    scheme: tls.SignatureScheme,
    sign_options: SignOptions,
) SignError![]const u8 {
    // Each arm captures the key pair BY POINTER, so `sign` makes no copy of
    // the secret key in its own frame.
    switch (pk.key) {
        .ecdsa_p256 => |*kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
            const encoded = signature.toDer(&der_buf);
            @memcpy(out[0..encoded.len], encoded);
            return out[0..encoded.len];
        },
        .ecdsa_p384 => |*kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            var der_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            const encoded = signature.toDer(&der_buf);
            @memcpy(out[0..encoded.len], encoded);
            return out[0..encoded.len];
        },
        .ed25519 => |*kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            const encoded = signature.toBytes();
            @memcpy(out[0..encoded.len], &encoded);
            return out[0..encoded.len];
        },
        .rsa => |*rsa_key| return switch (scheme) {
            .rsa_pss_rsae_sha256 => signRsaPss(rsa_key, crypto.hash.sha2.Sha256, 32, msg, out, sign_options),
            .rsa_pss_rsae_sha384 => signRsaPss(rsa_key, crypto.hash.sha2.Sha384, 48, msg, out, sign_options),
            .rsa_pss_rsae_sha512 => signRsaPss(rsa_key, crypto.hash.sha2.Sha512, 64, msg, out, sign_options),
            else => error.SignatureFailed,
        },
    }
}

/// Produces an RSASSA-PSS signature over `msg` per RFC 8017 §8.1.1 / §9.1.1,
/// writing `key.modulus_len` big-endian bytes into `out`.
///
/// Correctness: EMSA-PSS-ENCODE builds the encoded message `EM`, then the
/// signature is `s = EM^d mod n`, output fixed-length big-endian.
///
/// Constant-time + side-channel defense:
///   * The core modexp `blinded^d mod n` uses `ff.Modulus.pow`, which is
///     constant-time with respect to the secret exponent `d` (fixed-window with
///     `cmov` table lookups).
///   * Base blinding: a random `r` coprime to `n` is sampled from `random`, and
///     the signature is computed as `s = ((EM · r^e)^d · r^-1) mod n`. `r^e`
///     uses the public exponent, and the multiplications by `r^e`/`r^-1` are
///     constant-time field operations. Blinding decorrelates the secret modexp
///     input from the (attacker-known) message, defeating timing/DPA analysis
///     of `d`, and — combined with the self-check below — fault attacks. The
///     unblinding inverse is `r^-1 = r^(e·d − 2) mod n` (valid because
///     `r^(e·d−1) ≡ 1 (mod n)` for `r` coprime to `n`), computed with the same
///     constant-time secret-exponent `powWithEncodedExponent`; this avoids a
///     separate, harder-to-harden modular-inversion routine.
///   * EMSA-PSS-ENCODE and MGF1 branch only on public lengths, never on secret
///     bytes.
///   * Verify-after-sign: `s^e mod n` is recomputed with the public exponent
///     and compared against `EM`; a mismatch (blinding slip, fault, or a
///     non-coprime `r`) fails closed with `error.SignatureFailed` rather than
///     emitting a signature that could leak the key.
///
/// The PSS salt is `sLen` bytes drawn from `sign_options.random` (a CSPRNG),
/// unless `sign_options.pss_salt_override` forces it for known-answer tests.
fn signRsaPss(
    key: *const RsaKey,
    comptime Hash: type,
    comptime salt_len: usize,
    msg: []const u8,
    out: []u8,
    sign_options: SignOptions,
) SignError![]const u8 {
    const hash_len = Hash.digest_length;
    const random = sign_options.random orelse return error.SignatureFailed;

    const modulus_len = key.modulus_len;
    const mod_bits = key.n.bits();
    // emBits = modBits - 1; emLen = ceil(emBits/8).
    const em_bits = mod_bits - 1;
    const em_len = std.math.divCeil(usize, em_bits, 8) catch return error.SignatureFailed;
    if (em_len > modulus_len or modulus_len > rsa_max_modulus_bytes) return error.SignatureFailed;

    // Determine the PSS salt.
    var salt: [salt_len]u8 = undefined;
    if (sign_options.pss_salt_override) |forced| {
        if (forced.len != salt_len) return error.SignatureFailed;
        @memcpy(&salt, forced);
    } else {
        random.bytes(&salt);
    }

    // --- EMSA-PSS-ENCODE (RFC 8017 §9.1.1) --------------------------------
    // 3. If emLen < hLen + sLen + 2, encoding error.
    if (em_len < hash_len + salt_len + 2) return error.SignatureFailed;

    // 2. mHash = Hash(M).
    var m_hash: [hash_len]u8 = undefined;
    Hash.hash(msg, &m_hash, .{});

    // 5. M' = (0x00) x8 || mHash || salt ;  6. H = Hash(M').
    var h: [hash_len]u8 = undefined;
    {
        var hasher = Hash.init(.{});
        hasher.update(&([_]u8{0} ** 8));
        hasher.update(&m_hash);
        hasher.update(&salt);
        hasher.final(&h);
    }

    // 9-11. maskedDB = DB xor MGF1(H, emLen-hLen-1); then top bits cleared.
    // EM = maskedDB || H || 0xbc, assembled directly in `em`.
    var em: [rsa_max_modulus_bytes]u8 = undefined;
    const db_len = em_len - hash_len - 1;
    const db = em[0..db_len];
    // DB = PS(0x00...) || 0x01 || salt.
    @memset(db[0 .. db_len - salt_len - 1], 0x00);
    db[db_len - salt_len - 1] = 0x01;
    @memcpy(db[db_len - salt_len ..], &salt);
    // maskedDB = DB xor dbMask.
    mgf1Xor(Hash, &h, db);
    // Clear the leftmost 8*emLen - emBits bits of the leftmost octet.
    const clear_bits: u3 = @intCast(8 * em_len - em_bits);
    if (clear_bits != 0) db[0] &= @as(u8, 0xff) >> clear_bits;
    // H and the trailing 0xbc.
    @memcpy(em[db_len..][0..hash_len], &h);
    em[em_len - 1] = 0xbc;

    // --- s = EM^d mod n, blinded ------------------------------------------
    const signature = try rsaModExpBlinded(key, em[0..em_len], random);

    // Fixed-length big-endian output (the modulus octet length).
    signature.toBytes(out[0..modulus_len], .big) catch return error.SignatureFailed;
    return out[0..modulus_len];
}

/// Computes `s = EM^d mod n` using base blinding and a verify-after-sign check.
/// See `signRsaPss` for the constant-time / blinding rationale.
fn rsaModExpBlinded(key: *const RsaKey, em: []const u8, random: std.Random) SignError!RsaFe {
    const n = key.n;

    // EM as a field element. PSS guarantees EM < 2^emBits <= n, so this is
    // canonical.
    const m = RsaFe.fromBytes(n, em, .big) catch return error.SignatureFailed;

    // Public exponent as a minimal big-endian byte string.
    var e_full: [4]u8 = undefined;
    std.mem.writeInt(u32, &e_full, key.e, .big);
    var e_off: usize = 0;
    while (e_off < e_full.len - 1 and e_full[e_off] == 0) e_off += 1;
    const e_bytes = e_full[e_off..];

    // Sample a blinding factor r in [2, n) and compute r^e mod n (public exp).
    const r = sampleBlindingFactor(key, random);
    const r_pow_e = n.powWithEncodedPublicExponent(r, e_bytes, .big) catch return error.SignatureFailed;

    // blinded = EM * r^e ; s_blinded = blinded^d = EM^d * r  (mod n).
    const blinded = n.mul(m, r_pow_e);
    const s_blinded = n.pow(blinded, key.d) catch return error.SignatureFailed;

    // r^-1 = r^(e*d - 2) mod n (constant-time secret exponent).
    const r_inv = rsaBlindingInverse(key, r) catch return error.SignatureFailed;
    const s = n.mul(s_blinded, r_inv);

    // Verify-after-sign: s^e mod n must equal EM.
    const check = n.powWithEncodedPublicExponent(s, e_bytes, .big) catch return error.SignatureFailed;
    if (!check.eql(m)) return error.SignatureFailed;

    return s;
}

/// Samples a blinding factor `r` uniformly in `[2, n)` from `random`. Values of
/// `r` that share a factor with `n` (astronomically unlikely) still produce a
/// correct signature or are caught by the verify-after-sign check.
fn sampleBlindingFactor(key: *const RsaKey, random: std.Random) RsaFe {
    const n = key.n;
    const modulus_len = key.modulus_len;
    // Number of unused high bits in the top modulus octet; masking them keeps
    // the candidate below 2^modBits so rejection succeeds within a couple of
    // tries regardless of how tightly the modulus fills its top octet.
    const top_free_bits: u3 = @intCast(modulus_len * 8 - n.bits());
    const one = n.one();
    var buf: [rsa_max_modulus_bytes]u8 = undefined;
    while (true) {
        random.bytes(buf[0..modulus_len]);
        if (top_free_bits != 0) buf[0] &= @as(u8, 0xff) >> top_free_bits;
        const candidate = RsaFe.fromBytes(n, buf[0..modulus_len], .big) catch continue;
        if (candidate.isZero()) continue;
        if (candidate.eql(one)) continue;
        return candidate;
    }
}

/// Computes `r^-1 mod n` as `r^(e*d - 2) mod n`, using the constant-time
/// secret-exponent modexp. Correct because `r^(e*d - 1) ≡ 1 (mod n)` for any
/// `r` coprime to `n` (as `e*d ≡ 1 (mod λ(n))` for a valid RSA key).
fn rsaBlindingInverse(key: *const RsaKey, r: RsaFe) SignError!RsaFe {
    const modulus_len = key.modulus_len;
    // d in little-endian, then ed = d * e, then ed - 2, all little-endian so the
    // carry/borrow propagate from index 0 upward. Four extra bytes absorb the
    // <=32-bit multiplier's carry; the buffer is zero-filled beyond that so the
    // fixed exponent length leaks nothing about the value.
    // Both buffers hold the private key (`ed_le` gives `d` by one division)
    // and live on the caller's stack, which may be a pooled stack a later
    // tenant reuses: scrub them on every exit.
    var d_le: [rsa_max_modulus_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &d_le);
    key.d.toBytes(d_le[0..modulus_len], .little) catch return error.SignatureFailed;

    const exp_len = modulus_len + 5;
    var ed_le = [_]u8{0} ** (rsa_max_modulus_bytes + 8);
    defer std.crypto.secureZero(u8, &ed_le);
    var carry: u64 = 0;
    for (0..modulus_len) |i| {
        const product = @as(u64, d_le[i]) * key.e + carry;
        ed_le[i] = @truncate(product);
        carry = product >> 8;
    }
    var idx = modulus_len;
    while (carry != 0) : (idx += 1) {
        ed_le[idx] = @truncate(carry);
        carry >>= 8;
    }
    // Subtract 2 (e*d >= 3 for any valid RSA key, so no total underflow).
    var borrow_from: usize = 0;
    var to_sub: u8 = 2;
    while (true) {
        if (ed_le[borrow_from] >= to_sub) {
            ed_le[borrow_from] -= to_sub;
            break;
        }
        ed_le[borrow_from] = ed_le[borrow_from] -% to_sub;
        borrow_from += 1;
        to_sub = 1;
    }

    return key.n.powWithEncodedExponent(r, ed_le[0..exp_len], .little) catch error.SignatureFailed;
}

/// XORs `out` in place with `MGF1(seed, out.len)` (RFC 8017 §B.2.1), the mask
/// generation function used by RSASSA-PSS. Runs in time dependent only on the
/// public `out.len`.
fn mgf1Xor(comptime Hash: type, seed: []const u8, out: []u8) void {
    const hash_len = Hash.digest_length;
    var counter: u32 = 0;
    var i: usize = 0;
    while (i < out.len) : (counter += 1) {
        var digest: [hash_len]u8 = undefined;
        var hasher = Hash.init(.{});
        hasher.update(seed);
        var counter_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &counter_bytes, counter, .big);
        hasher.update(&counter_bytes);
        hasher.final(&digest);
        const chunk = @min(hash_len, out.len - i);
        for (0..chunk) |j| out[i + j] ^= digest[j];
        i += chunk;
    }
}

pub const ParseError = error{
    /// No `-----BEGIN ...-----`/`-----END ...-----` pair was found.
    MissingPemMarker,
    /// The base64 body between the PEM markers failed to decode.
    InvalidPemBase64,
    /// The DER structure did not match any supported private-key layout.
    MalformedPrivateKey,
    /// The key algorithm is recognised but not supported (for example an RSA
    /// modulus larger than `rsa_max_modulus_bits`, a multi-prime RSA key), or
    /// is entirely unknown.
    UnsupportedPrivateKey,
    /// The named curve of an EC key is not supported.
    UnsupportedCurve,
    /// The key material is structurally valid but cryptographically invalid
    /// (for example a zero scalar / identity element).
    InvalidPrivateKey,
};

// Object identifier contents (the bytes inside the DER OBJECT IDENTIFIER,
// excluding the tag and length).
const oid_ec_public_key = &[_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
const oid_ed25519 = &[_]u8{ 0x2B, 0x65, 0x70 };
const oid_rsa_encryption = &[_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
const oid_prime256v1 = &[_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
const oid_secp384r1 = &[_]u8{ 0x2B, 0x81, 0x04, 0x00, 0x22 };

/// Maximum size of a DER private key we will decode. Comfortably larger than
/// any EC or Ed25519 key, and large enough to hold a PKCS#1/PKCS#8 RSA key up
/// to `rsa_max_modulus_bits`.
const max_der_len = 4096;

/// Parse a PEM-wrapped private key. The first `-----BEGIN <label>-----` block
/// is used; the label selects the DER layout.
pub fn fromPem(pem: []const u8) ParseError!PrivateKey {
    const begin_prefix = "-----BEGIN ";
    const begin_start = mem.indexOf(u8, pem, begin_prefix) orelse return error.MissingPemMarker;
    const label_start = begin_start + begin_prefix.len;
    const label_end = mem.indexOfPos(u8, pem, label_start, "-----") orelse return error.MissingPemMarker;
    const label = pem[label_start..label_end];

    const kind: Kind = if (mem.eql(u8, label, "PRIVATE KEY"))
        .pkcs8
    else if (mem.eql(u8, label, "EC PRIVATE KEY"))
        .sec1
    else if (mem.eql(u8, label, "RSA PRIVATE KEY"))
        .pkcs1_rsa
    else
        return error.UnsupportedPrivateKey;

    const body_start = label_end + "-----".len;
    var end_marker_buf: [64]u8 = undefined;
    const end_marker = std.fmt.bufPrint(&end_marker_buf, "-----END {s}-----", .{label}) catch
        return error.MissingPemMarker;
    const body_end = mem.indexOfPos(u8, pem, body_start, end_marker) orelse return error.MissingPemMarker;

    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    // The decoded key, on the caller's stack: scrubbed on every exit, once the
    // parsed key has been copied out of it.
    var der_buf: [max_der_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const der_len = decoder.decode(&der_buf, pem[body_start..body_end]) catch
        return error.InvalidPemBase64;

    return fromDer(der_buf[0..der_len], kind);
}

/// Parse a DER-encoded private key. `kind` selects the top-level layout
/// (PKCS#8 `PrivateKeyInfo`, SEC1 `ECPrivateKey`, or PKCS#1 `RSAPrivateKey`).
pub fn fromDer(bytes: []const u8, kind: Kind) ParseError!PrivateKey {
    return switch (kind) {
        .pkcs8 => parsePkcs8(bytes),
        .sec1 => parseSec1(bytes, null),
        .pkcs1_rsa => parsePkcs1Rsa(bytes),
    };
}

pub const Kind = enum { pkcs8, sec1, pkcs1_rsa };

fn parsePkcs8(bytes: []const u8) ParseError!PrivateKey {
    // PrivateKeyInfo ::= SEQUENCE {
    //   version INTEGER,
    //   privateKeyAlgorithm AlgorithmIdentifier,
    //   privateKey OCTET STRING }
    const seq = try element(bytes, 0, .sequence, .constructed);
    const version = try element(bytes, seq.slice.start, .integer, .primitive);
    if (!isZeroInteger(bytes, version)) return error.MalformedPrivateKey;

    const alg_id = try element(bytes, version.slice.end, .sequence, .constructed);
    const alg_oid = try element(bytes, alg_id.slice.start, .object_identifier, .primitive);
    const alg_oid_bytes = bytes[alg_oid.slice.start..alg_oid.slice.end];

    const private_key = try element(bytes, alg_id.slice.end, .octetstring, .primitive);

    if (mem.eql(u8, alg_oid_bytes, oid_ec_public_key)) {
        // parameters carry the named curve OID.
        const curve_oid = try element(bytes, alg_oid.slice.end, .object_identifier, .primitive);
        const curve = try namedCurve(bytes[curve_oid.slice.start..curve_oid.slice.end]);
        // The OCTET STRING wraps a SEC1 ECPrivateKey.
        return parseSec1(bytes[private_key.slice.start..private_key.slice.end], curve);
    }
    if (mem.eql(u8, alg_oid_bytes, oid_ed25519)) {
        // privateKey ::= OCTET STRING wrapping CurvePrivateKey ::= OCTET STRING.
        const inner = try element(bytes, private_key.slice.start, .octetstring, .primitive);
        const seed = bytes[inner.slice.start..inner.slice.end];
        if (seed.len != Ed25519.KeyPair.seed_length) return error.MalformedPrivateKey;
        return ed25519FromSeed(seed[0..Ed25519.KeyPair.seed_length]);
    }
    if (mem.eql(u8, alg_oid_bytes, oid_rsa_encryption)) {
        // privateKey ::= OCTET STRING wrapping a PKCS#1 RSAPrivateKey.
        return parsePkcs1Rsa(bytes[private_key.slice.start..private_key.slice.end]);
    }
    return error.UnsupportedPrivateKey;
}

/// Parse a PKCS#1 `RSAPrivateKey` (RFC 8017 Appendix A.1.2):
///
///   RSAPrivateKey ::= SEQUENCE {
///     version, modulus, publicExponent, privateExponent,
///     prime1, prime2, exponent1, exponent2, coefficient }
///
/// The two-prime `version` (0) is required; the CRT members are validated for
/// structure but not retained (see `RsaKey`). Signing uses only n, e, d.
fn parsePkcs1Rsa(bytes: []const u8) ParseError!PrivateKey {
    const seq = try element(bytes, 0, .sequence, .constructed);

    const version = try element(bytes, seq.slice.start, .integer, .primitive);
    // version 0 = two-prime; a nonzero version means multi-prime, unsupported.
    if (!isZeroInteger(bytes, version)) return error.UnsupportedPrivateKey;

    const modulus_el = try element(bytes, version.slice.end, .integer, .primitive);
    const public_exp_el = try element(bytes, modulus_el.slice.end, .integer, .primitive);
    const private_exp_el = try element(bytes, public_exp_el.slice.end, .integer, .primitive);
    // Remaining CRT members: prime1, prime2, exponent1, exponent2, coefficient.
    // Structurally validate each is a well-formed INTEGER within bounds.
    var idx = private_exp_el.slice.end;
    inline for (0..5) |_| {
        const crt_el = try element(bytes, idx, .integer, .primitive);
        idx = crt_el.slice.end;
    }

    const modulus_bytes = trimIntegerLeadingZeros(bytes[modulus_el.slice.start..modulus_el.slice.end]);
    const public_exp_bytes = trimIntegerLeadingZeros(bytes[public_exp_el.slice.start..public_exp_el.slice.end]);
    const private_exp_bytes = trimIntegerLeadingZeros(bytes[private_exp_el.slice.start..private_exp_el.slice.end]);

    // Reject a modulus wider than the supported field before it reaches the
    // fixed-size finite-field decoder (which would otherwise return Overflow).
    if (modulus_bytes.len > rsa_max_modulus_bytes) return error.UnsupportedPrivateKey;
    const n = RsaModulus.fromBytes(modulus_bytes, .big) catch return error.MalformedPrivateKey;
    const mod_bits = n.bits();
    if (mod_bits < 512) return error.MalformedPrivateKey;
    const modulus_len = std.math.divCeil(usize, mod_bits, 8) catch return error.MalformedPrivateKey;

    // Public exponent: odd, 3 <= e < 2^32.
    if (public_exp_bytes.len == 0 or public_exp_bytes.len > 4) return error.MalformedPrivateKey;
    var e: u32 = 0;
    for (public_exp_bytes) |b| e = (e << 8) | b;
    if (e < 3 or e & 1 == 0) return error.MalformedPrivateKey;

    // Private exponent d, reduced into the field: 0 < d < n. The local is a
    // copy of the key on the caller's stack: scrubbed once the result has been
    // copied out.
    var d = RsaFe.fromBytes(n, private_exp_bytes, .big) catch return error.MalformedPrivateKey;
    defer std.crypto.secureZero(u8, mem.asBytes(&d));
    if (d.isZero()) return error.MalformedPrivateKey;

    return .{
        .scheme = .rsa_pss_rsae_sha256,
        .key = .{ .rsa = .{ .n = n, .d = d, .e = e, .modulus_len = modulus_len } },
    };
}

/// Returns `int_bytes` with any leading 0x00 padding octets removed. DER
/// INTEGERs are big-endian two's complement, so a positive value whose top bit
/// is set carries one leading 0x00; unsigned RSA integers may also be
/// zero-padded by some encoders.
fn trimIntegerLeadingZeros(int_bytes: []const u8) []const u8 {
    var i: usize = 0;
    while (i < int_bytes.len and int_bytes[i] == 0) i += 1;
    return int_bytes[i..];
}

const Curve = enum { p256, p384 };

fn parseSec1(bytes: []const u8, curve_hint: ?Curve) ParseError!PrivateKey {
    // ECPrivateKey ::= SEQUENCE {
    //   version INTEGER { ecPrivkeyVer1(1) },
    //   privateKey OCTET STRING,
    //   parameters [0] EXPLICIT ECParameters OPTIONAL,
    //   publicKey  [1] EXPLICIT BIT STRING OPTIONAL }
    const seq = try element(bytes, 0, .sequence, .constructed);
    const version = try element(bytes, seq.slice.start, .integer, .primitive);
    // version must be 1
    if (version.slice.end - version.slice.start != 1 or bytes[version.slice.start] != 1)
        return error.MalformedPrivateKey;

    const private_key = try element(bytes, version.slice.end, .octetstring, .primitive);
    const scalar = bytes[private_key.slice.start..private_key.slice.end];

    // Walk the optional context-specific members to find the curve parameters.
    var curve = curve_hint;
    var idx = private_key.slice.end;
    while (idx < seq.slice.end) {
        const el = der.Element.parse(bytes, @intCast(idx)) catch return error.MalformedPrivateKey;
        if (el.slice.end > bytes.len or el.slice.end < el.slice.start) return error.MalformedPrivateKey;
        if (el.identifier.class == .context_specific and @intFromEnum(el.identifier.tag) == 0) {
            // [0] EXPLICIT ECParameters — expect a named-curve OID inside.
            const inner = try element(bytes, el.slice.start, .object_identifier, .primitive);
            const parsed = try namedCurve(bytes[inner.slice.start..inner.slice.end]);
            if (curve) |c| {
                if (c != parsed) return error.MalformedPrivateKey;
            } else curve = parsed;
        }
        idx = el.slice.end;
    }

    const resolved = curve orelse switch (scalar.len) {
        EcdsaP256.SecretKey.encoded_length => Curve.p256,
        EcdsaP384.SecretKey.encoded_length => Curve.p384,
        else => return error.UnsupportedCurve,
    };

    return switch (resolved) {
        .p256 => ecdsaFromScalar(EcdsaP256, .ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = undefined }, scalar),
        .p384 => ecdsaFromScalar(EcdsaP384, .ecdsa_secp384r1_sha384, .{ .ecdsa_p384 = undefined }, scalar),
    };
}

fn ecdsaFromScalar(
    comptime Scheme: type,
    scheme: tls.SignatureScheme,
    comptime tag_template: Key,
    scalar: []const u8,
) ParseError!PrivateKey {
    const len = Scheme.SecretKey.encoded_length;
    if (scalar.len > len) {
        // Allow only leading-zero padding beyond the fixed length.
        const extra = scalar.len - len;
        for (scalar[0..extra]) |b| if (b != 0) return error.MalformedPrivateKey;
    }
    // The scalar, its secret key and its key pair are copies of the private key
    // on the caller's stack: scrub each on every exit, after the result has
    // been copied out.
    var fixed = [_]u8{0} ** len;
    defer std.crypto.secureZero(u8, &fixed);
    if (scalar.len >= len) {
        @memcpy(&fixed, scalar[scalar.len - len ..][0..len]);
    } else {
        @memcpy(fixed[len - scalar.len ..], scalar);
    }
    var secret_key = Scheme.SecretKey.fromBytes(fixed) catch return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, mem.asBytes(&secret_key));
    var key_pair = Scheme.KeyPair.fromSecretKey(secret_key) catch return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, mem.asBytes(&key_pair));
    return switch (tag_template) {
        .ecdsa_p256 => .{ .scheme = scheme, .key = .{ .ecdsa_p256 = key_pair } },
        .ecdsa_p384 => .{ .scheme = scheme, .key = .{ .ecdsa_p384 = key_pair } },
        .ed25519, .rsa => unreachable,
    };
}

/// The seed is read through a pointer into the caller's (scrubbed) DER buffer
/// rather than copied into this frame, and the local key pair is scrubbed once
/// the result has been copied out.
fn ed25519FromSeed(seed: *const [Ed25519.KeyPair.seed_length]u8) ParseError!PrivateKey {
    var key_pair = Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, mem.asBytes(&key_pair));
    return .{ .scheme = .ed25519, .key = .{ .ed25519 = key_pair } };
}

fn namedCurve(oid_bytes: []const u8) ParseError!Curve {
    if (mem.eql(u8, oid_bytes, oid_prime256v1)) return .p256;
    if (mem.eql(u8, oid_bytes, oid_secp384r1)) return .p384;
    return error.UnsupportedCurve;
}

/// Parse a DER element at `index`, asserting its tag/constructedness and that
/// its content stays within `bytes`.
fn element(
    bytes: []const u8,
    index: usize,
    tag: der.Tag,
    pc: der.PC,
) ParseError!der.Element {
    if (index >= bytes.len) return error.MalformedPrivateKey;
    const el = der.Element.parse(bytes, @intCast(index)) catch return error.MalformedPrivateKey;
    if (el.slice.end > bytes.len or el.slice.end < el.slice.start) return error.MalformedPrivateKey;
    if (el.identifier.class != .universal) return error.MalformedPrivateKey;
    if (el.identifier.tag != tag) return error.MalformedPrivateKey;
    if (el.identifier.pc != pc) return error.MalformedPrivateKey;
    return el;
}

fn isZeroInteger(bytes: []const u8, el: der.Element) bool {
    const content = bytes[el.slice.start..el.slice.end];
    return content.len == 1 and content[0] == 0;
}

/// Returns the uncompressed/raw public key bytes for this private key, in the
/// same encoding a certificate stores (SEC1 uncompressed point for ECDSA, the
/// 32-byte key for Ed25519). Used to check that a configured key matches its
/// certificate. Each key pair is read in place (captured by pointer), so no
/// copy of its secret half lands in this frame.
pub fn publicKeyBytes(pk: *const PrivateKey, buf: []u8) []const u8 {
    return switch (pk.key) {
        .ecdsa_p256 => |*kp| blk: {
            const sec1 = kp.public_key.toUncompressedSec1();
            @memcpy(buf[0..sec1.len], &sec1);
            break :blk buf[0..sec1.len];
        },
        .ecdsa_p384 => |*kp| blk: {
            const sec1 = kp.public_key.toUncompressedSec1();
            @memcpy(buf[0..sec1.len], &sec1);
            break :blk buf[0..sec1.len];
        },
        .ed25519 => |*kp| blk: {
            const raw = kp.public_key.toBytes();
            @memcpy(buf[0..raw.len], &raw);
            break :blk buf[0..raw.len];
        },
        // RSA public keys are not a single fixed-length point; certificate
        // matching for RSA goes through `matchesCertificatePublicKey`, which
        // compares the modulus and exponent directly.
        .rsa => unreachable,
    };
}

/// Returns whether this private key corresponds to the public key in `parsed`.
///
/// For ECDSA/Ed25519 the raw public-key encodings are compared; for RSA the
/// certificate's `RSAPublicKey` modulus and exponent are compared against this
/// key's, avoiding any dependence on canonical DER re-encoding.
pub fn matchesCertificatePublicKey(pk: *const PrivateKey, parsed: Certificate.Parsed) bool {
    switch (pk.key) {
        .ecdsa_p256, .ecdsa_p384, .ed25519 => {
            var buf: [max_public_key_len]u8 = undefined;
            return mem.eql(u8, pk.publicKeyBytes(&buf), parsed.pubKey());
        },
        .rsa => |*rsa_key| {
            if (parsed.pub_key_algo != .rsaEncryption) return false;
            const cert_key = Certificate.rsa.PublicKey.parseDer(parsed.pubKey()) catch return false;
            // Compare exponent by value.
            const cert_exp = trimIntegerLeadingZeros(cert_key.exponent);
            if (cert_exp.len == 0 or cert_exp.len > 4) return false;
            var cert_e: u32 = 0;
            for (cert_exp) |b| cert_e = (cert_e << 8) | b;
            if (cert_e != rsa_key.e) return false;
            // Compare modulus by value (both minimal big-endian).
            const cert_mod = trimIntegerLeadingZeros(cert_key.modulus);
            if (cert_mod.len != rsa_key.modulus_len) return false;
            var key_mod: [rsa_max_modulus_bytes]u8 = undefined;
            rsa_key.n.toBytes(key_mod[0..rsa_key.modulus_len], .big) catch return false;
            return mem.eql(u8, cert_mod, key_mod[0..rsa_key.modulus_len]);
        },
    }
}

// ==========================================================================
// Key material left on the caller's stack
//
// A server's key is parsed and used on whatever stack its caller runs on — in
// a fiber runtime, a pooled stack that later tenants reuse and nothing zeroes.
// These cells clear a span of the test thread's stack, run one key operation
// at the same call depth, and search the dead stack it left for bytes that
// only a copy of the key would contain. Code that runs AFTER a buffer dies, at
// the same depth, can overwrite it before the scan, so each cell calls the
// function that owns the buffer directly.
// ==========================================================================

// The cells build their own keys: importing `Server_test.zig`'s fixture files
// from here would put them in two modules whenever `Server_test.zig` is the
// test root.
const testing = std.testing;

/// A 512-bit RSA key (modulus and private exponent, big-endian; e = 65537),
/// generated for these cells only. Small is enough: the blinding inverse's
/// buffers are sized by the modulus, and nothing here checks security.
const residue_rsa_modulus = hexBytesForTest("bd590078864355acb8ee414eb352147aec8ca9adbbb532fbb6aa34b3973dfb6a4c415a52a0d75f625b5f23f1105f84729672e3567b3fe05d19809bd634e0b2c1");
const residue_rsa_private_exponent = hexBytesForTest("5b7a1a3e202f7bbebc816ecfc4d68cca6e69eeb7de8dc619d1c01d41fe7995728aa80a7823dab6a7f68447a815307118db08a97f4fae2af847b09ed2c87f3219");

/// A P-256 SEC1 private key in PEM, for the parse cell.
const residue_p256_key_pem =
    "-----BEGIN EC PRIVATE KEY-----\n" ++
    "MHcCAQEEILFOeSNPKzUGGtZB1xBhwiKdj5ofWZ8eqpouy+3I/h60oAoGCCqGSM49\n" ++
    "AwEHoUQDQgAEB2lsyvra4RAWZq/DqY2o0mxFVhRTYqCNHQepl87hKcH+FvAKtYvM\n" ++
    "BaeTvEdS1EHOoOmcVGvIPFV3JIf4K4+gTg==\n" ++
    "-----END EC PRIVATE KEY-----\n";

fn hexBytesForTest(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

/// How much of the test thread's stack below the scanning frame is cleared
/// and searched: deeper than any parse or signature here descends.
const residue_scan_span = 256 * 1024;

/// Zero `residue_scan_span` bytes of this thread's stack below the caller's
/// frame, so a later scan finds only what the operation under test left.
noinline fn clearStackBelowCaller() void {
    var cleared: [residue_scan_span]u8 = undefined;
    @memset(&cleared, 0);
    std.mem.doNotOptimizeAway(&cleared);
}

/// Count the copies of `needle` in the dead stack below the caller's frame
/// (the span `clearStackBelowCaller` zeroed), leaving out this function's own
/// frame.
noinline fn countInStackBelowCaller(needle: []const u8) usize {
    const own_frame_allowance = 4096;
    const frame = @frameAddress();
    const region_start: [*]const u8 = @ptrFromInt(frame - residue_scan_span);
    const region = region_start[0 .. residue_scan_span - own_frame_allowance];
    var copies: usize = 0;
    var search_from: usize = 0;
    while (mem.indexOfPos(u8, region, search_from, needle)) |found| {
        copies += 1;
        search_from = found + 1;
    }
    return copies;
}

noinline fn blindingInverseForResidueTest(key: *const RsaKey) !void {
    const one = key.n.one();
    const two = key.n.add(one, one);
    std.mem.doNotOptimizeAway(try rsaBlindingInverse(key, two));
}

noinline fn publicKeyBytesForResidueTest(private_key: *const PrivateKey) void {
    var public_key_buffer: [max_public_key_len]u8 = undefined;
    std.mem.doNotOptimizeAway(private_key.publicKeyBytes(&public_key_buffer));
}

noinline fn fromPemForResidueTest(pem: []const u8) !PrivateKey {
    return fromPem(pem);
}

test "the RSA blinding inverse leaves no copy of the private exponent d, or of e*d - 2, on the caller's stack" {
    const modulus = try RsaModulus.fromBytes(&residue_rsa_modulus, .big);
    const key: RsaKey = .{
        .n = modulus,
        .d = try RsaFe.fromBytes(modulus, &residue_rsa_private_exponent, .big),
        .e = 65537,
        .modulus_len = residue_rsa_modulus.len,
    };
    const rsa_key = &key;
    // The two little-endian forms the blinding inverse computes: d, and
    // e*d - 2 (from which d follows by one division).
    var private_exponent_le: [residue_rsa_modulus.len]u8 = undefined;
    try rsa_key.d.toBytes(&private_exponent_le, .little);
    var exponent_product_le = [_]u8{0} ** (residue_rsa_modulus.len + 8);
    var carry: u64 = 0;
    for (private_exponent_le, 0..) |byte, index| {
        const product = @as(u64, byte) * rsa_key.e + carry;
        exponent_product_le[index] = @truncate(product);
        carry = product >> 8;
    }
    var carry_index: usize = residue_rsa_modulus.len;
    while (carry != 0) : (carry_index += 1) {
        exponent_product_le[carry_index] = @truncate(carry);
        carry >>= 8;
    }
    var borrow_index: usize = 0;
    var subtrahend: u8 = 2;
    while (exponent_product_le[borrow_index] < subtrahend) : (borrow_index += 1) {
        exponent_product_le[borrow_index] -%= subtrahend;
        subtrahend = 1;
    }
    exponent_product_le[borrow_index] -= subtrahend;

    clearStackBelowCaller();
    try blindingInverseForResidueTest(rsa_key);
    try testing.expectEqual(@as(usize, 0), countInStackBelowCaller(private_exponent_le[16..48]));
    try testing.expectEqual(@as(usize, 0), countInStackBelowCaller(exponent_product_le[16..48]));
}

test "publicKeyBytes reads the key pair in place, leaving no copy of the secret scalar on the caller's stack" {
    const private_key = try fromPem(residue_p256_key_pem);
    const secret_scalar = private_key.key.ecdsa_p256.secret_key.toBytes();
    clearStackBelowCaller();
    publicKeyBytesForResidueTest(&private_key);
    try testing.expectEqual(@as(usize, 0), countInStackBelowCaller(&secret_scalar));
}

test "fromPem leaves no copy of the decoded DER key on the caller's stack" {
    // The decoded DER is the only place the key's encoding (its structure
    // header followed by the secret) exists, so its prefix finds a leftover
    // decode buffer and nothing else.
    const pem = residue_p256_key_pem;
    const body_start = mem.indexOf(u8, pem, "-----\n").? + "-----\n".len;
    const body_end = mem.indexOfPos(u8, pem, body_start, "-----END").?;
    var decoded_der: [512]u8 = undefined;
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const decoded_len = try decoder.decode(&decoded_der, pem[body_start..body_end]);
    try testing.expect(decoded_len >= 64);

    clearStackBelowCaller();
    const parsed = try fromPemForResidueTest(pem);
    try testing.expectEqual(tls.SignatureScheme.ecdsa_secp256r1_sha256, parsed.scheme);
    try testing.expectEqual(@as(usize, 0), countInStackBelowCaller(decoded_der[0..48]));
}
