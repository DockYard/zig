//! A parsed TLS server private key.
//!
//! Supports the key types required by the pure-Zig TLS 1.3 server handshake
//! (`std.crypto.tls.Server`): ECDSA over NIST P-256 and P-384, and Ed25519.
//! Keys may be supplied either DER-encoded or PEM-wrapped, in one of:
//!
//! * PKCS#8 `PrivateKeyInfo` (RFC 5958) — `-----BEGIN PRIVATE KEY-----`
//! * SEC1 `ECPrivateKey` (RFC 5915)     — `-----BEGIN EC PRIVATE KEY-----`
//!
//! RSA keys (PKCS#1 `-----BEGIN RSA PRIVATE KEY-----`, or PKCS#8 wrapping an
//! `rsaEncryption` key) are recognised and rejected with
//! `error.UnsupportedPrivateKey`; RSA server signing is a later phase. All
//! parsing is ASN.1/DER over the existing `Certificate.der` element decoder;
//! no new low-level cryptography is introduced here.

const std = @import("../../std.zig");
const crypto = std.crypto;
const mem = std.mem;
const tls = crypto.tls;
const Certificate = crypto.Certificate;
const der = Certificate.der;

const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = crypto.sign.Ed25519;

const PrivateKey = @This();

/// The TLS 1.3 signature scheme this key produces in a CertificateVerify
/// message. Determined entirely by the key type.
scheme: tls.SignatureScheme,
/// The parsed key material, ready to sign.
key: Key,

pub const Key = union(enum) {
    ecdsa_p256: EcdsaP256.KeyPair,
    ecdsa_p384: EcdsaP384.KeyPair,
    ed25519: Ed25519.KeyPair,
};

/// Maximum length of a public key returned by `publicKeyBytes` (uncompressed
/// SEC1 P-384 point).
pub const max_public_key_len = EcdsaP384.PublicKey.uncompressed_sec1_encoded_length;

/// Maximum length of a signature produced by `sign` (DER-encoded ECDSA P-384).
pub const max_signature_len = EcdsaP384.Signature.der_encoded_length_max;

pub const SignError = error{SignatureFailed};

/// Signs `msg` for a TLS 1.3 CertificateVerify, writing the wire-format
/// signature into `out` and returning the written slice. ECDSA signatures are
/// DER-encoded (r, s); Ed25519 signatures are the raw 64-byte encoding. ECDSA
/// signing is deterministic (RFC 6979) to avoid dependence on nonce quality and
/// to keep the operation constant-time.
pub fn sign(pk: *const PrivateKey, msg: []const u8, out: []u8) SignError![]const u8 {
    switch (pk.key) {
        .ecdsa_p256 => |kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
            const encoded = signature.toDer(&der_buf);
            @memcpy(out[0..encoded.len], encoded);
            return out[0..encoded.len];
        },
        .ecdsa_p384 => |kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            var der_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            const encoded = signature.toDer(&der_buf);
            @memcpy(out[0..encoded.len], encoded);
            return out[0..encoded.len];
        },
        .ed25519 => |kp| {
            const signature = kp.sign(msg, null) catch return error.SignatureFailed;
            const encoded = signature.toBytes();
            @memcpy(out[0..encoded.len], &encoded);
            return out[0..encoded.len];
        },
    }
}

pub const ParseError = error{
    /// No `-----BEGIN ...-----`/`-----END ...-----` pair was found.
    MissingPemMarker,
    /// The base64 body between the PEM markers failed to decode.
    InvalidPemBase64,
    /// The DER structure did not match any supported private-key layout.
    MalformedPrivateKey,
    /// The key algorithm is recognised but not supported by this phase
    /// (for example RSA), or is entirely unknown.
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
/// any EC or Ed25519 key, and large enough to hold an RSA key we only need to
/// classify before rejecting.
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
        return error.UnsupportedPrivateKey
    else
        return error.UnsupportedPrivateKey;

    const body_start = label_end + "-----".len;
    var end_marker_buf: [64]u8 = undefined;
    const end_marker = std.fmt.bufPrint(&end_marker_buf, "-----END {s}-----", .{label}) catch
        return error.MissingPemMarker;
    const body_end = mem.indexOfPos(u8, pem, body_start, end_marker) orelse return error.MissingPemMarker;

    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    var der_buf: [max_der_len]u8 = undefined;
    const der_len = decoder.decode(&der_buf, pem[body_start..body_end]) catch
        return error.InvalidPemBase64;

    return fromDer(der_buf[0..der_len], kind);
}

/// Parse a DER-encoded private key. `kind` selects the top-level layout
/// (PKCS#8 `PrivateKeyInfo` vs SEC1 `ECPrivateKey`).
pub fn fromDer(bytes: []const u8, kind: Kind) ParseError!PrivateKey {
    return switch (kind) {
        .pkcs8 => parsePkcs8(bytes),
        .sec1 => parseSec1(bytes, null),
    };
}

pub const Kind = enum { pkcs8, sec1 };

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
        return ed25519FromSeed(seed[0..Ed25519.KeyPair.seed_length].*);
    }
    if (mem.eql(u8, alg_oid_bytes, oid_rsa_encryption)) return error.UnsupportedPrivateKey;
    return error.UnsupportedPrivateKey;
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
    var fixed = [_]u8{0} ** len;
    if (scalar.len >= len) {
        @memcpy(&fixed, scalar[scalar.len - len ..][0..len]);
    } else {
        @memcpy(fixed[len - scalar.len ..], scalar);
    }
    const secret_key = Scheme.SecretKey.fromBytes(fixed) catch return error.InvalidPrivateKey;
    const key_pair = Scheme.KeyPair.fromSecretKey(secret_key) catch return error.InvalidPrivateKey;
    return switch (tag_template) {
        .ecdsa_p256 => .{ .scheme = scheme, .key = .{ .ecdsa_p256 = key_pair } },
        .ecdsa_p384 => .{ .scheme = scheme, .key = .{ .ecdsa_p384 = key_pair } },
        .ed25519 => unreachable,
    };
}

fn ed25519FromSeed(seed: [Ed25519.KeyPair.seed_length]u8) ParseError!PrivateKey {
    const key_pair = Ed25519.KeyPair.generateDeterministic(seed) catch return error.InvalidPrivateKey;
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
/// certificate.
pub fn publicKeyBytes(pk: *const PrivateKey, buf: []u8) []const u8 {
    return switch (pk.key) {
        .ecdsa_p256 => |kp| blk: {
            const sec1 = kp.public_key.toUncompressedSec1();
            @memcpy(buf[0..sec1.len], &sec1);
            break :blk buf[0..sec1.len];
        },
        .ecdsa_p384 => |kp| blk: {
            const sec1 = kp.public_key.toUncompressedSec1();
            @memcpy(buf[0..sec1.len], &sec1);
            break :blk buf[0..sec1.len];
        },
        .ed25519 => |kp| blk: {
            const raw = kp.public_key.toBytes();
            @memcpy(buf[0..raw.len], &raw);
            break :blk buf[0..raw.len];
        },
    };
}
