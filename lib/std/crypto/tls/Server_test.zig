const std = @import("std");
const tls = std.crypto.tls;
const Certificate = std.crypto.Certificate;
const ff = std.crypto.ff;
const fx = @import("Server_test_fixtures.zig");
const rfx = @import("Server_test_rsa_fixtures.zig");
const testing = std.testing;

const Server = tls.Server;
const PrivateKey = Server.PrivateKey;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn expectEqualHex(comptime hex: []const u8, actual: []const u8) !void {
    const expected = hexToBytes(hex);
    try testing.expectEqualSlices(u8, &expected, actual);
}

// ==========================================================================
// Private key parser
// ==========================================================================

test "Server.Options holds the private key by reference: an options value carries no key bytes" {
    // An `Options` value is built on the caller's stack for every handshake;
    // holding the key by value would leave a copy of the long-lived secret in
    // that frame, which the caller cannot reliably scrub (the compiler may make
    // its own temporaries). The caller keeps the key in one place it scrubs
    // itself, and the handshake reads it there.
    try testing.expect(@FieldType(Server.Options, "private_key") == *const PrivateKey);
}

test "PrivateKey: P-256 PKCS#8 parses and matches certificate" {
    const pk = try PrivateKey.fromPem(fx.p256_key_pkcs8_pem);
    try testing.expectEqual(tls.SignatureScheme.ecdsa_secp256r1_sha256, pk.scheme);
    const cert: Certificate = .{ .buffer = &fx.p256_cert_der, .index = 0 };
    const parsed = try cert.parse();
    var buf: [PrivateKey.max_public_key_len]u8 = undefined;
    try testing.expectEqualSlices(u8, parsed.pubKey(), pk.publicKeyBytes(&buf));
}

test "PrivateKey: P-256 SEC1 parses and matches certificate" {
    const pk = try PrivateKey.fromPem(fx.p256_key_sec1_pem);
    try testing.expectEqual(tls.SignatureScheme.ecdsa_secp256r1_sha256, pk.scheme);
    const cert: Certificate = .{ .buffer = &fx.p256_cert_der, .index = 0 };
    const parsed = try cert.parse();
    var buf: [PrivateKey.max_public_key_len]u8 = undefined;
    try testing.expectEqualSlices(u8, parsed.pubKey(), pk.publicKeyBytes(&buf));
}

test "PrivateKey: Ed25519 PKCS#8 parses and matches certificate" {
    const pk = try PrivateKey.fromPem(fx.ed25519_key_pkcs8_pem);
    try testing.expectEqual(tls.SignatureScheme.ed25519, pk.scheme);
    const cert: Certificate = .{ .buffer = &fx.ed25519_cert_der, .index = 0 };
    const parsed = try cert.parse();
    var buf: [PrivateKey.max_public_key_len]u8 = undefined;
    try testing.expectEqualSlices(u8, parsed.pubKey(), pk.publicKeyBytes(&buf));
}

test "PrivateKey: RSA PKCS#8 parses and matches certificate" {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    try testing.expectEqual(tls.SignatureScheme.rsa_pss_rsae_sha256, pk.scheme);
    try testing.expectEqual(PrivateKey.Category.rsa, pk.category());
    const cert: Certificate = .{ .buffer = &rfx.rsa2048_cert_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expect(pk.matchesCertificatePublicKey(parsed));
}

test "PrivateKey: RSA PKCS#1 parses and matches certificate" {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs1_pem);
    try testing.expectEqual(tls.SignatureScheme.rsa_pss_rsae_sha256, pk.scheme);
    const cert: Certificate = .{ .buffer = &rfx.rsa2048_cert_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expect(pk.matchesCertificatePublicKey(parsed));
}

test "PrivateKey: RSA key does not match an ECDSA certificate" {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    const cert: Certificate = .{ .buffer = &fx.p256_cert_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expect(!pk.matchesCertificatePublicKey(parsed));
}

test "PrivateKey: garbage PEM fails with typed error" {
    try testing.expectError(error.MissingPemMarker, PrivateKey.fromPem("not a pem file"));
}

// ==========================================================================
// RSA private key bad paths
// ==========================================================================

test "PrivateKey: truncated RSA PKCS#1 DER is rejected with typed error, no crash" {
    // A bare SEQUENCE tag with no contents.
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{0x30}, .pkcs1_rsa)));
    // Long-form length promising 4 length octets but supplying one.
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{ 0x30, 0x84, 0xff }, .pkcs1_rsa)));
    // Valid SEQUENCE header but the first INTEGER (version) runs off the end.
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{ 0x30, 0x03, 0x02, 0x05, 0x00 }, .pkcs1_rsa)));
}

test "PrivateKey: garbage RSA PKCS#1 body is rejected with typed error, no crash" {
    // Structurally a SEQUENCE of the right shape but with nonsense integers:
    // version != 0 must be rejected as unsupported (multi-prime), not crash.
    const bad = [_]u8{ 0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03 };
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&bad, .pkcs1_rsa)));
}

test "PrivateKey: oversized RSA modulus is rejected with typed error, no crash" {
    // Modulus wider than rsa_max_modulus_bits (~4808-bit here) must be rejected
    // before it reaches the fixed-width finite-field decoder.
    try testing.expectError(
        error.UnsupportedPrivateKey,
        PrivateKey.fromDer(&rfx.oversized_rsa_key_pkcs1_der, .pkcs1_rsa),
    );
}

// ==========================================================================
// RSASSA-PSS signing: sign -> verify roundtrip (via the shipped verifier)
// ==========================================================================

const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// Builds a shipped-verifier RSA public key from a certificate's SPKI.
fn rsaPubFromCert(cert_der: []const u8) !Certificate.rsa.PublicKey {
    const cert: Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    const spk = try Certificate.rsa.PublicKey.parseDer(parsed.pubKey());
    return Certificate.rsa.PublicKey.fromBytes(spk.exponent, spk.modulus);
}

fn rsaRoundtrip(comptime scheme: tls.SignatureScheme, comptime Hash: type) !void {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    var prng = std.Random.DefaultPrng.init(0x51ee7 ^ @as(u64, @intFromEnum(scheme)));
    const rng = prng.random();

    const msg = "the quick brown fox signs a TLS 1.3 CertificateVerify";
    var sig_buf: [PrivateKey.max_signature_len]u8 = undefined;
    const sig = try pk.sign(msg, &sig_buf, scheme, .{ .random = rng });
    try testing.expectEqual(@as(usize, 256), sig.len); // 2048-bit modulus

    const pub_key = try rsaPubFromCert(&rfx.rsa2048_cert_der);
    const sig_arr: [256]u8 = sig[0..256].*;
    try Certificate.rsa.PSSSignature.concatVerify(256, sig_arr, &.{msg}, pub_key, Hash);

    // A tampered signature must NOT verify.
    var bad = sig_arr;
    bad[100] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        Certificate.rsa.PSSSignature.concatVerify(256, bad, &.{msg}, pub_key, Hash),
    );
}

test "RSA-PSS: sign->verify roundtrip (rsa_pss_rsae_sha256)" {
    try rsaRoundtrip(.rsa_pss_rsae_sha256, Sha256);
}

test "RSA-PSS: sign->verify roundtrip (rsa_pss_rsae_sha384)" {
    try rsaRoundtrip(.rsa_pss_rsae_sha384, Sha384);
}

test "RSA-PSS: sign->verify roundtrip (rsa_pss_rsae_sha512)" {
    try rsaRoundtrip(.rsa_pss_rsae_sha512, Sha512);
}

test "RSA-PSS: two signatures over the same message differ (randomized salt)" {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    var prng = std.Random.DefaultPrng.init(0xa11ce);
    const rng = prng.random();
    const msg = "randomized PSS must not be deterministic";
    var buf_a: [PrivateKey.max_signature_len]u8 = undefined;
    var buf_b: [PrivateKey.max_signature_len]u8 = undefined;
    const sig_a = try pk.sign(msg, &buf_a, .rsa_pss_rsae_sha256, .{ .random = rng });
    const sig_b = try pk.sign(msg, &buf_b, .rsa_pss_rsae_sha256, .{ .random = rng });
    try testing.expect(!std.mem.eql(u8, sig_a, sig_b));
    // Yet both verify.
    const pub_key = try rsaPubFromCert(&rfx.rsa2048_cert_der);
    try Certificate.rsa.PSSSignature.concatVerify(256, sig_a[0..256].*, &.{msg}, pub_key, Sha256);
    try Certificate.rsa.PSSSignature.concatVerify(256, sig_b[0..256].*, &.{msg}, pub_key, Sha256);
}

test "RSA-PSS: sign without a CSPRNG fails closed" {
    const pk = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    var buf: [PrivateKey.max_signature_len]u8 = undefined;
    try testing.expectError(
        error.SignatureFailed,
        pk.sign("msg", &buf, .rsa_pss_rsae_sha256, .{ .random = null }),
    );
}

// ==========================================================================
// RFC 8448 Section 3: reproduce the published RSA CertificateVerify signature
// byte-for-byte, using the RFC's private key and its (recovered) PSS salt.
// ==========================================================================

/// XORs `data` with MGF1(seed) — RFC 8017 §B.2.1 — for salt recovery below.
fn mgf1XorTest(comptime Hash: type, seed: []const u8, data: []u8) void {
    var counter: u32 = 0;
    var i: usize = 0;
    while (i < data.len) : (counter += 1) {
        var digest: [Hash.digest_length]u8 = undefined;
        var h = Hash.init(.{});
        h.update(seed);
        var cb: [4]u8 = undefined;
        std.mem.writeInt(u32, &cb, counter, .big);
        h.update(&cb);
        h.final(&digest);
        const chunk = @min(Hash.digest_length, data.len - i);
        for (0..chunk) |j| data[i + j] ^= digest[j];
        i += chunk;
    }
}

test "RFC 8448: server RSA CertificateVerify reproduces byte-for-byte" {
    // Reconstruct the transcript hash the server signed: SHA256 over
    // ClientHello || ServerHello || EncryptedExtensions || Certificate (i.e.
    // the flight up to, but excluding, the CertificateVerify message).
    const ch = hexToBytes(fx.rfc_ch_msg_hex);
    const sh = hexToBytes(fx.rfc_sh_msg_hex);
    const payload = hexToBytes(fx.rfc_srv_payload_hex);

    // Walk the flight's handshake messages to locate Certificate and
    // CertificateVerify.
    var off: usize = 0;
    const ee_len = std.mem.readInt(u24, payload[off + 1 ..][0..3], .big);
    off += 4 + ee_len; // past EncryptedExtensions
    const cert_msg_start = off;
    const cert_len = std.mem.readInt(u24, payload[off + 1 ..][0..3], .big);
    const cert_verify_start = off + 4 + cert_len; // start of CertificateVerify

    // Extract the leaf certificate DER from the Certificate message:
    // body = [ctx_len(1)][cert_list_len(3)][leaf_len(3)][leaf DER][ext(2)]...
    const cert_body = payload[cert_msg_start + 4 ..];
    const ctx_len = cert_body[0];
    const leaf_len = std.mem.readInt(u24, cert_body[1 + ctx_len + 3 ..][0..3], .big);
    const leaf_der = cert_body[1 + ctx_len + 6 ..][0..leaf_len];

    const cv = payload[cert_verify_start..];
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.certificate_verify)), cv[0]);
    // CertificateVerify body: scheme(2) || sig_len(2) || signature.
    const scheme = std.mem.readInt(u16, cv[4..6], .big);
    try testing.expectEqual(@intFromEnum(tls.SignatureScheme.rsa_pss_rsae_sha256), scheme);
    const sig_len = std.mem.readInt(u16, cv[6..8], .big);
    try testing.expectEqual(@as(usize, 128), sig_len); // 1024-bit modulus
    const rfc_sig = cv[8 .. 8 + sig_len];

    var h = Sha256.init(.{});
    h.update(&ch);
    h.update(&sh);
    h.update(payload[0..cert_verify_start]);
    var th: [32]u8 = undefined;
    h.final(&th);

    // The signed message = 64 spaces || context-string || 0x00 || transcript.
    var signed_input: [64 + 34 + 32]u8 = undefined;
    @memset(signed_input[0..64], ' ');
    @memcpy(signed_input[64..][0..34], "TLS 1.3, server CertificateVerify\x00");
    @memcpy(signed_input[98..][0..32], &th);

    // Independent proof #1: the published signature verifies against the RFC
    // public key (from the certificate in the flight) through the shipped
    // verifier.
    const pub_key = try rsaPubFromCert(leaf_der);
    try Certificate.rsa.PSSSignature.concatVerify(128, rfc_sig[0..128].*, &.{&signed_input}, pub_key, Sha256);

    // Recover the PSS salt from the published signature (public operation:
    // EM = sig^e mod n, then unmask DB and read its trailing sLen bytes).
    const salt = recoverRfcSalt(pub_key, rfc_sig[0..128].*);

    // Independent proof #2 (byte-exact): our signer, given the RFC private key
    // and the recovered salt, reproduces the published signature exactly.
    const pk = try PrivateKey.fromDer(&rfx.rfc8448_key_pkcs1_der, .pkcs1_rsa);
    var prng = std.Random.DefaultPrng.init(0x8448); // used only for blinding
    var sig_buf: [PrivateKey.max_signature_len]u8 = undefined;
    const our_sig = try pk.sign(&signed_input, &sig_buf, .rsa_pss_rsae_sha256, .{
        .random = prng.random(),
        .pss_salt_override = &salt,
    });
    try testing.expectEqualSlices(u8, rfc_sig, our_sig);
}

/// Recovers the 32-byte PSS salt from a 1024-bit RSA-PSS/SHA-256 signature
/// using only the public key (EM = sig^e mod n, then EMSA-PSS DB unmasking).
fn recoverRfcSalt(pub_key: Certificate.rsa.PublicKey, sig: [128]u8) [32]u8 {
    const M = ff.Modulus(4096);
    const modulus_len = 128;
    const h_len = 32;
    const s_len = 32;
    const em_bits = 1023; // modBits - 1 for the RFC 1024-bit key

    const n = pub_key.n; // same ff.Modulus(4096) instantiation
    var e_bytes: [512]u8 = undefined;
    pub_key.e.toBytes(&e_bytes, .big) catch unreachable;
    const e_trim = std.mem.trimStart(u8, &e_bytes, "\x00");

    const s_fe = M.Fe.fromBytes(n, &sig, .big) catch unreachable;
    const em_fe = n.powWithEncodedPublicExponent(s_fe, e_trim, .big) catch unreachable;
    var em: [modulus_len]u8 = undefined;
    em_fe.toBytes(&em, .big) catch unreachable;

    const db_len = modulus_len - h_len - 1; // 95
    var db: [db_len]u8 = undefined;
    @memcpy(&db, em[0..db_len]);
    const hh = em[db_len..][0..h_len];
    mgf1XorTest(Sha256, hh, &db);
    // Clear the leftmost 8*emLen - emBits bits.
    const clear_bits: u3 = @intCast(8 * modulus_len - em_bits);
    if (clear_bits != 0) db[0] &= @as(u8, 0xff) >> clear_bits;

    var salt: [s_len]u8 = undefined;
    @memcpy(&salt, db[db_len - s_len ..]);
    return salt;
}

// ==========================================================================
// RFC 8448 Section 3 known-answer vectors
// ==========================================================================

const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac256 = std.crypto.auth.hmac.Hmac(Sha256);
const Hkdf256 = std.crypto.kdf.hkdf.Hkdf(Hmac256);

test "RFC 8448: TLS 1.3 key schedule byte-matches published vectors" {
    const ecdhe = hexToBytes(fx.rfc_ecdhe_hex);
    const zeros = [_]u8{0} ** 32;

    const early = Hkdf256.extract(&[1]u8{0}, &zeros);
    try expectEqualHex(fx.rfc_early_hex, &early);

    const empty_hash = tls.emptyHash(Sha256);
    const derived = tls.hkdfExpandLabel(Hkdf256, early, "derived", &empty_hash, 32);
    try expectEqualHex(fx.rfc_derived_hex, &derived);

    const hs_secret = Hkdf256.extract(&derived, &ecdhe);
    try expectEqualHex(fx.rfc_hs_secret_hex, &hs_secret);

    const ch_sh_hash = hexToBytes(fx.rfc_ch_sh_hash_hex);
    const c_hs = tls.hkdfExpandLabel(Hkdf256, hs_secret, "c hs traffic", &ch_sh_hash, 32);
    try expectEqualHex(fx.rfc_c_hs_hex, &c_hs);
    const s_hs = tls.hkdfExpandLabel(Hkdf256, hs_secret, "s hs traffic", &ch_sh_hash, 32);
    try expectEqualHex(fx.rfc_s_hs_hex, &s_hs);

    try expectEqualHex(fx.rfc_srv_key_hex, &tls.hkdfExpandLabel(Hkdf256, s_hs, "key", "", 16));
    try expectEqualHex(fx.rfc_srv_iv_hex, &tls.hkdfExpandLabel(Hkdf256, s_hs, "iv", "", 12));
    try expectEqualHex(fx.rfc_cli_key_hex, &tls.hkdfExpandLabel(Hkdf256, c_hs, "key", "", 16));
    try expectEqualHex(fx.rfc_cli_iv_hex, &tls.hkdfExpandLabel(Hkdf256, c_hs, "iv", "", 12));
    try expectEqualHex(fx.rfc_srv_fin_key_hex, &tls.hkdfExpandLabel(Hkdf256, s_hs, "finished", "", Hmac256.key_length));
}

test "RFC 8448: server Finished verify_data byte-matches published vector" {
    const ch_sh_hash = hexToBytes(fx.rfc_ch_sh_hash_hex);
    const hs_secret = hexToBytes(fx.rfc_hs_secret_hex);
    const s_hs = tls.hkdfExpandLabel(Hkdf256, hs_secret, "s hs traffic", &ch_sh_hash, 32);
    const srv_fin_key = tls.hkdfExpandLabel(Hkdf256, s_hs, "finished", "", Hmac256.key_length);

    // Transcript hash through the server CertificateVerify: ClientHello ++
    // ServerHello ++ (server flight without its trailing 36-byte Finished).
    const ch = hexToBytes(fx.rfc_ch_msg_hex);
    const sh = hexToBytes(fx.rfc_sh_msg_hex);
    const payload = hexToBytes(fx.rfc_srv_payload_hex);
    var h = Sha256.init(.{});
    h.update(&ch);
    h.update(&sh);
    h.update(payload[0 .. payload.len - 36]);
    var th: [32]u8 = undefined;
    h.final(&th);

    const verify = tls.hmac(Hmac256, &th, srv_fin_key);
    try expectEqualHex(fx.rfc_srv_finished_hex, &verify);
}

test "RFC 8448: server handshake record decrypts to published plaintext" {
    const srv_key = hexToBytes(fx.rfc_srv_key_hex);
    const srv_iv = hexToBytes(fx.rfc_srv_iv_hex);
    const record = hexToBytes(fx.rfc_srv_record_hex);
    const payload = hexToBytes(fx.rfc_srv_payload_hex);

    const ad = record[0..5];
    const body = record[5..];
    const ct_len = body.len - Aes128Gcm.tag_length;
    const ciphertext = body[0..ct_len];
    const tag = body[ct_len..][0..Aes128Gcm.tag_length].*;
    const nonce = srv_iv; // sequence number 0

    var out: [payload.len + 1]u8 = undefined;
    try Aes128Gcm.decrypt(&out, ciphertext, tag, ad, nonce, srv_key);
    try testing.expectEqualSlices(u8, &payload, out[0..payload.len]);
    try testing.expectEqual(@as(u8, @intFromEnum(tls.ContentType.handshake)), out[payload.len]);
}

// ==========================================================================
// In-memory blocking duplex pipe (for driving Server.init against input)
// ==========================================================================

const MemPipe = struct {
    mutex: std.atomic.Mutex = .unlocked,
    buf: [1 << 18]u8 = undefined,
    head: usize = 0,
    len: usize = 0,
    closed: bool = false,

    reader_iface: std.Io.Reader,
    writer_iface: std.Io.Writer,

    reader_buf: [tls.max_ciphertext_record_len]u8 = undefined,
    writer_buf: [tls.max_ciphertext_record_len]u8 = undefined,

    fn create(gpa: std.mem.Allocator) !*MemPipe {
        const self = try gpa.create(MemPipe);
        self.* = .{ .reader_iface = undefined, .writer_iface = undefined };
        self.reader_iface = .{
            .buffer = &self.reader_buf,
            .vtable = &.{ .stream = readerStream },
            .seek = 0,
            .end = 0,
        };
        self.writer_iface = .{
            .buffer = &self.writer_buf,
            .vtable = &.{ .drain = writerDrain },
        };
        return self;
    }

    fn lock(self: *MemPipe) void {
        while (!self.mutex.tryLock()) std.Thread.yield() catch {};
    }
    fn unlock(self: *MemPipe) void {
        self.mutex.unlock();
    }

    fn close(self: *MemPipe) void {
        self.lock();
        self.closed = true;
        self.unlock();
    }

    // Appends bytes, spinning (with the lock released) if the ring is full.
    fn push(self: *MemPipe, bytes: []const u8) void {
        var i: usize = 0;
        while (i < bytes.len) {
            self.lock();
            if (self.closed) {
                self.unlock();
                return;
            }
            while (i < bytes.len and self.len < self.buf.len) {
                const tail = (self.head + self.len) % self.buf.len;
                self.buf[tail] = bytes[i];
                self.len += 1;
                i += 1;
            }
            self.unlock();
            if (i < bytes.len) std.Thread.yield() catch {};
        }
    }

    // Direct producer used by tests to preload bytes.
    fn feed(self: *MemPipe, bytes: []const u8) void {
        self.push(bytes);
    }

    fn readerStream(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *MemPipe = @alignCast(@fieldParentPtr("reader_iface", io_r));
        while (true) {
            self.lock();
            if (self.len > 0 or self.closed) break;
            self.unlock();
            std.Thread.yield() catch {};
        }
        defer self.unlock();
        if (self.len == 0) return error.EndOfStream;
        const dest = limit.slice(io_w.writableSliceGreedy(1) catch unreachable);
        const contig = @min(self.len, self.buf.len - self.head);
        const n = @min(dest.len, contig);
        @memcpy(dest[0..n], self.buf[self.head..][0..n]);
        io_w.advance(n);
        self.head = (self.head + n) % self.buf.len;
        self.len -= n;
        return n;
    }

    fn writerDrain(io_w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *MemPipe = @alignCast(@fieldParentPtr("writer_iface", io_w));
        var written: usize = 0;
        const buffered = io_w.buffered();
        self.push(buffered);
        written += buffered.len;
        if (data.len > 0) {
            for (data[0 .. data.len - 1]) |b| {
                self.push(b);
                written += b.len;
            }
            const last = data[data.len - 1];
            for (0..splat) |_| {
                self.push(last);
                written += last.len;
            }
        }
        return io_w.consume(written);
    }
};

fn destroyPipe(gpa: std.mem.Allocator, p: *MemPipe) void {
    gpa.destroy(p);
}

// ==========================================================================
// Bad-path tests that only need to drive the server's input
// ==========================================================================

fn testServerOptions(cert_der: []const u8, key_pem: []const u8, write_buffer: []u8, read_buffer: []u8) !Server.Options {
    const S = struct {
        var cert_storage: [1]Certificate = undefined;
        var key_storage: PrivateKey = undefined;
    };
    S.cert_storage[0] = .{ .buffer = cert_der, .index = 0 };
    S.key_storage = try PrivateKey.fromPem(key_pem);
    return .{
        .cert_chain = &S.cert_storage,
        .private_key = &S.key_storage,
        .write_buffer = write_buffer,
        .read_buffer = read_buffer,
        .entropy = &test_entropy,
        .realtime_now = .{ .nanoseconds = @as(i96, now_seconds) * std.time.ns_per_s },
    };
}

const now_seconds: i64 = 1798761600; // 2027-01-01, within the fixture cert validity
var test_entropy: [Server.Options.entropy_len]u8 = blk: {
    var e: [Server.Options.entropy_len]u8 = undefined;
    for (&e, 0..) |*b, i| b.* = @intCast((i * 7 + 3) & 0xff);
    break :blk e;
};

fn buildClientHello(a: *std.ArrayList(u8), gpa: std.mem.Allocator, opts: struct {
    include_tls13: bool = true,
    include_x25519_key_share: bool = true,
    // When set, the x25519 key_share entry declares (and carries) this many
    // key_exchange bytes instead of the legitimate 32 — used to exercise the
    // oversized-key-share bounds check.
    oversized_key_share_len: ?u16 = null,
    // --- hardening malformation knobs (defaults reproduce a well-formed CH) ---
    /// Record-layer legacy_record_version (0x0301 is a legal initial value).
    record_version: u16 = 0x0301,
    /// legacy_session_id length; the wire field is opaque<0..32>, so >32 is a
    /// decode_error.
    session_id_len: u8 = 0,
    /// legacy_compression_methods; a TLS 1.3 CH must offer exactly [0x00].
    compression_methods: []const u8 = &[_]u8{0x00},
    /// Emit the supported_versions extension twice (a duplicate extension).
    duplicate_supported_versions: bool = false,
    /// Repeat the x25519 KeyShareEntry (a duplicate group in key_share).
    duplicate_key_share: bool = false,
    /// Append a stray byte inside the KeyShareEntry list (trailing data).
    trailing_key_share: bool = false,
    /// Omit the key_share extension entirely (RFC 8446 §9.2).
    omit_key_share: bool = false,
    /// Omit the signature_algorithms extension entirely (RFC 8446 §9.2).
    omit_signature_algorithms: bool = false,
    /// Include an ALPN extension whose sole protocol name is empty.
    empty_alpn_name: bool = false,
    /// Append a stray byte after the extensions block (trailing message data).
    trailing_body_byte: bool = false,
}) !void {
    // Build extensions first.
    var ext = std.ArrayList(u8).empty;
    defer ext.deinit(gpa);
    // supported_versions (optionally duplicated)
    {
        const sv: []const u8 = if (opts.include_tls13)
            &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 }
        else
            &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03 };
        try ext.appendSlice(gpa, sv);
        if (opts.duplicate_supported_versions) try ext.appendSlice(gpa, sv);
    }
    // supported_groups (x25519)
    try ext.appendSlice(gpa, &.{ 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d });
    // signature_algorithms
    if (!opts.omit_signature_algorithms)
        try ext.appendSlice(gpa, &.{ 0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07 });
    // application_layer_protocol_negotiation with a single empty name
    if (opts.empty_alpn_name)
        try ext.appendSlice(gpa, &.{ 0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00 });
    // key_share (x25519, dummy 32-byte key)
    if (opts.omit_key_share) {
        // no key_share extension
    } else if (opts.oversized_key_share_len) |ke_len| {
        const shares_len: u16 = 4 + ke_len; // group(2) + ke_len_field(2) + ke_len
        const ext_len: u16 = 2 + shares_len; // shares_len_field(2) + shares
        try ext.appendSlice(gpa, &.{ 0x00, 0x33 }); // key_share
        try ext.appendSlice(gpa, &.{ @intCast(ext_len >> 8), @intCast(ext_len & 0xff) });
        try ext.appendSlice(gpa, &.{ @intCast(shares_len >> 8), @intCast(shares_len & 0xff) });
        try ext.appendSlice(gpa, &.{ 0x00, 0x1d }); // group x25519
        try ext.appendSlice(gpa, &.{ @intCast(ke_len >> 8), @intCast(ke_len & 0xff) });
        try ext.appendNTimes(gpa, 0x42, ke_len);
    } else if (opts.include_x25519_key_share) {
        var shares = std.ArrayList(u8).empty;
        defer shares.deinit(gpa);
        try shares.appendSlice(gpa, &.{ 0x00, 0x1d, 0x00, 0x20 }); // x25519, 32 bytes
        try shares.appendNTimes(gpa, 0x42, 32);
        if (opts.duplicate_key_share) {
            try shares.appendSlice(gpa, &.{ 0x00, 0x1d, 0x00, 0x20 });
            try shares.appendNTimes(gpa, 0x42, 32);
        }
        if (opts.trailing_key_share) try shares.append(gpa, 0x00);
        const shares_len: u16 = @intCast(shares.items.len);
        const ext_len: u16 = 2 + shares_len;
        try ext.appendSlice(gpa, &.{ 0x00, 0x33 });
        try ext.appendSlice(gpa, &.{ @intCast(ext_len >> 8), @intCast(ext_len & 0xff) });
        try ext.appendSlice(gpa, &.{ @intCast(shares_len >> 8), @intCast(shares_len & 0xff) });
        try ext.appendSlice(gpa, shares.items);
    }

    var body = std.ArrayList(u8).empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, &.{ 0x03, 0x03 }); // legacy_version
    try body.appendNTimes(gpa, 0xAB, 32); // random
    try body.append(gpa, opts.session_id_len); // session_id length
    try body.appendNTimes(gpa, 0x00, opts.session_id_len); // session_id bytes
    try body.appendSlice(gpa, &.{ 0x00, 0x02, 0x13, 0x01 }); // cipher_suites: AES_128_GCM_SHA256
    try body.append(gpa, @intCast(opts.compression_methods.len)); // compression length
    try body.appendSlice(gpa, opts.compression_methods);
    try body.append(gpa, @intCast(ext.items.len >> 8));
    try body.append(gpa, @intCast(ext.items.len & 0xff));
    try body.appendSlice(gpa, ext.items);
    if (opts.trailing_body_byte) try body.append(gpa, 0x00); // stray byte after extensions

    var hs = std.ArrayList(u8).empty;
    defer hs.deinit(gpa);
    try hs.append(gpa, 0x01); // client_hello
    try hs.append(gpa, @intCast((body.items.len >> 16) & 0xff));
    try hs.append(gpa, @intCast((body.items.len >> 8) & 0xff));
    try hs.append(gpa, @intCast(body.items.len & 0xff));
    try hs.appendSlice(gpa, body.items);

    // record
    try a.append(gpa, @intFromEnum(tls.ContentType.handshake));
    try a.append(gpa, @intCast(opts.record_version >> 8));
    try a.append(gpa, @intCast(opts.record_version & 0xff));
    try a.append(gpa, @intCast((hs.items.len >> 8) & 0xff));
    try a.append(gpa, @intCast(hs.items.len & 0xff));
    try a.appendSlice(gpa, hs.items);
}

test "bad-path: ClientHello without tls_1_3 -> TlsProtocolVersion, no crash" {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .include_tls13 = false });
    c2s.feed(ch.items);
    c2s.close();

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const opts = try testServerOptions(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, &wbuf, &rbuf);
    const result = Server.init(&c2s.reader_iface, &s2c.writer_iface, opts);
    try testing.expectError(error.TlsProtocolVersion, result);
}

test "bad-path: truncated ClientHello -> TlsConnectionTruncated, no crash" {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    // Record header claims a 196-byte ClientHello, but only 10 bytes follow.
    c2s.feed(&.{ @intFromEnum(tls.ContentType.handshake), 0x03, 0x01, 0x00, 0xc4 });
    c2s.feed(&.{ 0x01, 0x00, 0x00, 0xc0, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00 });
    c2s.close();

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const opts = try testServerOptions(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, &wbuf, &rbuf);
    const result = Server.init(&c2s.reader_iface, &s2c.writer_iface, opts);
    try testing.expectError(error.TlsConnectionTruncated, result);
}

test "bad-path: oversized key_share entry -> TlsIllegalParameter, no stack overflow" {
    // A ClientHello whose x25519 key_share declares 4096 key_exchange bytes must
    // be rejected before it is copied into the fixed-size key-exchange buffer;
    // otherwise an unauthenticated client smashes the server stack.
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .oversized_key_share_len = 4096 });
    c2s.feed(ch.items);
    c2s.close();

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const opts = try testServerOptions(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, &wbuf, &rbuf);
    const result = Server.init(&c2s.reader_iface, &s2c.writer_iface, opts);
    try testing.expectError(error.TlsIllegalParameter, result);
}

// ==========================================================================
// S5c hardening: hostile ClientHello / extension rejection (parse-level)
//
// Each feeds a single, deliberately malformed ClientHello and asserts the exact
// typed error `Server.init` returns (which maps 1:1 to the RFC-correct alert).
// ==========================================================================

/// Feeds `ch_bytes` as the sole client input and asserts `Server.init` fails
/// with `expected`. Never blocks: the input is closed after the ClientHello.
fn expectClientHelloRejected(expected: anyerror, ch_bytes: []const u8) !void {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);
    c2s.feed(ch_bytes);
    c2s.close();

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const opts = try testServerOptions(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, &wbuf, &rbuf);
    try testing.expectError(expected, Server.init(&c2s.reader_iface, &s2c.writer_iface, opts));
}

test "harden: duplicate extension -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .duplicate_supported_versions = true });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: TLS 1.3 ClientHello without null compression -> TlsIllegalParameter" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .compression_methods = &.{ 1, 2, 3 } });
    try expectClientHelloRejected(error.TlsIllegalParameter, ch.items);
}

test "harden: TLS 1.3 ClientHello with extra compression methods -> TlsIllegalParameter" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    // Includes the null method but is longer than the mandated single byte.
    try buildClientHello(&ch, gpa, .{ .compression_methods = &.{ 0, 1 } });
    try expectClientHelloRejected(error.TlsIllegalParameter, ch.items);
}

test "harden: trailing key_share data -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .trailing_key_share = true });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: duplicate key_share group -> TlsIllegalParameter" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .duplicate_key_share = true });
    try expectClientHelloRejected(error.TlsIllegalParameter, ch.items);
}

test "harden: session_id longer than 32 -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .session_id_len = 33 });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: missing key_share (with supported_groups) -> TlsMissingExtension" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .omit_key_share = true });
    try expectClientHelloRejected(error.TlsMissingExtension, ch.items);
}

test "harden: missing signature_algorithms -> TlsMissingExtension" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .omit_signature_algorithms = true });
    try expectClientHelloRejected(error.TlsMissingExtension, ch.items);
}

test "harden: empty ALPN protocol name -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .empty_alpn_name = true });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: garbage initial record version -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .record_version = 0xffff });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: trailing data after extensions -> TlsDecodeError" {
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{ .trailing_body_byte = true });
    try expectClientHelloRejected(error.TlsDecodeError, ch.items);
}

test "harden: a well-formed ClientHello parses and proceeds past the hardening checks" {
    // Guards the new checks against false positives: the legitimate CH the other
    // bad-path tests mutate must itself parse cleanly and drive the server all the
    // way to reading the client Finished. Since the input is closed right after
    // the ClientHello, that read hits end-of-stream — i.e. the handshake got past
    // parsing, extension validation, and the (accepted) x25519 key exchange.
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{});
    try expectClientHelloRejected(error.TlsConnectionTruncated, ch.items);
}

test "harden: compressed secp256r1 key_share point is rejected -> TlsIllegalParameter" {
    // TLS 1.3 mandates the uncompressed point format. A 33-byte compressed P-256
    // point (0x02||x) is a valid curve point that the underlying SEC1 decoder
    // would happily decompress, so it must be rejected explicitly at the key
    // exchange rather than silently accepted.
    const gpa = testing.allocator;
    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);

    var ext = std.ArrayList(u8).empty;
    defer ext.deinit(gpa);
    try ext.appendSlice(gpa, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 }); // supported_versions: 1.3
    try ext.appendSlice(gpa, &.{ 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17 }); // supported_groups: secp256r1
    try ext.appendSlice(gpa, &.{ 0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07 }); // sig_algs
    // key_share: secp256r1 with a 33-byte COMPRESSED point (0x02 || 32 bytes).
    try ext.appendSlice(gpa, &.{ 0x00, 0x33, 0x00, 0x27, 0x00, 0x25, 0x00, 0x17, 0x00, 0x21, 0x02 });
    try ext.appendNTimes(gpa, 0x42, 32);

    var body = std.ArrayList(u8).empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, &.{ 0x03, 0x03 });
    try body.appendNTimes(gpa, 0xAB, 32);
    try body.append(gpa, 0x00); // session_id
    try body.appendSlice(gpa, &.{ 0x00, 0x02, 0x13, 0x01 }); // cipher_suites
    try body.appendSlice(gpa, &.{ 0x01, 0x00 }); // compression
    try body.append(gpa, @intCast(ext.items.len >> 8));
    try body.append(gpa, @intCast(ext.items.len & 0xff));
    try body.appendSlice(gpa, ext.items);

    var hs = std.ArrayList(u8).empty;
    defer hs.deinit(gpa);
    try hs.append(gpa, 0x01);
    try hs.append(gpa, @intCast((body.items.len >> 16) & 0xff));
    try hs.append(gpa, @intCast((body.items.len >> 8) & 0xff));
    try hs.append(gpa, @intCast(body.items.len & 0xff));
    try hs.appendSlice(gpa, body.items);

    try ch.append(gpa, @intFromEnum(tls.ContentType.handshake));
    try ch.appendSlice(gpa, &.{ 0x03, 0x01 });
    try ch.append(gpa, @intCast((hs.items.len >> 8) & 0xff));
    try ch.append(gpa, @intCast(hs.items.len & 0xff));
    try ch.appendSlice(gpa, hs.items);

    try expectClientHelloRejected(error.TlsIllegalParameter, ch.items);
}

test "bad-path: truncated DER element is rejected with typed error, no crash" {
    // A bare SEQUENCE tag with no length byte must not read past the buffer.
    try testing.expectError(
        error.CertificateFieldHasInvalidLength,
        Certificate.der.Element.parse(&[_]u8{0x30}, 0),
    );
    // Long-form length that claims 4 length bytes but supplies only one.
    try testing.expectError(
        error.CertificateFieldHasInvalidLength,
        Certificate.der.Element.parse(&[_]u8{ 0x30, 0x84, 0xff }, 0),
    );
    // Well-formed header whose declared content runs past the buffer end.
    try testing.expectError(
        error.CertificateFieldHasInvalidLength,
        Certificate.der.Element.parse(&[_]u8{ 0x04, 0x05, 0x01, 0x02 }, 0),
    );
}

test "bad-path: truncated private key is rejected with typed error, no crash" {
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{0x30}, .sec1)));
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{0x30}, .pkcs8)));
    try testing.expect(std.meta.isError(PrivateKey.fromDer(&[_]u8{ 0x30, 0x84, 0xff }, .sec1)));
}

// ==========================================================================
// In-process interop: fork tls.Client <-> tls.Server over the duplex pipe
// ==========================================================================

var client_entropy: [tls.Client.Options.entropy_len]u8 = blk: {
    var e: [tls.Client.Options.entropy_len]u8 = undefined;
    for (&e, 0..) |*b, i| b.* = @intCast((i * 5 + 17) & 0xff);
    break :blk e;
};

const realtime: std.Io.Timestamp = .{ .nanoseconds = @as(i96, now_seconds) * std.time.ns_per_s };

const ServerCtx = struct {
    c2s: *MemPipe,
    s2c: *MemPipe,
    cert_der: []const u8,
    key_pem: []const u8,
    init_err: ?anyerror = null,
    got_ping: bool = false,
    close_ok: bool = false,
};

fn serverMain(ctx: *ServerCtx) void {
    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var cert_storage = [_]Certificate{.{ .buffer = ctx.cert_der, .index = 0 }};
    const key = PrivateKey.fromPem(ctx.key_pem) catch |e| {
        ctx.init_err = e;
        return;
    };
    var prng = std.Random.DefaultPrng.init(0x5e2ce7);
    const opts: Server.Options = .{
        .cert_chain = &cert_storage,
        .private_key = &key,
        .write_buffer = &wbuf,
        .read_buffer = &rbuf,
        .entropy = &test_entropy,
        .realtime_now = realtime,
        .random = prng.random(),
    };
    var server = Server.init(&ctx.c2s.reader_iface, &ctx.s2c.writer_iface, opts) catch |e| {
        ctx.init_err = e;
        return;
    };

    var buf: [4]u8 = undefined;
    server.reader.readSliceAll(&buf) catch |e| {
        ctx.init_err = e;
        return;
    };
    ctx.got_ping = std.mem.eql(u8, &buf, "ping");

    server.writer.writeAll("pong") catch |e| {
        ctx.init_err = e;
        return;
    };
    server.writer.flush() catch |e| {
        ctx.init_err = e;
        return;
    };
    server.output.flush() catch |e| {
        ctx.init_err = e;
        return;
    };

    // Read until the client's close_notify.
    var one: [1]u8 = undefined;
    if (server.reader.readSliceAll(one[0..1])) |_| {} else |e| {
        if (e != error.EndOfStream) {
            ctx.init_err = e;
            return;
        }
    }

    server.end() catch |e| {
        ctx.init_err = e;
        return;
    };
    server.output.flush() catch |e| {
        ctx.init_err = e;
        return;
    };
    ctx.close_ok = true;
}

fn runInterop(cert_der: []const u8, key_pem: []const u8) !void {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    var ctx: ServerCtx = .{ .c2s = c2s, .s2c = s2c, .cert_der = cert_der, .key_pem = key_pem };
    const thread = try std.Thread.spawn(.{}, serverMain, .{&ctx});

    var c_wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var c_rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const client_opts: tls.Client.Options = .{
        .host = .no_verification,
        .ca = .self_signed,
        .write_buffer = &c_wbuf,
        .read_buffer = &c_rbuf,
        .entropy = &client_entropy,
        .realtime_now = realtime,
    };

    var client = tls.Client.init(&s2c.reader_iface, &c2s.writer_iface, client_opts) catch |e| {
        // Unblock the server thread (it may be waiting to read the client's
        // Finished) by closing the pipes, then report.
        c2s.close();
        s2c.close();
        thread.join();
        return e;
    };

    // Application data: client -> server -> client.
    try client.writer.writeAll("ping");
    try client.writer.flush();
    try client.output.flush();

    var pong: [4]u8 = undefined;
    try client.reader.readSliceAll(&pong);
    try testing.expectEqualStrings("pong", &pong);

    // close_notify both ways.
    try client.end();
    try client.output.flush();

    var one: [1]u8 = undefined;
    if (client.reader.readSliceAll(one[0..1])) |_| {
        return error.ExpectedCloseNotify;
    } else |e| {
        try testing.expectEqual(error.EndOfStream, e);
    }

    thread.join();

    if (ctx.init_err) |e| return e;
    try testing.expect(ctx.got_ping);
    try testing.expect(ctx.close_ok);
    try testing.expect(client.received_close_notify);
}

test "interop: fork Client <-> Server full handshake + app data + close_notify (ECDSA P-256)" {
    try runInterop(&fx.p256_cert_der, fx.p256_key_pkcs8_pem);
}

// NOTE: The fork's tls.Client cannot verify Ed25519 server CertificateVerify
// signatures — Client.zig verifySignature (~line 1533) maps signature schemes
// to key-algorithm categories but omits `ed25519 => .curveEd25519`, returning
// error.TlsBadSignatureScheme. Since Client.zig must not be modified in this
// phase, Ed25519 (and the tampered-Finished decrypt_error path) are proven
// below with an independent minimal test client that verifies CertificateVerify
// itself.

// ==========================================================================
// Independent minimal TLS 1.3 test client (x25519 + AES_128_GCM_SHA256)
//
// Verifies the server's CertificateVerify signature itself (so it validates
// both ECDSA and Ed25519 server signing) and can deliberately corrupt its own
// Finished to exercise the server's decrypt_error path.
// ==========================================================================

const X25519 = std.crypto.dh.X25519;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Ed25519 = std.crypto.sign.Ed25519;

const InitOnlyCtx = struct {
    c2s: *MemPipe,
    s2c: *MemPipe,
    cert_der: []const u8,
    key_pem: []const u8,
    server_alpn: []const []const u8 = &.{},
    sig_prefs: ?[]const tls.SignatureScheme = null,
    init_err: ?anyerror = null,
    init_ok: bool = false,
    selected_alpn_buf: [64]u8 = undefined,
    selected_alpn_len: usize = 0,
};

fn serverInitOnly(ctx: *InitOnlyCtx) void {
    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var cert_storage = [_]Certificate{.{ .buffer = ctx.cert_der, .index = 0 }};
    const key = PrivateKey.fromPem(ctx.key_pem) catch |e| {
        ctx.init_err = e;
        return;
    };
    var prng = std.Random.DefaultPrng.init(0x1417a1);
    const opts: Server.Options = .{
        .cert_chain = &cert_storage,
        .private_key = &key,
        .write_buffer = &wbuf,
        .read_buffer = &rbuf,
        .entropy = &test_entropy,
        .realtime_now = realtime,
        .alpn_protocols = ctx.server_alpn,
        .random = prng.random(),
        .signature_scheme_prefs = ctx.sig_prefs,
    };
    const server = Server.init(&ctx.c2s.reader_iface, &ctx.s2c.writer_iface, opts) catch |e| {
        ctx.init_err = e;
        return;
    };
    const sel = server.selectedAlpn();
    ctx.selected_alpn_len = sel.len;
    if (sel.len > 0) @memcpy(ctx.selected_alpn_buf[0..sel.len], sel);
    ctx.init_ok = true;
}

fn wr16(buf: []u8, v: u16) void {
    std.mem.writeInt(u16, buf[0..2], v, .big);
}

fn tcWriteRecord(w: *std.Io.Writer, ct: tls.ContentType, payload: []const u8) !void {
    var hdr: [5]u8 = undefined;
    hdr[0] = @intFromEnum(ct);
    wr16(hdr[1..3], 0x0303);
    wr16(hdr[3..5], @intCast(payload.len));
    try w.writeAll(&hdr);
    try w.writeAll(payload);
}

const TcRecord = struct { ct: tls.ContentType, header: [5]u8, frag: []u8 };

fn tcReadRecord(r: *std.Io.Reader, frag_buf: []u8) !TcRecord {
    const header = (try r.takeArray(5)).*;
    const rec_len = std.mem.readInt(u16, header[3..5], .big);
    const frag = try r.take(rec_len);
    @memcpy(frag_buf[0..rec_len], frag);
    return .{ .ct = @enumFromInt(header[0]), .header = header, .frag = frag_buf[0..rec_len] };
}

fn tcNonce(iv: [12]u8, seq: u64) [12]u8 {
    var n = iv;
    var s: [8]u8 = undefined;
    std.mem.writeInt(u64, &s, seq, .big);
    for (0..8) |i| n[4 + i] ^= s[i];
    return n;
}

fn hashPeek(h: Sha256) [32]u8 {
    var tmp = h;
    var out: [32]u8 = undefined;
    tmp.final(&out);
    return out;
}

fn tcNextHandshake(buf: []const u8, off: *usize) []const u8 {
    const start = off.*;
    const len = std.mem.readInt(u24, buf[start + 1 ..][0..3], .big);
    off.* = start + 4 + len;
    return buf[start..off.*];
}

/// Decode the ALPN protocol the server selected from an EncryptedExtensions
/// handshake message, validating the RFC 7301 wire encoding field by field.
/// Returns null if the message carries no ALPN extension.
fn tcExtractAlpn(ee: []const u8) ?[]const u8 {
    var d = tls.Decoder.fromTheirSlice(@constCast(ee));
    d.ensure(4) catch return null;
    _ = d.decode(tls.HandshakeType);
    const body_len = d.decode(u24);
    var body = d.sub(body_len) catch return null;
    body.ensure(2) catch return null;
    const exts_len = body.decode(u16);
    var exts = body.sub(exts_len) catch return null;
    while (!exts.eof()) {
        exts.ensure(4) catch return null;
        const et = exts.decode(u16);
        const el = exts.decode(u16);
        var ext = exts.sub(el) catch return null;
        if (et == @intFromEnum(tls.ExtensionType.application_layer_protocol_negotiation)) {
            ext.ensure(2) catch return null;
            const list_len = ext.decode(u16);
            var list = ext.sub(list_len) catch return null;
            list.ensure(1) catch return null;
            const name_len = list.decode(u8);
            list.ensure(name_len) catch return null;
            return list.slice(name_len);
        }
    }
    return null;
}

fn buildRealClientHello(buf: []u8, x_pub: [32]u8, session_id: [32]u8, include_key_share: bool, alpn: bool) []u8 {
    var a: usize = 0;
    const put = struct {
        fn b(dst: []u8, i: *usize, bytes: []const u8) void {
            @memcpy(dst[i.*..][0..bytes.len], bytes);
            i.* += bytes.len;
        }
    };
    // Handshake header placeholder.
    buf[0] = 0x01; // client_hello
    a = 4;
    const body_start = a;
    put.b(buf, &a, &.{ 0x03, 0x03 }); // legacy_version
    put.b(buf, &a, &([_]u8{0xCD} ** 32)); // random
    buf[a] = 32;
    a += 1;
    put.b(buf, &a, &session_id);
    put.b(buf, &a, &.{ 0x00, 0x02, 0x13, 0x01 }); // cipher_suites AES_128_GCM_SHA256
    put.b(buf, &a, &.{ 0x01, 0x00 }); // compression null

    const ext_len_at = a;
    a += 2; // extensions length placeholder
    const ext_start = a;
    // supported_versions
    put.b(buf, &a, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
    // supported_groups x25519
    put.b(buf, &a, &.{ 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d });
    // signature_algorithms: ecdsa_secp256r1_sha256 (0403), ed25519 (0807),
    // rsa_pss_rsae_sha256/384/512 (0804/0805/0806).
    put.b(buf, &a, &.{ 0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x08, 0x07, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06 });
    // key_share
    if (include_key_share) {
        put.b(buf, &a, &.{ 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20 });
        put.b(buf, &a, &x_pub);
    } else {
        // Empty client_shares list -> forces a HelloRetryRequest.
        put.b(buf, &a, &.{ 0x00, 0x33, 0x00, 0x02, 0x00, 0x00 });
    }
    if (alpn) {
        // ALPN offering "h2" then "http/1.1" (client preference order).
        put.b(buf, &a, &.{
            0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, // ext type + ext_len + list_len
            0x02, 'h',  '2', // "h2"
            0x08, 'h',  't', 't', 'p', '/', '1', '.', '1', // "http/1.1"
        });
    }
    wr16(buf[ext_len_at .. ext_len_at + 2], @intCast(a - ext_start));

    std.mem.writeInt(u24, buf[1..4], @intCast(a - body_start), .big);
    return buf[0..a];
}

fn tcParseServerKeyShare(sh: []const u8) ![32]u8 {
    var d = tls.Decoder.fromTheirSlice(@constCast(sh));
    try d.ensure(4);
    _ = d.decode(tls.HandshakeType);
    const blen = d.decode(u24);
    var b = try d.sub(blen);
    try b.ensure(2 + 32 + 1);
    _ = b.decode(u16);
    b.skip(32);
    const sid = b.decode(u8);
    try b.ensure(sid);
    b.skip(sid);
    try b.ensure(2 + 1 + 2);
    _ = b.decode(u16); // cipher_suite
    _ = b.decode(u8); // compression
    const et = b.decode(u16);
    var exts = try b.sub(et);
    while (!exts.eof()) {
        try exts.ensure(4);
        const t = exts.decode(u16);
        const el = exts.decode(u16);
        var e = try exts.sub(el);
        if (t == @intFromEnum(tls.ExtensionType.key_share)) {
            try e.ensure(4);
            _ = e.decode(u16); // group
            const kl = e.decode(u16);
            try e.ensure(kl);
            if (kl != 32) return error.BadServerKeyShare;
            return e.slice(32)[0..32].*;
        }
    }
    return error.NoServerKeyShare;
}

fn verifyCertVerify(cert_der: []const u8, cv: []const u8, th_cert: [32]u8, expect_scheme: tls.SignatureScheme) !void {
    const body = cv[4..];
    const scheme = std.mem.readInt(u16, body[0..2], .big);
    try testing.expectEqual(@intFromEnum(expect_scheme), scheme);
    const sig_len = std.mem.readInt(u16, body[2..4], .big);
    const sig = body[4 .. 4 + sig_len];

    var si: [64 + 34 + 32]u8 = undefined;
    @memset(si[0..64], ' ');
    @memcpy(si[64..][0..34], "TLS 1.3, server CertificateVerify\x00");
    @memcpy(si[98..][0..32], &th_cert);

    const cert: Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    const pub_key = parsed.pubKey();
    switch (expect_scheme) {
        .ecdsa_secp256r1_sha256 => {
            const s = try EcdsaP256Sha256.Signature.fromDer(sig);
            const k = try EcdsaP256Sha256.PublicKey.fromSec1(pub_key);
            try s.verify(&si, k);
        },
        .ed25519 => {
            if (sig.len != 64) return error.BadEd25519SigLen;
            const s = Ed25519.Signature.fromBytes(sig[0..64].*);
            const k = try Ed25519.PublicKey.fromBytes(pub_key[0..32].*);
            try s.verify(&si, k);
        },
        .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => {
            const spk = try Certificate.rsa.PublicKey.parseDer(pub_key);
            const k = try Certificate.rsa.PublicKey.fromBytes(spk.exponent, spk.modulus);
            if (sig.len != 256) return error.BadRsaSigLen; // 2048-bit modulus
            switch (expect_scheme) {
                .rsa_pss_rsae_sha256 => try Certificate.rsa.PSSSignature.concatVerify(256, sig[0..256].*, &.{&si}, k, Sha256),
                .rsa_pss_rsae_sha384 => try Certificate.rsa.PSSSignature.concatVerify(256, sig[0..256].*, &.{&si}, k, Sha384),
                .rsa_pss_rsae_sha512 => try Certificate.rsa.PSSSignature.concatVerify(256, sig[0..256].*, &.{&si}, k, Sha512),
                else => unreachable,
            }
        },
        else => return error.UnsupportedScheme,
    }
}

fn assertHelloRetryRequest(sh: []const u8, group: tls.NamedGroup) !void {
    var d = tls.Decoder.fromTheirSlice(@constCast(sh));
    try d.ensure(4);
    try testing.expectEqual(tls.HandshakeType.server_hello, d.decode(tls.HandshakeType));
    const blen = d.decode(u24);
    var b = try d.sub(blen);
    try b.ensure(2 + 32 + 1);
    _ = b.decode(u16); // legacy_version
    const rand = b.array(32);
    try testing.expect(std.mem.eql(u8, rand, &tls.hello_retry_request_sequence));
    const sid = b.decode(u8);
    try b.ensure(sid);
    b.skip(sid);
    try b.ensure(2 + 1 + 2);
    _ = b.decode(u16); // cipher_suite
    _ = b.decode(u8); // compression
    const et = b.decode(u16);
    var exts = try b.sub(et);
    var found_key_share = false;
    while (!exts.eof()) {
        try exts.ensure(4);
        const t = exts.decode(u16);
        const el = exts.decode(u16);
        var e = try exts.sub(el);
        if (t == @intFromEnum(tls.ExtensionType.key_share)) {
            try e.ensure(2);
            try testing.expectEqual(@intFromEnum(group), e.decode(u16));
            found_key_share = true;
        }
    }
    try testing.expect(found_key_share);
}

// Server ALPN preference for the ALPN negotiation test: the server prefers
// "http/1.1" over "h2", while the client offers "h2" first — so a correct
// server-preference selection yields "http/1.1", not the client's first choice.
const test_server_alpn = [_][]const u8{ "http/1.1", "h2" };

fn runTestClient(cert_der: []const u8, key_pem: []const u8, expect_scheme: tls.SignatureScheme, corrupt: bool, hrr: bool, alpn: bool) !void {
    return runTestClientPrefs(cert_der, key_pem, expect_scheme, corrupt, hrr, alpn, null, 1, false);
}

fn runTestClientPrefs(
    cert_der: []const u8,
    key_pem: []const u8,
    expect_scheme: tls.SignatureScheme,
    corrupt: bool,
    hrr: bool,
    alpn: bool,
    prefs: ?[]const tls.SignatureScheme,
    // Number of middlebox-compat ChangeCipherSpec records to interleave before
    // the client Finished (1 is legitimate); `expect_ccs_reject` asserts the
    // server refuses the flood with unexpected_message before the Finished.
    change_cipher_spec_count: usize,
    expect_ccs_reject: bool,
) !void {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);
    var ctx: InitOnlyCtx = .{
        .c2s = c2s,
        .s2c = s2c,
        .cert_der = cert_der,
        .key_pem = key_pem,
        .server_alpn = if (alpn) &test_server_alpn else &.{},
        .sig_prefs = prefs,
    };
    const thread = try std.Thread.spawn(.{}, serverInitOnly, .{&ctx});

    const w = &c2s.writer_iface;
    const r = &s2c.reader_iface;

    const x_kp = try X25519.KeyPair.generateDeterministic([_]u8{0x24} ** 32);
    const session_id = [_]u8{0x33} ** 32;

    var frag_buf: [tls.max_ciphertext_record_len]u8 = undefined;
    var transcript = Sha256.init(.{});

    if (hrr) {
        // First ClientHello offers no usable key_share -> HelloRetryRequest.
        var ch1_buf: [1024]u8 = undefined;
        const ch1 = buildRealClientHello(&ch1_buf, x_kp.public_key, session_id, false, alpn);
        try tcWriteRecord(w, .handshake, ch1);
        try w.flush();

        var hrr_buf: [512]u8 = undefined;
        var hrr_copy: [512]u8 = undefined;
        const rec = try tcReadRecord(r, &hrr_buf);
        try testing.expectEqual(tls.ContentType.handshake, rec.ct);
        @memcpy(hrr_copy[0..rec.frag.len], rec.frag);
        const hrr_msg = hrr_copy[0..rec.frag.len];
        try assertHelloRetryRequest(hrr_msg, .x25519);

        // The middlebox-compatibility ChangeCipherSpec is attached to the
        // HelloRetryRequest flight (RFC 8446 §D.4), so it arrives right after the
        // HRR and before the second ClientHello.
        {
            const ccs = try tcReadRecord(r, &frag_buf);
            try testing.expectEqual(tls.ContentType.change_cipher_spec, ccs.ct);
        }

        // Replace ClientHello1 with the synthetic message_hash (RFC 8446 4.4.1).
        var ch1_hash: [32]u8 = undefined;
        Sha256.hash(ch1, &ch1_hash, .{});
        transcript.update(&[_]u8{ @intFromEnum(tls.HandshakeType.message_hash), 0, 0, 32 });
        transcript.update(&ch1_hash);
        transcript.update(hrr_msg);

        // Second ClientHello with a real key_share.
        var ch2_buf: [1024]u8 = undefined;
        const ch2 = buildRealClientHello(&ch2_buf, x_kp.public_key, session_id, true, alpn);
        try tcWriteRecord(w, .handshake, ch2);
        try w.flush();
        transcript.update(ch2);
    } else {
        var ch_buf: [1024]u8 = undefined;
        const ch_msg = buildRealClientHello(&ch_buf, x_kp.public_key, session_id, true, alpn);
        try tcWriteRecord(w, .handshake, ch_msg);
        try w.flush();
        transcript.update(ch_msg);
    }
    var sh_copy: [1024]u8 = undefined;
    var sh_len: usize = 0;
    var server_x_pub: [32]u8 = undefined;

    // Read ServerHello (and possibly CCS interleaving).
    {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.handshake, rec.ct);
        @memcpy(sh_copy[0..rec.frag.len], rec.frag);
        sh_len = rec.frag.len;
        server_x_pub = try tcParseServerKeyShare(sh_copy[0..sh_len]);
        transcript.update(sh_copy[0..sh_len]);
    }
    // Read ChangeCipherSpec. In the HRR flow the compatibility CCS is attached
    // to the HelloRetryRequest flight (consumed above), so the server sends it
    // exactly once and there is none after this ServerHello.
    if (!hrr) {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.change_cipher_spec, rec.ct);
    }

    const shared = try X25519.scalarmult(x_kp.secret_key, server_x_pub);

    const hello_hash = hashPeek(transcript);
    const zeros = [_]u8{0} ** 32;
    const early = Hkdf256.extract(&[1]u8{0}, &zeros);
    const empty_hash = tls.emptyHash(Sha256);
    const derived = tls.hkdfExpandLabel(Hkdf256, early, "derived", &empty_hash, 32);
    const hs_secret = Hkdf256.extract(&derived, &shared);
    const ap_derived = tls.hkdfExpandLabel(Hkdf256, hs_secret, "derived", &empty_hash, 32);
    const master = Hkdf256.extract(&ap_derived, &zeros);
    const c_hs = tls.hkdfExpandLabel(Hkdf256, hs_secret, "c hs traffic", &hello_hash, 32);
    const s_hs = tls.hkdfExpandLabel(Hkdf256, hs_secret, "s hs traffic", &hello_hash, 32);
    const c_fin_key = tls.hkdfExpandLabel(Hkdf256, c_hs, "finished", "", 32);
    const s_fin_key = tls.hkdfExpandLabel(Hkdf256, s_hs, "finished", "", 32);
    const c_hs_key = tls.hkdfExpandLabel(Hkdf256, c_hs, "key", "", 16);
    const c_hs_iv = tls.hkdfExpandLabel(Hkdf256, c_hs, "iv", "", 12);
    const s_hs_key = tls.hkdfExpandLabel(Hkdf256, s_hs, "key", "", 16);
    const s_hs_iv = tls.hkdfExpandLabel(Hkdf256, s_hs, "iv", "", 12);

    // Read the encrypted server flight (single record for these fixtures).
    var flight_buf: [tls.max_ciphertext_inner_record_len]u8 = undefined;
    var flight: []const u8 = undefined;
    {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.application_data, rec.ct);
        const ct_len = rec.frag.len - Aes128Gcm.tag_length;
        const tag = rec.frag[ct_len..][0..Aes128Gcm.tag_length].*;
        try Aes128Gcm.decrypt(flight_buf[0..ct_len], rec.frag[0..ct_len], tag, &rec.header, tcNonce(s_hs_iv, 0), s_hs_key);
        const inner = std.mem.trimEnd(u8, flight_buf[0..ct_len], "\x00");
        try testing.expectEqual(@as(u8, @intFromEnum(tls.ContentType.handshake)), inner[inner.len - 1]);
        flight = inner[0 .. inner.len - 1];
    }

    // Parse EncryptedExtensions, Certificate, CertificateVerify, Finished.
    var off: usize = 0;
    const ee = tcNextHandshake(flight, &off);
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.encrypted_extensions)), ee[0]);
    if (alpn) {
        // The server prefers "http/1.1"; validate it echoed exactly that in a
        // well-formed ALPN extension (this decodes the bytes actually emitted).
        const selected = tcExtractAlpn(ee) orelse return error.MissingAlpnInEncryptedExtensions;
        try testing.expectEqualSlices(u8, "http/1.1", selected);
    }
    transcript.update(ee);
    const cert_msg = tcNextHandshake(flight, &off);
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.certificate)), cert_msg[0]);
    transcript.update(cert_msg);
    const th_cert = hashPeek(transcript);
    const cv = tcNextHandshake(flight, &off);
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.certificate_verify)), cv[0]);
    try verifyCertVerify(cert_der, cv, th_cert, expect_scheme);
    transcript.update(cv);
    const th_cv = hashPeek(transcript);
    const sfin = tcNextHandshake(flight, &off);
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.finished)), sfin[0]);
    const expected_sfin = tls.hmac(Hmac256, &th_cv, s_fin_key);
    try testing.expectEqualSlices(u8, &expected_sfin, sfin[4..36]);
    transcript.update(sfin);

    const handshake_hash = hashPeek(transcript);
    var verify_data = tls.hmac(Hmac256, &handshake_hash, c_fin_key);
    if (corrupt) verify_data[0] ^= 0xff;

    // Send ChangeCipherSpec(s) + (encrypted) client Finished.
    for (0..change_cipher_spec_count) |_| try tcWriteRecord(w, .change_cipher_spec, &.{0x01});
    {
        var pt: [4 + 32 + 1]u8 = undefined;
        pt[0] = @intFromEnum(tls.HandshakeType.finished);
        std.mem.writeInt(u24, pt[1..4], 32, .big);
        @memcpy(pt[4..36], &verify_data);
        pt[36] = @intFromEnum(tls.ContentType.handshake);
        var rec: [5 + 37 + 16]u8 = undefined;
        rec[0] = @intFromEnum(tls.ContentType.application_data);
        wr16(rec[1..3], 0x0303);
        wr16(rec[3..5], 37 + 16);
        Aes128Gcm.encrypt(rec[5..][0..37], rec[42..][0..16], &pt, rec[0..5], tcNonce(c_hs_iv, 0), c_hs_key);
        try w.writeAll(&rec);
        try w.flush();
    }

    _ = master;

    // Drain the server thread and check the outcome.
    c2s.close();
    s2c.close();
    thread.join();

    if (expect_ccs_reject) {
        // The server must refuse the ChangeCipherSpec flood before it ever reads
        // the (otherwise valid) Finished.
        try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), ctx.init_err);
    } else if (corrupt) {
        try testing.expectEqual(@as(?anyerror, error.TlsDecryptError), ctx.init_err);
    } else {
        if (ctx.init_err) |e| return e;
        try testing.expect(ctx.init_ok);
        if (alpn) {
            // The server's read-back accessor must agree with the wire.
            try testing.expectEqualSlices(u8, "http/1.1", ctx.selected_alpn_buf[0..ctx.selected_alpn_len]);
        }
    }
}

test "test-client: server handshake completes and CertificateVerify verifies (ECDSA P-256)" {
    try runTestClient(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, false, false, false);
}

test "test-client: server handshake completes and CertificateVerify verifies (Ed25519)" {
    try runTestClient(&fx.ed25519_cert_der, fx.ed25519_key_pkcs8_pem, .ed25519, false, false, false);
}

test "bad-path: tampered client Finished -> server decrypt_error, no crash" {
    try runTestClient(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, true, false, false);
}

test "HRR: server sends HelloRetryRequest then completes on the second ClientHello" {
    try runTestClient(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, false, true, false);
}

test "ALPN: server selects by server preference and echoes it in EncryptedExtensions" {
    try runTestClient(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, false, false, true);
}

// ==========================================================================
// RSA server certificate: end-to-end handshake coverage
// ==========================================================================

test "interop: fork Client <-> Server full handshake + app data + close_notify (RSA 2048)" {
    try runInterop(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem);
}

test "test-client: server handshake completes and CertificateVerify verifies (RSA 2048)" {
    try runTestClient(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem, .rsa_pss_rsae_sha256, false, false, false);
}

test "bad-path: tampered client Finished -> server decrypt_error, no crash (RSA 2048)" {
    try runTestClient(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem, .rsa_pss_rsae_sha256, true, false, false);
}

test "HRR: server sends HelloRetryRequest then completes on the second ClientHello (RSA 2048)" {
    try runTestClient(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem, .rsa_pss_rsae_sha256, false, true, false);
}

test "RSA sign-prefs: server honors a configured SHA-384 preference" {
    try runTestClientPrefs(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem, .rsa_pss_rsae_sha384, false, false, false, &.{.rsa_pss_rsae_sha384}, 1, false);
}

test "RSA sign-prefs: server honors a configured SHA-512 preference" {
    try runTestClientPrefs(&rfx.rsa2048_cert_der, rfx.rsa2048_key_pkcs8_pem, .rsa_pss_rsae_sha512, false, false, false, &.{.rsa_pss_rsae_sha512}, 1, false);
}

test "harden: too many ChangeCipherSpec before Finished -> server rejects (unexpected_message)" {
    // 33 interleaved compat CCS records exceed the 32-record cap; the server must
    // abort before reading the (valid) Finished.
    try runTestClientPrefs(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, false, false, false, null, 33, true);
}

test "harden: a single ChangeCipherSpec before Finished is still accepted" {
    // The cap must not break the legitimate single middlebox-compat CCS.
    try runTestClientPrefs(&fx.p256_cert_der, fx.p256_key_pkcs8_pem, .ecdsa_secp256r1_sha256, false, false, false, null, 1, false);
}

test "config: RSA leaf key without a CSPRNG is rejected (TlsConfigInvalid)" {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    var ch = std.ArrayList(u8).empty;
    defer ch.deinit(gpa);
    try buildClientHello(&ch, gpa, .{});
    c2s.feed(ch.items);
    c2s.close();

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var cert_storage = [_]Certificate{.{ .buffer = &rfx.rsa2048_cert_der, .index = 0 }};
    const key = try PrivateKey.fromPem(rfx.rsa2048_key_pkcs8_pem);
    const opts: Server.Options = .{
        .cert_chain = &cert_storage,
        .private_key = &key,
        .write_buffer = &wbuf,
        .read_buffer = &rbuf,
        .entropy = &test_entropy,
        .realtime_now = realtime,
        // .random intentionally omitted.
    };
    try testing.expectError(error.TlsConfigInvalid, Server.init(&c2s.reader_iface, &s2c.writer_iface, opts));
}

// ==========================================================================
// P0-17: TLS server-flight capacity (RED-FIRST)
//
// The fork server stages the whole encrypted server flight
// (EncryptedExtensions + Certificate + CertificateVerify + Finished) in a
// fixed [64*1024]u8 buffer guarded today only by a flat cert-bytes+512
// precheck (Server.zig:390-394) that admits up to 58+ bytes more than the
// buffer holds; the Appender writes are unchecked, so an unauthenticated
// ClientHello drives the process past the buffer (panic in safe modes,
// silent OOB write in ReleaseFast/ReleaseSmall). The remediation (Zap
// security-remediation ledger P0-17) makes every flight append independently
// capacity-checked and makes init derive the required capacity from the
// ACTUAL configuration before staging anything.
//
// These tests pin the boundary from the wire's perspective:
//   * a chain whose derived flight is EXACTLY 65536 bytes completes a full
//     handshake — exact fit MUST pass (green-guard today and after);
//   * a chain one byte larger fails with a typed error before any store —
//     RED today (Debug/ReleaseSafe panic; ReleaseFast silent OOB write).
// The audit-mandated axes are covered: (a) no-ALPN + rsa_pss_rsae_sha256 on
// the SHA-256 suite, (b) a 255-byte configured ALPN + rsa_pss_rsae_sha512,
// and (c) the SHA-384 cipher suite (48-byte Finished).
//
// The padding chain entry is a single complete top-level DER element (a
// SEQUENCE TLV full of filler) — what the Zap ingress contract admits for a
// non-leaf entry — synthesized at test time so the boundary is computed from
// the REAL leaf DER length, never from a stale checked-in blob.
// ==========================================================================

const ffx = @import("Server_test_flight_fixtures.zig");
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

/// The staging capacity the fork server builds its flight against
/// (Server.zig's [64*1024]u8 flight_buf).
const flight_staging_capacity = 64 * 1024;

/// The 255-byte ALPN protocol for axis (b) — the u8 wire maximum.
const alpn_255_proto: [255]u8 = [_]u8{'p'} ** 255;

/// DER length of the padding intermediate for an EXACT-fit flight:
///   flight = EE + Certificate(8 + leaf+5 + pad+5) + CV(1+3+2+2+512) + FIN.
fn exactFitPadLen(comptime ee_len: usize, comptime fin_len: usize) usize {
    const overhead = ee_len + 8 + (1 + 3 + 2 + 2 + 512) + fin_len;
    return flight_staging_capacity - overhead - (ffx.rsa4096_cert_der.len + 5) - 5;
}

/// The padding intermediate: one complete top-level DER SEQUENCE TLV of
/// exactly `pad_len` bytes (5-byte long-form header + filler content).
fn flightPadCert(pad_len: usize) Certificate {
    const S = struct {
        var blob: [66 * 1024]u8 = undefined;
    };
    const buf = S.blob[0..pad_len];
    buf[0] = 0x30;
    buf[1] = 0x83;
    const content_len = buf.len - 5;
    buf[2] = @intCast((content_len >> 16) & 0xff);
    buf[3] = @intCast((content_len >> 8) & 0xff);
    buf[4] = @intCast(content_len & 0xff);
    @memset(buf[5..], 0x42);
    return .{ .buffer = buf, .index = 0 };
}

/// A ClientHello parameterized over the axes under test: the single offered
/// cipher suite, the single offered signature scheme, and an optional ALPN
/// protocol (offered alone; the server is configured with the same one).
fn buildFlightClientHello(
    buf: []u8,
    x_pub: [32]u8,
    session_id: [32]u8,
    suite: tls.CipherSuite,
    scheme: tls.SignatureScheme,
    alpn_proto: ?[]const u8,
) []u8 {
    var a: usize = 0;
    const put = struct {
        fn b(dst: []u8, i: *usize, bytes: []const u8) void {
            @memcpy(dst[i.*..][0..bytes.len], bytes);
            i.* += bytes.len;
        }
    };
    buf[0] = 0x01; // client_hello
    a = 4;
    const body_start = a;
    put.b(buf, &a, &.{ 0x03, 0x03 }); // legacy_version
    put.b(buf, &a, &([_]u8{0xCD} ** 32)); // random
    buf[a] = 32;
    a += 1;
    put.b(buf, &a, &session_id);
    buf[a] = 0;
    buf[a + 1] = 2;
    a += 2; // one cipher suite
    wr16(buf[a .. a + 2], @intFromEnum(suite));
    a += 2;
    put.b(buf, &a, &.{ 0x01, 0x00 }); // compression null

    const ext_len_at = a;
    a += 2;
    const ext_start = a;
    // supported_versions (TLS 1.3)
    put.b(buf, &a, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
    // supported_groups (x25519)
    put.b(buf, &a, &.{ 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d });
    // signature_algorithms: the single scheme under test
    put.b(buf, &a, &.{ 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02 });
    wr16(buf[a .. a + 2], @intFromEnum(scheme));
    a += 2;
    // key_share (x25519)
    put.b(buf, &a, &.{ 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20 });
    put.b(buf, &a, &x_pub);
    // ALPN: the single protocol under test
    if (alpn_proto) |proto| {
        const list_len: u16 = @intCast(1 + proto.len);
        const ext_data_len: u16 = @intCast(2 + list_len);
        put.b(buf, &a, &.{ 0x00, 0x10 });
        wr16(buf[a .. a + 2], ext_data_len);
        a += 2;
        wr16(buf[a .. a + 2], list_len);
        a += 2;
        buf[a] = @intCast(proto.len);
        a += 1;
        put.b(buf, &a, proto);
    }
    wr16(buf[ext_len_at .. ext_len_at + 2], @intCast(a - ext_start));

    std.mem.writeInt(u24, buf[1..4], @intCast(a - body_start), .big);
    return buf[0..a];
}

const FlightServerCtx = struct {
    c2s: *MemPipe,
    s2c: *MemPipe,
    chain: []const Certificate,
    server_alpn: []const []const u8 = &.{},
    init_err: ?anyerror = null,
    init_ok: bool = false,
};

fn flightServerMain(ctx: *FlightServerCtx) void {
    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const key = PrivateKey.fromPem(ffx.rsa4096_key_pkcs8_pem) catch |e| {
        ctx.init_err = e;
        return;
    };
    var prng = std.Random.DefaultPrng.init(0xf11647);
    const opts: Server.Options = .{
        .cert_chain = ctx.chain,
        .private_key = &key,
        .write_buffer = &wbuf,
        .read_buffer = &rbuf,
        .entropy = &test_entropy,
        .realtime_now = realtime,
        .random = prng.random(),
        .alpn_protocols = ctx.server_alpn,
    };
    const server = Server.init(&ctx.c2s.reader_iface, &ctx.s2c.writer_iface, opts) catch |e| {
        ctx.init_err = e;
        return;
    };
    _ = server;
    ctx.init_ok = true;
}

/// Drives a full TLS 1.3 handshake against the padded RSA-4096 chain whose
/// derived flight is EXACTLY the staging capacity, observing the flight on
/// the wire: it must span as many records as needed, measure EXACTLY
/// flight_staging_capacity bytes, tile into EE/Certificate/CV/Finished with
/// per-certificate entries carrying exactly their own DER bytes (no
/// chain-suffix widening), verify the CertificateVerify and Finished, and
/// let init complete. Exact fit MUST pass — today and after the fix.
fn runExactFitFlight(
    comptime HashT: type,
    comptime AeadT: type,
    suite: tls.CipherSuite,
    scheme: tls.SignatureScheme,
    comptime scheme_hash: type,
    alpn_proto: ?[]const u8,
    pad_der_len: usize,
) !void {
    const HmacT = std.crypto.auth.hmac.Hmac(HashT);
    const HkdfT = std.crypto.kdf.hkdf.Hkdf(HmacT);
    const digest_len = HashT.digest_length;
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    var chain_storage: [2]Certificate = undefined;
    chain_storage[0] = .{ .buffer = &ffx.rsa4096_cert_der, .index = 0 };
    chain_storage[1] = flightPadCert(pad_der_len);

    var alpn_one: [1][]const u8 = undefined;
    const alpn_list: []const []const u8 = if (alpn_proto) |p| blk: {
        alpn_one[0] = p;
        break :blk alpn_one[0..1];
    } else &.{};

    var ctx: FlightServerCtx = .{
        .c2s = c2s,
        .s2c = s2c,
        .chain = &chain_storage,
        .server_alpn = alpn_list,
    };
    const thread = try std.Thread.spawn(.{}, flightServerMain, .{&ctx});

    const w = &c2s.writer_iface;
    const r = &s2c.reader_iface;

    const x_kp = try X25519.KeyPair.generateDeterministic([_]u8{0x24} ** 32);
    const session_id = [_]u8{0x33} ** 32;

    var ch_buf: [2048]u8 = undefined;
    const ch_msg = buildFlightClientHello(&ch_buf, x_kp.public_key, session_id, suite, scheme, alpn_proto);
    try tcWriteRecord(w, .handshake, ch_msg);
    try w.flush();

    var transcript = HashT.init(.{});
    transcript.update(ch_msg);

    var frag_buf: [tls.max_ciphertext_record_len]u8 = undefined;

    // ServerHello (cleartext), then the middlebox-compat ChangeCipherSpec.
    var sh_copy: [1024]u8 = undefined;
    var sh_len: usize = 0;
    {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.handshake, rec.ct);
        @memcpy(sh_copy[0..rec.frag.len], rec.frag);
        sh_len = rec.frag.len;
        transcript.update(sh_copy[0..sh_len]);
    }
    const server_x_pub = try tcParseServerKeyShare(sh_copy[0..sh_len]);
    {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.change_cipher_spec, rec.ct);
    }

    const shared = try X25519.scalarmult(x_kp.secret_key, server_x_pub);

    var hello_hash: [digest_len]u8 = undefined;
    {
        var tmp = transcript;
        tmp.final(&hello_hash);
    }
    const zeroes = [_]u8{0} ** digest_len;
    const early = HkdfT.extract(&[1]u8{0}, &zeroes);
    const empty_hash = tls.emptyHash(HashT);
    const derived = tls.hkdfExpandLabel(HkdfT, early, "derived", &empty_hash, digest_len);
    const hs_secret = HkdfT.extract(&derived, &shared);
    const ap_derived = tls.hkdfExpandLabel(HkdfT, hs_secret, "derived", &empty_hash, digest_len);
    const master = HkdfT.extract(&ap_derived, &zeroes);
    const c_hs = tls.hkdfExpandLabel(HkdfT, hs_secret, "c hs traffic", &hello_hash, digest_len);
    const s_hs = tls.hkdfExpandLabel(HkdfT, hs_secret, "s hs traffic", &hello_hash, digest_len);
    const c_fin_key = tls.hkdfExpandLabel(HkdfT, c_hs, "finished", "", HmacT.key_length);
    const s_fin_key = tls.hkdfExpandLabel(HkdfT, s_hs, "finished", "", HmacT.key_length);
    const c_hs_key = tls.hkdfExpandLabel(HkdfT, c_hs, "key", "", AeadT.key_length);
    const s_hs_key = tls.hkdfExpandLabel(HkdfT, s_hs, "key", "", AeadT.key_length);
    const c_hs_iv = tls.hkdfExpandLabel(HkdfT, c_hs, "iv", "", 12);
    const s_hs_iv = tls.hkdfExpandLabel(HkdfT, s_hs, "iv", "", 12);

    // Read the encrypted server flight across as many records as it spans,
    // reassembling until EE + Certificate + CertificateVerify + Finished are
    // all complete.
    var flight_acc: [66 * 1024]u8 = undefined;
    var flen: usize = 0;
    var boundaries: [4]usize = undefined;
    var msg_count: usize = 0;
    var off: usize = 0;
    var seq: u64 = 0;
    while (msg_count < 4) {
        const rec = try tcReadRecord(r, &frag_buf);
        try testing.expectEqual(tls.ContentType.application_data, rec.ct);
        const ct_len = rec.frag.len - AeadT.tag_length;
        const tag = rec.frag[ct_len..][0..AeadT.tag_length].*;
        try AeadT.decrypt(flight_acc[flen..][0..ct_len], rec.frag[0..ct_len], tag, &rec.header, tcNonce(s_hs_iv, seq), s_hs_key);
        seq += 1;
        const inner = std.mem.trimEnd(u8, flight_acc[flen..][0..ct_len], "\x00");
        try testing.expectEqual(@as(u8, @intFromEnum(tls.ContentType.handshake)), inner[inner.len - 1]);
        flen += inner.len - 1; // drop the inner content-type byte (next record overwrites it)
        while (off + 4 <= flen) {
            const mlen = 4 + std.mem.readInt(u24, flight_acc[off + 1 ..][0..3], .big);
            if (off + mlen > flen) break;
            off += mlen;
            boundaries[msg_count] = off;
            msg_count += 1;
            if (msg_count == 4) break;
        }
    }
    // The exact-fit contract: the reassembled flight is EXACTLY the staging
    // capacity and tiles into the four handshake messages with nothing left.
    try testing.expectEqual(@as(usize, flight_staging_capacity), flen);
    try testing.expectEqual(flen, off);

    // EncryptedExtensions: the negotiated ALPN (axis b) is echoed field-exact.
    const ee = flight_acc[0..boundaries[0]];
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.encrypted_extensions)), ee[0]);
    if (alpn_proto) |proto| {
        const selected = tcExtractAlpn(ee) orelse return error.MissingAlpnInEncryptedExtensions;
        try testing.expectEqualSlices(u8, proto, selected);
    }
    transcript.update(ee);

    // Certificate: entry 0 is EXACTLY the leaf DER, entry 1 EXACTLY the
    // padding DER — per-entry exactness on the wire.
    const cert_msg = flight_acc[boundaries[0]..boundaries[1]];
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.certificate)), cert_msg[0]);
    {
        var d = tls.Decoder.fromTheirSlice(@constCast(cert_msg));
        try d.ensure(4);
        _ = d.decode(tls.HandshakeType);
        const blen = d.decode(u24);
        var body = try d.sub(blen);
        try body.ensure(1);
        _ = body.decode(u8); // certificate_request_context
        try body.ensure(3);
        const list_len = body.decode(u24);
        var list = try body.sub(list_len);
        try list.ensure(3);
        const e0_len = list.decode(u24);
        try testing.expectEqual(@as(usize, ffx.rsa4096_cert_der.len), e0_len);
        try list.ensure(e0_len);
        try testing.expectEqualSlices(u8, &ffx.rsa4096_cert_der, list.slice(e0_len));
        try list.ensure(2);
        try testing.expectEqual(@as(u16, 0), list.decode(u16)); // per-cert extensions
        try list.ensure(3);
        const e1_len = list.decode(u24);
        try testing.expectEqual(pad_der_len, e1_len);
        try list.ensure(e1_len);
        list.skip(e1_len);
        try list.ensure(2);
        try testing.expectEqual(@as(u16, 0), list.decode(u16));
        try testing.expect(list.eof());
    }
    transcript.update(cert_msg);

    // CertificateVerify: RSA-4096 PSS over the transcript through Certificate.
    var th_cert: [digest_len]u8 = undefined;
    {
        var tmp = transcript;
        tmp.final(&th_cert);
    }
    const cv = flight_acc[boundaries[1]..boundaries[2]];
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.certificate_verify)), cv[0]);
    {
        const body = cv[4..];
        try testing.expectEqual(@as(u16, @intFromEnum(scheme)), std.mem.readInt(u16, body[0..2], .big));
        const sig_len = std.mem.readInt(u16, body[2..4], .big);
        try testing.expectEqual(@as(usize, 512), sig_len); // 4096-bit modulus
        const sig = body[4 .. 4 + sig_len];
        var si: [64 + 34 + digest_len]u8 = undefined;
        @memset(si[0..64], ' ');
        @memcpy(si[64..][0..34], "TLS 1.3, server CertificateVerify\x00");
        @memcpy(si[98..][0..digest_len], &th_cert);
        const leaf: Certificate = .{ .buffer = &ffx.rsa4096_cert_der, .index = 0 };
        const parsed = try leaf.parse();
        const spk = try Certificate.rsa.PublicKey.parseDer(parsed.pubKey());
        const k = try Certificate.rsa.PublicKey.fromBytes(spk.exponent, spk.modulus);
        try Certificate.rsa.PSSSignature.concatVerify(512, sig[0..512].*, &.{&si}, k, scheme_hash);
    }
    transcript.update(cv);

    // Finished.
    var th_cv: [digest_len]u8 = undefined;
    {
        var tmp = transcript;
        tmp.final(&th_cv);
    }
    const sfin = flight_acc[boundaries[2]..boundaries[3]];
    try testing.expectEqual(@as(u8, @intFromEnum(tls.HandshakeType.finished)), sfin[0]);
    const expected_sfin = tls.hmac(HmacT, &th_cv, s_fin_key);
    try testing.expectEqualSlices(u8, &expected_sfin, sfin[4..]);
    transcript.update(sfin);

    // Send the client Finished and let init complete.
    var handshake_hash: [digest_len]u8 = undefined;
    {
        var tmp = transcript;
        tmp.final(&handshake_hash);
    }
    const verify_data = tls.hmac(HmacT, &handshake_hash, c_fin_key);
    {
        var pt: [4 + digest_len + 1]u8 = undefined;
        pt[0] = @intFromEnum(tls.HandshakeType.finished);
        std.mem.writeInt(u24, pt[1..4], digest_len, .big);
        @memcpy(pt[4..][0..digest_len], &verify_data);
        pt[4 + digest_len] = @intFromEnum(tls.ContentType.handshake);
        var rec: [5 + 4 + digest_len + 1 + AeadT.tag_length]u8 = undefined;
        rec[0] = @intFromEnum(tls.ContentType.application_data);
        wr16(rec[1..3], 0x0303);
        wr16(rec[3..5], 4 + digest_len + 1 + AeadT.tag_length);
        AeadT.encrypt(rec[5..][0 .. 4 + digest_len + 1], rec[5 + 4 + digest_len + 1 ..][0..AeadT.tag_length], &pt, rec[0..5], tcNonce(c_hs_iv, 0), c_hs_key);
        try w.writeAll(&rec);
        try w.flush();
    }
    _ = master;

    c2s.close();
    s2c.close();
    thread.join();

    if (ctx.init_err) |e| return e;
    try testing.expect(ctx.init_ok);
}

/// A chain one byte past the derived-flight capacity MUST fail with a typed
/// error before any store — never a panic (Debug/ReleaseSafe) and never a
/// silent out-of-bounds write (ReleaseFast/ReleaseSmall). RED today: the
/// flat cert-bytes+512 precheck admits the configuration and the unchecked
/// Appender crosses the 64KiB buffer during the Finished append.
fn expectOneByteOverReject(
    suite: tls.CipherSuite,
    scheme: tls.SignatureScheme,
    alpn_proto: ?[]const u8,
    pad_der_len: usize,
) !void {
    const gpa = testing.allocator;
    const c2s = try MemPipe.create(gpa);
    defer destroyPipe(gpa, c2s);
    const s2c = try MemPipe.create(gpa);
    defer destroyPipe(gpa, s2c);

    const x_kp = try X25519.KeyPair.generateDeterministic([_]u8{0x24} ** 32);
    const session_id = [_]u8{0x33} ** 32;
    var ch_buf: [2048]u8 = undefined;
    const ch_msg = buildFlightClientHello(&ch_buf, x_kp.public_key, session_id, suite, scheme, alpn_proto);
    try tcWriteRecord(&c2s.writer_iface, .handshake, ch_msg);
    try c2s.writer_iface.flush();
    c2s.close();

    var chain_storage: [2]Certificate = undefined;
    chain_storage[0] = .{ .buffer = &ffx.rsa4096_cert_der, .index = 0 };
    chain_storage[1] = flightPadCert(pad_der_len);

    var alpn_one: [1][]const u8 = undefined;
    const alpn_list: []const []const u8 = if (alpn_proto) |p| blk: {
        alpn_one[0] = p;
        break :blk alpn_one[0..1];
    } else &.{};

    var wbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    var rbuf: [tls.max_ciphertext_record_len]u8 = undefined;
    const key = try PrivateKey.fromPem(ffx.rsa4096_key_pkcs8_pem);
    var prng = std.Random.DefaultPrng.init(0x0e17);
    const opts: Server.Options = .{
        .cert_chain = &chain_storage,
        .private_key = &key,
        .write_buffer = &wbuf,
        .read_buffer = &rbuf,
        .entropy = &test_entropy,
        .realtime_now = realtime,
        .random = prng.random(),
        .alpn_protocols = alpn_list,
    };
    try testing.expectError(error.TlsConfigInvalid, Server.init(&c2s.reader_iface, &s2c.writer_iface, opts));
}

test "P0-17 flight: exact-fit 65536-byte flight (RSA-4096, SHA-256 suite, no ALPN) completes the full handshake" {
    try runExactFitFlight(Sha256, Aes128Gcm, .AES_128_GCM_SHA256, .rsa_pss_rsae_sha256, Sha256, null, exactFitPadLen(6, 36));
}

test "P0-17 flight: one byte over capacity (RSA-4096, SHA-256 suite, no ALPN) fails typed before any store" {
    try expectOneByteOverReject(.AES_128_GCM_SHA256, .rsa_pss_rsae_sha256, null, exactFitPadLen(6, 36) + 1);
}

test "P0-17 flight: exact-fit 65536-byte flight (RSA-4096, 255-byte ALPN, rsa_pss_rsae_sha512) completes the full handshake" {
    try runExactFitFlight(Sha256, Aes128Gcm, .AES_128_GCM_SHA256, .rsa_pss_rsae_sha512, Sha512, &alpn_255_proto, exactFitPadLen(6 + 7 + 255, 36));
}

test "P0-17 flight: one byte over capacity (RSA-4096, 255-byte ALPN, rsa_pss_rsae_sha512) fails typed before any store" {
    try expectOneByteOverReject(.AES_128_GCM_SHA256, .rsa_pss_rsae_sha512, &alpn_255_proto, exactFitPadLen(6 + 7 + 255, 36) + 1);
}

test "P0-17 flight: exact-fit 65536-byte flight (RSA-4096, SHA-384 suite, 48-byte Finished) completes the full handshake" {
    try runExactFitFlight(Sha384, Aes256Gcm, .AES_256_GCM_SHA384, .rsa_pss_rsae_sha256, Sha256, null, exactFitPadLen(6, 52));
}

test "P0-17 flight: one byte over capacity (RSA-4096, SHA-384 suite) fails typed before any store" {
    try expectOneByteOverReject(.AES_256_GCM_SHA384, .rsa_pss_rsae_sha256, null, exactFitPadLen(6, 52) + 1);
}
