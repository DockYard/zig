//! Pure-Zig TLS 1.3 server handshake and record layer.
//!
//! This is the server-side counterpart to `std.crypto.tls.Client`. It performs
//! a TLS 1.3-only handshake (no TLS 1.2 fallback, no renegotiation): it reads a
//! ClientHello, selects a cipher suite / key-exchange group / signature scheme,
//! answers with ServerHello + EncryptedExtensions + Certificate +
//! CertificateVerify + Finished, then reads and verifies the client's Finished.
//!
//! The key schedule, transcript hashing, Finished MAC, AEAD record protection
//! and ECDHE primitives are the exact same role-independent building blocks used
//! by `Client.zig` (defined in `tls.zig`). The record layer mirrors the client's
//! but with the roles swapped: outgoing records are protected with the server
//! traffic keys, incoming records with the client traffic keys.
//!
//! Server certificate authentication covers ECDSA (P-256, P-384), Ed25519, and
//! RSA (RSASSA-PSS: rsa_pss_rsae_sha256/sha384/sha512). For an RSA leaf key the
//! CertificateVerify scheme is negotiated from the client's
//! signature_algorithms (server preference SHA-256, then SHA-384, SHA-512), and
//! `Options.random` must supply a CSPRNG for the PSS salt and signing blinding.

const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const std = @import("../../std.zig");
const tls = std.crypto.tls;
const Server = @This();
const mem = std.mem;
const crypto = std.crypto;
const assert = std.debug.assert;
const Certificate = std.crypto.Certificate;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const max_ciphertext_len = tls.max_ciphertext_len;
const hmacExpandLabel = tls.hmacExpandLabel;
const hkdfExpandLabel = tls.hkdfExpandLabel;
const int = tls.int;
const array = tls.array;

pub const PrivateKey = @import("PrivateKey.zig");

test {
    // The private key's own cells (its stack-residue audits reach its private
    // helpers, so they live in its file).
    _ = PrivateKey;
}

/// The encrypted stream from the client to the server. Bytes are pulled from
/// here via `reader`. Asserted to have capacity at least `min_buffer_len`.
input: *Reader,
/// Decrypted stream from the client to the server.
reader: Reader,

/// The encrypted stream from the server to the client. Bytes are pushed here
/// via `writer`. Asserted to have capacity at least `min_buffer_len`.
output: *Writer,
/// The plaintext stream from the server to the client.
writer: Writer,

/// Populated when `error.TlsAlert` is returned.
alert: ?tls.Alert = null,
read_err: ?ReadError = null,
tls_version: tls.ProtocolVersion,
read_seq: u64,
write_seq: u64,
/// When this is true, the stream may still not be at the end because there
/// may be data in the input buffer.
received_close_notify: bool,
allow_truncation_attacks: bool = false,
application_cipher: tls.ApplicationCipher,
/// Send-side per-record plaintext content limit (see `Options.max_send_fragment`).
max_send_fragment: usize,

/// The negotiated cipher suite (read via `cipherSuite`).
cipher_suite: tls.CipherSuite,
/// The negotiated key-exchange group (read via `namedGroup`).
named_group: tls.NamedGroup,
/// Length of the client's server_name (SNI) host stored in
/// `server_name_buffer`; read via `serverName`.
server_name_len: u8,
/// Storage for the client's server_name (SNI) host.
server_name_buffer: [255]u8,
/// Length of the selected ALPN protocol stored in `alpn_buffer`; read via
/// `selectedAlpn`.
alpn_len: u8,
/// Storage for the ALPN protocol selected during the handshake.
alpn_buffer: [255]u8,

/// The `Reader`/`Writer` supplied to `init` require a buffer capacity at least
/// this amount.
pub const min_buffer_len = tls.max_ciphertext_record_len;

pub const ReadError = error{
    TlsAlert,
    TlsBadLength,
    TlsBadRecordMac,
    TlsConnectionTruncated,
    TlsDecodeError,
    TlsRecordOverflow,
    TlsUnexpectedMessage,
    TlsIllegalParameter,
    TlsSequenceOverflow,
};

pub const Options = struct {
    /// The server certificate chain, leaf first, each a DER-encoded X.509
    /// certificate. Only the leaf is used for authentication in this phase.
    cert_chain: []const Certificate,
    /// The private key corresponding to the leaf certificate, read IN PLACE:
    /// `init` signs the CertificateVerify through this pointer and copies no
    /// key material into its own frame or this options value. The caller keeps
    /// the key in the one place it scrubs itself (an `Options` value lives on
    /// the caller's stack for each handshake, where a by-value copy of the
    /// long-lived secret, or a compiler temporary of it, would outlive the
    /// handshake unscrubbed). Must stay valid for the whole `init` call.
    private_key: *const PrivateKey,
    /// Application protocols offered by the server, in preference order. The
    /// server selects the first entry that also appears in the client's ALPN
    /// list and echoes it in EncryptedExtensions (RFC 7301).
    alpn_protocols: []const []const u8 = &.{},
    write_buffer: []u8,
    read_buffer: []u8,
    /// Maximum plaintext content, in bytes, the server places in any single
    /// outgoing TLS record — a send-side fragmentation limit (BoringSSL's
    /// `SSL_CTX_set_max_send_fragment`; not negotiated on the wire). It bounds
    /// both the encrypted handshake flight and post-handshake application-data
    /// records; the flight is packed tightly up to this size. Defaults to the
    /// protocol maximum (no extra fragmentation). Must be at least 1.
    max_send_fragment: usize = tls.max_ciphertext_inner_record_len,
    /// Cryptographically secure random bytes. The pointer is not captured; data
    /// is only read during `init`.
    entropy: *const [entropy_len]u8,
    /// A cryptographically secure RNG used for the RSASSA-PSS salt and signing
    /// blinding factor. Required when the leaf key is RSA; ignored (may stay
    /// null) for the deterministic ECDSA/Ed25519 schemes.
    random: ?std.Random = null,
    /// The server's CertificateVerify signature-scheme preference order. When
    /// provided, the server signs with the first entry that the leaf key can
    /// produce and the client advertises; entries the key cannot produce are
    /// skipped. When null, the server uses its built-in preference (for RSA:
    /// SHA-256, then SHA-384, then SHA-512). The slice is not captured.
    signature_scheme_prefs: ?[]const tls.SignatureScheme = null,
    /// Current time according to the wall clock / calendar.
    realtime_now: std.Io.Timestamp,
    /// Populated when `error.TlsAlert` is returned from `init`.
    alert: ?*tls.Alert = null,

    /// 32 bytes of server random, then 176 bytes of ephemeral key-exchange
    /// seed (sized as in `Client.KeyShare`), then 32 bytes for ML-KEM
    /// encapsulation.
    pub const entropy_len = 32 + 176 + 32;
};

pub const InitError = error{
    InsufficientEntropy,
    /// The certificate/key configuration is unusable (empty chain, unparsable
    /// certificate, unsupported key type, or key/certificate mismatch).
    TlsConfigInvalid,
    /// The alert description will be stored in `alert`.
    TlsAlert,
    TlsUnexpectedMessage,
    TlsIllegalParameter,
    TlsProtocolVersion,
    TlsDecodeError,
    TlsRecordOverflow,
    TlsBadRecordMac,
    TlsDecryptError,
    TlsConnectionTruncated,
    /// A required TLS 1.3 ClientHello extension was absent (RFC 8446 §9.2).
    TlsMissingExtension,
    /// No mutually-supported cipher suite, key-exchange group, or signature
    /// scheme.
    TlsHandshakeFailure,
    /// Signing the CertificateVerify message failed.
    TlsSignatureFailed,
    CertificateFieldHasInvalidLength,
    CertificateFieldHasWrongDataType,
    CertificateHasUnrecognizedObjectId,
    CertificateHasInvalidBitString,
    UnsupportedCertificateVersion,
    CertificateTimeInvalid,
} || std.Io.Writer.Error || std.Io.Reader.ShortError || std.Io.Cancelable;

/// The server's cipher-suite preference order (TLS 1.3 AEAD suites only).
const cipher_preference = [_]tls.CipherSuite{
    .AES_128_GCM_SHA256,
    .AES_256_GCM_SHA384,
    .CHACHA20_POLY1305_SHA256,
    .AEGIS_128L_SHA256,
    .AEGIS_256_SHA512,
};

/// The server's key-exchange group preference order.
const group_preference = [_]tls.NamedGroup{
    .x25519,
    .secp256r1,
    .secp384r1,
    .x25519_ml_kem768,
};

/// Performs a TLS 1.3 server handshake and establishes a session.
///
/// `input` and `output` are asserted to have buffer capacity at least
/// `min_buffer_len`.
pub fn init(input: *Reader, output: *Writer, options: Options) InitError!Server {
    assert(input.buffer.len >= min_buffer_len);
    assert(output.buffer.len >= min_buffer_len);
    assert(options.max_send_fragment >= 1);

    const server_random = options.entropy[0..32];
    var key_share = ServerKeyShare.init(options.entropy[32..208]) catch
        return error.InsufficientEntropy;
    const ml_kem_encaps_seed = options.entropy[208..240];

    // Validate the certificate/key configuration up front.
    if (options.cert_chain.len == 0) return error.TlsConfigInvalid;
    const leaf_parsed = options.cert_chain[0].parse() catch return error.TlsConfigInvalid;
    if (!options.private_key.matchesCertificatePublicKey(leaf_parsed)) return error.TlsConfigInvalid;
    const key_category = options.private_key.category();
    // RSA signing needs a CSPRNG for the PSS salt and blinding; fail fast if a
    // caller configured an RSA key without one.
    if (key_category == .rsa and options.random == null) return error.TlsConfigInvalid;

    // Read and parse the first ClientHello.
    var ch1_buf: [tls.max_ciphertext_record_len]u8 = undefined;
    const ch1 = readClientHello(input, &ch1_buf) catch |err| return fatalCleartext(output, options, err);
    const hello1 = parseClientHello(ch1) catch |err| return fatalCleartext(output, options, err);

    if (!hello1.has_tls_1_3) return fatalCleartextAlert(output, options, .protocol_version, error.TlsProtocolVersion);

    enforceRequiredExtensions(hello1) catch |err| return fatalCleartext(output, options, err);

    const selected_cipher = selectCipher(hello1) orelse
        return fatalCleartextAlert(output, options, .handshake_failure, error.TlsHandshakeFailure);
    // Choose the CertificateVerify signature scheme the leaf key will produce,
    // gated by the client's signature_algorithms. For RSA this negotiates among
    // rsa_pss_rsae_sha256/384/512 (server preference SHA-256 first).
    const cert_scheme = chooseCertScheme(key_category, hello1, options.signature_scheme_prefs) orelse
        return fatalCleartextAlert(output, options, .handshake_failure, error.TlsHandshakeFailure);

    switch (selected_cipher) {
        inline .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        => |cs| {
            const with = comptime cs.with();
            var handshake_cipher = @unionInit(tls.HandshakeCipher, @tagName(with), .{
                .transcript_hash = .init(.{}),
                .version = undefined,
            });
            const p = &@field(handshake_cipher, @tagName(with));
            const P = @TypeOf(p.*).A;

            // Capture the client's legacy_session_id to echo it.
            var session_id_buf: [32]u8 = undefined;
            const session_id_len = hello1.legacy_session_id.len;
            @memcpy(session_id_buf[0..session_id_len], hello1.legacy_session_id);

            // Select a key-exchange group. If the client offered no key_share
            // for a supported group, send a HelloRetryRequest for a group it
            // does support, then read a second ClientHello.
            var selected_group: tls.NamedGroup = undefined;
            var client_key_exchange_buf: [ServerKeyShare.max_client_ke_len]u8 = undefined;
            var client_key_exchange_len: usize = undefined;
            // The middlebox-compatibility dummy ChangeCipherSpec is sent exactly
            // once, immediately after the server's first handshake message. When a
            // HelloRetryRequest is sent it goes there (see below) and must not be
            // repeated after the ServerHello.
            var sent_compat_ccs = false;

            if (selectGroupWithKeyShare(hello1)) |group_and_key| {
                selected_group = group_and_key.group;
                // The key-exchange length is an attacker-controlled u16 that is
                // only bounds-checked against the ClientHello, not the fixed
                // destination buffer. Reject anything larger than the largest
                // legitimate key share before copying (respond() then does the
                // exact per-group length validation).
                if (group_and_key.key.len > client_key_exchange_buf.len)
                    return fatalCleartextAlert(output, options, .illegal_parameter, error.TlsIllegalParameter);
                client_key_exchange_len = group_and_key.key.len;
                @memcpy(client_key_exchange_buf[0..client_key_exchange_len], group_and_key.key);
                p.transcript_hash.update(ch1);
            } else {
                const hrr_group = selectGroupForRetry(hello1) orelse
                    return fatalCleartextAlert(output, options, .handshake_failure, error.TlsHandshakeFailure);

                // Replace ClientHello1 in the transcript with the synthetic
                // "message_hash" handshake message (RFC 8446 4.4.1).
                var ch1_hash: [P.Hash.digest_length]u8 = undefined;
                var h1 = P.Hash.init(.{});
                h1.update(ch1);
                h1.final(&ch1_hash);
                p.transcript_hash.update(&[_]u8{ @intFromEnum(tls.HandshakeType.message_hash), 0, 0, P.Hash.digest_length });
                p.transcript_hash.update(&ch1_hash);

                // Build and send the HelloRetryRequest.
                var hrr_buf: [128]u8 = undefined;
                const hrr = buildServerHello(&hrr_buf, .{
                    .random = &tls.hello_retry_request_sequence,
                    .session_id = session_id_buf[0..session_id_len],
                    .cipher_suite = selected_cipher,
                    .key_share = .{ .retry = hrr_group },
                }) catch return error.TlsConfigInvalid;
                p.transcript_hash.update(hrr);
                writeCleartextRecord(output, .handshake, hrr) catch |err| return err;
                // Middlebox-compatibility ChangeCipherSpec belongs to the *first*
                // flight, immediately after the HelloRetryRequest (RFC 8446 §D.4).
                // A client in compatibility mode blocks reading this CCS before it
                // will send its second ClientHello, so omitting it deadlocks the
                // handshake.
                writeCleartextRecord(output, .change_cipher_spec, &.{@intFromEnum(tls.ChangeCipherSpecType.change_cipher_spec)}) catch |err| return err;
                sent_compat_ccs = true;
                output.flush() catch |err| return err;

                // Read the second ClientHello.
                var ch2_buf: [tls.max_ciphertext_record_len]u8 = undefined;
                const ch2 = readClientHello(input, &ch2_buf) catch |err|
                    return fatalCleartext(output, options, err);
                const hello2 = parseClientHello(ch2) catch |err|
                    return fatalCleartext(output, options, err);
                if (!hello2.has_tls_1_3) return fatalCleartextAlert(output, options, .protocol_version, error.TlsProtocolVersion);
                enforceRequiredExtensions(hello2) catch |err| return fatalCleartext(output, options, err);
                if (selectCipher(hello2) != selected_cipher)
                    return fatalCleartextAlert(output, options, .illegal_parameter, error.TlsIllegalParameter);

                // §9.2 above guarantees the second ClientHello carries a key_share
                // extension; if it holds no entry for the group the server named
                // in the HelloRetryRequest the client answered the wrong curve, so
                // there is no usable shared group -> handshake_failure.
                const ks2 = hello2.keyShareFor(hrr_group) orelse
                    return fatalCleartextAlert(output, options, .handshake_failure, error.TlsHandshakeFailure);
                if (ks2.len > client_key_exchange_buf.len)
                    return fatalCleartextAlert(output, options, .illegal_parameter, error.TlsIllegalParameter);
                selected_group = hrr_group;
                client_key_exchange_len = ks2.len;
                @memcpy(client_key_exchange_buf[0..client_key_exchange_len], ks2);
                p.transcript_hash.update(ch2);
            }

            const client_key_exchange = client_key_exchange_buf[0..client_key_exchange_len];

            // Perform the server side of the key exchange.
            var server_key_share_buf: [ServerKeyShare.max_server_ke_len]u8 = undefined;
            const exchange = key_share.respond(
                selected_group,
                client_key_exchange,
                ml_kem_encaps_seed,
                &server_key_share_buf,
            ) catch return fatalCleartextAlert(output, options, .illegal_parameter, error.TlsIllegalParameter);
            const shared_secret = exchange.shared_buf[0..exchange.shared_len];
            const server_key_exchange = server_key_share_buf[0..exchange.server_ke_len];

            // Build and send the ServerHello.
            var sh_buf: [tls.max_ciphertext_record_len]u8 = undefined;
            const sh = buildServerHello(&sh_buf, .{
                .random = server_random,
                .session_id = session_id_buf[0..session_id_len],
                .cipher_suite = selected_cipher,
                .key_share = .{ .share = .{ .group = selected_group, .key = server_key_exchange } },
            }) catch return error.TlsConfigInvalid;
            p.transcript_hash.update(sh);
            writeCleartextRecord(output, .handshake, sh) catch |err| return err;

            // Middlebox-compatibility ChangeCipherSpec — but only if one was not
            // already sent after a HelloRetryRequest (RFC 8446 §D.4: the dummy CCS
            // follows the server's *first* handshake message, exactly once).
            if (!sent_compat_ccs) {
                writeCleartextRecord(output, .change_cipher_spec, &.{@intFromEnum(tls.ChangeCipherSpecType.change_cipher_spec)}) catch |err| return err;
            }
            output.flush() catch |err| return err;

            // Derive handshake secrets (identical schedule to the client).
            const hello_hash = p.transcript_hash.peek();
            const zeroes = [1]u8{0} ** P.Hash.digest_length;
            const early_secret = P.Hkdf.extract(&[1]u8{0}, &zeroes);
            const empty_hash = tls.emptyHash(P.Hash);
            p.version = .{ .tls_1_3 = undefined };
            const pv = &p.version.tls_1_3;
            const hs_derived_secret = hkdfExpandLabel(P.Hkdf, early_secret, "derived", &empty_hash, P.Hash.digest_length);
            pv.handshake_secret = P.Hkdf.extract(&hs_derived_secret, shared_secret);
            const ap_derived_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "derived", &empty_hash, P.Hash.digest_length);
            pv.master_secret = P.Hkdf.extract(&ap_derived_secret, &zeroes);
            const client_hs_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "c hs traffic", &hello_hash, P.Hash.digest_length);
            const server_hs_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "s hs traffic", &hello_hash, P.Hash.digest_length);
            pv.client_finished_key = hkdfExpandLabel(P.Hkdf, client_hs_secret, "finished", "", P.Hmac.key_length);
            pv.server_finished_key = hkdfExpandLabel(P.Hkdf, server_hs_secret, "finished", "", P.Hmac.key_length);
            pv.client_handshake_key = hkdfExpandLabel(P.Hkdf, client_hs_secret, "key", "", P.AEAD.key_length);
            pv.server_handshake_key = hkdfExpandLabel(P.Hkdf, server_hs_secret, "key", "", P.AEAD.key_length);
            pv.client_handshake_iv = hkdfExpandLabel(P.Hkdf, client_hs_secret, "iv", "", P.AEAD.nonce_length);
            pv.server_handshake_iv = hkdfExpandLabel(P.Hkdf, server_hs_secret, "iv", "", P.AEAD.nonce_length);

            // Build the encrypted server flight: EncryptedExtensions,
            // Certificate, CertificateVerify, Finished. The transcript is
            // updated as each message is appended. The buffer is sized to hold
            // realistic certificate chains; `sendEncryptedFlight` splits the
            // result across as many records as necessary.
            // Negotiate ALPN using server preference over the client's list.
            const selected_alpn: ?[]const u8 = selectAlpn(hello1.alpn, options.alpn_protocols);

            // Derive the exact capacity the flight needs from the ACTUAL
            // configuration — per-certificate DER bytes, the widest configured
            // ALPN protocol, the largest signature the leaf key can produce,
            // and this suite's Finished width — BEFORE staging anything. A
            // configuration whose flight cannot fit the staging buffer is a
            // typed configuration error: no append, transcript update,
            // encryption, or final slice ever touches the buffer for it. The
            // checked Appender below is the independent second line of
            // defense, so even a wrong precomputation fails closed instead of
            // crossing the destination.
            var flight_buf: [flight_staging_capacity]u8 = undefined;
            {
                var widest_alpn_len: usize = 0;
                for (options.alpn_protocols) |proto| widest_alpn_len = @max(widest_alpn_len, proto.len);
                const required_flight_len = requiredFlightCapacityForChain(
                    P,
                    options.cert_chain,
                    widest_alpn_len,
                    options.private_key.maxSignatureLen(),
                ) catch return error.TlsConfigInvalid;
                if (required_flight_len > flight_buf.len) return error.TlsConfigInvalid;
            }
            var flight: Appender = .{ .buf = &flight_buf };

            // EncryptedExtensions. Carries the negotiated ALPN protocol when
            // one was selected; otherwise an empty extensions block.
            {
                const start = flight.len;
                flight.u8v(@intFromEnum(tls.HandshakeType.encrypted_extensions)) catch return error.TlsConfigInvalid;
                const len_at = flight.len;
                flight.u24v(0) catch return error.TlsConfigInvalid; // handshake body length placeholder
                const body_start = flight.len;
                const ext_len_at = flight.len;
                flight.u16v(0) catch return error.TlsConfigInvalid; // extensions length placeholder
                const ext_start = flight.len;
                if (selected_alpn) |proto| {
                    flight.u16v(@intFromEnum(tls.ExtensionType.application_layer_protocol_negotiation)) catch return error.TlsConfigInvalid;
                    // Representability of proto.len in the u8/u16 wire fields
                    // is proven by the capacity derivation above (the widest
                    // configured protocol is <= 255 and the selected protocol
                    // is one of the configured ones).
                    flight.u16v(@intCast(2 + 1 + proto.len)) catch return error.TlsConfigInvalid; // extension_data length
                    flight.u16v(@intCast(1 + proto.len)) catch return error.TlsConfigInvalid; // ProtocolNameList length
                    flight.u8v(@intCast(proto.len)) catch return error.TlsConfigInvalid;
                    flight.bytes(proto) catch return error.TlsConfigInvalid;
                }
                flight.writeU16At(ext_len_at, @intCast(flight.len - ext_start));
                flight.writeU24At(len_at, @intCast(flight.len - body_start));
                p.transcript_hash.update(flight.buf[start..flight.len]);
            }

            // Certificate.
            {
                const start = flight.len;
                flight.u8v(@intFromEnum(tls.HandshakeType.certificate)) catch return error.TlsConfigInvalid;
                const len_at = flight.len;
                flight.u24v(0) catch return error.TlsConfigInvalid; // placeholder
                const body_start = flight.len;
                flight.u8v(0) catch return error.TlsConfigInvalid; // certificate_request_context (empty)
                const list_len_at = flight.len;
                flight.u24v(0) catch return error.TlsConfigInvalid; // certificate_list length placeholder
                const list_start = flight.len;
                for (options.cert_chain) |cert| {
                    const der_cert = cert.buffer[cert.index..];
                    // u24 representability proven by the capacity derivation.
                    flight.u24v(@intCast(der_cert.len)) catch return error.TlsConfigInvalid;
                    flight.bytes(der_cert) catch return error.TlsConfigInvalid;
                    flight.u16v(0) catch return error.TlsConfigInvalid; // per-certificate extensions (empty)
                }
                flight.writeU24At(list_len_at, @intCast(flight.len - list_start));
                flight.writeU24At(len_at, @intCast(flight.len - body_start));
                p.transcript_hash.update(flight.buf[start..flight.len]);
            }

            // CertificateVerify. Sign over the transcript up to this point.
            {
                const th = p.transcript_hash.peek();
                var sign_input_buf: [64 + 34 + P.Hash.digest_length]u8 = undefined;
                var si: Appender = .{ .buf = &sign_input_buf };
                // The buffer is EXACTLY the sum of these three compile-time-sized
                // appends, so capacity exhaustion is impossible here.
                si.bytes(" " ** 64) catch unreachable;
                si.bytes("TLS 1.3, server CertificateVerify\x00") catch unreachable;
                si.bytes(&th) catch unreachable;
                var sig_buf: [PrivateKey.max_signature_len]u8 = undefined;
                // Sign through the caller's key in place: no copy of the
                // private key is made in this handshake frame.
                const sig = options.private_key.sign(si.buf[0..si.len], &sig_buf, cert_scheme, .{ .random = options.random }) catch
                    return error.TlsSignatureFailed;

                const start = flight.len;
                flight.u8v(@intFromEnum(tls.HandshakeType.certificate_verify)) catch return error.TlsConfigInvalid;
                const len_at = flight.len;
                flight.u24v(0) catch return error.TlsConfigInvalid; // placeholder
                const body_start = flight.len;
                flight.u16v(@intFromEnum(cert_scheme)) catch return error.TlsConfigInvalid;
                flight.u16v(@intCast(sig.len)) catch return error.TlsConfigInvalid;
                flight.bytes(sig) catch return error.TlsConfigInvalid;
                flight.writeU24At(len_at, @intCast(flight.len - body_start));
                p.transcript_hash.update(flight.buf[start..flight.len]);
            }

            // Finished.
            {
                const th = p.transcript_hash.peek();
                const verify_data = tls.hmac(P.Hmac, &th, pv.server_finished_key);
                const start = flight.len;
                flight.u8v(@intFromEnum(tls.HandshakeType.finished)) catch return error.TlsConfigInvalid;
                flight.u24v(verify_data.len) catch return error.TlsConfigInvalid;
                flight.bytes(&verify_data) catch return error.TlsConfigInvalid;
                p.transcript_hash.update(flight.buf[start..flight.len]);
            }

            // Encrypt and send the flight.
            var write_seq: u64 = 0;
            sendEncryptedFlight(P, output, pv.server_handshake_key, pv.server_handshake_iv, &write_seq, flight.buf[0..flight.len], .handshake, options.max_send_fragment) catch |err| return err;
            output.flush() catch |err| return err;

            // Handshake transcript hash through the server Finished; used both
            // for application secrets and the expected client Finished.
            const handshake_hash = p.transcript_hash.finalResult();
            const expected_client_verify = tls.hmac(P.Hmac, &handshake_hash, pv.client_finished_key);

            // Derive application secrets (identical schedule to the client).
            const client_ap_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "c ap traffic", &handshake_hash, P.Hash.digest_length);
            const server_ap_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "s ap traffic", &handshake_hash, P.Hash.digest_length);
            const application_cipher = @unionInit(tls.ApplicationCipher, @tagName(with), .{ .tls_1_3 = .{
                .client_secret = client_ap_secret,
                .server_secret = server_ap_secret,
                .client_key = hkdfExpandLabel(P.Hkdf, client_ap_secret, "key", "", P.AEAD.key_length),
                .server_key = hkdfExpandLabel(P.Hkdf, server_ap_secret, "key", "", P.AEAD.key_length),
                .client_iv = hkdfExpandLabel(P.Hkdf, client_ap_secret, "iv", "", P.AEAD.nonce_length),
                .server_iv = hkdfExpandLabel(P.Hkdf, server_ap_secret, "iv", "", P.AEAD.nonce_length),
            } });

            // Read and verify the client's Finished (protected with the client
            // handshake keys), tolerating a leading ChangeCipherSpec.
            var read_seq: u64 = 0;
            readVerifyClientFinished(P, input, pv.client_handshake_key, pv.client_handshake_iv, &read_seq, expected_client_verify) catch |err| {
                // By the time the client sends its Finished it has already
                // processed the server Finished and switched its read keys to the
                // *application* traffic secret, so the rejection alert must be
                // protected with the server application keys (not the handshake
                // keys) for the peer to be able to read it. No server application
                // record has been sent yet, so the sequence number is 0. Emit the
                // alert description that matches the specific fault.
                const app = &@field(application_cipher, @tagName(with)).tls_1_3;
                const desc = clientFinishedAlert(err);
                sendEncryptedAlert(P, output, app.server_key, app.server_iv, 0, desc) catch {};
                if (options.alert) |a| a.* = .{ .level = .fatal, .description = desc };
                return err;
            };

            // Capture the negotiated SNI and ALPN into the returned value so
            // callers can read them back after `init` (the ClientHello buffers
            // are freed when `init` returns).
            var sni_store: [255]u8 = undefined;
            const sni_src = hello1.server_name;
            const sni_n: u8 = @intCast(@min(sni_src.len, sni_store.len));
            if (sni_n > 0) @memcpy(sni_store[0..sni_n], sni_src[0..sni_n]);
            var alpn_store: [255]u8 = undefined;
            var alpn_n: u8 = 0;
            if (selected_alpn) |proto| {
                alpn_n = @intCast(@min(proto.len, alpn_store.len));
                @memcpy(alpn_store[0..alpn_n], proto[0..alpn_n]);
            }

            return .{
                .input = input,
                .reader = .{
                    .buffer = options.read_buffer,
                    .vtable = &.{ .stream = stream, .readVec = readVec },
                    .seek = 0,
                    .end = 0,
                },
                .output = output,
                .writer = .{
                    .buffer = options.write_buffer,
                    .vtable = &.{ .drain = drain, .flush = flush },
                },
                .tls_version = .tls_1_3,
                .read_seq = 0,
                .write_seq = 0,
                .received_close_notify = false,
                .allow_truncation_attacks = false,
                .application_cipher = application_cipher,
                .max_send_fragment = options.max_send_fragment,
                .cipher_suite = selected_cipher,
                .named_group = selected_group,
                .server_name_len = sni_n,
                .server_name_buffer = sni_store,
                .alpn_len = alpn_n,
                .alpn_buffer = alpn_store,
            };
        },
        else => unreachable,
    }
}

/// Capacity of the stack buffer the encrypted server flight
/// (EncryptedExtensions + Certificate + CertificateVerify + Finished) is
/// staged in during `init`. `sendEncryptedFlight` splits the result across as
/// many records as necessary.
pub const flight_staging_capacity = 64 * 1024;

/// Wire overhead of one Certificate chain entry: the u24 certificate length
/// plus the u16 (empty) per-certificate extensions block.
const per_certificate_entry_overhead = 3 + 2;

/// The running state of the ONE shared flight-capacity derivation. The
/// composition — matching the flight construction field-for-field — is:
///   EncryptedExtensions  1(type) + 3(length) + 2(extensions length),
///                        plus 7 + max_alpn_len when ALPN is configured
///                        (extension type(2) + extension length(2) +
///                        list length(2) + name length(1) + name)
///   Certificate          1 + 3 + 1(context) + 3(list length),
///                        plus per entry: 3(length) + der + 2(extensions)
///   CertificateVerify    1 + 3 + 2(scheme) + 2(signature length) + signature
///   Finished             1 + 3 + verify_data (the suite's hash width)
///
/// Fed entry-by-entry so construction (`init`) derives from the certificate
/// chain directly without materializing a per-entry length array, and
/// admission feeds a length slice (`requiredFlightCapacity`) — the SAME
/// arithmetic in both directions. Wire-width representability is checked,
/// never truncated: an ALPN protocol wider than its u8 length field or a
/// certificate wider than its u24 length field is a typed
/// `error.TlsConfigInvalid`; all size arithmetic is overflow-checked
/// (`error.Overflow`), never wrapping.
const FlightCapacity = struct {
    total: usize,

    /// EncryptedExtensions + Certificate header, with the widest configured
    /// ALPN protocol (0 when none is configured).
    fn init(max_alpn_len: usize) error{TlsConfigInvalid}!FlightCapacity {
        if (max_alpn_len > 255) return error.TlsConfigInvalid;
        var total: usize = 6;
        if (max_alpn_len > 0) total += 7 + max_alpn_len;
        total += 8;
        return .{ .total = total };
    }

    /// One certificate chain entry: u24 length + DER + u16 extensions.
    fn addCertificate(fc: *FlightCapacity, der_len: usize) error{ TlsConfigInvalid, Overflow }!void {
        if (der_len > std.math.maxInt(u24)) return error.TlsConfigInvalid;
        fc.total = std.math.add(usize, fc.total, der_len + per_certificate_entry_overhead) catch
            return error.Overflow;
    }

    /// CertificateVerify + Finished: the largest signature the leaf key can
    /// produce (`max_signature_len`, see `PrivateKey.maxSignatureLen`) and the
    /// suite's verify_data width.
    fn finish(fc: FlightCapacity, comptime P: type, max_signature_len: usize) error{Overflow}!usize {
        var total = std.math.add(usize, fc.total, 8) catch return error.Overflow;
        total = std.math.add(usize, total, max_signature_len) catch return error.Overflow;
        total = std.math.add(usize, total, 4 + P.Hash.digest_length) catch return error.Overflow;
        return total;
    }
};

/// The exact byte length of the server flight for a configuration — the
/// slice-fed form of the shared derivation (see `FlightCapacity`), used by
/// admission-time policy to reject a configuration whose required capacity
/// exceeds the staging buffer.
///
/// `cert_der_lens` holds the DER length of each chain entry (leaf first);
/// `max_alpn_len` is the widest configured ALPN protocol (0 when none is
/// configured); `max_signature_len` is the largest CertificateVerify
/// signature the leaf key can produce (see `PrivateKey.maxSignatureLen`).
pub fn requiredFlightCapacity(
    comptime P: type,
    cert_der_lens: []const usize,
    max_alpn_len: usize,
    max_signature_len: usize,
) error{ TlsConfigInvalid, Overflow }!usize {
    var fc = try FlightCapacity.init(max_alpn_len);
    for (cert_der_lens) |der_len| try fc.addCertificate(der_len);
    return fc.finish(P, max_signature_len);
}

/// The chain-fed form of the shared derivation (see `FlightCapacity`), used
/// by `init` so the per-entry DER lengths are validated and accumulated in
/// one pass over the certificate chain — no per-entry length array on the
/// handshake stack frame. A malformed entry (`index` past `buffer`) is a
/// typed `error.TlsConfigInvalid`.
fn requiredFlightCapacityForChain(
    comptime P: type,
    cert_chain: []const Certificate,
    max_alpn_len: usize,
    max_signature_len: usize,
) error{ TlsConfigInvalid, Overflow }!usize {
    var fc = try FlightCapacity.init(max_alpn_len);
    for (cert_chain) |cert| {
        if (cert.buffer.len < cert.index) return error.TlsConfigInvalid;
        try fc.addCertificate(cert.buffer.len - cert.index);
    }
    return fc.finish(P, max_signature_len);
}

/// Selects the CertificateVerify signature scheme for the leaf key, gated by
/// the client's advertised signature_algorithms. Returns null when the client
/// accepts nothing the key can produce (→ handshake_failure).
///
/// When `prefs` is supplied (e.g. a configured server signing-preference), the
/// first entry the key can produce and the client accepts is chosen. Otherwise
/// the server's built-in preference applies: for ECDSA/Ed25519 the key's single
/// scheme; for RSA, SHA-256, then SHA-384, then SHA-512.
fn chooseCertScheme(
    key_category: PrivateKey.Category,
    hello: ClientHello,
    prefs: ?[]const tls.SignatureScheme,
) ?tls.SignatureScheme {
    if (prefs) |list| {
        for (list) |scheme| {
            if (keyProducesScheme(key_category, scheme) and hello.acceptsScheme(scheme)) return scheme;
        }
        return null;
    }
    const default_preference: []const tls.SignatureScheme = switch (key_category) {
        .ecdsa_p256 => &.{.ecdsa_secp256r1_sha256},
        .ecdsa_p384 => &.{.ecdsa_secp384r1_sha384},
        .ed25519 => &.{.ed25519},
        .rsa => &.{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 },
    };
    for (default_preference) |scheme| {
        if (hello.acceptsScheme(scheme)) return scheme;
    }
    return null;
}

/// Whether the given leaf-key category can produce `scheme`.
fn keyProducesScheme(key_category: PrivateKey.Category, scheme: tls.SignatureScheme) bool {
    return switch (key_category) {
        .ecdsa_p256 => scheme == .ecdsa_secp256r1_sha256,
        .ecdsa_p384 => scheme == .ecdsa_secp384r1_sha384,
        .ed25519 => scheme == .ed25519,
        .rsa => switch (scheme) {
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => true,
            else => false,
        },
    };
}

fn selectCipher(hello: ClientHello) ?tls.CipherSuite {
    for (cipher_preference) |candidate| {
        if (hello.hasCipher(candidate)) return candidate;
    }
    return null;
}

const GroupAndKey = struct { group: tls.NamedGroup, key: []const u8 };

fn selectGroupWithKeyShare(hello: ClientHello) ?GroupAndKey {
    for (group_preference) |group| {
        if (hello.keyShareFor(group)) |key| return .{ .group = group, .key = key };
    }
    return null;
}

fn selectGroupForRetry(hello: ClientHello) ?tls.NamedGroup {
    for (group_preference) |group| {
        if (hello.supportsGroup(group)) return group;
    }
    return null;
}

/// Selects an ALPN protocol using server preference: the first entry of
/// `server_protocols` that also appears in the client's offered list.
/// `client_alpn` is the raw ProtocolNameList body (each entry: a u8 length
/// followed by that many name bytes). Returns null when either side offered
/// nothing or there is no overlap.
fn selectAlpn(client_alpn: []const u8, server_protocols: []const []const u8) ?[]const u8 {
    if (server_protocols.len == 0 or client_alpn.len == 0) return null;
    for (server_protocols) |candidate| {
        var i: usize = 0;
        while (i < client_alpn.len) {
            const name_len = client_alpn[i];
            i += 1;
            if (i + name_len > client_alpn.len) return null; // malformed list
            const name = client_alpn[i..][0..name_len];
            i += name_len;
            if (mem.eql(u8, name, candidate)) return candidate;
        }
    }
    return null;
}

// === ClientHello parsing =================================================

/// A parsed ClientHello. Slice fields point into the caller-provided buffer and
/// remain valid until the next read from `input`.
const ClientHello = struct {
    legacy_session_id: []const u8,
    cipher_suites: []const u8, // raw u16 big-endian list
    legacy_compression_methods: []const u8, // raw compression-method list
    supported_groups: []const u8, // raw u16 list, or empty
    signature_algorithms: []const u8, // raw u16 list, or empty
    key_share: []const u8, // raw KeyShareEntry list (group u16, len u16, key), or empty
    has_tls_1_3: bool,
    /// Presence of the corresponding extension in the ClientHello (RFC 8446
    /// §9.2 requires all three in a TLS 1.3 ClientHello without pre_shared_key).
    has_supported_groups: bool,
    has_signature_algorithms: bool,
    has_key_share: bool,
    server_name: []const u8, // SNI host, or empty
    alpn: []const u8, // raw ALPN ProtocolNameList, or empty

    fn hasCipher(hello: ClientHello, suite: tls.CipherSuite) bool {
        var i: usize = 0;
        while (i + 2 <= hello.cipher_suites.len) : (i += 2) {
            if (mem.readInt(u16, hello.cipher_suites[i..][0..2], .big) == @intFromEnum(suite)) return true;
        }
        return false;
    }

    fn supportsGroup(hello: ClientHello, group: tls.NamedGroup) bool {
        var i: usize = 0;
        while (i + 2 <= hello.supported_groups.len) : (i += 2) {
            if (mem.readInt(u16, hello.supported_groups[i..][0..2], .big) == @intFromEnum(group)) return true;
        }
        return false;
    }

    fn keyShareFor(hello: ClientHello, group: tls.NamedGroup) ?[]const u8 {
        var i: usize = 0;
        while (i + 4 <= hello.key_share.len) {
            const g = mem.readInt(u16, hello.key_share[i..][0..2], .big);
            const klen = mem.readInt(u16, hello.key_share[i + 2 ..][0..2], .big);
            i += 4;
            if (i + klen > hello.key_share.len) return null;
            if (g == @intFromEnum(group)) return hello.key_share[i..][0..klen];
            i += klen;
        }
        return null;
    }

    fn acceptsScheme(hello: ClientHello, scheme: tls.SignatureScheme) bool {
        // A TLS 1.3 ClientHello is required to carry a non-empty
        // signature_algorithms extension (enforced in `init` per RFC 8446 §9.2);
        // an empty list here means the client advertised no scheme we can match.
        var i: usize = 0;
        while (i + 2 <= hello.signature_algorithms.len) : (i += 2) {
            if (mem.readInt(u16, hello.signature_algorithms[i..][0..2], .big) == @intFromEnum(scheme)) return true;
        }
        return false;
    }
};

/// Reads one cleartext handshake record containing a ClientHello and copies the
/// handshake message (type||length||body) into `out`, returning the slice.
fn readClientHello(input: *Reader, out: []u8) InitError![]u8 {
    input.rebase(tls.max_ciphertext_record_len) catch |err| switch (err) {
        error.EndOfStream => {},
        error.ReadFailed => |e| return e,
    };
    _ = input.peek(tls.record_header_len) catch |err| switch (err) {
        error.EndOfStream => return error.TlsConnectionTruncated,
        error.ReadFailed => |e| return e,
    };
    const record_ct = input.takeEnumNonexhaustive(tls.ContentType, .big) catch unreachable;
    const legacy_record_version = input.takeInt(u16, .big) catch unreachable;
    // RFC 8446 §5.1: the record-layer legacy_record_version is otherwise ignored,
    // but the initial ClientHello record must still carry a plausible TLS/SSL
    // version. BoringSSL (GarbageInitialRecordVersion) rejects any value whose
    // major byte is not 0x03; accept 0x03xx (0x0301 for the initial hello,
    // 0x0303, ...) and reject everything else.
    if (legacy_record_version >> 8 != 0x03) return error.TlsDecodeError;
    const record_len = input.takeInt(u16, .big) catch unreachable;
    if (record_len > tls.max_ciphertext_len) return error.TlsRecordOverflow;
    const fragment = input.take(record_len) catch |err| switch (err) {
        error.EndOfStream => return error.TlsConnectionTruncated,
        error.ReadFailed => return error.ReadFailed,
    };
    if (record_ct != .handshake) return error.TlsUnexpectedMessage;

    var d: tls.Decoder = .fromTheirSlice(fragment);
    try d.ensure(4);
    const handshake_type = d.decode(tls.HandshakeType);
    if (handshake_type != .client_hello) return error.TlsUnexpectedMessage;
    const handshake_len = d.decode(u24);
    try d.ensure(handshake_len);
    const total = 4 + handshake_len;
    if (total > out.len) return error.TlsRecordOverflow;
    @memcpy(out[0..total], fragment[0..total]);
    return out[0..total];
}

fn parseClientHello(msg: []const u8) InitError!ClientHello {
    var d: tls.Decoder = .fromTheirSlice(@constCast(msg));
    try d.ensure(4);
    _ = d.decode(tls.HandshakeType); // client_hello (already checked)
    const body_len = d.decode(u24);
    var hs = try d.sub(body_len);

    var hello: ClientHello = .{
        .legacy_session_id = &.{},
        .cipher_suites = &.{},
        .legacy_compression_methods = &.{},
        .supported_groups = &.{},
        .signature_algorithms = &.{},
        .key_share = &.{},
        .has_tls_1_3 = false,
        .has_supported_groups = false,
        .has_signature_algorithms = false,
        .has_key_share = false,
        .server_name = &.{},
        .alpn = &.{},
    };

    try hs.ensure(2 + 32 + 1);
    _ = hs.decode(u16); // legacy_version
    hs.skip(32); // random
    const session_id_len = hs.decode(u8);
    // RFC 8446 §4.1.2: legacy_session_id is opaque<0..32>; a longer vector is a
    // malformed structure, so BoringSSL (and we) reject it with decode_error.
    if (session_id_len > 32) return error.TlsDecodeError;
    try hs.ensure(session_id_len);
    hello.legacy_session_id = hs.slice(session_id_len);

    try hs.ensure(2);
    const cs_len = hs.decode(u16);
    if (cs_len % 2 != 0) return error.TlsDecodeError;
    try hs.ensure(cs_len);
    hello.cipher_suites = hs.slice(cs_len);

    try hs.ensure(1);
    const comp_len = hs.decode(u8);
    try hs.ensure(comp_len);
    hello.legacy_compression_methods = hs.slice(comp_len);

    if (hs.eof()) return hello; // no extensions

    try hs.ensure(2);
    const ext_total = hs.decode(u16);
    var exts = try hs.sub(ext_total);
    // RFC 8446 §4.2: "There MUST NOT be more than one extension of the same
    // type in a given extension block." Track every type seen (including ones
    // this server does not otherwise interpret, e.g. compress_certificate) and
    // reject a repeat with decode_error.
    var seen_extension = std.StaticBitSet(1 << 16).initEmpty();
    while (!exts.eof()) {
        try exts.ensure(4);
        const et_raw = exts.decode(u16);
        const elen = exts.decode(u16);
        var ext = try exts.sub(elen);
        if (seen_extension.isSet(et_raw)) return error.TlsDecodeError;
        seen_extension.set(et_raw);
        const et: tls.ExtensionType = @enumFromInt(et_raw);
        switch (et) {
            .supported_versions => {
                try ext.ensure(1);
                const list_len = ext.decode(u8);
                if (list_len % 2 != 0) return error.TlsDecodeError;
                try ext.ensure(list_len);
                var i: usize = 0;
                while (i < list_len) : (i += 2) {
                    if (ext.decode(u16) == @intFromEnum(tls.ProtocolVersion.tls_1_3)) hello.has_tls_1_3 = true;
                }
            },
            .supported_groups => {
                hello.has_supported_groups = true;
                try ext.ensure(2);
                const list_len = ext.decode(u16);
                if (list_len % 2 != 0) return error.TlsDecodeError;
                try ext.ensure(list_len);
                hello.supported_groups = ext.slice(list_len);
            },
            .signature_algorithms => {
                hello.has_signature_algorithms = true;
                try ext.ensure(2);
                const list_len = ext.decode(u16);
                if (list_len % 2 != 0) return error.TlsDecodeError;
                try ext.ensure(list_len);
                hello.signature_algorithms = ext.slice(list_len);
            },
            .key_share => {
                hello.has_key_share = true;
                try ext.ensure(2);
                const list_len = ext.decode(u16);
                try ext.ensure(list_len);
                const shares = ext.slice(list_len);
                // The KeyShareEntry list must consume the whole extension body;
                // trailing bytes are a decode_error (BoGo TrailingKeyShareData).
                if (!ext.eof()) return error.TlsDecodeError;
                try validateKeyShareList(shares);
                hello.key_share = shares;
            },
            .server_name => {
                // ServerNameList: u16 len, then name_type(1)=host_name, u16 len, host.
                if (ext.eof()) continue;
                ext.ensure(2) catch continue;
                const sn_list_len = ext.decode(u16);
                var sn = ext.sub(sn_list_len) catch continue;
                if (sn.eof()) continue;
                sn.ensure(3) catch continue;
                const name_type = sn.decode(u8);
                const name_len = sn.decode(u16);
                sn.ensure(name_len) catch continue;
                if (name_type == 0) hello.server_name = sn.slice(name_len);
            },
            .application_layer_protocol_negotiation => {
                try ext.ensure(2);
                const list_len = ext.decode(u16);
                try ext.ensure(list_len);
                const list = ext.slice(list_len);
                if (!ext.eof()) return error.TlsDecodeError;
                // RFC 7301: each ProtocolName is 1..255 bytes; an empty name or a
                // length that overruns the list is a malformed extension.
                try validateAlpnList(list);
                hello.alpn = list;
            },
            else => {
                // This server does not offer certificate compression, but a
                // malformed compress_certificate extension is still hostile input
                // and must be rejected (BoGo DuplicateCertCompressionExt); its
                // algorithm list must be well-formed and free of duplicates.
                if (et_raw == compress_certificate_extension) try validateCertCompressionAlgorithms(&ext);
            },
        }
    }
    // No trailing bytes may follow the extensions block (BoGo
    // TrailingMessageData-ClientHello -> decode_error / CLIENTHELLO_PARSE_FAILED).
    if (!hs.eof()) return error.TlsDecodeError;

    // RFC 8446 §4.2.1: a TLS 1.3 ClientHello's legacy_compression_methods MUST
    // be exactly one byte set to zero ("null"); any other value (extra methods
    // or a non-null method) aborts with illegal_parameter.
    if (hello.has_tls_1_3) {
        if (hello.legacy_compression_methods.len != 1 or hello.legacy_compression_methods[0] != 0)
            return error.TlsIllegalParameter;
    }

    return hello;
}

/// Validates a raw KeyShareEntry list (each entry: group u16, key_exchange
/// length u16, key_exchange bytes). Rejects a truncated entry with decode_error
/// and a repeated group with illegal_parameter (RFC 8446 §4.2.8: "Clients MUST
/// NOT offer multiple KeyShareEntry values for the same group").
fn validateKeyShareList(shares: []const u8) InitError!void {
    var seen_group = std.StaticBitSet(1 << 16).initEmpty();
    var i: usize = 0;
    while (i < shares.len) {
        if (i + 4 > shares.len) return error.TlsDecodeError;
        const group = mem.readInt(u16, shares[i..][0..2], .big);
        const key_len = mem.readInt(u16, shares[i + 2 ..][0..2], .big);
        i += 4;
        if (i + key_len > shares.len) return error.TlsDecodeError;
        i += key_len;
        if (seen_group.isSet(group)) return error.TlsIllegalParameter;
        seen_group.set(group);
    }
}

/// RFC 8879 compress_certificate extension type. The server does not implement
/// certificate compression, but still validates the extension's framing.
const compress_certificate_extension: u16 = 27;

/// Validates the algorithm list of a compress_certificate extension (RFC 8879:
/// `CertificateCompressionAlgorithm algorithms<2..2^8-2>`, i.e. a one-byte
/// byte-count prefix followed by that many bytes of u16 algorithm IDs). A
/// malformed list length or a duplicated algorithm is a decode_error.
fn validateCertCompressionAlgorithms(ext: *tls.Decoder) InitError!void {
    try ext.ensure(1);
    const list_len = ext.decode(u8);
    if (list_len == 0 or list_len % 2 != 0) return error.TlsDecodeError;
    try ext.ensure(list_len);
    var seen_algorithm = std.StaticBitSet(1 << 16).initEmpty();
    var i: usize = 0;
    while (i < list_len) : (i += 2) {
        const algorithm = ext.decode(u16);
        if (seen_algorithm.isSet(algorithm)) return error.TlsDecodeError;
        seen_algorithm.set(algorithm);
    }
    if (!ext.eof()) return error.TlsDecodeError;
}

/// Validates a raw ALPN ProtocolNameList (each entry: a u8 length followed by
/// that many name bytes). Rejects an empty protocol name or a length that
/// overruns the list with decode_error (RFC 7301).
fn validateAlpnList(list: []const u8) InitError!void {
    var i: usize = 0;
    while (i < list.len) {
        const name_len = list[i];
        i += 1;
        if (name_len == 0) return error.TlsDecodeError;
        if (i + name_len > list.len) return error.TlsDecodeError;
        i += name_len;
    }
}

/// Enforces the parts of RFC 8446 §9.2 that a TLS 1.3-only server can check
/// before key-exchange selection, matching BoringSSL's behaviour:
///
///   * A ClientHello (this server never negotiates a pre_shared_key) MUST carry
///     a signature_algorithms extension; its absence is a missing_extension.
///   * A ClientHello that offers supported_groups MUST also offer key_share.
///     An omitted key_share here (with supported_groups present) is a
///     missing_extension — and, importantly, distinguishes it from an *empty*
///     key_share, which legitimately triggers a HelloRetryRequest.
///
/// The reverse direction (key_share present but supported_groups absent) is
/// deliberately NOT treated as a missing_extension: with no offered groups the
/// normal selection path finds no shared group and aborts with
/// handshake_failure, which is what BoringSSL emits (BoGo NoSupportedCurves).
fn enforceRequiredExtensions(hello: ClientHello) InitError!void {
    if (!hello.has_signature_algorithms) return error.TlsMissingExtension;
    if (hello.has_supported_groups and !hello.has_key_share) return error.TlsMissingExtension;
}

// === ServerHello construction ============================================

const ServerHelloParams = struct {
    random: *const [32]u8,
    session_id: []const u8,
    cipher_suite: tls.CipherSuite,
    key_share: union(enum) {
        share: struct { group: tls.NamedGroup, key: []const u8 },
        retry: tls.NamedGroup,
    },
};

fn buildServerHello(buf: []u8, params: ServerHelloParams) Appender.Error![]u8 {
    var a: Appender = .{ .buf = buf };
    try a.u8v(@intFromEnum(tls.HandshakeType.server_hello));
    const len_at = a.len;
    try a.u24v(0); // placeholder
    const body_start = a.len;

    try a.u16v(@intFromEnum(tls.ProtocolVersion.tls_1_2)); // legacy_version
    try a.bytes(params.random);
    try a.u8v(@intCast(params.session_id.len));
    try a.bytes(params.session_id);
    try a.u16v(@intFromEnum(params.cipher_suite));
    try a.u8v(@intFromEnum(tls.CompressionMethod.null)); // legacy_compression_method

    const ext_len_at = a.len;
    try a.u16v(0); // extensions length placeholder
    const ext_start = a.len;

    // supported_versions
    try a.u16v(@intFromEnum(tls.ExtensionType.supported_versions));
    try a.u16v(2);
    try a.u16v(@intFromEnum(tls.ProtocolVersion.tls_1_3));

    // key_share
    try a.u16v(@intFromEnum(tls.ExtensionType.key_share));
    switch (params.key_share) {
        .share => |s| {
            try a.u16v(@intCast(2 + 2 + s.key.len));
            try a.u16v(@intFromEnum(s.group));
            try a.u16v(@intCast(s.key.len));
            try a.bytes(s.key);
        },
        .retry => |group| {
            try a.u16v(2);
            try a.u16v(@intFromEnum(group));
        },
    }

    a.writeU16At(ext_len_at, @intCast(a.len - ext_start));
    a.writeU24At(len_at, @intCast(a.len - body_start));
    return a.buf[0..a.len];
}

// === Record layer (handshake flight) =====================================

fn sendEncryptedFlight(
    comptime P: type,
    output: *Writer,
    key: [P.AEAD.key_length]u8,
    iv: [P.AEAD.nonce_length]u8,
    write_seq: *u64,
    cleartext: []const u8,
    inner_ct: tls.ContentType,
    max_fragment: usize,
) Writer.Error!void {
    // One plaintext byte per record is the inner content type; the remaining
    // capacity, further bounded by the caller's send-fragment limit, is content.
    // The explicit usize annotations matter: @min against the comptime record
    // bound otherwise infers u14, and `chunk_len + 1` overflows it when a full
    // fragment is emitted (any flight larger than one record).
    const fragment_cap: usize = @min(tls.max_ciphertext_inner_record_len - 1, max_fragment);
    var i: usize = 0;
    // Send at least one record even for an empty payload.
    while (true) {
        const chunk_len: usize = @min(cleartext.len - i, fragment_cap);
        var record_buf: [tls.max_ciphertext_record_len]u8 = undefined;
        var pt_buf: [tls.max_ciphertext_inner_record_len]u8 = undefined;
        @memcpy(pt_buf[0..chunk_len], cleartext[i..][0..chunk_len]);
        pt_buf[chunk_len] = @intFromEnum(inner_ct);
        const pt = pt_buf[0 .. chunk_len + 1];

        const total_len: u16 = @intCast(pt.len + P.AEAD.tag_length);
        record_buf[0] = @intFromEnum(tls.ContentType.application_data);
        mem.writeInt(u16, record_buf[1..3], @intFromEnum(tls.ProtocolVersion.tls_1_2), .big);
        mem.writeInt(u16, record_buf[3..5], total_len, .big);
        const ad = record_buf[0..tls.record_header_len];
        const ciphertext = record_buf[tls.record_header_len..][0..pt.len];
        const auth_tag = record_buf[tls.record_header_len + pt.len ..][0..P.AEAD.tag_length];
        const nonce = xorIvSeq(P, iv, write_seq.*);
        P.AEAD.encrypt(ciphertext, auth_tag, pt, ad, nonce, key);
        write_seq.* += 1;
        try output.writeAll(record_buf[0 .. tls.record_header_len + pt.len + P.AEAD.tag_length]);

        i += chunk_len;
        if (i >= cleartext.len) break;
    }
}

fn sendEncryptedAlert(
    comptime P: type,
    output: *Writer,
    key: [P.AEAD.key_length]u8,
    iv: [P.AEAD.nonce_length]u8,
    write_seq: u64,
    desc: tls.Alert.Description,
) Writer.Error!void {
    var seq = write_seq;
    const alert = [_]u8{ @intFromEnum(tls.Alert.Level.fatal), @intFromEnum(desc) };
    // A 2-byte alert never needs fragmentation.
    try sendEncryptedFlight(P, output, key, iv, &seq, &alert, .alert, tls.max_ciphertext_inner_record_len);
    try output.flush();
}

fn readVerifyClientFinished(
    comptime P: type,
    input: *Reader,
    key: [P.AEAD.key_length]u8,
    iv: [P.AEAD.nonce_length]u8,
    read_seq: *u64,
    expected_verify_data: [P.Hmac.mac_length]u8,
) InitError!void {
    var change_cipher_spec_count: usize = 0;
    while (true) {
        input.rebase(tls.max_ciphertext_record_len) catch |err| switch (err) {
            error.EndOfStream => {},
            error.ReadFailed => |e| return e,
        };
        const header = input.peek(tls.record_header_len) catch |err| switch (err) {
            error.EndOfStream => return error.TlsConnectionTruncated,
            error.ReadFailed => |e| return e,
        };
        const record_ct: tls.ContentType = @enumFromInt(header[0]);
        const record_len = mem.readInt(u16, header[3..5], .big);
        if (record_len > tls.max_ciphertext_len) return error.TlsRecordOverflow;

        const ad = (input.takeArray(tls.record_header_len) catch unreachable).*;
        const fragment = input.take(record_len) catch |err| switch (err) {
            error.EndOfStream => return error.TlsConnectionTruncated,
            error.ReadFailed => return error.ReadFailed,
        };

        switch (record_ct) {
            .change_cipher_spec => {
                // RFC 8446 §5: a middlebox-compatibility ChangeCipherSpec is a
                // single unencrypted 0x01 byte and may appear before Finished;
                // any other content is an unexpected_message. Bound how many we
                // tolerate so a peer cannot stream them forever (BoGo
                // TooManyChangeCipherSpec; BoringSSL's limit is 32).
                if (record_len != 1 or fragment[0] != @intFromEnum(tls.ChangeCipherSpecType.change_cipher_spec))
                    return error.TlsUnexpectedMessage;
                change_cipher_spec_count += 1;
                if (change_cipher_spec_count > max_change_cipher_spec) return error.TlsUnexpectedMessage;
                continue;
            },
            .application_data => {},
            .alert => return error.TlsUnexpectedMessage,
            else => return error.TlsUnexpectedMessage,
        }

        if (record_len < P.AEAD.tag_length) return error.TlsRecordOverflow;
        const ct_len = record_len - P.AEAD.tag_length;
        const ciphertext = fragment[0..ct_len];
        const auth_tag = fragment[ct_len..][0..P.AEAD.tag_length].*;
        const nonce = xorIvSeq(P, iv, read_seq.*);
        var pt_buf: [tls.max_ciphertext_inner_record_len]u8 = undefined;
        if (ct_len > pt_buf.len) return error.TlsRecordOverflow;
        const cleartext = pt_buf[0..ct_len];
        P.AEAD.decrypt(cleartext, ciphertext, auth_tag, &ad, nonce, key) catch
            return error.TlsBadRecordMac;
        read_seq.* += 1;

        const trimmed = mem.trimEnd(u8, cleartext, "\x00");
        if (trimmed.len == 0) return error.TlsUnexpectedMessage;
        const inner_ct: tls.ContentType = @enumFromInt(trimmed[trimmed.len - 1]);
        const body = trimmed[0 .. trimmed.len - 1];
        if (inner_ct != .handshake) return error.TlsUnexpectedMessage;

        // Parse the Finished handshake message. The record must contain exactly
        // one Finished and nothing else:
        //   * a wrong handshake type is an unexpected_message
        //     (WrongMessageType / UnexpectedClientEncryptedExtensions),
        //   * trailing bytes after a complete Finished are excess handshake data
        //     -> unexpected_message (TrailingDataWithFinished),
        //   * a declared length that overruns the record is a decode_error,
        //   * a verify_data length that is not the MAC length reads as a bad
        //     Finished -> decrypt_error (TrailingMessageData).
        if (body.len < 4) return error.TlsDecodeError;
        if (@as(tls.HandshakeType, @enumFromInt(body[0])) != .finished) return error.TlsUnexpectedMessage;
        const verify_len = mem.readInt(u24, body[1..4], .big);
        const declared = 4 + @as(usize, verify_len);
        if (declared > body.len) return error.TlsDecodeError;
        if (declared < body.len) return error.TlsUnexpectedMessage;
        if (verify_len != P.Hmac.mac_length) return error.TlsDecryptError;
        const received = body[4..][0..P.Hmac.mac_length].*;
        if (!crypto.timing_safe.eql([P.Hmac.mac_length]u8, expected_verify_data, received))
            return error.TlsDecryptError;
        return;
    }
}

/// Upper bound on the number of middlebox-compatibility ChangeCipherSpec records
/// a client may interleave before its Finished. A single one is legitimate;
/// this cap (matching BoringSSL) stops a peer from streaming them indefinitely.
const max_change_cipher_spec = 32;

fn writeCleartextRecord(output: *Writer, ct: tls.ContentType, payload: []const u8) Writer.Error!void {
    var header: [tls.record_header_len]u8 = undefined;
    header[0] = @intFromEnum(ct);
    mem.writeInt(u16, header[1..3], @intFromEnum(tls.ProtocolVersion.tls_1_2), .big);
    mem.writeInt(u16, header[3..5], @intCast(payload.len), .big);
    var iovecs: [2][]const u8 = .{ &header, payload };
    try output.writeVecAll(&iovecs);
}

fn xorIvSeq(comptime P: type, iv: [P.AEAD.nonce_length]u8, seq: u64) [P.AEAD.nonce_length]u8 {
    const V = @Vector(P.AEAD.nonce_length, u8);
    const pad = [1]u8{0} ** (P.AEAD.nonce_length - 8);
    const operand: V = pad ++ @as([8]u8, @bitCast(big(seq)));
    return @as(V, iv) ^ operand;
}

// === Error / alert helpers ===============================================

fn fatalCleartext(output: *Writer, options: Options, err: InitError) InitError {
    _ = options;
    const desc: tls.Alert.Description = switch (err) {
        error.TlsProtocolVersion => .protocol_version,
        error.TlsUnexpectedMessage => .unexpected_message,
        error.TlsDecodeError => .decode_error,
        error.TlsIllegalParameter => .illegal_parameter,
        error.TlsRecordOverflow => .record_overflow,
        error.TlsMissingExtension => .missing_extension,
        else => return err, // non-alertable / I/O error
    };
    writeCleartextRecord(output, .alert, &.{ @intFromEnum(tls.Alert.Level.fatal), @intFromEnum(desc) }) catch {};
    output.flush() catch {};
    return err;
}

/// Maps a `readVerifyClientFinished` failure to the fatal alert description the
/// server returns to the client. Mirrors the cleartext mapping in
/// `fatalCleartext`, but for the post-server-Finished (encrypted) path.
fn clientFinishedAlert(err: InitError) tls.Alert.Description {
    return switch (err) {
        error.TlsUnexpectedMessage => .unexpected_message,
        error.TlsDecodeError => .decode_error,
        error.TlsBadRecordMac => .bad_record_mac,
        error.TlsRecordOverflow => .record_overflow,
        error.TlsIllegalParameter => .illegal_parameter,
        else => .decrypt_error,
    };
}

fn fatalCleartextAlert(
    output: *Writer,
    options: Options,
    desc: tls.Alert.Description,
    err: InitError,
) InitError {
    if (options.alert) |a| a.* = .{ .level = .fatal, .description = desc };
    writeCleartextRecord(output, .alert, &.{ @intFromEnum(tls.Alert.Level.fatal), @intFromEnum(desc) }) catch {};
    output.flush() catch {};
    return err;
}

// === Appender ============================================================

const Appender = struct {
    buf: []u8,
    len: usize = 0,

    /// Every append validates the remaining capacity BEFORE any store; on
    /// exhaustion the destination bytes (including any canaries past the
    /// logical end) and `len` are left untouched, so an over-capacity write
    /// can never cross the destination in ANY optimization mode.
    const Error = error{Overflow};

    fn bytes(a: *Appender, b: []const u8) Error!void {
        if (b.len > a.buf.len - a.len) return error.Overflow;
        @memcpy(a.buf[a.len..][0..b.len], b);
        a.len += b.len;
    }
    fn u8v(a: *Appender, v: u8) Error!void {
        if (a.buf.len - a.len < 1) return error.Overflow;
        a.buf[a.len] = v;
        a.len += 1;
    }
    fn u16v(a: *Appender, v: u16) Error!void {
        if (a.buf.len - a.len < 2) return error.Overflow;
        mem.writeInt(u16, a.buf[a.len..][0..2], v, .big);
        a.len += 2;
    }
    fn u24v(a: *Appender, v: u24) Error!void {
        if (a.buf.len - a.len < 3) return error.Overflow;
        mem.writeInt(u24, a.buf[a.len..][0..3], v, .big);
        a.len += 3;
    }

    /// Backpatches a u16 length at `at`. Infallible because `at` always
    /// addresses the length placeholder of data ALREADY appended — it may only
    /// touch bytes inside the written prefix.
    fn writeU16At(a: *Appender, at: usize, v: u16) void {
        assert(at + 2 <= a.len);
        mem.writeInt(u16, a.buf[at..][0..2], v, .big);
    }
    /// Backpatches a u24 length at `at` (same written-prefix contract as
    /// `writeU16At`).
    fn writeU24At(a: *Appender, at: usize, v: u24) void {
        assert(at + 3 <= a.len);
        mem.writeInt(u24, a.buf[at..][0..3], v, .big);
    }
};

// === Server key exchange =================================================

const ServerKeyShare = struct {
    x25519_kp: crypto.dh.X25519.KeyPair,
    secp256r1_kp: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    secp384r1_kp: crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,

    const ml_kem_ct_len = crypto.kem.ml_kem.MLKem768.ciphertext_length;
    const ml_kem_pk_len = crypto.kem.ml_kem.MLKem768.PublicKey.encoded_length;

    const max_client_ke_len = @max(
        crypto.dh.X25519.public_length,
        crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey.uncompressed_sec1_encoded_length,
        crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey.uncompressed_sec1_encoded_length,
        ml_kem_pk_len + crypto.dh.X25519.public_length,
    );
    const max_server_ke_len = @max(
        crypto.dh.X25519.public_length,
        crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey.uncompressed_sec1_encoded_length,
        crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey.uncompressed_sec1_encoded_length,
        ml_kem_ct_len + crypto.dh.X25519.public_length,
    );
    const max_shared_len = @max(
        crypto.dh.X25519.shared_length + crypto.kem.ml_kem.MLKem768.shared_length,
        crypto.ecc.P256.scalar.encoded_length,
        crypto.ecc.P384.scalar.encoded_length,
    );

    /// The result of the server key exchange. `shared_buf`/`shared_len` hold
    /// the ECDHE shared secret inline (no shared mutable state); the server's
    /// public key-exchange bytes are written into the caller's `out` buffer and
    /// referenced by `server_ke_len`.
    const RespondResult = struct {
        shared_buf: [max_shared_len]u8,
        shared_len: usize,
        server_ke_len: usize,
    };

    fn init(seed: *const [176]u8) error{IdentityElement}!ServerKeyShare {
        return .{
            .x25519_kp = try .generateDeterministic(seed[144..176].*),
            .secp256r1_kp = try .generateDeterministic(seed[64..96].*),
            .secp384r1_kp = try .generateDeterministic(seed[96..144].*),
        };
    }

    const RespondError = error{ TlsIllegalParameter, TlsDecryptFailure };

    /// Computes the ECDHE/KEM shared secret for `group` given the client's
    /// public key-exchange value, writing the server's public value into `out`.
    fn respond(
        ks: *ServerKeyShare,
        group: tls.NamedGroup,
        client_ke: []const u8,
        ml_kem_encaps_seed: *const [32]u8,
        out: []u8,
    ) RespondError!RespondResult {
        var result: RespondResult = .{ .shared_buf = undefined, .shared_len = 0, .server_ke_len = 0 };
        switch (group) {
            .x25519 => {
                const ksl = crypto.dh.X25519.public_length;
                if (client_ke.len != ksl) return error.TlsIllegalParameter;
                const sk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, client_ke[0..ksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(result.shared_buf[0..sk.len], &sk);
                result.shared_len = sk.len;
                @memcpy(out[0..ks.x25519_kp.public_key.len], &ks.x25519_kp.public_key);
                result.server_ke_len = ks.x25519_kp.public_key.len;
            },
            .secp256r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey;
                // TLS 1.3 (RFC 8446 §4.2.8.2) mandates the uncompressed point
                // format (legacy_form byte 0x04, full length). Reject compressed,
                // hybrid, truncated or padded encodings before decoding — a
                // compressed point is otherwise a valid curve point and would be
                // silently accepted.
                if (client_ke.len != PublicKey.uncompressed_sec1_encoded_length or client_ke[0] != 0x04)
                    return error.TlsIllegalParameter;
                const pk = PublicKey.fromSec1(client_ke) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp256r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(result.shared_buf[0..sk.len], &sk);
                result.shared_len = sk.len;
                const server_pub = ks.secp256r1_kp.public_key.toUncompressedSec1();
                @memcpy(out[0..server_pub.len], &server_pub);
                result.server_ke_len = server_pub.len;
            },
            .secp384r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey;
                // Uncompressed point format only (see the secp256r1 arm).
                if (client_ke.len != PublicKey.uncompressed_sec1_encoded_length or client_ke[0] != 0x04)
                    return error.TlsIllegalParameter;
                const pk = PublicKey.fromSec1(client_ke) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp384r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(result.shared_buf[0..sk.len], &sk);
                result.shared_len = sk.len;
                const server_pub = ks.secp384r1_kp.public_key.toUncompressedSec1();
                @memcpy(out[0..server_pub.len], &server_pub);
                result.server_ke_len = server_pub.len;
            },
            .x25519_ml_kem768 => {
                const MLKem = crypto.kem.ml_kem.MLKem768;
                const xksl = crypto.dh.X25519.public_length;
                if (client_ke.len != ml_kem_pk_len + xksl) return error.TlsIllegalParameter;
                const kem_pk = MLKem.PublicKey.fromBytes(client_ke[0..ml_kem_pk_len]) catch
                    return error.TlsDecryptFailure;
                const enc = kem_pk.encapsDeterministic(ml_kem_encaps_seed);
                const xsk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, client_ke[ml_kem_pk_len..][0..xksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(result.shared_buf[0..enc.shared_secret.len], &enc.shared_secret);
                @memcpy(result.shared_buf[enc.shared_secret.len..][0..xsk.len], &xsk);
                result.shared_len = enc.shared_secret.len + xsk.len;
                @memcpy(out[0..enc.ciphertext.len], &enc.ciphertext);
                @memcpy(out[enc.ciphertext.len..][0..ks.x25519_kp.public_key.len], &ks.x25519_kp.public_key);
                result.server_ke_len = enc.ciphertext.len + ks.x25519_kp.public_key.len;
            },
            else => return error.TlsIllegalParameter,
        }
        return result;
    }
};

// === Post-handshake record layer (mirror of Client, roles swapped) =======

fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
    const c: *Server = @alignCast(@fieldParentPtr("writer", w));
    const output = c.output;
    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
    var ciphertext_end: usize = 0;
    var total_clear: usize = 0;
    done: {
        {
            const buf = w.buffered();
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) break :done;
        }
        for (data[0 .. data.len - 1]) |buf| {
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) break :done;
        }
        const buf = data[data.len - 1];
        for (0..splat) |_| {
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) break :done;
        }
    }
    output.advance(ciphertext_end);
    return w.consume(total_clear);
}

fn flush(w: *Writer) Writer.Error!void {
    const c: *Server = @alignCast(@fieldParentPtr("writer", w));
    const output = c.output;
    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
    const prepared = prepareCiphertextRecord(c, ciphertext_buf, w.buffered(), .application_data);
    output.advance(prepared.ciphertext_end);
    w.end = 0;
}

/// Sends a `close_notify` alert.
pub fn end(c: *Server) Writer.Error!void {
    try flush(&c.writer);
    const output = c.output;
    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
    const prepared = prepareCiphertextRecord(c, ciphertext_buf, &tls.close_notify_alert, .alert);
    output.advance(prepared.ciphertext_end);
}

fn prepareCiphertextRecord(
    c: *Server,
    ciphertext_buf: []u8,
    bytes: []const u8,
    inner_content_type: tls.ContentType,
) struct { ciphertext_end: usize, cleartext_len: usize } {
    var cleartext_buf: [max_ciphertext_len]u8 = undefined;
    var ciphertext_end: usize = 0;
    var bytes_i: usize = 0;
    switch (c.application_cipher) {
        inline else => |*p| switch (c.tls_version) {
            .tls_1_3 => {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                const overhead_len = tls.record_header_len + P.AEAD.tag_length + 1;
                while (true) {
                    const encrypted_content_len: u16 = @min(
                        bytes.len - bytes_i,
                        tls.max_ciphertext_inner_record_len,
                        c.max_send_fragment,
                        ciphertext_buf.len -| (overhead_len + ciphertext_end),
                    );
                    if (encrypted_content_len == 0) return .{
                        .ciphertext_end = ciphertext_end,
                        .cleartext_len = bytes_i,
                    };

                    @memcpy(cleartext_buf[0..encrypted_content_len], bytes[bytes_i..][0..encrypted_content_len]);
                    cleartext_buf[encrypted_content_len] = @intFromEnum(inner_content_type);
                    bytes_i += encrypted_content_len;
                    const ciphertext_len = encrypted_content_len + 1;
                    const cleartext = cleartext_buf[0..ciphertext_len];

                    const ad = ciphertext_buf[ciphertext_end..][0..tls.record_header_len];
                    ad.* = .{@intFromEnum(tls.ContentType.application_data)} ++
                        int(u16, @intFromEnum(tls.ProtocolVersion.tls_1_2)) ++
                        int(u16, ciphertext_len + P.AEAD.tag_length);
                    ciphertext_end += ad.len;
                    const ciphertext = ciphertext_buf[ciphertext_end..][0..ciphertext_len];
                    ciphertext_end += ciphertext_len;
                    const auth_tag = ciphertext_buf[ciphertext_end..][0..P.AEAD.tag_length];
                    ciphertext_end += auth_tag.len;
                    const nonce = nonce: {
                        const V = @Vector(P.AEAD.nonce_length, u8);
                        const pad = [1]u8{0} ** (P.AEAD.nonce_length - 8);
                        const operand: V = pad ++ mem.toBytes(big(c.write_seq));
                        break :nonce @as(V, pv.server_iv) ^ operand;
                    };
                    P.AEAD.encrypt(ciphertext, auth_tag, cleartext, ad, nonce, pv.server_key);
                    c.write_seq += 1;
                }
            },
            else => unreachable, // TLS 1.3 only
        },
    }
}

pub fn eof(c: Server) bool {
    return c.received_close_notify;
}

/// The negotiated TLS protocol version (always `.tls_1_3` for this server).
pub fn protocolVersion(server: *const Server) tls.ProtocolVersion {
    return server.tls_version;
}

/// The cipher suite negotiated during the handshake.
pub fn cipherSuite(server: *const Server) tls.CipherSuite {
    return server.cipher_suite;
}

/// The key-exchange group negotiated during the handshake.
pub fn namedGroup(server: *const Server) tls.NamedGroup {
    return server.named_group;
}

/// The server_name (SNI) host sent by the client, or an empty slice when the
/// client sent no SNI. The bytes are backed by the `Server` value.
pub fn serverName(server: *const Server) []const u8 {
    return server.server_name_buffer[0..server.server_name_len];
}

/// The ALPN protocol selected during the handshake, or an empty slice when no
/// protocol was negotiated. The bytes are backed by the `Server` value.
pub fn selectedAlpn(server: *const Server) []const u8 {
    return server.alpn_buffer[0..server.alpn_len];
}

fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
    _ = w;
    _ = limit;
    const c: *Server = @alignCast(@fieldParentPtr("reader", r));
    return readIndirect(c);
}

fn readVec(r: *Reader, data: [][]u8) Reader.Error!usize {
    _ = data;
    const c: *Server = @alignCast(@fieldParentPtr("reader", r));
    return readIndirect(c);
}

fn readIndirect(c: *Server) Reader.Error!usize {
    const r = &c.reader;
    if (c.eof()) return error.EndOfStream;
    const input = c.input;
    const record_header = input.peek(tls.record_header_len) catch |err| switch (err) {
        error.EndOfStream => {
            if (c.allow_truncation_attacks) {
                c.received_close_notify = true;
                return error.EndOfStream;
            } else {
                return failRead(c, error.TlsConnectionTruncated);
            }
        },
        error.ReadFailed => return error.ReadFailed,
    };
    // A ChangeCipherSpec is only legal during the handshake (bounded and
    // consumed in `readVerifyClientFinished`). Once the handshake is complete a
    // CCS — like any other unexpected cleartext record — is rejected outright,
    // rather than being fed through the AEAD path as if it were application data.
    if (@as(tls.ContentType, @enumFromInt(record_header[0])) == .change_cipher_spec)
        return failRead(c, error.TlsUnexpectedMessage);
    const record_len = mem.readInt(u16, record_header[3..][0..2], .big);
    if (record_len > max_ciphertext_len) return failRead(c, error.TlsRecordOverflow);
    const record_end = 5 + record_len;
    if (record_end > input.buffered().len) {
        input.fillMore() catch |err| switch (err) {
            error.EndOfStream => return failRead(c, error.TlsConnectionTruncated),
            error.ReadFailed => return error.ReadFailed,
        };
        if (record_end > input.buffered().len) return 0;
    }

    const cleartext_len, const inner_ct: tls.ContentType = cleartext: switch (c.application_cipher) {
        inline else => |*p| switch (c.tls_version) {
            .tls_1_3 => {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                const ad = input.take(tls.record_header_len) catch unreachable;
                if (record_len < P.AEAD.tag_length) return failRead(c, error.TlsRecordOverflow);
                const ciphertext_len = record_len - P.AEAD.tag_length;
                const ciphertext = input.take(ciphertext_len) catch unreachable;
                const auth_tag = (input.takeArray(P.AEAD.tag_length) catch unreachable).*;
                const nonce = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad = [1]u8{0} ** (P.AEAD.nonce_length - 8);
                    const operand: V = pad ++ mem.toBytes(big(c.read_seq));
                    break :nonce @as(V, pv.client_iv) ^ operand;
                };
                rebase(r, ciphertext.len);
                const cleartext = r.buffer[r.end..][0..ciphertext.len];
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.client_key) catch
                    return failRead(c, error.TlsBadRecordMac);
                const msg = mem.trimEnd(u8, cleartext, "\x00");
                if (msg.len == 0) return failRead(c, error.TlsUnexpectedMessage);
                break :cleartext .{ msg.len - 1, @enumFromInt(msg[msg.len - 1]) };
            },
            else => unreachable, // TLS 1.3 only
        },
    };
    const cleartext = r.buffer[r.end..][0..cleartext_len];
    c.read_seq = std.math.add(u64, c.read_seq, 1) catch return failRead(c, error.TlsSequenceOverflow);
    switch (inner_ct) {
        .alert => {
            if (cleartext.len != 2) return failRead(c, error.TlsDecodeError);
            const alert: tls.Alert = .{
                .level = @enumFromInt(cleartext[0]),
                .description = @enumFromInt(cleartext[1]),
            };
            switch (alert.description) {
                .close_notify => {
                    c.received_close_notify = true;
                    return 0;
                },
                .user_canceled => return failRead(c, error.TlsUnexpectedMessage),
                else => {
                    c.alert = alert;
                    return failRead(c, error.TlsAlert);
                },
            }
        },
        .handshake => {
            var ct_i: usize = 0;
            while (true) {
                // The 4-byte handshake header must be fully present before it is
                // read; a peer holding the client traffic keys can otherwise send
                // a short inner-handshake fragment to force an out-of-bounds read.
                if (ct_i + 4 > cleartext.len) return failRead(c, error.TlsDecodeError);
                const handshake_type: tls.HandshakeType = @enumFromInt(cleartext[ct_i]);
                ct_i += 1;
                const handshake_len = mem.readInt(u24, cleartext[ct_i..][0..3], .big);
                ct_i += 3;
                const next_handshake_i = ct_i + handshake_len;
                if (next_handshake_i > cleartext.len) return failRead(c, error.TlsBadLength);
                const handshake = cleartext[ct_i..next_handshake_i];
                switch (handshake_type) {
                    .key_update => {
                        // KeyUpdate carries exactly one byte (the request type).
                        if (handshake.len != 1) return failRead(c, error.TlsDecodeError);
                        switch (c.application_cipher) {
                            inline else => |*p| {
                                const pv = &p.tls_1_3;
                                const P = @TypeOf(p.*);
                                const client_secret = hkdfExpandLabel(P.Hkdf, pv.client_secret, "traffic upd", "", P.Hash.digest_length);
                                pv.client_secret = client_secret;
                                pv.client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
                                pv.client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
                            },
                        }
                        c.read_seq = 0;
                        switch (@as(tls.KeyUpdateRequest, @enumFromInt(handshake[0]))) {
                            .update_requested => {
                                switch (c.application_cipher) {
                                    inline else => |*p| {
                                        const pv = &p.tls_1_3;
                                        const P = @TypeOf(p.*);
                                        const server_secret = hkdfExpandLabel(P.Hkdf, pv.server_secret, "traffic upd", "", P.Hash.digest_length);
                                        pv.server_secret = server_secret;
                                        pv.server_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length);
                                        pv.server_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length);
                                    },
                                }
                                c.write_seq = 0;
                            },
                            .update_not_requested => {},
                            _ => return failRead(c, error.TlsIllegalParameter),
                        }
                    },
                    else => return failRead(c, error.TlsUnexpectedMessage),
                }
                ct_i = next_handshake_i;
                if (ct_i >= cleartext.len) break;
            }
            return 0;
        },
        .application_data => {
            r.end += cleartext.len;
            return 0;
        },
        else => return failRead(c, error.TlsUnexpectedMessage),
    }
}

fn rebase(r: *Reader, capacity: usize) void {
    if (r.buffer.len - r.end >= capacity) return;
    const data = r.buffer[r.seek..r.end];
    @memmove(r.buffer[0..data.len], data);
    r.seek = 0;
    r.end = data.len;
    assert(r.buffer.len - r.end >= capacity);
}

fn failRead(c: *Server, err: ReadError) error{ReadFailed} {
    c.read_err = err;
    return error.ReadFailed;
}

fn big(x: anytype) @TypeOf(x) {
    return switch (native_endian) {
        .big => x,
        .little => @byteSwap(x),
    };
}

// === P0-17 flight-capacity tests (RED-FIRST) ===============================
//
// The server flight (EncryptedExtensions + Certificate + CertificateVerify +
// Finished) is staged in a fixed 64KiB buffer. The Zap security-remediation
// ledger P0-17 contract pinned by these tests:
//   * EVERY Appender operation is independently capacity-checked: it returns
//     error.Overflow BEFORE any store that would not fit, leaving len and the
//     destination bytes (incl. canaries past the logical end) untouched — an
//     unchecked writer crosses the destination silently in optimized modes
//     (proven by the Server_test.zig one-byte-over flights panicking at
//     index 65537 of the 65536-byte buffer).
//   * requiredFlightCapacity derives the exact worst flight from the ACTUAL
//     configuration (per-certificate DER lengths, widest configured ALPN,
//     largest signature the key can produce, the cipher suite's hash width)
//     with overflow- and representability-checked arithmetic — the ONE
//     derivation shared by Zap-side admission and init-time construction.

test "P0-17 Appender: every op at exact remaining capacity succeeds" {
    var buf: [16]u8 = [_]u8{0xAA} ** 16;
    var a: Appender = .{ .buf = &buf };
    try a.bytes("0123456789"); // 10, remaining 6
    try a.u16v(0xBEEF); // 12, remaining 4
    try a.u24v(0xABCDEF); // 15, remaining 1
    try a.u8v(0x42); // 16, exactly full
    try std.testing.expectEqual(@as(usize, 16), a.len);
    try std.testing.expectEqualSlices(u8, &.{ '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 0xBE, 0xEF, 0xAB, 0xCD, 0xEF, 0x42 }, &buf);
}

test "P0-17 Appender: one byte past remaining capacity returns error.Overflow with NO store" {
    // u8v at 0 remaining.
    {
        var buf: [4]u8 = [_]u8{0xAA} ** 4;
        var a: Appender = .{ .buf = &buf };
        try a.bytes("1234");
        try std.testing.expectError(error.Overflow, a.u8v(0x00));
        try std.testing.expectEqual(@as(usize, 4), a.len);
        try std.testing.expectEqualSlices(u8, "1234", &buf);
    }
    // u16v at 1 remaining — the canary byte past the logical end is intact.
    {
        var buf: [4]u8 = [_]u8{0xAA} ** 4;
        var a: Appender = .{ .buf = &buf };
        try a.bytes("123");
        try std.testing.expectError(error.Overflow, a.u16v(0xBEEF));
        try std.testing.expectEqual(@as(usize, 3), a.len);
        try std.testing.expectEqualSlices(u8, &.{ '1', '2', '3', 0xAA }, &buf);
    }
    // u24v at 2 remaining.
    {
        var buf: [4]u8 = [_]u8{0xAA} ** 4;
        var a: Appender = .{ .buf = &buf };
        try a.bytes("12");
        try std.testing.expectError(error.Overflow, a.u24v(0xABCDEF));
        try std.testing.expectEqual(@as(usize, 2), a.len);
        try std.testing.expectEqualSlices(u8, &.{ '1', '2', 0xAA, 0xAA }, &buf);
    }
    // bytes at 3 remaining with 4 requested — no partial write.
    {
        var buf: [4]u8 = [_]u8{0xAA} ** 4;
        var a: Appender = .{ .buf = &buf };
        try a.bytes("1");
        try std.testing.expectError(error.Overflow, a.bytes("2345"));
        try std.testing.expectEqual(@as(usize, 1), a.len);
        try std.testing.expectEqualSlices(u8, &.{ '1', 0xAA, 0xAA, 0xAA }, &buf);
    }
    // u8v/u16v/u24v/bytes all fail once the buffer is exactly full.
    {
        var buf: [2]u8 = [_]u8{0xAA} ** 2;
        var a: Appender = .{ .buf = &buf };
        try a.u16v(0xBEEF);
        try std.testing.expectError(error.Overflow, a.u8v(0x00));
        try std.testing.expectError(error.Overflow, a.u16v(0x00));
        try std.testing.expectError(error.Overflow, a.u24v(0x00));
        try std.testing.expectError(error.Overflow, a.bytes("x"));
        try std.testing.expectEqual(@as(usize, 2), a.len);
        try std.testing.expectEqualSlices(u8, &.{ 0xBE, 0xEF }, &buf);
    }
}

test "P0-17 Appender: guard page — an over-capacity append returns error.Overflow and never touches the guard page" {
    switch (builtin.os.tag) {
        // No anonymous-mmap guard pages on these targets; the canary tests
        // above cover the same contract portably.
        .windows, .wasi => return error.SkipZigTest,
        else => {},
    }
    const page = std.heap.page_size_min;
    const prot_rw: std.posix.PROT = .{ .READ = true, .WRITE = true };
    const region = try std.posix.mmap(null, 2 * page, prot_rw, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(region);
    // PROT_NONE the upper page: ANY store past the buffer faults the process
    // (proving the defect in optimized modes), while a checked error.Overflow
    // leaves the test alive to assert on.
    const guard: *align(std.heap.page_size_min) anyopaque = @alignCast(@ptrCast(region[page..].ptr));
    const prot_none: std.posix.PROT = .{};
    if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.mprotect(@ptrCast(guard), page, prot_none);
        if (std.posix.errno(rc) != .SUCCESS) return error.MProtectFailed;
    } else {
        if (std.c.mprotect(guard, page, prot_none) != 0) return error.MProtectFailed;
    }
    // The Appender window ENDS exactly at the guard boundary: the last legal
    // byte is the last byte of the lower page.
    const window = region[page - 64 .. page];
    var a: Appender = .{ .buf = window };
    try a.bytes(&([_]u8{0x11} ** 64)); // exact fill — the last legal store
    try std.testing.expectError(error.Overflow, a.u8v(0x22));
    try std.testing.expectError(error.Overflow, a.bytes("x"));
    try std.testing.expectEqual(@as(usize, 64), a.len);
}

test "P0-17 requiredFlightCapacity: exact composition across suites, ALPN, and signature widths" {
    const P256 = @FieldType(tls.HandshakeCipher, "AES_128_GCM_SHA256").A;
    const P384 = @FieldType(tls.HandshakeCipher, "AES_256_GCM_SHA384").A;
    const P512 = @FieldType(tls.HandshakeCipher, "AEGIS_256_SHA512").A;

    // EE (6, no ALPN) + Certificate header (8) + per-entry (der + 5)
    // + CertificateVerify (1+3+2+2 + signature) + Finished (4 + hash).
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (1000 + 5) + (8 + 512) + (4 + 32)),
        try requiredFlightCapacity(P256, &.{1000}, 0, 512),
    );
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (1000 + 5) + (2000 + 5) + (8 + 512) + (4 + 32)),
        try requiredFlightCapacity(P256, &.{ 1000, 2000 }, 0, 512),
    );
    // A configured ALPN protocol adds 7 + proto.len to EncryptedExtensions.
    try std.testing.expectEqual(
        @as(usize, (6 + 7 + 255) + 8 + (1000 + 5) + (8 + 512) + (4 + 32)),
        try requiredFlightCapacity(P256, &.{1000}, 255, 512),
    );
    // The Finished width follows the suite hash: SHA-384 -> 48, SHA-512 -> 64.
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (1000 + 5) + (8 + 512) + (4 + 48)),
        try requiredFlightCapacity(P384, &.{1000}, 0, 512),
    );
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (1000 + 5) + (8 + 512) + (4 + 64)),
        try requiredFlightCapacity(P512, &.{1000}, 0, 512),
    );
    // A smaller largest-signature (ECDSA P-256, 72) shrinks CertificateVerify.
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (1000 + 5) + (8 + 72) + (4 + 32)),
        try requiredFlightCapacity(P256, &.{1000}, 0, 72),
    );
    // An empty chain is a valid (zero) contribution.
    try std.testing.expectEqual(
        @as(usize, 6 + 8 + (8 + 512) + (4 + 32)),
        try requiredFlightCapacity(P256, &.{}, 0, 512),
    );
}

test "P0-17 requiredFlightCapacity: wire-width representability is checked, never truncated by @intCast" {
    const P256 = @FieldType(tls.HandshakeCipher, "AES_128_GCM_SHA256").A;
    // An ALPN protocol wider than the u8 wire field (255) is a typed config
    // error, never an @intCast trap (safe modes) or UB (optimized) at flight
    // time.
    try std.testing.expectError(error.TlsConfigInvalid, requiredFlightCapacity(P256, &.{1000}, 256, 512));
    try std.testing.expectError(error.TlsConfigInvalid, requiredFlightCapacity(P256, &.{1000}, std.math.maxInt(usize), 512));
    // A certificate entry wider than the u24 wire field is a typed config
    // error; the u24 maximum itself is representable.
    try std.testing.expectError(error.TlsConfigInvalid, requiredFlightCapacity(P256, &.{0x1_000000}, 0, 512));
    _ = try requiredFlightCapacity(P256, &.{0xFF_FFFF}, 0, 72);
}

test "P0-17 requiredFlightCapacity: arithmetic overflow returns error.Overflow, never wraps" {
    const P256 = @FieldType(tls.HandshakeCipher, "AES_128_GCM_SHA256").A;
    try std.testing.expectError(error.Overflow, requiredFlightCapacity(P256, &.{100}, 0, std.math.maxInt(usize) - 10));
    try std.testing.expectError(error.Overflow, requiredFlightCapacity(P256, &.{ 0xFF_FFFF, 0xFF_FFFF, 0xFF_FFFF }, 0, std.math.maxInt(usize) - 100));
}

test "P0-17 requiredFlightCapacity: the FINAL addition (verify_data width) is overflow-checked" {
    const P256 = @FieldType(tls.HandshakeCipher, "AES_128_GCM_SHA256").A;
    // Boundary sized so the CertificateVerify additions succeed exactly and
    // only the trailing Finished add (4 + hash width) overflows: with a
    // 100-byte cert and no ALPN the running total reaching `finish` is 119,
    // + 8 (CertificateVerify header) = 127, + (maxInt - 130) signature =
    // maxInt - 3, then + 4 + 32 (SHA-256 verify_data) must return
    // error.Overflow — never wrap (ReleaseFast) or trap (safe modes).
    try std.testing.expectError(error.Overflow, requiredFlightCapacity(P256, &.{100}, 0, std.math.maxInt(usize) - 130));
}
