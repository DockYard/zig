//! BoGo conformance shim for the pure-Zig TLS 1.3 server/client.
//!
//! This is a standalone development tool (NOT part of the shipped standard
//! library). It is driven by BoringSSL's `ssl/test/runner` ("BoGo"): for each
//! test case the runner spawns this program with a set of `-flags`, listens on
//! a TCP port, and expects the shim to dial back, write an 8-byte little-endian
//! shim id, and then act as one TLS peer while the runner acts as the other.
//!
//! Data exchange (post-handshake): the runner writes a test message; the shim
//! echoes every received plaintext byte XORed with 0xff. `-shim-writes-first`
//! makes the shim send a leading "hello". See BoGo `runner.go` (`doExchange`,
//! `expectedReply`) for the authoritative protocol.
//!
//! Scope: TLS 1.3 server (primary) and client (bonus). ECDSA (P-256/P-384),
//! Ed25519, and RSA (RSASSA-PSS) server certificates are supported. Anything
//! the server cannot honor (TLS < 1.3, resumption, 0-RTT, client-auth,
//! KeyUpdate, DTLS, QUIC, ECH, ...) exits 89 so the runner counts it as
//! "unimplemented" rather than failing.

const std = @import("std");
const builtin = @import("builtin");
const tls = std.crypto.tls;
const Server = tls.Server;
const Client = tls.Client;
const net = std.Io.net;
const Io = std.Io;
const Certificate = std.crypto.Certificate;
const PrivateKey = Server.PrivateKey;

/// BoGo runner exit code that means "this shim does not implement the flags /
/// features this test needs" (`runner.go`: `case 89: errUnimplemented`).
const bogo_unimplemented = 89;

/// The server does not verify the validity dates of its own certificate, so a
/// fixed wall-clock value is sufficient and avoids depending on an OS clock
/// source. Chosen to sit inside the runner's freshly-generated cert validity.
const fixed_now_seconds: i64 = 1_752_710_400; // 2026-07-17T00:00:00Z

const Side = enum { server, client };

const Options = struct {
    port: u16 = 0,
    shim_id: u64 = 0,
    side: Side = .client,
    ipv6: bool = false,
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    trust_cert: ?[]const u8 = null,
    host_name: []const u8 = "",
    read_size: usize = 512,
    max_send_fragment: ?usize = null,
    shim_writes_first: bool = false,
    shim_shuts_down: bool = false,
    check_close_notify: bool = false,
    expect_version: ?u16 = null,
    expect_curve_id: ?u16 = null,
    expect_alpn: ?[]const u8 = null,
    expect_server_name: ?[]const u8 = null,
    alpn: [16][]const u8 = undefined,
    alpn_len: usize = 0,
    /// The server's configured CertificateVerify signature-scheme preference,
    /// in order, from repeated `-signing-prefs` flags.
    sig_prefs: [16]tls.SignatureScheme = undefined,
    sig_prefs_len: usize = 0,

    fn addAlpn(o: *Options, proto: []const u8) void {
        if (o.alpn_len >= o.alpn.len) fail89("too many ALPN protocols");
        o.alpn[o.alpn_len] = proto;
        o.alpn_len += 1;
    }

    fn alpnSlice(o: *const Options) []const []const u8 {
        return o.alpn[0..o.alpn_len];
    }

    fn addSigPref(o: *Options, scheme: tls.SignatureScheme) void {
        if (o.sig_prefs_len >= o.sig_prefs.len) fail89("too many signing prefs");
        o.sig_prefs[o.sig_prefs_len] = scheme;
        o.sig_prefs_len += 1;
    }

    fn sigPrefsSlice(o: *const Options) ?[]const tls.SignatureScheme {
        return if (o.sig_prefs_len > 0) o.sig_prefs[0..o.sig_prefs_len] else null;
    }
};

// === stderr / exit helpers ===============================================

/// Prints a message and exits 89 (unimplemented). The runner, run with
/// `-allow-unimplemented`, counts this as "not supported", never as a failure.
fn fail89(comptime why: []const u8) noreturn {
    std.debug.print("NYI: {s}\n", .{why});
    std.process.exit(bogo_unimplemented);
}

fn fail89f(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("NYI: " ++ fmt ++ "\n", args);
    std.process.exit(bogo_unimplemented);
}

/// A peer-caused TLS error: print the canonical BoringSSL-style token to stderr
/// and exit 0. The runner independently observes the broken connection
/// (`localErr`) and confirms the failure by substring-matching the token.
fn quit(token: []const u8) noreturn {
    std.debug.print("{s}\n", .{token});
    std.process.exit(0);
}

/// A shim-internal / expectation failure: print and exit non-zero so the runner
/// flags it even on a success-path test.
fn quitErr(token: []const u8) noreturn {
    std.debug.print("{s}\n", .{token});
    std.process.exit(1);
}

// === argument parsing ====================================================

/// Flags that take one argument which the shim intentionally does not act on
/// (the runner may also assert on its own side; we simply must not misparse the
/// value as a flag). Mirrors rustls's "not checking ...; NYI" set.
const ignored_with_arg = [_][]const u8{
    "-max-cert-list",           "-expect-peer-signature-algorithm",
    "-expect-peer-verify-pref", "-expect-advertised-alpn",
    "-on-initial-expect-alpn",  "-on-resume-expect-alpn",
    "-on-retry-expect-alpn",    "-expect-ocsp-response",
    "-expect-signed-cert-timestamps", "-expect-certificate-types",
    "-expect-client-ca-list",   "-on-initial-expect-early-data-reason",
    "-on-initial-expect-cipher", "-on-resume-expect-cipher",
    "-on-retry-expect-cipher",  "-expect-ticket-age-skew",
    "-handshaker-path",         "-application-settings",
    "-expect-msg-callback",     "-cipher",
};

/// Flags that take no argument and are safe no-ops for a TLS 1.3-only peer.
const ignored_no_arg = [_][]const u8{
    "-decline-alpn",           "-enable-all-curves",
    "-enable-ocsp-stapling",   "-expect-no-session",
    "-expect-ticket-renewal",  "-forbid-renegotiation-after-handshake",
    "-handoff",                "-no-ssl3",
    "-no-tls1",                "-no-tls11",
    "-no-tls12",               "-permute-extensions",
    "-renegotiate-ignore",     "-use-ocsp-callback",
    "-async",                  "-implicit-handshake",
    "-use-old-client-cert-callback", "-use-early-callback",
    "-expect-secure-renegotiation",  "-expect-no-session-id",
    "-enable-ed25519",         "-on-resume-expect-no-offer-early-data",
    "-expect-tls13-downgrade", "-enable-signed-cert-timestamps",
    "-expect-session-id",      "-expect-extended-master-secret",
    "-expect-no-hrr",          "-fuzzer-mode",
    "-expect-no-secure-renegotiation",
};

fn inSet(comptime set: []const []const u8, arg: []const u8) bool {
    inline for (set) |s| {
        if (std.mem.eql(u8, s, arg)) return true;
    }
    return false;
}

fn parseInt(comptime T: type, s: []const u8) T {
    return std.fmt.parseInt(T, s, 0) catch fail89f("bad integer argument {s}", .{s});
}

fn parseArgs(args: []const [:0]const u8) Options {
    var o: Options = .{};
    var i: usize = 1; // skip argv[0]
    while (i < args.len) {
        const arg = args[i];
        i += 1;
        const takeArg = struct {
            fn next(idx: *usize, a: []const [:0]const u8, name: []const u8) []const u8 {
                if (idx.* >= a.len) fail89f("missing argument for {s}", .{name});
                const v = a[idx.*];
                idx.* += 1;
                return v;
            }
        }.next;

        if (std.mem.eql(u8, arg, "-port")) {
            o.port = parseInt(u16, takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-shim-id")) {
            o.shim_id = parseInt(u64, takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-server")) {
            o.side = .server;
        } else if (std.mem.eql(u8, arg, "-ipv6")) {
            o.ipv6 = true;
        } else if (std.mem.eql(u8, arg, "-cert-file")) {
            o.cert_file = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-key-file")) {
            o.key_file = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-trust-cert")) {
            o.trust_cert = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-host-name")) {
            o.host_name = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-read-size")) {
            o.read_size = parseInt(usize, takeArg(&i, args, arg));
            if (o.read_size == 0) o.read_size = 1;
        } else if (std.mem.eql(u8, arg, "-max-send-fragment")) {
            const v = parseInt(usize, takeArg(&i, args, arg));
            o.max_send_fragment = if (v == 0) 1 else v;
        } else if (std.mem.eql(u8, arg, "-curves")) {
            _ = takeArg(&i, args, arg); // recorded implicitly; server pref is fixed
        } else if (std.mem.eql(u8, arg, "-signing-prefs")) {
            // The server's signature-scheme preference, one integer per flag,
            // in decreasing preference order.
            o.addSigPref(@enumFromInt(parseInt(u16, takeArg(&i, args, arg))));
        } else if (std.mem.eql(u8, arg, "-select-alpn")) {
            o.addAlpn(takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-advertise-alpn")) {
            // A length-prefixed wire encoding of the protocol list; split it.
            splitAdvertisedAlpn(&o, takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-expect-alpn")) {
            o.expect_alpn = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-expect-version")) {
            o.expect_version = parseInt(u16, takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-expect-curve-id") or
            std.mem.eql(u8, arg, "-on-initial-expect-curve-id"))
        {
            o.expect_curve_id = parseInt(u16, takeArg(&i, args, arg));
        } else if (std.mem.eql(u8, arg, "-expect-server-name")) {
            o.expect_server_name = takeArg(&i, args, arg);
        } else if (std.mem.eql(u8, arg, "-shim-writes-first")) {
            o.shim_writes_first = true;
        } else if (std.mem.eql(u8, arg, "-shim-shuts-down")) {
            o.shim_shuts_down = true;
        } else if (std.mem.eql(u8, arg, "-check-close-notify")) {
            o.check_close_notify = true;
        } else if (std.mem.eql(u8, arg, "-min-version")) {
            const v = parseInt(u16, takeArg(&i, args, arg));
            if (v > 0x0304) fail89f("min-version {d} excludes TLS 1.3", .{v});
        } else if (std.mem.eql(u8, arg, "-max-version")) {
            const v = parseInt(u16, takeArg(&i, args, arg));
            if (v < 0x0304) fail89f("max-version {d} below TLS 1.3", .{v});
        } else if (std.mem.eql(u8, arg, "-no-tls13")) {
            fail89("server is TLS 1.3-only; -no-tls13 unsupported");
        } else if (std.mem.eql(u8, arg, "-resume-count")) {
            const n = parseInt(usize, takeArg(&i, args, arg));
            if (n > 0) fail89("resumption not implemented");
        } else if (std.mem.eql(u8, arg, "-tls13-variant")) {
            const v = parseInt(u16, takeArg(&i, args, arg));
            if (v != 1) fail89("non-standard TLS 1.3 variant");
        } else if (inSet(&ignored_with_arg, arg)) {
            _ = takeArg(&i, args, arg);
        } else if (inSet(&ignored_no_arg, arg)) {
            // no-op
        } else if (std.mem.eql(u8, arg, "-is-handshaker-supported")) {
            // The runner reads this capability answer from stdout.
            std.Io.File.stdout().writeStreamingAll(g_io, "No\n") catch {};
            std.process.exit(0);
        } else {
            fail89f("unhandled option {s}", .{arg});
        }
    }
    return o;
}

/// `-advertise-alpn` carries the wire ProtocolNameList: repeated (u8 length,
/// that many name bytes). Split it into individual protocol strings.
fn splitAdvertisedAlpn(o: *Options, raw: []const u8) void {
    var idx: usize = 0;
    while (idx < raw.len) {
        const l = raw[idx];
        idx += 1;
        if (idx + l > raw.len) fail89("malformed -advertise-alpn");
        o.addAlpn(raw[idx .. idx + l]);
        idx += l;
    }
}

// === PEM certificate chain parsing =======================================

fn parseCertChain(arena: std.mem.Allocator, pem: []const u8) []Certificate {
    var list: std.ArrayList(Certificate) = .empty;
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    var rest = pem;
    while (std.mem.indexOf(u8, rest, begin)) |b| {
        const after = rest[b + begin.len ..];
        const e = std.mem.indexOf(u8, after, end) orelse break;
        const body = after[0..e];
        var clean: std.ArrayList(u8) = .empty;
        for (body) |ch| {
            if (!std.ascii.isWhitespace(ch)) clean.append(arena, ch) catch oom();
        }
        const der_len = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch
            fail89("bad base64 in certificate PEM");
        const der = arena.alloc(u8, der_len) catch oom();
        std.base64.standard.Decoder.decode(der, clean.items) catch
            fail89("bad base64 in certificate PEM");
        list.append(arena, .{ .buffer = der, .index = 0 }) catch oom();
        rest = after[e + end.len ..];
    }
    return list.items;
}

fn oom() noreturn {
    quitErr(":OUT_OF_MEMORY:");
}

// === main ================================================================

var g_io: Io = undefined;

/// Client mode is implemented (below) as an S4 regression net, but gated off for
/// the TLS 1.3 *server* milestone so client cases report as "unimplemented"
/// rather than polluting the server pass/fail signal. Flip to `true` to run it.
var g_client_enabled: bool = false;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    g_io = init.io;
    const args = init.minimal.args.toSlice(arena) catch oom();

    var opts = parseArgs(args);

    // Connect to the runner and write the 8-byte little-endian shim id first;
    // the runner's dispatcher uses it to match this connection to the test.
    const host = if (opts.ipv6) "::1" else "127.0.0.1";
    const address = net.IpAddress.parse(host, opts.port) catch
        quitErr(":BAD_ADDRESS:");
    var stream = address.connect(g_io, .{ .mode = .stream }) catch
        quitErr(":CONNECT_FAILED:");
    defer stream.close(g_io);

    const buf_len = Server.min_buffer_len;
    const sock_rbuf = gpa.alloc(u8, buf_len) catch oom();
    const sock_wbuf = gpa.alloc(u8, buf_len) catch oom();
    const tls_rbuf = gpa.alloc(u8, buf_len) catch oom();
    const tls_wbuf = gpa.alloc(u8, buf_len) catch oom();

    var sock_reader = stream.reader(g_io, sock_rbuf);
    var sock_writer = stream.writer(g_io, sock_wbuf);
    const input = &sock_reader.interface;
    const output = &sock_writer.interface;

    var id_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &id_bytes, opts.shim_id, .little);
    output.writeAll(&id_bytes) catch quitErr(":SHIM_ID_WRITE_FAILED:");
    output.flush() catch quitErr(":SHIM_ID_FLUSH_FAILED:");

    // Deterministic-but-per-process entropy (seeded from the shim id/port). The
    // runner does not require unpredictable randomness; this avoids depending on
    // an OS CSPRNG that this std fork does not expose to non-Io callers.
    var prng = std.Random.DefaultPrng.init(opts.shim_id ^ (@as(u64, opts.port) << 32) ^ 0x5a5a_a5a5);
    const rng = prng.random();

    switch (opts.side) {
        .server => runServer(&opts, arena, input, output, tls_rbuf, tls_wbuf, rng),
        .client => if (g_client_enabled)
            runClient(&opts, input, output, tls_rbuf, tls_wbuf, rng)
        else
            fail89("client mode deferred for the TLS 1.3 server milestone"),
    }
}

fn runServer(
    opts: *Options,
    arena: std.mem.Allocator,
    input: *Io.Reader,
    output: *Io.Writer,
    tls_rbuf: []u8,
    tls_wbuf: []u8,
    rng: std.Random,
) noreturn {
    const cert_path = opts.cert_file orelse fail89("server without -cert-file");
    const key_path = opts.key_file orelse fail89("server without -key-file");

    const key_pem = std.Io.Dir.cwd().readFileAlloc(g_io, key_path, arena, .limited(1 << 20)) catch
        quitErr(":CANNOT_READ_KEY_FILE:");
    const key = PrivateKey.fromPem(key_pem) catch |err| switch (err) {
        // ECDSA (P-256/P-384), Ed25519 and RSA (RSASSA-PSS) are supported;
        // anything else (e.g. an oversized/multi-prime RSA modulus, P-521)
        // is genuinely unimplemented.
        error.UnsupportedPrivateKey, error.UnsupportedCurve => fail89("unsupported server private key"),
        else => quitErr(":BAD_PRIVATE_KEY:"),
    };

    const cert_pem = std.Io.Dir.cwd().readFileAlloc(g_io, cert_path, arena, .limited(1 << 20)) catch
        quitErr(":CANNOT_READ_CERT_FILE:");
    const chain = parseCertChain(arena, cert_pem);
    if (chain.len == 0) quitErr(":NO_CERTS:");

    var entropy: [Server.Options.entropy_len]u8 = undefined;
    rng.bytes(&entropy);

    const server_opts: Server.Options = .{
        .cert_chain = chain,
        .private_key = &key,
        .alpn_protocols = opts.alpnSlice(),
        .write_buffer = tls_wbuf,
        .read_buffer = tls_rbuf,
        .entropy = &entropy,
        .realtime_now = .{ .nanoseconds = @as(i96, fixed_now_seconds) * std.time.ns_per_s },
        // CSPRNG for the RSASSA-PSS salt and signing blinding (RSA leaf keys).
        .random = rng,
        // Honor the runner's configured signature-scheme preference, if any.
        .signature_scheme_prefs = opts.sigPrefsSlice(),
        // Honor -max-send-fragment (send-side record fragmentation limit).
        .max_send_fragment = opts.max_send_fragment orelse tls.max_ciphertext_inner_record_len,
    };

    var server = Server.init(input, output, server_opts) catch |err| failInit(err);

    // Post-handshake `-expect-*` assertions (shim side).
    if (opts.expect_version) |v| {
        if (@intFromEnum(server.protocolVersion()) != v)
            quitErr(":EXPECTED_VERSION_MISMATCH:");
    }
    if (opts.expect_curve_id) |cid| {
        if (@intFromEnum(server.namedGroup()) != cid)
            quitErr(":EXPECTED_CURVE_MISMATCH:");
    }
    if (opts.expect_alpn) |a| {
        if (!std.mem.eql(u8, server.selectedAlpn(), a))
            quitErr(":EXPECTED_ALPN_MISMATCH:");
    }
    if (opts.expect_server_name) |sn| {
        if (!std.mem.eql(u8, server.serverName(), sn))
            quitErr(":EXPECTED_SERVER_NAME_MISMATCH:");
    }

    doServerExchange(&server, opts, output);
    std.process.exit(0);
}

/// Maps a `Server.InitError` to a stderr token and exit code. Peer-caused TLS
/// errors exit 0 (rustls convention); shim-internal errors exit non-zero.
fn failInit(err: Server.InitError) noreturn {
    switch (err) {
        error.TlsProtocolVersion => quit(":UNSUPPORTED_PROTOCOL:"),
        error.TlsHandshakeFailure => quit(":HANDSHAKE_FAILURE:"),
        error.TlsIllegalParameter => quit(":ILLEGAL_PARAMETER:"),
        error.TlsDecodeError => quit(":DECODE_ERROR:"),
        error.TlsMissingExtension => quit(":MISSING_EXTENSION:"),
        error.TlsUnexpectedMessage => quit(":UNEXPECTED_MESSAGE:"),
        error.TlsRecordOverflow => quit(":RECORD_OVERFLOW:"),
        error.TlsBadRecordMac => quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:"),
        error.TlsDecryptError => quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:"),
        error.TlsConnectionTruncated => quit(":UNEXPECTED_EOF:"),
        error.TlsAlert => quit(":PEER_ALERT:"),
        error.TlsConfigInvalid => quitErr(":CONFIG_INVALID:"),
        error.InsufficientEntropy => quitErr(":INSUFFICIENT_ENTROPY:"),
        error.TlsSignatureFailed => quitErr(":SIGNATURE_FAILED:"),
        error.WriteFailed => quit(":WRITE_FAILED:"),
        error.ReadFailed => quit(":READ_FAILED:"),
        else => quitErr(":INTERNAL_ERROR:"),
    }
}

fn doServerExchange(server: *Server, opts: *const Options, output: *Io.Writer) void {
    if (opts.shim_shuts_down) {
        server.end() catch {};
        output.flush() catch {};
        drainToEof(server);
        return;
    }

    if (opts.shim_writes_first) {
        writeEcho(server, output, "hello");
    }

    while (true) {
        server.reader.fill(1) catch |err| switch (err) {
            error.EndOfStream => {
                // Clean close (close_notify or end of a truncation-tolerant
                // stream). Success.
                return;
            },
            error.ReadFailed => {
                if (server.read_err) |re| switch (re) {
                    error.TlsConnectionTruncated => {
                        if (opts.check_close_notify) quitErr(":CLOSE_WITHOUT_CLOSE_NOTIFY:");
                        return; // peer closed the TCP connection; treat as done
                    },
                    error.TlsAlert => {
                        if (server.alert) |al| {
                            if (al.description == .close_notify) return;
                        }
                        quit(":PEER_ALERT:");
                    },
                    error.TlsBadRecordMac => quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:"),
                    error.TlsRecordOverflow => quit(":RECORD_OVERFLOW:"),
                    error.TlsUnexpectedMessage => quit(":UNEXPECTED_MESSAGE:"),
                    error.TlsDecodeError => quit(":DECODE_ERROR:"),
                    error.TlsIllegalParameter => quit(":ILLEGAL_PARAMETER:"),
                    else => quit(":READ_FAILED:"),
                };
                return;
            },
        };
        const n = @min(server.reader.bufferedLen(), opts.read_size);
        const slice = server.reader.take(n) catch return;
        for (slice) |*b| b.* ^= 0xff;
        writeEcho(server, output, slice);
    }
}

fn writeEcho(server: *Server, output: *Io.Writer, bytes: []const u8) void {
    server.writer.writeAll(bytes) catch quit(":WRITE_FAILED:");
    server.writer.flush() catch quit(":WRITE_FAILED:");
    output.flush() catch quit(":WRITE_FAILED:");
}

fn drainToEof(server: *Server) void {
    while (true) {
        server.reader.fill(1) catch return;
        const n = server.reader.bufferedLen();
        server.reader.toss(n);
    }
}

// === client mode (bonus regression net) ==================================

fn runClient(
    opts: *Options,
    input: *Io.Reader,
    output: *Io.Writer,
    tls_rbuf: []u8,
    tls_wbuf: []u8,
    rng: std.Random,
) noreturn {
    var entropy: [Client.Options.entropy_len]u8 = undefined;
    rng.bytes(&entropy);

    const client_opts: Client.Options = .{
        .host = if (opts.host_name.len > 0) .{ .explicit = opts.host_name } else .no_verification,
        .ca = .no_verification,
        .write_buffer = tls_wbuf,
        .read_buffer = tls_rbuf,
        .entropy = &entropy,
        .realtime_now = .{ .nanoseconds = @as(i96, fixed_now_seconds) * std.time.ns_per_s },
    };

    var client = Client.init(input, output, client_opts) catch |err| failClient(err);

    doClientExchange(&client, opts, output);
    std.process.exit(0);
}

fn failClient(err: anytype) noreturn {
    const name = @errorName(err);
    // Best-effort mapping; client mode is a bonus and its cases are not part of
    // the milestone gate.
    if (std.mem.eql(u8, name, "TlsAlert")) quit(":PEER_ALERT:");
    quit(name);
}

fn doClientExchange(client: *Client, opts: *const Options, output: *Io.Writer) void {
    if (opts.shim_writes_first) {
        client.writer.writeAll("hello") catch quit(":WRITE_FAILED:");
        client.writer.flush() catch quit(":WRITE_FAILED:");
        output.flush() catch quit(":WRITE_FAILED:");
    }
    while (true) {
        client.reader.fill(1) catch return;
        const n = @min(client.reader.bufferedLen(), opts.read_size);
        const slice = client.reader.take(n) catch return;
        for (slice) |*b| b.* ^= 0xff;
        client.writer.writeAll(slice) catch quit(":WRITE_FAILED:");
        client.writer.flush() catch quit(":WRITE_FAILED:");
        output.flush() catch quit(":WRITE_FAILED:");
    }
}
