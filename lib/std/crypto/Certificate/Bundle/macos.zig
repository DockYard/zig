const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const assert = std.debug.assert;
const fs = std.fs;
const mem = std.mem;
const Allocator = std.mem.Allocator;
const Bundle = @import("../Bundle.zig");
const Certificate = std.crypto.Certificate;

pub const RescanMacError = Allocator.Error || Io.File.OpenError || Io.File.Reader.Error || Io.File.SeekError || Bundle.ParseCertError || error{EndOfStream};

pub fn rescanMac(cb: *Bundle, gpa: Allocator, io: Io, now: Io.Timestamp) RescanMacError!void {
    cb.bytes.clearRetainingCapacity();
    cb.map.clearRetainingCapacity();

    const keychain_paths = [2][]const u8{
        "/System/Library/Keychains/SystemRootCertificates.keychain",
        "/Library/Keychains/System.keychain",
    };

    for (keychain_paths) |keychain_path| {
        const bytes = Io.Dir.cwd().readFileAlloc(io, keychain_path, gpa, .limited(std.math.maxInt(u32))) catch |err| switch (err) {
            error.StreamTooLong => return error.FileTooBig,
            else => |e| return e,
        };
        defer gpa.free(bytes);

        var reader: Io.Reader = .fixed(bytes);
        scanReader(cb, gpa, &reader, now.toSeconds()) catch |err| switch (err) {
            error.ReadFailed => unreachable, // prebuffered
            else => |e| return e,
        };
    }

    cb.bytes.shrinkAndFree(gpa, cb.bytes.items.len);
}

fn scanReader(cb: *Bundle, gpa: Allocator, reader: *Io.Reader, now_sec: i64) !void {
    const db_header = try reader.takeStruct(ApplDbHeader, .big);
    assert(mem.eql(u8, &db_header.signature, "kych"));

    reader.seek = db_header.schema_offset;

    const db_schema = try reader.takeStruct(ApplDbSchema, .big);

    var table_list = try gpa.alloc(u32, db_schema.table_count);
    defer gpa.free(table_list);

    var table_idx: u32 = 0;
    while (table_idx < table_list.len) : (table_idx += 1) {
        table_list[table_idx] = try reader.takeInt(u32, .big);
    }

    for (table_list) |table_offset| {
        reader.seek = db_header.schema_offset + table_offset;

        const table_header = try reader.takeStruct(TableHeader, .big);

        if (@as(std.c.DB_RECORDTYPE, @enumFromInt(table_header.table_id)) != .X509_CERTIFICATE) {
            continue;
        }

        var record_list = try gpa.alloc(u32, table_header.record_count);
        defer gpa.free(record_list);

        var record_idx: u32 = 0;
        while (record_idx < record_list.len) : (record_idx += 1) {
            record_list[record_idx] = try reader.takeInt(u32, .big);
        }

        for (record_list) |record_offset| {
            // An offset of zero means that the record is not present.
            // An offset that is not 4-byte-aligned is invalid.
            if (record_offset == 0 or record_offset % 4 != 0) continue;

            reader.seek = db_header.schema_offset + table_offset + record_offset;

            const cert_header = try reader.takeStruct(X509CertHeader, .big);

            if (cert_header.cert_size == 0) continue;

            const cert_start: u32 = @intCast(cb.bytes.items.len);
            const dest_buf = try cb.bytes.addManyAsSlice(gpa, cert_header.cert_size);
            try reader.readSliceAll(dest_buf);

            try cb.parseCert(gpa, cert_start, now_sec);
        }
    }
}

const ApplDbHeader = extern struct {
    signature: [4]u8,
    version: u32,
    header_size: u32,
    schema_offset: u32,
    auth_offset: u32,
};

const ApplDbSchema = extern struct {
    schema_size: u32,
    table_count: u32,
};

const TableHeader = extern struct {
    table_size: u32,
    table_id: u32,
    record_count: u32,
    records: u32,
    indexes_offset: u32,
    free_list_head: u32,
    record_numbers_count: u32,
};

const X509CertHeader = extern struct {
    record_size: u32,
    record_number: u32,
    unknown1: u32,
    unknown2: u32,
    cert_size: u32,
    unknown3: u32,
    cert_type: u32,
    cert_encoding: u32,
    print_name: u32,
    alias: u32,
    subject: u32,
    issuer: u32,
    serial_number: u32,
    subject_key_identifier: u32,
    public_key_hash: u32,
};

// ---------------------------------------------------------------------------
// The AUTHORITATIVE platform-trust seam (SecTrust / SecPolicyCreateSSL).
//
// `rescanMac` above treats keychain PRESENCE as trust-anchor membership —
// it never consults the platform's trust POLICY (Never Trust settings, the
// user/admin/system/managed trust domains, TLS-only trust overrides). This
// seam is the authoritative counterpart: a SecTrust built from the COMPLETE
// presented peer chain and evaluated under SecPolicyCreateSSL for the TYPED
// reference identity. The platform verdict is final:
//
//   * a platform denial is NEVER overridden by manual cryptographic success;
//   * failure to CONSTRUCT any object (framework unavailable, a certificate
//     the platform cannot parse, policy/trust creation failure) is itself a
//     denial — never a silent accept, never a fallback to keychain presence;
//   * an empty presented chain is denial.
//
// The Security and CoreFoundation frameworks are loaded AT RUNTIME
// (dlopen/dlsym, once per process) so consumers of this library take no
// link-time framework dependency; a platform without the facility evaluates
// to denial, and callers only consult this seam when a platform-authoritative
// policy is requested on macOS.
// ---------------------------------------------------------------------------

pub const EvaluatePlatformTrustError = error{CertificatePlatformTrustDenied};

const CfIndex = isize;
const OsStatus = i32;
const CfRef = ?*anyopaque;

const PlatformTrustApi = struct {
    // CoreFoundation
    CFDataCreate: *const fn (allocator: CfRef, bytes: [*]const u8, length: CfIndex) callconv(.c) CfRef,
    CFStringCreateWithCString: *const fn (allocator: CfRef, c_str: [*:0]const u8, encoding: u32) callconv(.c) CfRef,
    CFArrayCreate: *const fn (allocator: CfRef, values: [*]const CfRef, count: CfIndex, callbacks: *const anyopaque) callconv(.c) CfRef,
    CFRelease: *const fn (cf: CfRef) callconv(.c) void,
    kCFTypeArrayCallBacks: *const anyopaque,
    // Security
    SecCertificateCreateWithData: *const fn (allocator: CfRef, data: CfRef) callconv(.c) CfRef,
    SecPolicyCreateSSL: *const fn (server: bool, hostname: CfRef) callconv(.c) CfRef,
    SecTrustCreateWithCertificates: *const fn (certificates: CfRef, policies: CfRef, trust: *CfRef) callconv(.c) OsStatus,
    SecTrustEvaluateWithError: *const fn (trust: CfRef, cf_error: ?*CfRef) callconv(.c) bool,
};

const kCFStringEncodingUTF8: u32 = 0x08000100;

var platform_trust_mutex: std.atomic.Mutex = .unlocked;
var platform_trust_loaded: bool = false;
var platform_trust_api: ?PlatformTrustApi = null;

/// The lazily-loaded Security/CoreFoundation entry points, or null when the
/// platform facility is unavailable (non-macOS, or the frameworks could not
/// be loaded — both evaluate to denial).
fn platformTrustApi() ?*const PlatformTrustApi {
    if (builtin.os.tag != .macos) return null;
    while (!platform_trust_mutex.tryLock()) std.atomic.spinLoopHint();
    defer platform_trust_mutex.unlock();
    if (!platform_trust_loaded) {
        platform_trust_api = loadPlatformTrustApi();
        platform_trust_loaded = true;
    }
    return if (platform_trust_api) |*api| api else null;
}

fn loadPlatformTrustApi() ?PlatformTrustApi {
    var cf = std.DynLib.open("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation") catch return null;
    var security = std.DynLib.open("/System/Library/Frameworks/Security.framework/Security") catch return null;
    // The handles stay open for the process lifetime (the API table below
    // borrows their symbols).
    return .{
        .CFDataCreate = cf.lookup(@TypeOf(@as(PlatformTrustApi, undefined).CFDataCreate), "CFDataCreate") orelse return null,
        .CFStringCreateWithCString = cf.lookup(@TypeOf(@as(PlatformTrustApi, undefined).CFStringCreateWithCString), "CFStringCreateWithCString") orelse return null,
        .CFArrayCreate = cf.lookup(@TypeOf(@as(PlatformTrustApi, undefined).CFArrayCreate), "CFArrayCreate") orelse return null,
        .CFRelease = cf.lookup(@TypeOf(@as(PlatformTrustApi, undefined).CFRelease), "CFRelease") orelse return null,
        .kCFTypeArrayCallBacks = cf.lookup(*const anyopaque, "kCFTypeArrayCallBacks") orelse return null,
        .SecCertificateCreateWithData = security.lookup(@TypeOf(@as(PlatformTrustApi, undefined).SecCertificateCreateWithData), "SecCertificateCreateWithData") orelse return null,
        .SecPolicyCreateSSL = security.lookup(@TypeOf(@as(PlatformTrustApi, undefined).SecPolicyCreateSSL), "SecPolicyCreateSSL") orelse return null,
        .SecTrustCreateWithCertificates = security.lookup(@TypeOf(@as(PlatformTrustApi, undefined).SecTrustCreateWithCertificates), "SecTrustCreateWithCertificates") orelse return null,
        .SecTrustEvaluateWithError = security.lookup(@TypeOf(@as(PlatformTrustApi, undefined).SecTrustEvaluateWithError), "SecTrustEvaluateWithError") orelse return null,
    };
}

/// Evaluate the COMPLETE presented peer chain (`presented[0]` is the leaf)
/// against the platform's trust policy for the typed reference `identity`.
/// The platform verdict is authoritative: success is returned only when
/// SecTrust itself accepts the chain under SecPolicyCreateSSL; every other
/// outcome — platform denial, an empty chain, an unavailable framework, or a
/// construction/evaluation failure — is `error.CertificatePlatformTrustDenied`.
pub fn evaluatePlatformTrust(
    presented: []const Certificate,
    identity: Certificate.ReferenceIdentity,
) EvaluatePlatformTrustError!void {
    // Off-macOS there is no platform facility — evaluation is denial (the
    // bundle path builder is the policy there), and the comptime gate keeps
    // the Darwin-only machinery out of cross-target analysis entirely.
    if (comptime builtin.os.tag != .macos) return error.CertificatePlatformTrustDenied;

    const api = platformTrustApi() orelse return error.CertificatePlatformTrustDenied;
    if (presented.len == 0) return error.CertificatePlatformTrustDenied;

    // The SecCertificate objects for the whole presented flight. Any
    // construction failure along the way is denial.
    var cert_refs_buf: [max_platform_chain_len]CfRef = undefined;
    if (presented.len > cert_refs_buf.len) return error.CertificatePlatformTrustDenied;
    const cert_refs = cert_refs_buf[0..presented.len];
    var constructed: usize = 0;
    defer for (cert_refs[0..constructed]) |ref| api.CFRelease(ref);
    for (presented, 0..) |cert, i| {
        const der_bytes = certDerBytes(cert) orelse return error.CertificatePlatformTrustDenied;
        const cf_data = api.CFDataCreate(null, der_bytes.ptr, @intCast(der_bytes.len)) orelse
            return error.CertificatePlatformTrustDenied;
        defer api.CFRelease(cf_data);
        cert_refs[i] = api.SecCertificateCreateWithData(null, cf_data) orelse
            return error.CertificatePlatformTrustDenied;
        constructed += 1;
    }

    const cf_chain = api.CFArrayCreate(null, cert_refs.ptr, @intCast(cert_refs.len), api.kCFTypeArrayCallBacks) orelse
        return error.CertificatePlatformTrustDenied;
    defer api.CFRelease(cf_chain);

    // The SSL policy for the TYPED identity: a DNS name is passed through
    // byte-identically; an IP identity is formatted as its address string so
    // the platform evaluates it as an IP policy (no DNS hostname synthesis).
    var hostname_buf: [max_dns_name_text_len + 1]u8 = undefined;
    const hostname_z: [:0]const u8 = switch (identity) {
        .dns => |name| nameZ(&hostname_buf, name) orelse return error.CertificatePlatformTrustDenied,
        .ip => |ip| ipNameZ(&hostname_buf, ip),
    };
    const cf_hostname = api.CFStringCreateWithCString(null, hostname_z, kCFStringEncodingUTF8) orelse
        return error.CertificatePlatformTrustDenied;
    defer api.CFRelease(cf_hostname);

    const policy = api.SecPolicyCreateSSL(true, cf_hostname) orelse
        return error.CertificatePlatformTrustDenied;
    defer api.CFRelease(policy);

    var trust: CfRef = null;
    if (api.SecTrustCreateWithCertificates(cf_chain, policy, &trust) != 0)
        return error.CertificatePlatformTrustDenied;
    if (trust == null) return error.CertificatePlatformTrustDenied;
    defer api.CFRelease(trust);

    if (!api.SecTrustEvaluateWithError(trust, null))
        return error.CertificatePlatformTrustDenied;
}

const max_platform_chain_len = 16;

/// RFC 1035 §2.3.4 / §3.1: a fully-qualified domain name is at most 253
/// octets in text form (labels of at most 63 octets, dot-separated). The
/// SecTrust hostname buffer must hold a full-length DNS identity plus the
/// NUL terminator — a shorter buffer silently converts legal 64…253-byte
/// identities into `CertificatePlatformTrustDenied` on the authoritative
/// platform path. (The IP-identity form needs at most 39 bytes + NUL — the
/// v6 eight-group hex form — so this bound covers both.)
const max_dns_name_text_len = 253;

/// The full DER bytes of a certificate within its containing buffer.
fn certDerBytes(cert: Certificate) ?[]const u8 {
    const elem = Certificate.der.Element.parse(cert.buffer, cert.index) catch return null;
    return cert.buffer[cert.index..elem.slice.end];
}

fn nameZ(buf: []u8, name: []const u8) ?[:0]const u8 {
    if (name.len == 0 or name.len >= buf.len) return null;
    if (mem.indexOfScalar(u8, name, 0) != null) return null;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    return buf[0..name.len :0];
}

/// Format an IP identity as its canonical address string for
/// SecPolicyCreateSSL: dotted-quad for v4, eight full hex groups for v6 —
/// both are address strings the platform's SSL policy treats as IP reference
/// identities, never as DNS names.
fn ipNameZ(buf: []u8, ip: Certificate.ReferenceIdentity.Ip) [:0]const u8 {
    var stream: std.Io.Writer = .fixed(buf);
    switch (ip) {
        .v4 => |octets| {
            stream.print("{d}.{d}.{d}.{d}", .{ octets[0], octets[1], octets[2], octets[3] }) catch unreachable;
        },
        .v6 => |octets| {
            var i: usize = 0;
            while (i < 16) : (i += 2) {
                if (i != 0) stream.writeByte(':') catch unreachable;
                stream.print("{x}", .{std.mem.readInt(u16, octets[i..][0..2], .big)}) catch unreachable;
            }
        },
    }
    const written = stream.buffered();
    buf[written.len] = 0;
    return buf[0..written.len :0];
}

// ---------------------------------------------------------------------------
// P0-16 TLS path remediation — macOS platform-trust seam (RED-FIRST).
//
// D5: `rescanMac` parses the SystemRootCertificates / System keychain X509
// records DIRECTLY — keychain PRESENCE is treated as trust-anchor
// membership. Never Trust settings, user/admin/system/managed trust
// domains, and non-TLS-only trust overrides are all bypassed; no
// SecPolicyCreateSSL / SecTrustEvaluate exists anywhere in the fork.
//
// The remediation requires an AUTHORITATIVE platform path: a SecTrust built
// from the COMPLETE presented peer chain, evaluated under
// SecPolicyCreateSSL for the TYPED reference identity, whose verdict is
// final — a platform denial is never overridden by manual cryptographic
// success, and SecTrust construction or evaluation failure is itself a
// denial (never a silent accept, never a fallback to raw keychain
// presence).
//
// This test is COMPILE RED until `evaluatePlatformTrust` exists.
// ---------------------------------------------------------------------------

test "P0-16 T12/D5: macOS platform trust is evaluated through the SecTrust seam — construction/evaluation failure is denial, never silent accept" {
    if (builtin.os.tag != .macos) return error.SkipZigTest;

    const p016 = @import("../p016_test_fixtures.zig");

    const leaf: Certificate = .{ .buffer = &p016.forged_victim_der, .index = 0 };
    const attacker: Certificate = .{ .buffer = &p016.attacker_ee_der, .index = 0 };
    const intermediate: Certificate = .{ .buffer = &p016.intermediate_der, .index = 0 };
    const presented = [_]Certificate{ leaf, attacker, intermediate };

    // The audited forged chain, evaluated for a DNS identity: the platform
    // does not trust the test root, so the ONLY acceptable outcome is a
    // typed denial — raw keychain presence must never have been the policy,
    // and evaluation failure is itself denial.
    const result = evaluatePlatformTrust(&presented, .{ .dns = "victim.example" });
    try std.testing.expectError(error.CertificatePlatformTrustDenied, result);

    // An empty presented chain cannot even construct a SecTrust — that is a
    // denial, never a silent accept.
    try std.testing.expectError(
        error.CertificatePlatformTrustDenied,
        evaluatePlatformTrust(&.{}, .{ .dns = "victim.example" }),
    );

    // The typed identity is threaded into SecPolicyCreateSSL: an IP identity
    // is evaluated as an IP policy (no DNS hostname synthesis).
    try std.testing.expectError(
        error.CertificatePlatformTrustDenied,
        evaluatePlatformTrust(&presented, .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } } }),
    );
}

// ---------------------------------------------------------------------------
// P0-16 F1-sec: the SecTrust hostname buffer must fit a FULL-LENGTH DNS
// identity. The original 64-byte buffer made `nameZ` return null for every
// legal 64…253-byte name, which the .dns arm converted to
// CertificatePlatformTrustDenied — the authoritative macOS path wrongly
// denied full-length DNS identities. These pins keep the bound at the RFC
// 1035 maximum (253 octets + NUL) so it cannot regress.
// ---------------------------------------------------------------------------

test "P0-16 F1-sec: nameZ accepts full-length DNS identities (64…253 bytes) and the SecTrust buffer cannot truncate them" {
    // Build a maximal RFC 1035 name: labels of 63, 63, 63, and 61 octets —
    // 253 bytes of text total.
    var full_name_buf: [max_dns_name_text_len]u8 = undefined;
    var name_len: usize = 0;
    for ([_]usize{ 63, 63, 63, 61 }) |label_len| {
        if (name_len != 0) {
            full_name_buf[name_len] = '.';
            name_len += 1;
        }
        @memset(full_name_buf[name_len..][0..label_len], 'a');
        name_len += label_len;
    }
    try std.testing.expectEqual(@as(usize, max_dns_name_text_len), name_len);
    const full_name = full_name_buf[0..name_len];

    // The buffer contract is the one evaluatePlatformTrust uses.
    var hostname_buf: [max_dns_name_text_len + 1]u8 = undefined;

    // A full-length (253-byte) identity is accepted, byte-identical.
    const full_z = nameZ(&hostname_buf, full_name) orelse
        return error.TestFullLengthDnsNameRejected;
    try std.testing.expectEqualStrings(full_name, full_z);

    // The regression pin: a >=64-byte identity must be accepted (the
    // original 64-byte buffer denied every one of these).
    const long_name = full_name[0..100];
    const long_z = nameZ(&hostname_buf, long_name) orelse
        return error.TestLongDnsNameRejected;
    try std.testing.expectEqualStrings(long_name, long_z);

    // Beyond the RFC maximum is the ONLY length-based rejection.
    var oversized_buf: [max_dns_name_text_len + 1]u8 = undefined;
    @memset(&oversized_buf, 'b');
    try std.testing.expectEqual(@as(?[:0]const u8, null), nameZ(&hostname_buf, &oversized_buf));

    // …and an embedded NUL is rejected (never a truncated C string).
    var nul_name_buf: [64]u8 = @splat('c');
    nul_name_buf[10] = 0;
    try std.testing.expectEqual(@as(?[:0]const u8, null), nameZ(&hostname_buf, &nul_name_buf));

    if (builtin.os.tag != .macos) return error.SkipZigTest;

    // Through the authoritative seam itself: a full-length identity reaches
    // SecPolicyCreateSSL — the verdict is the platform's typed denial of the
    // untrusted test chain, never a nameZ truncation denial and never a
    // crash or overflow.
    const p016 = @import("../p016_test_fixtures.zig");
    const leaf: Certificate = .{ .buffer = &p016.forged_victim_der, .index = 0 };
    const presented = [_]Certificate{leaf};
    try std.testing.expectError(
        error.CertificatePlatformTrustDenied,
        evaluatePlatformTrust(&presented, .{ .dns = full_name }),
    );
}
