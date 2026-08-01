const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const assert = std.debug.assert;
const fs = std.fs;
const mem = std.mem;
const Allocator = std.mem.Allocator;
const Bundle = @import("../Bundle.zig");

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
    const Certificate = std.crypto.Certificate;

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
