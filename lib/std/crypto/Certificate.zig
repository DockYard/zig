buffer: []const u8,
index: u32,

pub const Bundle = @import("Certificate/Bundle.zig");
pub const Chain = switch (builtin.os.tag) {
    else => void, // not a shim to also avoid expensive caller logic
    .windows => @import("Certificate/Chain.zig"),
};

pub const Version = enum { v1, v2, v3 };



pub const Algorithm = enum {
    sha1WithRSAEncryption,
    sha224WithRSAEncryption,
    sha256WithRSAEncryption,
    sha384WithRSAEncryption,
    sha512WithRSAEncryption,
    ecdsa_with_SHA224,
    ecdsa_with_SHA256,
    ecdsa_with_SHA384,
    ecdsa_with_SHA512,
    md2WithRSAEncryption,
    md5WithRSAEncryption,
    curveEd25519,

    pub const map = std.StaticStringMap(Algorithm).initComptime(.{
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 }, .sha1WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B }, .sha256WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C }, .sha384WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D }, .sha512WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0E }, .sha224WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x01 }, .ecdsa_with_SHA224 },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 }, .ecdsa_with_SHA256 },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 }, .ecdsa_with_SHA384 },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 }, .ecdsa_with_SHA512 },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x02 }, .md2WithRSAEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04 }, .md5WithRSAEncryption },
        .{ &.{ 0x2B, 0x65, 0x70 }, .curveEd25519 },
    });

    pub fn Hash(comptime algorithm: Algorithm) type {
        return switch (algorithm) {
            .sha1WithRSAEncryption => crypto.hash.Sha1,
            .ecdsa_with_SHA224, .sha224WithRSAEncryption => crypto.hash.sha2.Sha224,
            .ecdsa_with_SHA256, .sha256WithRSAEncryption => crypto.hash.sha2.Sha256,
            .ecdsa_with_SHA384, .sha384WithRSAEncryption => crypto.hash.sha2.Sha384,
            .ecdsa_with_SHA512, .sha512WithRSAEncryption, .curveEd25519 => crypto.hash.sha2.Sha512,
            .md2WithRSAEncryption => @compileError("unimplemented"),
            .md5WithRSAEncryption => crypto.hash.Md5,
        };
    }
};

pub const AlgorithmCategory = enum {
    rsaEncryption,
    rsassa_pss,
    X9_62_id_ecPublicKey,
    curveEd25519,

    pub const map = std.StaticStringMap(AlgorithmCategory).initComptime(.{
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 }, .rsaEncryption },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A }, .rsassa_pss },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 }, .X9_62_id_ecPublicKey },
        .{ &.{ 0x2B, 0x65, 0x70 }, .curveEd25519 },
    });
};

pub const Attribute = enum {
    commonName,
    serialNumber,
    countryName,
    localityName,
    stateOrProvinceName,
    streetAddress,
    organizationName,
    organizationalUnitName,
    postalCode,
    organizationIdentifier,
    pkcs9_emailAddress,
    domainComponent,

    pub const map = std.StaticStringMap(Attribute).initComptime(.{
        .{ &.{ 0x55, 0x04, 0x03 }, .commonName },
        .{ &.{ 0x55, 0x04, 0x05 }, .serialNumber },
        .{ &.{ 0x55, 0x04, 0x06 }, .countryName },
        .{ &.{ 0x55, 0x04, 0x07 }, .localityName },
        .{ &.{ 0x55, 0x04, 0x08 }, .stateOrProvinceName },
        .{ &.{ 0x55, 0x04, 0x09 }, .streetAddress },
        .{ &.{ 0x55, 0x04, 0x0A }, .organizationName },
        .{ &.{ 0x55, 0x04, 0x0B }, .organizationalUnitName },
        .{ &.{ 0x55, 0x04, 0x11 }, .postalCode },
        .{ &.{ 0x55, 0x04, 0x61 }, .organizationIdentifier },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01 }, .pkcs9_emailAddress },
        .{ &.{ 0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19 }, .domainComponent },
    });
};

pub const NamedCurve = enum {
    secp384r1,
    secp521r1,
    X9_62_prime256v1,

    pub const map = std.StaticStringMap(NamedCurve).initComptime(.{
        .{ &.{ 0x2B, 0x81, 0x04, 0x00, 0x22 }, .secp384r1 },
        .{ &.{ 0x2B, 0x81, 0x04, 0x00, 0x23 }, .secp521r1 },
        .{ &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }, .X9_62_prime256v1 },
    });

    pub fn Curve(comptime curve: NamedCurve) type {
        return switch (curve) {
            .X9_62_prime256v1 => crypto.ecc.P256,
            .secp384r1 => crypto.ecc.P384,
            .secp521r1 => @compileError("unimplemented"),
        };
    }
};

pub const ExtensionId = enum {
    subject_key_identifier,
    key_usage,
    private_key_usage_period,
    subject_alt_name,
    issuer_alt_name,
    basic_constraints,
    crl_number,
    certificate_policies,
    authority_key_identifier,
    msCertsrvCAVersion,
    commonName,
    ext_key_usage,
    crl_distribution_points,
    info_access,
    entrustVersInfo,
    enroll_certtype,
    pe_logotype,
    netscape_cert_type,
    netscape_comment,
    name_constraints,

    pub const map = std.StaticStringMap(ExtensionId).initComptime(.{
        .{ &.{ 0x55, 0x04, 0x03 }, .commonName },
        .{ &.{ 0x55, 0x1D, 0x01 }, .authority_key_identifier },
        .{ &.{ 0x55, 0x1D, 0x07 }, .subject_alt_name },
        .{ &.{ 0x55, 0x1D, 0x0E }, .subject_key_identifier },
        .{ &.{ 0x55, 0x1D, 0x0F }, .key_usage },
        .{ &.{ 0x55, 0x1D, 0x0A }, .basic_constraints },
        .{ &.{ 0x55, 0x1D, 0x10 }, .private_key_usage_period },
        .{ &.{ 0x55, 0x1D, 0x11 }, .subject_alt_name },
        .{ &.{ 0x55, 0x1D, 0x12 }, .issuer_alt_name },
        .{ &.{ 0x55, 0x1D, 0x13 }, .basic_constraints },
        .{ &.{ 0x55, 0x1D, 0x14 }, .crl_number },
        .{ &.{ 0x55, 0x1D, 0x1E }, .name_constraints },
        .{ &.{ 0x55, 0x1D, 0x1F }, .crl_distribution_points },
        .{ &.{ 0x55, 0x1D, 0x20 }, .certificate_policies },
        .{ &.{ 0x55, 0x1D, 0x23 }, .authority_key_identifier },
        .{ &.{ 0x55, 0x1D, 0x25 }, .ext_key_usage },
        .{ &.{ 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x15, 0x01 }, .msCertsrvCAVersion },
        .{ &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 }, .info_access },
        .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF6, 0x7D, 0x07, 0x41, 0x00 }, .entrustVersInfo },
        .{ &.{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02 }, .enroll_certtype },
        .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0c }, .pe_logotype },
        .{ &.{ 0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01 }, .netscape_cert_type },
        .{ &.{ 0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x0d }, .netscape_comment },
    });
};

pub const GeneralNameTag = enum(u5) {
    otherName = 0,
    rfc822Name = 1,
    dNSName = 2,
    x400Address = 3,
    directoryName = 4,
    ediPartyName = 5,
    uniformResourceIdentifier = 6,
    iPAddress = 7,
    registeredID = 8,
    _,
};

/// The Basic Constraints extension (RFC 5280 §4.2.1.9), decoded at parse time
/// so path building can require `is_ca` on every issuer and enforce
/// `path_len_constraint` at every hop. A v3 certificate with the extension
/// ABSENT has `basic_constraints == null` and can NEVER act as a CA.
pub const BasicConstraints = struct {
    is_ca: bool,
    /// Maximum number of subordinate CA certificates that may appear below
    /// this CA in a valid path (`null` = unbounded).
    path_len_constraint: ?u32,
    critical: bool,
};

/// The Key Usage extension (RFC 5280 §4.2.1.3) as a decoded bitset. When the
/// extension is present on a CA certificate, `key_cert_sign` MUST be set for
/// that certificate to act as an issuer.
pub const KeyUsage = struct {
    digital_signature: bool = false,
    non_repudiation: bool = false,
    key_encipherment: bool = false,
    data_encipherment: bool = false,
    key_agreement: bool = false,
    key_cert_sign: bool = false,
    crl_sign: bool = false,
    encipher_only: bool = false,
    decipher_only: bool = false,
    critical: bool = false,
};

/// The Extended Key Usage extension (RFC 5280 §4.2.1.12), decoded to the
/// purposes path validation can require. `any_extended_key_usage` (anyEKU)
/// is tracked explicitly so a policy can treat it as satisfying a specific
/// purpose requirement.
pub const ExtendedKeyUsage = struct {
    server_auth: bool = false,
    client_auth: bool = false,
    code_signing: bool = false,
    email_protection: bool = false,
    time_stamping: bool = false,
    ocsp_signing: bool = false,
    any_extended_key_usage: bool = false,
    critical: bool = false,

    /// A purpose path validation can require of the leaf (and tolerate on
    /// intermediates via anyEKU). The MECHANISM is generic — which purpose a
    /// given protocol demands (serverAuth for a TLS client, clientAuth for
    /// mTLS) is the caller's policy, passed in through `VerifyPathOptions`.
    pub const Purpose = enum {
        server_auth,
        client_auth,
        code_signing,
        email_protection,
        time_stamping,
        ocsp_signing,
    };

    pub fn includes(eku: ExtendedKeyUsage, purpose: Purpose) bool {
        return switch (purpose) {
            .server_auth => eku.server_auth,
            .client_auth => eku.client_auth,
            .code_signing => eku.code_signing,
            .email_protection => eku.email_protection,
            .time_stamping => eku.time_stamping,
            .ocsp_signing => eku.ocsp_signing,
        };
    }
};

/// The reference identity a certificate is verified AGAINST — the typed
/// replacement for a bare hostname string. The namespaces are DISJOINT:
/// a `.dns` identity is matched against dNSName SANs (RFC 6125, with a CN
/// fallback only when the SAN extension is absent); an `.ip` identity is
/// matched ONLY against exact, same-length binary iPAddress SANs — never a
/// CN, never a dNSName string, never a wildcard, never the other family.
pub const ReferenceIdentity = union(enum) {
    dns: []const u8,
    ip: Ip,

    pub const Ip = union(enum) {
        v4: [4]u8,
        v6: [16]u8,

        pub fn bytes(ip: *const Ip) []const u8 {
            return switch (ip.*) {
                .v4 => |*octets| octets,
                .v6 => |*octets| octets,
            };
        }
    };
};

pub const Parsed = struct {
    certificate: Certificate,
    issuer_slice: Slice,
    subject_slice: Slice,
    common_name_slice: Slice,
    signature_slice: Slice,
    signature_algorithm: Algorithm,
    pub_key_algo: PubKeyAlgo,
    pub_key_slice: Slice,
    message_slice: Slice,
    subject_alt_name_slice: Slice,
    validity: Validity,
    version: Version,
    /// Decoded Basic Constraints, or null when the extension is absent (a v3
    /// certificate with no Basic Constraints is NEVER a CA).
    basic_constraints: ?BasicConstraints,
    /// Decoded Key Usage bitset, or null when the extension is absent.
    key_usage: ?KeyUsage,
    /// Decoded Extended Key Usage, or null when the extension is absent (an
    /// absent EKU satisfies every purpose requirement per RFC 5280).
    extended_key_usage: ?ExtendedKeyUsage,
    /// The raw DER contents of the Name Constraints extension (allocation-
    /// free, same style as `subject_alt_name_slice`); empty when absent.
    name_constraints_slice: Slice,
    /// The number of extensions carrying an OID this library does not
    /// recognize that are marked CRITICAL. Any value greater than zero must
    /// fail path validation closed (RFC 5280 §4.2): a critical extension the
    /// verifier cannot process means the certificate's intended constraints
    /// are not being enforced.
    unsupported_critical_extension_count: u32,

    pub const PubKeyAlgo = union(AlgorithmCategory) {
        rsaEncryption: void,
        rsassa_pss: void,
        X9_62_id_ecPublicKey: NamedCurve,
        curveEd25519: void,
    };

    pub const Validity = struct {
        not_before: u64,
        not_after: u64,
    };

    pub const Slice = der.Element.Slice;

    pub fn slice(p: Parsed, s: Slice) []const u8 {
        return p.certificate.buffer[s.start..s.end];
    }

    pub fn issuer(p: Parsed) []const u8 {
        return p.slice(p.issuer_slice);
    }

    pub fn subject(p: Parsed) []const u8 {
        return p.slice(p.subject_slice);
    }

    pub fn commonName(p: Parsed) []const u8 {
        return p.slice(p.common_name_slice);
    }

    pub fn signature(p: Parsed) []const u8 {
        return p.slice(p.signature_slice);
    }

    pub fn pubKey(p: Parsed) []const u8 {
        return p.slice(p.pub_key_slice);
    }

    pub fn message(p: Parsed) []const u8 {
        return p.slice(p.message_slice);
    }

    pub fn subjectAltName(p: Parsed) []const u8 {
        return p.slice(p.subject_alt_name_slice);
    }

    pub const VerifyError = error{
        CertificateIssuerMismatch,
        CertificateNotYetValid,
        CertificateExpired,
        CertificateSignatureAlgorithmUnsupported,
        CertificateSignatureAlgorithmMismatch,
        CertificateFieldHasInvalidLength,
        CertificateFieldHasWrongDataType,
        CertificatePublicKeyInvalid,
        CertificateSignatureInvalidLength,
        CertificateSignatureInvalid,
        CertificateSignatureUnsupportedBitCount,
        CertificateSignatureNamedCurveUnsupported,
    };

    /// This function verifies:
    ///  * That the subject's issuer is indeed the provided issuer.
    ///  * The time validity of the subject.
    ///  * The signature.
    pub fn verify(parsed_subject: Parsed, parsed_issuer: Parsed, now_sec: i64) VerifyError!void {
        // Check that the subject's issuer name matches the issuer's
        // subject name.
        if (!mem.eql(u8, parsed_subject.issuer(), parsed_issuer.subject())) {
            return error.CertificateIssuerMismatch;
        }

        if (now_sec < parsed_subject.validity.not_before)
            return error.CertificateNotYetValid;
        if (now_sec > parsed_subject.validity.not_after)
            return error.CertificateExpired;

        switch (parsed_subject.signature_algorithm) {
            inline .sha1WithRSAEncryption,
            .sha224WithRSAEncryption,
            .sha256WithRSAEncryption,
            .sha384WithRSAEncryption,
            .sha512WithRSAEncryption,
            => |algorithm| return verifyRsa(
                algorithm.Hash(),
                parsed_subject.message(),
                parsed_subject.signature(),
                parsed_issuer.pub_key_algo,
                parsed_issuer.pubKey(),
            ),

            inline .ecdsa_with_SHA224,
            .ecdsa_with_SHA256,
            .ecdsa_with_SHA384,
            .ecdsa_with_SHA512,
            => |algorithm| return verify_ecdsa(
                algorithm.Hash(),
                parsed_subject.message(),
                parsed_subject.signature(),
                parsed_issuer.pub_key_algo,
                parsed_issuer.pubKey(),
            ),

            .md2WithRSAEncryption, .md5WithRSAEncryption => {
                return error.CertificateSignatureAlgorithmUnsupported;
            },

            .curveEd25519 => return verifyEd25519(
                parsed_subject.message(),
                parsed_subject.signature(),
                parsed_issuer.pub_key_algo,
                parsed_issuer.pubKey(),
            ),
        }
    }

    pub const VerifyHostNameError = error{
        CertificateHostMismatch,
        CertificateFieldHasInvalidLength,
    };

    pub fn verifyHostName(parsed_subject: Parsed, host_name: []const u8) VerifyHostNameError!void {
        return parsed_subject.verifyReferenceIdentity(.{ .dns = host_name });
    }

    /// Verify the certificate against a TYPED reference identity. This is the
    /// identity check path validation performs on the leaf — it never checks
    /// an identity the caller did not ask for and the DNS/IP namespaces are
    /// disjoint by construction:
    ///
    /// * `.dns` — RFC 6125: the dNSName SANs are matched (exact,
    ///   case-insensitive, single-label leftmost wildcard). Only when the SAN
    ///   extension is ABSENT does the legacy CN fallback apply.
    /// * `.ip` — ONLY an exact, same-length binary iPAddress SAN matches:
    ///   4 bytes for v4, 16 bytes for v6. There is NO CN fallback, NO dNSName
    ///   textual comparison, NO wildcard, and NO cross-family match — an
    ///   `iPAddress` SAN carrying the other family's length never satisfies
    ///   the identity, and a dNSName SAN containing the dotted-quad string is
    ///   a different namespace entirely.
    pub fn verifyReferenceIdentity(parsed_subject: Parsed, identity: ReferenceIdentity) VerifyHostNameError!void {
        const subject_alt_name = parsed_subject.subjectAltName();
        switch (identity) {
            .dns => |host_name| {
                if (subject_alt_name.len == 0) {
                    if (checkHostName(host_name, parsed_subject.commonName())) {
                        return;
                    } else {
                        return error.CertificateHostMismatch;
                    }
                }
                const general_names = try der.Element.parse(subject_alt_name, 0);
                var name_i = general_names.slice.start;
                while (name_i < general_names.slice.end) {
                    const general_name = try der.Element.parse(subject_alt_name, name_i);
                    name_i = general_name.slice.end;
                    switch (@as(GeneralNameTag, @enumFromInt(@intFromEnum(general_name.identifier.tag)))) {
                        .dNSName => {
                            const dns_name = subject_alt_name[general_name.slice.start..general_name.slice.end];
                            if (checkHostName(host_name, dns_name)) return;
                        },
                        else => {},
                    }
                }
                return error.CertificateHostMismatch;
            },
            .ip => |ip| {
                if (subject_alt_name.len == 0) return error.CertificateHostMismatch;
                const wanted: []const u8 = (&ip).bytes();
                const general_names = try der.Element.parse(subject_alt_name, 0);
                var name_i = general_names.slice.start;
                while (name_i < general_names.slice.end) {
                    const general_name = try der.Element.parse(subject_alt_name, name_i);
                    name_i = general_name.slice.end;
                    switch (@as(GeneralNameTag, @enumFromInt(@intFromEnum(general_name.identifier.tag)))) {
                        .iPAddress => {
                            const san_ip = subject_alt_name[general_name.slice.start..general_name.slice.end];
                            if (mem.eql(u8, san_ip, wanted)) return;
                        },
                        else => {},
                    }
                }
                return error.CertificateHostMismatch;
            },
        }
    }

    // Check hostname according to RFC2818 specification:
    //
    // If more than one identity of a given type is present in
    // the certificate (e.g., more than one DNSName name, a match in any one
    // of the set is considered acceptable.) Names may contain the wildcard
    // character * which is considered to match any single domain name
    // component. E.g., *.a.com matches foo.a.com but not bar.foo.a.com.
    // Partial wildcards like f*.com are not supported.
    fn checkHostName(host_name: []const u8, dns_name: []const u8) bool {
        // Empty strings should not match
        if (host_name.len == 0 or dns_name.len == 0) return false;

        // RFC 6125 Section 6.4.1: Exact match (case-insensitive)
        if (std.ascii.eqlIgnoreCase(dns_name, host_name)) {
            return true; // exact match
        }

        // RFC 6125 Section 6.4.3: Wildcard certificates
        // Wildcard must be leftmost label and in the form "*.rest.of.domain"
        if (dns_name.len >= 3 and mem.startsWith(u8, dns_name, "*.")) {
            const wildcard_suffix = dns_name[2..];

            // No additional wildcards allowed in the suffix
            if (mem.find(u8, wildcard_suffix, "*") != null) return false;

            // Find the first dot in hostname to split first label from rest
            const dot_pos = mem.find(u8, host_name, ".") orelse return false;

            // Wildcard matches exactly one label, so compare the rest
            const host_suffix = host_name[dot_pos + 1 ..];

            // Match suffixes (case-insensitive per RFC 6125)
            return std.ascii.eqlIgnoreCase(wildcard_suffix, host_suffix);
        }

        return false;
    }
};

test "Parsed.checkHostName RFC 6125 compliance" {
    const expectEqual = std.testing.expectEqual;

    // Exact match tests
    try expectEqual(true, Parsed.checkHostName("ziglang.org", "ziglang.org"));
    try expectEqual(true, Parsed.checkHostName("ziglang.org", "Ziglang.org")); // case insensitive
    try expectEqual(true, Parsed.checkHostName("ZIGLANG.ORG", "ziglang.org")); // case insensitive

    // Valid wildcard matches
    try expectEqual(true, Parsed.checkHostName("bar.ziglang.org", "*.ziglang.org"));
    try expectEqual(true, Parsed.checkHostName("BAR.ziglang.org", "*.Ziglang.ORG")); // case insensitive

    // RFC 6125: Wildcard matches exactly one label
    try expectEqual(false, Parsed.checkHostName("foo.bar.ziglang.org", "*.ziglang.org"));
    try expectEqual(false, Parsed.checkHostName("ziglang.org", "*.ziglang.org")); // no empty match

    // RFC 6125: No partial wildcards allowed
    try expectEqual(false, Parsed.checkHostName("ziglang.org", "zig*.org"));
    try expectEqual(false, Parsed.checkHostName("ziglang.org", "*lang.org"));
    try expectEqual(false, Parsed.checkHostName("ziglang.org", "zi*ng.org"));

    // RFC 6125: No multiple wildcards
    try expectEqual(false, Parsed.checkHostName("foo.bar.org", "*.*.org"));

    // RFC 6125: Wildcard must be in leftmost label
    try expectEqual(false, Parsed.checkHostName("foo.bar.org", "foo.*.org"));

    // Single label hostnames should not match wildcards
    try expectEqual(false, Parsed.checkHostName("localhost", "*.local"));
    try expectEqual(false, Parsed.checkHostName("localhost", "*.localhost"));

    // Edge cases
    try expectEqual(false, Parsed.checkHostName("", ""));
    try expectEqual(false, Parsed.checkHostName("example.com", ""));
    try expectEqual(false, Parsed.checkHostName("", "*.example.com"));
    try expectEqual(false, Parsed.checkHostName("example.com", "*"));
    try expectEqual(false, Parsed.checkHostName("example.com", "*."));
}

pub const ParseError = der.Element.ParseError || ParseVersionError || ParseTimeError || ParseEnumError || ParseBitStringError;

pub fn parse(cert: Certificate) ParseError!Parsed {
    const cert_bytes = cert.buffer;
    const certificate = try der.Element.parse(cert_bytes, cert.index);
    const tbs_certificate = try der.Element.parse(cert_bytes, certificate.slice.start);
    const version_elem = try der.Element.parse(cert_bytes, tbs_certificate.slice.start);
    const version = try parseVersion(cert_bytes, version_elem);
    const serial_number = if (@as(u8, @bitCast(version_elem.identifier)) == 0xa0)
        try der.Element.parse(cert_bytes, version_elem.slice.end)
    else
        version_elem;
    // RFC 5280, section 4.1.2.3:
    // "This field MUST contain the same algorithm identifier as
    // the signatureAlgorithm field in the sequence Certificate."
    const tbs_signature = try der.Element.parse(cert_bytes, serial_number.slice.end);
    const issuer = try der.Element.parse(cert_bytes, tbs_signature.slice.end);
    const validity = try der.Element.parse(cert_bytes, issuer.slice.end);
    const not_before = try der.Element.parse(cert_bytes, validity.slice.start);
    const not_before_utc = try parseTime(cert, not_before);
    const not_after = try der.Element.parse(cert_bytes, not_before.slice.end);
    const not_after_utc = try parseTime(cert, not_after);
    const subject = try der.Element.parse(cert_bytes, validity.slice.end);

    const pub_key_info = try der.Element.parse(cert_bytes, subject.slice.end);
    const pub_key_signature_algorithm = try der.Element.parse(cert_bytes, pub_key_info.slice.start);
    const pub_key_algo_elem = try der.Element.parse(cert_bytes, pub_key_signature_algorithm.slice.start);
    const pub_key_algo: Parsed.PubKeyAlgo = switch (try parseAlgorithmCategory(cert_bytes, pub_key_algo_elem)) {
        inline else => |tag| @unionInit(Parsed.PubKeyAlgo, @tagName(tag), {}),
        .X9_62_id_ecPublicKey => pub_key_algo: {
            // RFC 5480 Section 2.1.1.1 Named Curve
            // ECParameters ::= CHOICE {
            //   namedCurve         OBJECT IDENTIFIER
            //   -- implicitCurve   NULL
            //   -- specifiedCurve  SpecifiedECDomain
            // }
            const params_elem = try der.Element.parse(cert_bytes, pub_key_algo_elem.slice.end);
            const named_curve = try parseNamedCurve(cert_bytes, params_elem);
            break :pub_key_algo .{ .X9_62_id_ecPublicKey = named_curve };
        },
    };
    const pub_key_elem = try der.Element.parse(cert_bytes, pub_key_signature_algorithm.slice.end);
    const pub_key = try parseBitString(cert, pub_key_elem);

    var common_name = der.Element.Slice.empty;
    var name_i = subject.slice.start;
    while (name_i < subject.slice.end) {
        const rdn = try der.Element.parse(cert_bytes, name_i);
        var rdn_i = rdn.slice.start;
        while (rdn_i < rdn.slice.end) {
            const atav = try der.Element.parse(cert_bytes, rdn_i);
            var atav_i = atav.slice.start;
            while (atav_i < atav.slice.end) {
                const ty_elem = try der.Element.parse(cert_bytes, atav_i);
                const val = try der.Element.parse(cert_bytes, ty_elem.slice.end);
                atav_i = val.slice.end;
                const ty = parseAttribute(cert_bytes, ty_elem) catch |err| switch (err) {
                    error.CertificateHasUnrecognizedObjectId => continue,
                    else => |e| return e,
                };
                switch (ty) {
                    .commonName => common_name = val.slice,
                    else => {},
                }
            }
            rdn_i = atav.slice.end;
        }
        name_i = rdn.slice.end;
    }

    const sig_algo = try der.Element.parse(cert_bytes, tbs_certificate.slice.end);
    const algo_elem = try der.Element.parse(cert_bytes, sig_algo.slice.start);
    const signature_algorithm = try parseAlgorithm(cert_bytes, algo_elem);
    const sig_elem = try der.Element.parse(cert_bytes, sig_algo.slice.end);
    const signature = try parseBitString(cert, sig_elem);

    // Extensions
    var subject_alt_name_slice = der.Element.Slice.empty;
    var basic_constraints: ?BasicConstraints = null;
    var key_usage: ?KeyUsage = null;
    var extended_key_usage: ?ExtendedKeyUsage = null;
    var name_constraints_slice = der.Element.Slice.empty;
    var unsupported_critical_extension_count: u32 = 0;
    ext: {
        if (version == .v1)
            break :ext;

        if (pub_key_info.slice.end >= tbs_certificate.slice.end)
            break :ext;

        const outer_extensions = try der.Element.parse(cert_bytes, pub_key_info.slice.end);
        if (outer_extensions.identifier.tag != .bitstring)
            break :ext;

        const extensions = try der.Element.parse(cert_bytes, outer_extensions.slice.start);

        var ext_i = extensions.slice.start;
        while (ext_i < extensions.slice.end) {
            const extension = try der.Element.parse(cert_bytes, ext_i);
            ext_i = extension.slice.end;
            const oid_elem = try der.Element.parse(cert_bytes, extension.slice.start);
            const critical_elem = try der.Element.parse(cert_bytes, oid_elem.slice.end);
            const is_critical = critical_elem.identifier.tag == .boolean and
                cert_bytes[critical_elem.slice.start] != 0;
            const ext_bytes_elem = if (critical_elem.identifier.tag != .boolean)
                critical_elem
            else
                try der.Element.parse(cert_bytes, critical_elem.slice.end);
            const ext_id = parseExtensionId(cert_bytes, oid_elem) catch |err| switch (err) {
                // RFC 5280 §4.2: a certificate MUST be rejected when it
                // contains a CRITICAL extension the verifier does not
                // recognize. Record it — path validation fails closed on
                // `unsupported_critical_extension_count != 0`. A NON-critical
                // unrecognized extension is tolerated (its semantics are not
                // load-bearing for the chain decision).
                error.CertificateHasUnrecognizedObjectId => {
                    if (is_critical) unsupported_critical_extension_count += 1;
                    continue;
                },
                else => |e| return e,
            };
            switch (ext_id) {
                .subject_alt_name => subject_alt_name_slice = ext_bytes_elem.slice,
                .basic_constraints => basic_constraints = try parseBasicConstraints(cert_bytes, ext_bytes_elem, is_critical),
                .key_usage => key_usage = try parseKeyUsage(cert, ext_bytes_elem, is_critical),
                .ext_key_usage => extended_key_usage = try parseExtendedKeyUsage(cert_bytes, ext_bytes_elem, is_critical),
                .name_constraints => name_constraints_slice = ext_bytes_elem.slice,
                // RECOGNIZED but deliberately UNPROCESSED extensions
                // (certificate_policies, crl_distribution_points,
                // authority_key_identifier, info_access, …) are NOT counted
                // against `unsupported_critical_extension_count` even when
                // critical. Reviewed rationale (P0-16 critic adjudication):
                // RFC 5280 §4.2's fail-closed mandate covers extensions the
                // verifier does not RECOGNIZE; every extension landing here
                // is recognized, and its semantics are either (a) certificate
                // POLICY processing — optional under RFC 5280 §6.1 and not
                // claimed by this builder (matching the OpenSSL-default, Go,
                // and Rustls/webpki posture, so counting them fail-closed
                // would deny real WebPKI chains browsers accept), or (b)
                // revocation metadata, which is out of scope by design (no
                // CRL/OCSP processing exists to honor). Name Constraints —
                // the one recognized extension whose criticality is
                // load-bearing for THIS builder — IS processed above.
                else => continue,
            }
        }
    }

    return .{
        .certificate = cert,
        .common_name_slice = common_name,
        .issuer_slice = issuer.slice,
        .subject_slice = subject.slice,
        .signature_slice = signature,
        .signature_algorithm = signature_algorithm,
        .message_slice = .{ .start = certificate.slice.start, .end = tbs_certificate.slice.end },
        .pub_key_algo = pub_key_algo,
        .pub_key_slice = pub_key,
        .validity = .{
            .not_before = not_before_utc,
            .not_after = not_after_utc,
        },
        .subject_alt_name_slice = subject_alt_name_slice,
        .version = version,
        .basic_constraints = basic_constraints,
        .key_usage = key_usage,
        .extended_key_usage = extended_key_usage,
        .name_constraints_slice = name_constraints_slice,
        .unsupported_critical_extension_count = unsupported_critical_extension_count,
    };
}

/// Decode a Basic Constraints extension value (RFC 5280 §4.2.1.9):
/// `SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }`.
/// An empty SEQUENCE is a present extension with `is_ca == false`.
fn parseBasicConstraints(cert_bytes: []const u8, ext_bytes_elem: der.Element, critical: bool) der.Element.ParseError!BasicConstraints {
    const seq = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasInvalidLength;
    var is_ca = false;
    var path_len_constraint: ?u32 = null;
    var elem_i = seq.slice.start;
    while (elem_i < seq.slice.end) {
        const elem = try der.Element.parse(cert_bytes, elem_i);
        elem_i = elem.slice.end;
        switch (elem.identifier.tag) {
            .boolean => {
                if (elem.slice.end - elem.slice.start != 1) return error.CertificateFieldHasInvalidLength;
                is_ca = cert_bytes[elem.slice.start] != 0;
            },
            .integer => {
                const int_bytes = cert_bytes[elem.slice.start..elem.slice.end];
                if (int_bytes.len == 0 or int_bytes.len > 4) return error.CertificateFieldHasInvalidLength;
                var value: u32 = 0;
                for (int_bytes) |byte| value = (value << 8) | byte;
                path_len_constraint = value;
            },
            else => {},
        }
    }
    return .{
        .is_ca = is_ca,
        .path_len_constraint = path_len_constraint,
        .critical = critical,
    };
}

/// Decode a Key Usage extension value (RFC 5280 §4.2.1.3): a BIT STRING whose
/// bits are numbered from the most-significant bit of the first content byte
/// (bit 0 = digitalSignature … bit 5 = keyCertSign, bit 8 = decipherOnly).
/// Unlike a signature BIT STRING, the unused-bits count is legitimately
/// nonzero here (a 6-bit Key Usage is common), so it is only bounds-checked.
fn parseKeyUsage(cert: Certificate, ext_bytes_elem: der.Element, critical: bool) (der.Element.ParseError || error{ CertificateFieldHasWrongDataType, CertificateFieldHasInvalidLength })!KeyUsage {
    const cert_bytes = cert.buffer;
    const elem = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
    if (elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (elem.slice.end - elem.slice.start < 2) return error.CertificateFieldHasInvalidLength;
    const unused_bits = cert_bytes[elem.slice.start];
    if (unused_bits > 7) return error.CertificateFieldHasInvalidLength;
    const bits = cert_bytes[elem.slice.start + 1 .. elem.slice.end];
    return .{
        .digital_signature = bits[0] & 0x80 != 0,
        .non_repudiation = bits[0] & 0x40 != 0,
        .key_encipherment = bits[0] & 0x20 != 0,
        .data_encipherment = bits[0] & 0x10 != 0,
        .key_agreement = bits[0] & 0x08 != 0,
        .key_cert_sign = bits[0] & 0x04 != 0,
        .crl_sign = bits[0] & 0x02 != 0,
        .encipher_only = bits[0] & 0x01 != 0,
        .decipher_only = bits.len > 1 and bits[1] & 0x80 != 0,
        .critical = critical,
    };
}

const extended_key_usage_oids = struct {
    const server_auth = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
    const client_auth = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    const code_signing = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    const email_protection = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04 };
    const time_stamping = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };
    const ocsp_signing = [8]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };
    const any_extended_key_usage = [4]u8{ 0x55, 0x1D, 0x25, 0x00 };
};

/// Decode an Extended Key Usage extension value (RFC 5280 §4.2.1.12): a
/// SEQUENCE OF KeyPurposeId OBJECT IDENTIFIER. Unrecognized purpose OIDs are
/// ignored — they do not widen or narrow the purposes this library enforces.
fn parseExtendedKeyUsage(cert_bytes: []const u8, ext_bytes_elem: der.Element, critical: bool) der.Element.ParseError!ExtendedKeyUsage {
    const seq = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasInvalidLength;
    var eku: ExtendedKeyUsage = .{ .critical = critical };
    var elem_i = seq.slice.start;
    while (elem_i < seq.slice.end) {
        const elem = try der.Element.parse(cert_bytes, elem_i);
        elem_i = elem.slice.end;
        if (elem.identifier.tag != .object_identifier) continue;
        const oid = cert_bytes[elem.slice.start..elem.slice.end];
        if (mem.eql(u8, oid, &extended_key_usage_oids.server_auth)) {
            eku.server_auth = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.client_auth)) {
            eku.client_auth = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.code_signing)) {
            eku.code_signing = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.email_protection)) {
            eku.email_protection = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.time_stamping)) {
            eku.time_stamping = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.ocsp_signing)) {
            eku.ocsp_signing = true;
        } else if (mem.eql(u8, oid, &extended_key_usage_oids.any_extended_key_usage)) {
            eku.any_extended_key_usage = true;
        }
    }
    return eku;
}

pub fn verify(subject: Certificate, issuer: Certificate, now_sec: i64) !void {
    const parsed_subject = try subject.parse();
    const parsed_issuer = try issuer.parse();
    return parsed_subject.verify(parsed_issuer, now_sec);
}

// ---------------------------------------------------------------------------
// RFC 5280 path building — `verifyPath`.
//
// Authentication is PATH-BASED, never adjacent-edge-based: a peer chain is
// authorized only when this builder constructs ONE fully policy-valid path
// from the peer leaf to a trust anchor. A signature edge verifying is a
// NECESSARY input to a hop, never a sufficient one — every issuer in the
// constructed path is additionally required to satisfy:
//
//   * Basic Constraints CA:TRUE (a presented end-entity — CA:FALSE or a v3
//     certificate with BC absent — can NEVER act as an issuer authority);
//   * Key Usage keyCertSign when the Key Usage extension is present;
//   * basicConstraints pathLenConstraint bounding the number of subordinate
//     CA certificates below it, enforced at every hop;
//   * Extended Key Usage, when present on the leaf or an intermediate, not
//     excluding the caller-required purpose (anyEKU satisfies it);
//   * Name Constraints (permitted and excluded subtrees, dNSName and
//     iPAddress forms) against the leaf's names;
//   * zero unsupported CRITICAL extensions (RFC 5280 §4.2 fail-closed);
//   * validity windows and the caller's signature-algorithm allowlist.
//
// Trust anchors and presented intermediates are DISJOINT sets: anchors come
// only from the caller-supplied store, never from the wire. ALL
// duplicate-subject and cross-signed candidates are explored (depth-bounded
// backtracking search), so a valid path is found when one exists — never
// first-match behavior.
//
// The exploration is WORK-BOUNDED, not merely depth-bounded: signature
// verification is the search's only superlinear-cost operation, so the
// caller budgets the total number of verification attempts
// (`VerifyPathOptions.max_signature_verifications`). A peer flight
// engineered to maximize search work — a cross-signed clique of
// same-subject intermediates, where every candidate at every level is
// signature-valid — exhausts the budget with the typed denial
// `CertificateVerificationBudgetExceeded` instead of unbounded CPU. Cheap
// policy gates (algorithm allowlist, validity, unsupported-critical count,
// Basic Constraints, Key Usage, EKU, Name Constraints) run BEFORE the
// signature gate on every candidate, so policy-rejected candidates never
// consume the budget; a sane chain (cross-signed / duplicate-subject
// corpora included) completes in well under twice its depth.
//
// The search performs ZERO heap allocation: the caller supplies the bounded
// path buffer (`max_intermediates + 2` entries — the leaf, every allowed
// intermediate, and one anchor; the depth check runs before any append, so
// this capacity can never be exceeded) and the returned path borrows it.
//
// Trust-anchor exemption (RFC 5280 §6): an anchor's authority comes from its
// store membership, so the BC/KU/EKU CA checks apply to PRESENTED
// intermediates, not to anchors. The anchor's signature edge, validity,
// algorithm allowlist, pathLen, and name constraints are still enforced.
// ---------------------------------------------------------------------------

pub const VerifyPathError = error{
    /// A presented issuer in the path is not a CA (Basic Constraints absent
    /// or CA:FALSE) — the audited CA:FALSE-issuer forgery dies here.
    CertificateNotCa,
    /// A CA without keyCertSign issued a certificate, or the leaf's Key
    /// Usage is inconsistent with the key usage this protocol requires.
    CertificateKeyUsageViolation,
    /// basicConstraints pathLenConstraint was exceeded at some hop, or the
    /// chain exceeds the caller's `max_intermediates` search bound.
    CertificatePathLenExceeded,
    /// The caller's signature-verification work budget
    /// (`VerifyPathOptions.max_signature_verifications`) was exhausted
    /// before a complete path could be constructed — a presented-certificate
    /// flood engineered to maximize path-search work (a cross-signed clique
    /// of same-subject intermediates) dies here, bounded in CPU regardless
    /// of the attacker's fanout.
    CertificateVerificationBudgetExceeded,
    /// A Name Constraints permitted-subtree violation or excluded-subtree
    /// hit, in dNSName or iPAddress form.
    CertificateNameConstraintViolation,
    /// An unrecognized CRITICAL extension appears on a certificate in the
    /// path (RFC 5280 §4.2 — fail closed).
    CertificateUnsupportedCriticalExtension,
    /// The leaf (or an intermediate, via its EKU) does not satisfy the
    /// caller-required Extended Key Usage purpose.
    CertificatePurposeMismatch,
    /// No issuer candidate — presented or anchor — could continue the path.
    CertificateIssuerNotFound,
} || Parsed.VerifyError;

pub const VerifyPathOptions = struct {
    /// Seconds since the epoch, checked against every certificate's
    /// notBefore/notAfter in the accepted path.
    now_sec: i64,
    /// The Extended Key Usage purpose the LEAF must satisfy (and no
    /// intermediate's EKU may exclude). serverAuth for a TLS client,
    /// clientAuth for mTLS — the CALLER's policy, passed as a parameter.
    required_eku: ExtendedKeyUsage.Purpose = .server_auth,
    /// The caller's signature-algorithm allowlist (e.g. modern algorithms
    /// only). Every certificate in the path — leaf through anchor — must use
    /// one of these; the builder carries no hardcoded policy of its own.
    allowed_signature_algorithms: []const Algorithm,
    /// Depth bound for the search (number of intermediates between leaf and
    /// anchor). Exceeding it is denial, bounding the exhaustive exploration.
    max_intermediates: u32 = 8,
    /// Work bound for the search: the maximum number of candidate SIGNATURE
    /// VERIFICATIONS attempted across the entire exploration. Signature
    /// verification is the only superlinear-cost operation in path building
    /// — a peer presenting a cross-signed clique of same-subject
    /// intermediates can otherwise force a number of verifications
    /// exponential in the presented fanout. Cheap policy gates (Basic
    /// Constraints, Key Usage, EKU, the unsupported-critical count) run
    /// BEFORE the signature gate and do not consume the budget. Exhaustion
    /// is the typed denial `CertificateVerificationBudgetExceeded`. The
    /// default accommodates any sane chain at well over twice its maximum
    /// depth (cross-signed and duplicate-subject corpora included) while
    /// capping attacker-controlled work at 64 verifications.
    max_signature_verifications: u32 = 64,
};

/// A constructed, policy-valid certification path. `certs` is LEAF-FIRST
/// through the trust anchor (the last element) — the constructed path is the
/// evidence of authorization, not a boolean. The slice BORROWS the caller's
/// `path_buffer`; it is invalidated when that buffer goes out of scope.
pub const Path = struct {
    certs: []Parsed,
};

/// Build a policy-valid RFC 5280 certification path from `leaf` to a trust
/// anchor in `anchors`, using `presented` (the peer's wire-presented
/// intermediates — NEVER trusted as anchors) and `anchors` (the trust store)
/// as the only candidate pools. Returns the constructed path on success, or
/// a typed denial: the FIRST failure encountered across the exhaustive,
/// depth-bounded, work-budgeted exploration of every duplicate-subject /
/// cross-signed candidate.
///
/// `path_buffer` is the search's only working storage — the handshake hot
/// path performs ZERO heap allocation. It must hold at least
/// `options.max_intermediates + 2` entries (the leaf, every allowed
/// intermediate, and one anchor); the depth check runs before any append,
/// so a correctly-sized buffer can never overflow.
pub fn verifyPath(
    path_buffer: []Parsed,
    leaf: Parsed,
    presented: []const Parsed,
    anchors: *const Bundle,
    options: VerifyPathOptions,
) VerifyPathError!Path {
    std.debug.assert(path_buffer.len >= @as(usize, options.max_intermediates) +| 2);
    // ---- Leaf policy (checked once, before any search) ----
    try requireAllowedAlgorithm(leaf, options);
    try requireValidity(leaf, options.now_sec);
    if (leaf.unsupported_critical_extension_count != 0)
        return error.CertificateUnsupportedCriticalExtension;
    if (leaf.extended_key_usage) |eku| {
        if (!eku.includes(options.required_eku) and !eku.any_extended_key_usage)
            return error.CertificatePurposeMismatch;
    }
    if (leaf.key_usage) |ku| {
        // The leaf's key is used for handshake signatures (this library's
        // TLS supports ECDHE suites only), so a Key Usage extension present
        // without digitalSignature is inconsistent with the key's use.
        if (!ku.digital_signature) return error.CertificateKeyUsageViolation;
    }
    if (presented.len > options.max_intermediates)
        return error.CertificatePathLenExceeded;

    var search: PathSearch = .{
        .anchors = anchors,
        .presented = presented,
        .options = options,
        .path = .initBuffer(path_buffer),
        .signature_verifications_remaining = options.max_signature_verifications,
    };
    search.path.appendAssumeCapacity(leaf);

    extendPath(&search) catch |err| {
        // Budget exhaustion is not a candidate-local failure: no further
        // branch can pass the signature gate, so the typed budget denial is
        // the verdict — never masked by an earlier recorded candidate error.
        if (err == error.CertificateVerificationBudgetExceeded) return err;
        // The whole exploration failed: surface the FIRST failure
        // encountered (the most specific denial), falling back to the dead-
        // end error when no candidate even matched an issuer name.
        return if (search.first_error) |first| first else err;
    };

    return .{ .certs = search.path.items };
}

const PathSearch = struct {
    anchors: *const Bundle,
    presented: []const Parsed,
    options: VerifyPathOptions,
    /// The partially-constructed path, leaf-first, backed by the caller's
    /// bounded buffer (never allocates). The last element is the
    /// certificate whose issuer is currently being sought.
    path: std.ArrayList(Parsed),
    /// The caller's remaining signature-verification work budget
    /// (`VerifyPathOptions.max_signature_verifications`), consumed once per
    /// candidate that reaches the signature gate.
    signature_verifications_remaining: u32,
    first_error: ?VerifyPathError = null,

    fn record(search: *PathSearch, err: VerifyPathError) void {
        if (search.first_error == null) search.first_error = err;
    }

    fn inPath(search: *const PathSearch, candidate: Parsed) bool {
        for (search.path.items) |member| {
            if (member.certificate.index == candidate.certificate.index and
                member.certificate.buffer.ptr == candidate.certificate.buffer.ptr and
                member.certificate.buffer.len == candidate.certificate.buffer.len) return true;
        }
        return false;
    }
};

/// Depth-bounded, backtracking extension of the partial path: find an issuer
/// for the path's current tip — anchors FIRST (a path terminates at a real
/// anchor, never at a wire-presented copy), then presented intermediates —
/// trying every candidate and recursing until one branch constructs a
/// complete path or all candidates are exhausted.
fn extendPath(search: *PathSearch) VerifyPathError!void {
    const current = search.path.items[search.path.items.len - 1];

    if (search.path.items.len - 1 > search.options.max_intermediates) {
        search.record(error.CertificatePathLenExceeded);
        return error.CertificatePathLenExceeded;
    }

    var any_candidate = false;

    // Anchor candidates terminate the path. Their authority is store
    // membership (RFC 5280 §6 trust-anchor exemption from the CA-extension
    // checks); the signature edge, validity, algorithm policy, pathLen, and
    // name constraints still apply.
    var anchor_buf: [8]u32 = undefined;
    for (search.anchors.findAll(current.issuer(), &anchor_buf)) |anchor_index| {
        any_candidate = true;
        const anchor_cert: Certificate = .{
            .buffer = search.anchors.bytes.items,
            .index = anchor_index,
        };
        // Every certificate in the bundle is pre-parsed before adding it,
        // ensuring that parsing will succeed here.
        const anchor = anchor_cert.parse() catch unreachable;
        tryIssuerCandidate(search, current, anchor, true) catch |err| {
            // A dead work budget dooms every remaining branch — abort.
            if (err == error.CertificateVerificationBudgetExceeded) return err;
            search.record(err);
            continue;
        };
        search.path.appendAssumeCapacity(anchor);
        return;
    }

    // Presented intermediates are candidate issuers but NEVER anchors: a
    // root arriving over the wire does not authorize.
    for (search.presented) |candidate| {
        if (search.inPath(candidate)) continue;
        if (!mem.eql(u8, candidate.subject(), current.issuer())) continue;
        any_candidate = true;
        tryIssuerCandidate(search, current, candidate, false) catch |err| {
            if (err == error.CertificateVerificationBudgetExceeded) return err;
            search.record(err);
            continue;
        };
        search.path.appendAssumeCapacity(candidate);
        extendPath(search) catch |err| {
            _ = search.path.pop();
            if (err == error.CertificateVerificationBudgetExceeded) return err;
            search.record(err);
            continue;
        };
        return;
    }

    if (!any_candidate) return error.CertificateIssuerNotFound;
    return search.first_error orelse error.CertificateIssuerNotFound;
}

/// Check one issuer candidate for `current`: every per-hop policy
/// requirement plus the signature edge. `is_anchor` selects the RFC 5280
/// trust-anchor exemption from the CA-extension checks.
///
/// The CHEAP policy gates run FIRST — a candidate failing policy is
/// rejected at ~zero cost — and the signature verification, the search's
/// only superlinear-cost operation, is the LAST gate before recursion,
/// budgeted by the caller (`max_signature_verifications`) so a flight
/// engineered to maximize verification work dies with the typed
/// `CertificateVerificationBudgetExceeded` denial. The reordering changes
/// no authorization outcome: a candidate is usable only when EVERY gate
/// passes, so checking policy before the signature edge cannot admit an
/// issuer the old order would have rejected.
fn tryIssuerCandidate(
    search: *PathSearch,
    current: Parsed,
    issuer: Parsed,
    is_anchor: bool,
) VerifyPathError!void {
    try requireAllowedAlgorithm(issuer, search.options);
    try requireValidity(issuer, search.options.now_sec);

    if (issuer.unsupported_critical_extension_count != 0)
        return error.CertificateUnsupportedCriticalExtension;

    if (issuer.basic_constraints) |bc| {
        if (!is_anchor and !bc.is_ca) return error.CertificateNotCa;
        if (bc.path_len_constraint) |path_len| {
            // The number of subordinate CA certificates below this issuer is
            // every path member below it except the leaf.
            const subordinate_ca_count = search.path.items.len - 1;
            if (subordinate_ca_count > path_len) return error.CertificatePathLenExceeded;
        }
    } else if (!is_anchor) {
        // A PRESENTED certificate with Basic Constraints ABSENT can never act
        // as an issuer authority. The trust anchor is exempt (RFC 5280 §6 —
        // its authority is store membership, not an extension).
        return error.CertificateNotCa;
    }

    if (!is_anchor) {
        if (issuer.key_usage) |ku| {
            if (!ku.key_cert_sign) return error.CertificateKeyUsageViolation;
        }
        if (issuer.extended_key_usage) |eku| {
            if (!eku.includes(search.options.required_eku) and !eku.any_extended_key_usage)
                return error.CertificatePurposeMismatch;
        }
    }

    const nc = issuer.slice(issuer.name_constraints_slice);
    if (nc.len != 0) {
        // The CA's Name Constraints bind EVERY subordinate name: the leaf
        // (with the reference-identity CN fallback when its SAN extension is
        // absent) and every intermediate below it (SAN forms only — the CN
        // fallback is a leaf reference-identity semantic, not an
        // intermediate-name semantic).
        for (search.path.items, 0..) |subordinate, subordinate_index| {
            enforceNameConstraints(nc, subordinate, subordinate_index == 0) catch |err| switch (err) {
                error.CertificateFieldHasInvalidLength => return error.CertificateNameConstraintViolation,
                else => return err,
            };
        }
    }

    // The signature edge is a NECESSARY input to the hop — and the search's
    // only expensive gate, so it runs LAST and consumes the caller's work
    // budget: a cross-signed clique of same-subject intermediates exhausts
    // the budget here with a typed denial instead of unbounded CPU.
    if (search.signature_verifications_remaining == 0)
        return error.CertificateVerificationBudgetExceeded;
    search.signature_verifications_remaining -= 1;
    try current.verify(issuer, search.options.now_sec);
}

fn requireAllowedAlgorithm(cert: Parsed, options: VerifyPathOptions) VerifyPathError!void {    for (options.allowed_signature_algorithms) |allowed| {
        if (cert.signature_algorithm == allowed) return;
    }
    return error.CertificateSignatureAlgorithmUnsupported;
}

fn requireValidity(cert: Parsed, now_sec: i64) VerifyPathError!void {
    if (now_sec < cert.validity.not_before) return error.CertificateNotYetValid;
    if (now_sec > cert.validity.not_after) return error.CertificateExpired;
}

// ---------------------------------------------------------------------------
// Name Constraints (RFC 5280 §4.2.1.10) — dNSName and iPAddress forms.
//
// A CA's Name Constraints bind EVERY subordinate name: each of the leaf's
// dNSName names (the dNSName SANs, or the CN when the SAN extension is
// absent) must fall inside some permitted dNSName subtree when permitted
// dNSName subtrees exist and outside every excluded one; likewise each
// iPAddress SAN against iPAddress subtrees (address||mask form). A constraint
// form with no matching leaf names does not bite, and a leaf name form no
// permitted subtree covers is implicitly permitted (RFC 5280).
// ---------------------------------------------------------------------------

const NameConstraintsError = error{
    CertificateNameConstraintViolation,
    CertificateFieldHasInvalidLength,
};

fn enforceNameConstraints(nc_der: []const u8, cert: Parsed, allow_cn_fallback: bool) NameConstraintsError!void {
    const nc_seq = try der.Element.parse(nc_der, 0);
    if (nc_seq.identifier.tag != .sequence) return error.CertificateFieldHasInvalidLength;
    var child_i = nc_seq.slice.start;
    while (child_i < nc_seq.slice.end) {
        const child = try der.Element.parse(nc_der, child_i);
        child_i = child.slice.end;
        const child_tag: u8 = @bitCast(child.identifier);
        // [0] permittedSubtrees and [1] excludedSubtrees, both IMPLICIT
        // (context-specific constructed) GeneralSubtrees.
        const is_permitted = child_tag == 0xA0;
        const is_excluded = child_tag == 0xA1;
        if (!is_permitted and !is_excluded) continue;

        var subtree_i = child.slice.start;
        while (subtree_i < child.slice.end) {
            const subtree = try der.Element.parse(nc_der, subtree_i);
            subtree_i = subtree.slice.end;
            if (subtree.identifier.tag != .sequence) return error.CertificateFieldHasInvalidLength;
            const base = try der.Element.parse(nc_der, subtree.slice.start);
            const base_tag: u8 = @bitCast(base.identifier);
            const base_value = nc_der[base.slice.start..base.slice.end];
            switch (base_tag) {
                // context-specific primitive dNSName
                0x82 => try enforceDnsNameConstraint(nc_der, child.slice, base_value, cert, allow_cn_fallback, is_excluded),
                // context-specific primitive iPAddress (address || subnet mask)
                0x87 => try enforceIpConstraint(nc_der, child.slice, base_value, cert, is_excluded),
                else => {},
            }
        }
    }
}

/// Evaluate one dNSName constraint base against the certificate's dNSName-form
/// names. `parent` re-parses the enclosing subtree list so the permitted
/// rule (a name must match SOME permitted base) can see its siblings.
fn enforceDnsNameConstraint(
    nc_der: []const u8,
    subtree_list: der.Element.Slice,
    base_value: []const u8,
    cert: Parsed,
    allow_cn_fallback: bool,
    is_excluded: bool,
) NameConstraintsError!void {
    if (is_excluded) {
        var state = NameIteratorState{ .cert = cert, .allow_cn_fallback = allow_cn_fallback };
        while (try nextDnsName(&state)) |name| {
            if (dnsNameWithinSubtree(name, base_value))
                return error.CertificateNameConstraintViolation;
        }
    } else {
        // Permitted: every dNSName-form name must fall inside SOME permitted
        // dNSName subtree of this list.
        var state = NameIteratorState{ .cert = cert, .allow_cn_fallback = allow_cn_fallback };
        while (try nextDnsName(&state)) |name| {
            var within = false;
            var subtree_i = subtree_list.start;
            while (subtree_i < subtree_list.end) {
                const subtree = try der.Element.parse(nc_der, subtree_i);
                subtree_i = subtree.slice.end;
                const base = try der.Element.parse(nc_der, subtree.slice.start);
                const base_tag: u8 = @bitCast(base.identifier);
                if (base_tag != 0x82) continue;
                if (dnsNameWithinSubtree(name, nc_der[base.slice.start..base.slice.end])) {
                    within = true;
                    break;
                }
            }
            if (!within) return error.CertificateNameConstraintViolation;
        }
    }
}

fn enforceIpConstraint(
    nc_der: []const u8,
    subtree_list: der.Element.Slice,
    base_value: []const u8,
    cert: Parsed,
    is_excluded: bool,
) NameConstraintsError!void {
    // The constraint base is address || mask: 8 bytes for IPv4, 32 for IPv6.
    // A malformed (wrong-length) encoding fails closed.
    if (base_value.len != 8 and base_value.len != 32)
        return error.CertificateNameConstraintViolation;
    if (is_excluded) {
        const san = cert.subjectAltName();
        if (san.len == 0) return;
        const general_names = try der.Element.parse(san, 0);
        var name_i = general_names.slice.start;
        while (name_i < general_names.slice.end) {
            const general_name = try der.Element.parse(san, name_i);
            name_i = general_name.slice.end;
            if (@as(u8, @bitCast(general_name.identifier)) != 0x87) continue;
            if (ipWithinSubtree(san[general_name.slice.start..general_name.slice.end], base_value))
                return error.CertificateNameConstraintViolation;
        }
    } else {
        const san = cert.subjectAltName();
        if (san.len == 0) return;
        const general_names = try der.Element.parse(san, 0);
        var name_i = general_names.slice.start;
        while (name_i < general_names.slice.end) {
            const general_name = try der.Element.parse(san, name_i);
            name_i = general_name.slice.end;
            if (@as(u8, @bitCast(general_name.identifier)) != 0x87) continue;
            const ip = san[general_name.slice.start..general_name.slice.end];
            var within = false;
            var subtree_i = subtree_list.start;
            while (subtree_i < subtree_list.end) {
                const subtree = try der.Element.parse(nc_der, subtree_i);
                subtree_i = subtree.slice.end;
                const base = try der.Element.parse(nc_der, subtree.slice.start);
                if (@as(u8, @bitCast(base.identifier)) != 0x87) continue;
                const candidate = nc_der[base.slice.start..base.slice.end];
                if (candidate.len == 8 or candidate.len == 32) {
                    if (ipWithinSubtree(ip, candidate)) {
                        within = true;
                        break;
                    }
                }
            }
            if (!within) return error.CertificateNameConstraintViolation;
        }
    }
}

const NameIteratorState = struct {
    cert: Parsed,
    /// The CN counts as a dNSName-form name only for the LEAF (the
    /// reference-identity fallback) and only when its SAN extension is
    /// absent — never for an intermediate.
    allow_cn_fallback: bool,
    /// Byte offset into the SAN contents; 0 means "not started" (the outer
    /// SEQUENCE has not been entered yet); `null` once iteration finished.
    san_offset: ?u32 = 0,
    cn_tried: bool = false,
};

/// The certificate's dNSName-form names, one at a time: every dNSName SAN,
/// or — only for the leaf when the SAN extension is ABSENT — the common
/// name. Yields null when exhausted. Malformed SAN DER fails closed as a
/// constraint violation.
fn nextDnsName(state: *NameIteratorState) NameConstraintsError!?[]const u8 {
    const cert = state.cert;
    const san = cert.subjectAltName();
    if (san.len == 0) {
        if (!state.allow_cn_fallback or state.cn_tried) return null;
        state.cn_tried = true;
        const cn = cert.commonName();
        return if (cn.len == 0) null else cn;
    }
    while (state.san_offset) |offset| {
        var cursor = offset;
        if (cursor == 0) {
            // Enter the outer SEQUENCE OF GeneralName.
            const general_names = try der.Element.parse(san, 0);
            cursor = general_names.slice.start;
        }
        if (cursor >= san.len) {
            state.san_offset = null;
            return null;
        }
        const general_name = try der.Element.parse(san, cursor);
        state.san_offset = general_name.slice.end;
        if (@as(u8, @bitCast(general_name.identifier)) == 0x82)
            return san[general_name.slice.start..general_name.slice.end];
    }
    return null;
}

/// RFC 5280 §4.2.1.10 dNSName subtree membership: a constraint of
/// "example.com" is satisfied by "example.com" itself and any host beneath it
/// ("www.example.com"); a constraint of ".example.com" (leading period) is
/// satisfied ONLY by subdomains, never the bare domain.
fn dnsNameWithinSubtree(name: []const u8, constraint: []const u8) bool {
    if (name.len == 0 or constraint.len == 0) return false;
    if (constraint[0] == '.') {
        return name.len > constraint.len and std.ascii.endsWithIgnoreCase(name, constraint);
    }
    if (std.ascii.eqlIgnoreCase(name, constraint)) return true;
    return name.len > constraint.len + 1 and
        std.ascii.endsWithIgnoreCase(name, constraint) and
        name[name.len - constraint.len - 1] == '.';
}

/// iPAddress subtree membership: the constraint is address || mask (8 bytes
/// for IPv4, 32 for IPv6) and the leaf SAN value is the bare address (4 or
/// 16 bytes). Family and length must agree exactly — a cross-family or
/// wrong-length comparison never matches.
fn ipWithinSubtree(ip: []const u8, constraint: []const u8) bool {
    if (constraint.len != 8 and constraint.len != 32) return false;
    const addr_len = constraint.len / 2;
    if (ip.len != addr_len) return false;
    for (ip, constraint[0..addr_len], constraint[addr_len..]) |ip_byte, addr_byte, mask_byte| {
        if ((ip_byte & mask_byte) != (addr_byte & mask_byte)) return false;
    }
    return true;
}

pub fn contents(cert: Certificate, elem: der.Element) []const u8 {
    return cert.buffer[elem.slice.start..elem.slice.end];
}

pub const ParseBitStringError = error{ CertificateFieldHasWrongDataType, CertificateHasInvalidBitString };

pub fn parseBitString(cert: Certificate, elem: der.Element) !der.Element.Slice {
    if (elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (cert.buffer[elem.slice.start] != 0) return error.CertificateHasInvalidBitString;
    return .{ .start = elem.slice.start + 1, .end = elem.slice.end };
}

pub const ParseTimeError = error{ CertificateTimeInvalid, CertificateFieldHasWrongDataType };

/// Returns number of seconds since epoch.
pub fn parseTime(cert: Certificate, elem: der.Element) ParseTimeError!u64 {
    const bytes = cert.contents(elem);
    switch (elem.identifier.tag) {
        .utc_time => {
            // Example: "YYMMDD000000Z"
            if (bytes.len != 13)
                return error.CertificateTimeInvalid;
            if (bytes[12] != 'Z')
                return error.CertificateTimeInvalid;

            return Date.toSeconds(.{
                .year = @as(u16, 2000) + try parseTimeDigits(bytes[0..2], 0, 99),
                .month = try parseTimeDigits(bytes[2..4], 1, 12),
                .day = try parseTimeDigits(bytes[4..6], 1, 31),
                .hour = try parseTimeDigits(bytes[6..8], 0, 23),
                .minute = try parseTimeDigits(bytes[8..10], 0, 59),
                .second = try parseTimeDigits(bytes[10..12], 0, 59),
            });
        },
        .generalized_time => {
            // Examples:
            // "19920521000000Z"
            // "19920622123421Z"
            // "19920722132100.3Z"
            if (bytes.len < 15)
                return error.CertificateTimeInvalid;
            return Date.toSeconds(.{
                .year = try parseYear4(bytes[0..4]),
                .month = try parseTimeDigits(bytes[4..6], 1, 12),
                .day = try parseTimeDigits(bytes[6..8], 1, 31),
                .hour = try parseTimeDigits(bytes[8..10], 0, 23),
                .minute = try parseTimeDigits(bytes[10..12], 0, 59),
                .second = try parseTimeDigits(bytes[12..14], 0, 59),
            });
        },
        else => return error.CertificateFieldHasWrongDataType,
    }
}

const Date = struct {
    /// example: 1999
    year: u16,
    /// range: 1 to 12
    month: u8,
    /// range: 1 to 31
    day: u8,
    /// range: 0 to 59
    hour: u8,
    /// range: 0 to 59
    minute: u8,
    /// range: 0 to 59
    second: u8,

    /// Convert to number of seconds since epoch.
    pub fn toSeconds(date: Date) u64 {
        var sec: u64 = 0;

        {
            var year: u16 = 1970;
            while (year < date.year) : (year += 1) {
                const days: u64 = std.time.epoch.getDaysInYear(year);
                sec += days * std.time.epoch.secs_per_day;
            }
        }

        {
            var month: u4 = 1;
            while (month < date.month) : (month += 1) {
                const days: u64 = std.time.epoch.getDaysInMonth(
                    date.year,
                    @enumFromInt(month),
                );
                sec += days * std.time.epoch.secs_per_day;
            }
        }

        sec += (date.day - 1) * @as(u64, std.time.epoch.secs_per_day);
        sec += date.hour * @as(u64, 60 * 60);
        sec += date.minute * @as(u64, 60);
        sec += date.second;

        return sec;
    }
};

pub fn parseTimeDigits(text: *const [2]u8, min: u8, max: u8) !u8 {
    const V = @Vector(2, u16);
    const bytes: V = text.*;
    const zero: V = @splat('0');
    const mm: V = .{ 10, 1 };
    const d = bytes -% zero;
    if (@reduce(.Or, d > @as(V, @splat(9)))) {
        @branchHint(.unlikely);
        return error.CertificateTimeInvalid;
    }
    const result = @reduce(.Add, d *% mm);
    if (result < min) return error.CertificateTimeInvalid;
    if (result > max) return error.CertificateTimeInvalid;
    return @intCast(result);
}

test parseTimeDigits {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(@as(u8, 0), try parseTimeDigits("00", 0, 99));
    try expectEqual(@as(u8, 99), try parseTimeDigits("99", 0, 99));
    try expectEqual(@as(u8, 42), try parseTimeDigits("42", 0, 99));

    const expectError = std.testing.expectError;
    try expectError(error.CertificateTimeInvalid, parseTimeDigits("13", 1, 12));
    try expectError(error.CertificateTimeInvalid, parseTimeDigits("00", 1, 12));
    try expectError(error.CertificateTimeInvalid, parseTimeDigits("Di", 0, 99));
    try expectError(error.CertificateTimeInvalid, parseTimeDigits("0:", 1, 31));
}

pub fn parseYear4(text: *const [4]u8) !u16 {
    const V = @Vector(4, u32);
    const bytes: V = text.*;
    const zero: V = @splat('0');
    const mmmm: V = .{ 1000, 100, 10, 1 };
    const d = bytes -% zero;
    if (@reduce(.Or, d > @as(V, @splat(9)))) {
        @branchHint(.unlikely);
        return error.CertificateTimeInvalid;
    }
    const result = @reduce(.Add, d *% mmmm);
    return @intCast(result);
}

test parseYear4 {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(@as(u16, 0), try parseYear4("0000"));
    try expectEqual(@as(u16, 9999), try parseYear4("9999"));
    try expectEqual(@as(u16, 1988), try parseYear4("1988"));

    const expectError = std.testing.expectError;
    try expectError(error.CertificateTimeInvalid, parseYear4("999b"));
    try expectError(error.CertificateTimeInvalid, parseYear4("crap"));
    try expectError(error.CertificateTimeInvalid, parseYear4("r:bQ"));
    try expectError(error.CertificateTimeInvalid, parseYear4("000:"));
    try expectError(error.CertificateTimeInvalid, parseYear4("0???"));
    try expectError(error.CertificateTimeInvalid, parseYear4("*zig"));
}

pub fn parseAlgorithm(bytes: []const u8, element: der.Element) ParseEnumError!Algorithm {
    return parseEnum(Algorithm, bytes, element);
}

pub fn parseAlgorithmCategory(bytes: []const u8, element: der.Element) ParseEnumError!AlgorithmCategory {
    return parseEnum(AlgorithmCategory, bytes, element);
}

pub fn parseAttribute(bytes: []const u8, element: der.Element) ParseEnumError!Attribute {
    return parseEnum(Attribute, bytes, element);
}

pub fn parseNamedCurve(bytes: []const u8, element: der.Element) ParseEnumError!NamedCurve {
    return parseEnum(NamedCurve, bytes, element);
}

pub fn parseExtensionId(bytes: []const u8, element: der.Element) ParseEnumError!ExtensionId {
    return parseEnum(ExtensionId, bytes, element);
}

pub const ParseEnumError = error{ CertificateFieldHasWrongDataType, CertificateHasUnrecognizedObjectId };

fn parseEnum(comptime E: type, bytes: []const u8, element: der.Element) ParseEnumError!E {
    if (element.identifier.tag != .object_identifier)
        return error.CertificateFieldHasWrongDataType;
    const oid_bytes = bytes[element.slice.start..element.slice.end];
    return E.map.get(oid_bytes) orelse return error.CertificateHasUnrecognizedObjectId;
}

pub const ParseVersionError = error{ UnsupportedCertificateVersion, CertificateFieldHasInvalidLength };

pub fn parseVersion(bytes: []const u8, version_elem: der.Element) ParseVersionError!Version {
    if (@as(u8, @bitCast(version_elem.identifier)) != 0xa0)
        return .v1;

    if (version_elem.slice.end - version_elem.slice.start != 3)
        return error.CertificateFieldHasInvalidLength;

    const encoded_version = bytes[version_elem.slice.start..version_elem.slice.end];

    if (mem.eql(u8, encoded_version, "\x02\x01\x02")) {
        return .v3;
    } else if (mem.eql(u8, encoded_version, "\x02\x01\x01")) {
        return .v2;
    } else if (mem.eql(u8, encoded_version, "\x02\x01\x00")) {
        return .v1;
    }

    return error.UnsupportedCertificateVersion;
}

fn verifyRsa(
    comptime Hash: type,
    msg: []const u8,
    sig: []const u8,
    pub_key_algo: Parsed.PubKeyAlgo,
    pub_key: []const u8,
) !void {
    if (pub_key_algo != .rsaEncryption) return error.CertificateSignatureAlgorithmMismatch;
    const pk_components = try rsa.PublicKey.parseDer(pub_key);
    const exponent = pk_components.exponent;
    const modulus = pk_components.modulus;
    if (exponent.len > modulus.len) return error.CertificatePublicKeyInvalid;
    if (sig.len != modulus.len) return error.CertificateSignatureInvalidLength;

    switch (modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            const public_key = rsa.PublicKey.fromBytes(exponent, modulus) catch
                return error.CertificateSignatureInvalid;
            rsa.PKCS1v1_5Signature.verify(modulus_len, sig[0..modulus_len].*, msg, public_key, Hash) catch
                return error.CertificateSignatureInvalid;
        },
        else => return error.CertificateSignatureUnsupportedBitCount,
    }
}

fn verify_ecdsa(
    comptime Hash: type,
    message: []const u8,
    encoded_sig: []const u8,
    pub_key_algo: Parsed.PubKeyAlgo,
    sec1_pub_key: []const u8,
) !void {
    const sig_named_curve = switch (pub_key_algo) {
        .X9_62_id_ecPublicKey => |named_curve| named_curve,
        else => return error.CertificateSignatureAlgorithmMismatch,
    };

    switch (sig_named_curve) {
        .secp521r1 => {
            return error.CertificateSignatureNamedCurveUnsupported;
        },
        inline .X9_62_prime256v1,
        .secp384r1,
        => |curve| {
            const Ecdsa = crypto.sign.ecdsa.Ecdsa(curve.Curve(), Hash);
            const sig = Ecdsa.Signature.fromDer(encoded_sig) catch |err| switch (err) {
                error.InvalidEncoding => return error.CertificateSignatureInvalid,
            };
            const pub_key = Ecdsa.PublicKey.fromSec1(sec1_pub_key) catch |err| switch (err) {
                error.InvalidEncoding => return error.CertificateSignatureInvalid,
                error.NonCanonical => return error.CertificateSignatureInvalid,
                error.NotSquare => return error.CertificateSignatureInvalid,
            };
            sig.verify(message, pub_key) catch |err| switch (err) {
                error.IdentityElement => return error.CertificateSignatureInvalid,
                error.NonCanonical => return error.CertificateSignatureInvalid,
                error.SignatureVerificationFailed => return error.CertificateSignatureInvalid,
            };
        },
    }
}

fn verifyEd25519(
    message: []const u8,
    encoded_sig: []const u8,
    pub_key_algo: Parsed.PubKeyAlgo,
    encoded_pub_key: []const u8,
) !void {
    if (pub_key_algo != .curveEd25519) return error.CertificateSignatureAlgorithmMismatch;
    const Ed25519 = crypto.sign.Ed25519;
    if (encoded_sig.len != Ed25519.Signature.encoded_length) return error.CertificateSignatureInvalid;
    const sig = Ed25519.Signature.fromBytes(encoded_sig[0..Ed25519.Signature.encoded_length].*);
    if (encoded_pub_key.len != Ed25519.PublicKey.encoded_length) return error.CertificateSignatureInvalid;
    const pub_key = Ed25519.PublicKey.fromBytes(encoded_pub_key[0..Ed25519.PublicKey.encoded_length].*) catch |err| switch (err) {
        error.NonCanonical => return error.CertificateSignatureInvalid,
    };
    sig.verify(message, pub_key) catch |err| switch (err) {
        error.IdentityElement => return error.CertificateSignatureInvalid,
        error.NonCanonical => return error.CertificateSignatureInvalid,
        error.SignatureVerificationFailed => return error.CertificateSignatureInvalid,
        error.InvalidEncoding => return error.CertificateSignatureInvalid,
        error.WeakPublicKey => return error.CertificateSignatureInvalid,
    };
}

const builtin = @import("builtin");
const std = @import("../std.zig");
const crypto = std.crypto;
const mem = std.mem;
const Certificate = @This();

pub const der = struct {
    pub const Class = enum(u2) {
        universal,
        application,
        context_specific,
        private,
    };

    pub const PC = enum(u1) {
        primitive,
        constructed,
    };

    pub const Identifier = packed struct(u8) {
        tag: Tag,
        pc: PC,
        class: Class,
    };

    pub const Tag = enum(u5) {
        boolean = 1,
        integer = 2,
        bitstring = 3,
        octetstring = 4,
        null = 5,
        object_identifier = 6,
        sequence = 16,
        sequence_of = 17,
        utc_time = 23,
        generalized_time = 24,
        _,
    };

    pub const Element = struct {
        identifier: Identifier,
        slice: Slice,

        pub const Slice = struct {
            start: u32,
            end: u32,

            pub const empty: Slice = .{ .start = 0, .end = 0 };
        };

        pub const ParseError = error{CertificateFieldHasInvalidLength};

        pub fn parse(bytes: []const u8, index: u32) Element.ParseError!Element {
            var i = index;
            // The tag and the first length byte must both be present. Every
            // subsequent read is bounds-checked below so that a truncated or
            // malformed element yields a typed error rather than an
            // out-of-bounds read or panic — this primitive is also used to walk
            // attacker-controlled X.509 certificates and private keys.
            if (@as(u64, i) + 2 > bytes.len) return error.CertificateFieldHasInvalidLength;
            const identifier: Identifier = @bitCast(bytes[i]);
            i += 1;
            const size_byte = bytes[i];
            i += 1;
            if ((size_byte >> 7) == 0) {
                const end = @as(u64, i) + size_byte;
                if (end > bytes.len) return error.CertificateFieldHasInvalidLength;
                return .{
                    .identifier = identifier,
                    .slice = .{
                        .start = i,
                        .end = @intCast(end),
                    },
                };
            }

            const len_size: u7 = @truncate(size_byte);
            if (len_size > @sizeOf(u32)) {
                return error.CertificateFieldHasInvalidLength;
            }
            if (@as(u64, i) + len_size > bytes.len) return error.CertificateFieldHasInvalidLength;

            const end_i = i + len_size;
            var long_form_size: u32 = 0;
            while (i < end_i) : (i += 1) {
                long_form_size = (long_form_size << 8) | bytes[i];
            }

            const end = @as(u64, i) + long_form_size;
            if (end > bytes.len) return error.CertificateFieldHasInvalidLength;
            return .{
                .identifier = identifier,
                .slice = .{
                    .start = i,
                    .end = @intCast(end),
                },
            };
        }
    };
};

test {
    _ = Bundle;
}

pub const rsa = struct {
    const max_modulus_bits = 4096;
    const Uint = std.crypto.ff.Uint(max_modulus_bits);
    const Modulus = std.crypto.ff.Modulus(max_modulus_bits);
    const Fe = Modulus.Fe;

    /// RFC 3447 8.1 RSASSA-PSS
    pub const PSSSignature = struct {
        pub fn fromBytes(comptime modulus_len: usize, msg: []const u8) [modulus_len]u8 {
            var result: [modulus_len]u8 = undefined;
            @memcpy(result[0..msg.len], msg);
            @memset(result[msg.len..], 0);
            return result;
        }

        pub const VerifyError = EncryptError || error{InvalidSignature};

        pub fn verify(
            comptime modulus_len: usize,
            sig: [modulus_len]u8,
            msg: []const u8,
            public_key: PublicKey,
            comptime Hash: type,
        ) VerifyError!void {
            try concatVerify(modulus_len, sig, &.{msg}, public_key, Hash);
        }

        pub fn concatVerify(
            comptime modulus_len: usize,
            sig: [modulus_len]u8,
            msg: []const []const u8,
            public_key: PublicKey,
            comptime Hash: type,
        ) VerifyError!void {
            const mod_bits = public_key.n.bits();
            const em_dec = try encrypt(modulus_len, sig, public_key);

            try EMSA_PSS_VERIFY(msg, &em_dec, mod_bits - 1, Hash.digest_length, Hash);
        }

        fn EMSA_PSS_VERIFY(msg: []const []const u8, em: []const u8, emBit: usize, sLen: usize, comptime Hash: type) VerifyError!void {
            // 1.   If the length of M is greater than the input limitation for
            //      the hash function (2^61 - 1 octets for SHA-1), output
            //      "inconsistent" and stop.
            // All the cryptographic hash functions in the standard library have a limit of >= 2^61 - 1.
            // Even then, this check is only there for paranoia. In the context of TLS certificates, emBit cannot exceed 4096.
            if (emBit >= 1 << 61) return error.InvalidSignature;

            // emLen = \ceil(emBits/8)
            const emLen = ((emBit - 1) / 8) + 1;
            std.debug.assert(emLen == em.len);

            // 2.   Let mHash = Hash(M), an octet string of length hLen.
            var mHash: [Hash.digest_length]u8 = undefined;
            {
                var hasher: Hash = .init(.{});
                for (msg) |part| hasher.update(part);
                hasher.final(&mHash);
            }

            // 3.   If emLen < hLen + sLen + 2, output "inconsistent" and stop.
            if (emLen < Hash.digest_length + sLen + 2) {
                return error.InvalidSignature;
            }

            // 4.   If the rightmost octet of EM does not have hexadecimal value
            //      0xbc, output "inconsistent" and stop.
            if (em[em.len - 1] != 0xbc) {
                return error.InvalidSignature;
            }

            // 5.   Let maskedDB be the leftmost emLen - hLen - 1 octets of EM,
            //      and let H be the next hLen octets.
            const maskedDB = em[0..(emLen - Hash.digest_length - 1)];
            const h = em[(emLen - Hash.digest_length - 1)..(emLen - 1)][0..Hash.digest_length];

            // 6.   If the leftmost 8emLen - emBits bits of the leftmost octet in
            //      maskedDB are not all equal to zero, output "inconsistent" and
            //      stop.
            const zero_bits = emLen * 8 - emBit;
            var mask: u8 = maskedDB[0];
            var i: usize = 0;
            while (i < 8 - zero_bits) : (i += 1) {
                mask = mask >> 1;
            }
            if (mask != 0) {
                return error.InvalidSignature;
            }

            // 7.   Let dbMask = MGF(H, emLen - hLen - 1).
            const mgf_len = emLen - Hash.digest_length - 1;
            var mgf_out_buf: [512]u8 = undefined;
            if (mgf_len > mgf_out_buf.len) { // Modulus > 4096 bits
                return error.InvalidSignature;
            }
            const mgf_out = mgf_out_buf[0 .. ((mgf_len - 1) / Hash.digest_length + 1) * Hash.digest_length];
            var dbMask = try MGF1(Hash, mgf_out, h, mgf_len);

            // 8.   Let DB = maskedDB \xor dbMask.
            i = 0;
            while (i < dbMask.len) : (i += 1) {
                dbMask[i] = maskedDB[i] ^ dbMask[i];
            }

            // 9.   Set the leftmost 8emLen - emBits bits of the leftmost octet
            //      in DB to zero.
            i = 0;
            mask = 0;
            while (i < 8 - zero_bits) : (i += 1) {
                mask = mask << 1;
                mask += 1;
            }
            dbMask[0] = dbMask[0] & mask;

            // 10.  If the emLen - hLen - sLen - 2 leftmost octets of DB are not
            //      zero or if the octet at position emLen - hLen - sLen - 1 (the
            //      leftmost position is "position 1") does not have hexadecimal
            //      value 0x01, output "inconsistent" and stop.
            if (dbMask[mgf_len - sLen - 2] != 0x00) {
                return error.InvalidSignature;
            }

            if (dbMask[mgf_len - sLen - 1] != 0x01) {
                return error.InvalidSignature;
            }

            // 11.  Let salt be the last sLen octets of DB.
            const salt = dbMask[(mgf_len - sLen)..];

            // 12.  Let
            //         M' = (0x)00 00 00 00 00 00 00 00 || mHash || salt ;
            //      M' is an octet string of length 8 + hLen + sLen with eight
            //      initial zero octets.
            if (sLen > Hash.digest_length) { // A seed larger than the hash length would be useless
                return error.InvalidSignature;
            }
            var m_p_buf: [8 + Hash.digest_length + Hash.digest_length]u8 = undefined;
            var m_p = m_p_buf[0 .. 8 + Hash.digest_length + sLen];
            std.mem.copyForwards(u8, m_p, &([_]u8{0} ** 8));
            std.mem.copyForwards(u8, m_p[8..], &mHash);
            std.mem.copyForwards(u8, m_p[(8 + Hash.digest_length)..], salt);

            // 13.  Let H' = Hash(M'), an octet string of length hLen.
            var h_p: [Hash.digest_length]u8 = undefined;
            Hash.hash(m_p, &h_p, .{});

            // 14.  If H = H', output "consistent".  Otherwise, output
            //      "inconsistent".
            if (!std.mem.eql(u8, h, &h_p)) {
                return error.InvalidSignature;
            }
        }

        fn MGF1(comptime Hash: type, out: []u8, seed: *const [Hash.digest_length]u8, len: usize) ![]u8 {
            var counter: u32 = 0;
            var idx: usize = 0;
            var hash = seed.* ++ @as([4]u8, undefined);

            while (idx < len) {
                std.mem.writeInt(u32, hash[seed.len..][0..4], counter, .big);
                Hash.hash(&hash, out[idx..][0..Hash.digest_length], .{});
                idx += Hash.digest_length;
                counter += 1;
            }

            return out[0..len];
        }
    };

    /// RFC 3447 8.2 RSASSA-PKCS1-v1_5
    pub const PKCS1v1_5Signature = struct {
        pub fn fromBytes(comptime modulus_len: usize, msg: []const u8) [modulus_len]u8 {
            var result: [modulus_len]u8 = undefined;
            @memcpy(result[0..msg.len], msg);
            @memset(result[msg.len..], 0);
            return result;
        }

        pub const VerifyError = EncryptError || error{InvalidSignature};

        pub fn verify(
            comptime modulus_len: usize,
            sig: [modulus_len]u8,
            msg: []const u8,
            public_key: PublicKey,
            comptime Hash: type,
        ) VerifyError!void {
            try concatVerify(modulus_len, sig, &.{msg}, public_key, Hash);
        }

        pub fn concatVerify(
            comptime modulus_len: usize,
            sig: [modulus_len]u8,
            msg: []const []const u8,
            public_key: PublicKey,
            comptime Hash: type,
        ) VerifyError!void {
            const em_dec = try encrypt(modulus_len, sig, public_key);
            const em = try EMSA_PKCS1_V1_5_ENCODE(msg, modulus_len, Hash);
            if (!std.mem.eql(u8, &em_dec, &em)) return error.InvalidSignature;
        }

        fn EMSA_PKCS1_V1_5_ENCODE(msg: []const []const u8, comptime emLen: usize, comptime Hash: type) VerifyError![emLen]u8 {
            comptime var em_index = emLen;
            var em: [emLen]u8 = undefined;

            // 1. Apply the hash function to the message M to produce a hash value
            //    H:
            //
            //       H = Hash(M).
            //
            //    If the hash function outputs "message too long," output "message
            //    too long" and stop.
            var hasher: Hash = .init(.{});
            for (msg) |part| hasher.update(part);
            em_index -= Hash.digest_length;
            hasher.final(em[em_index..]);

            // 2. Encode the algorithm ID for the hash function and the hash value
            //    into an ASN.1 value of type DigestInfo (see Appendix A.2.4) with
            //    the Distinguished Encoding Rules (DER), where the type DigestInfo
            //    has the syntax
            //
            //    DigestInfo ::= SEQUENCE {
            //        digestAlgorithm AlgorithmIdentifier,
            //        digest OCTET STRING
            //    }
            //
            //    The first field identifies the hash function and the second
            //    contains the hash value.  Let T be the DER encoding of the
            //    DigestInfo value (see the notes below) and let tLen be the length
            //    in octets of T.
            const hash_der: []const u8 = &switch (Hash) {
                crypto.hash.Sha1 => .{
                    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
                    0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
                },
                crypto.hash.sha2.Sha224 => .{
                    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05,
                    0x00, 0x04, 0x1c,
                },
                crypto.hash.sha2.Sha256 => .{
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
                    0x00, 0x04, 0x20,
                },
                crypto.hash.sha2.Sha384 => .{
                    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
                    0x00, 0x04, 0x30,
                },
                crypto.hash.sha2.Sha512 => .{
                    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
                    0x00, 0x04, 0x40,
                },
                else => @compileError("unreachable"),
            };
            em_index -= hash_der.len;
            @memcpy(em[em_index..][0..hash_der.len], hash_der);

            // 3. If emLen < tLen + 11, output "intended encoded message length too
            //    short" and stop.

            // 4. Generate an octet string PS consisting of emLen - tLen - 3 octets
            //    with hexadecimal value 0xff.  The length of PS will be at least 8
            //    octets.
            em_index -= 1;
            @memset(em[2..em_index], 0xff);

            // 5. Concatenate PS, the DER encoding T, and other padding to form the
            //    encoded message EM as
            //
            //       EM = 0x00 || 0x01 || PS || 0x00 || T.
            em[em_index] = 0x00;
            em[1] = 0x01;
            em[0] = 0x00;

            // 6. Output EM.
            return em;
        }
    };

    pub const PublicKey = struct {
        n: Modulus,
        e: Fe,

        pub const FromBytesError = error{CertificatePublicKeyInvalid};

        pub fn fromBytes(pub_bytes: []const u8, modulus_bytes: []const u8) FromBytesError!PublicKey {
            // Reject modulus below 512 bits.
            // 512-bit RSA was factored in 1999, so this limit barely means anything,
            // but establish some limit now to ratchet in what we can.
            const _n = Modulus.fromBytes(modulus_bytes, .big) catch return error.CertificatePublicKeyInvalid;
            if (_n.bits() < 512) return error.CertificatePublicKeyInvalid;

            // Exponent must be odd and greater than 2.
            // Also, it must be less than 2^32 to mitigate DoS attacks.
            // Windows CryptoAPI doesn't support values larger than 32 bits [1], so it is
            // unlikely that exponents larger than 32 bits are being used for anything
            // Windows commonly does.
            // [1] https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-rsapubkey
            if (pub_bytes.len > 4) return error.CertificatePublicKeyInvalid;
            const _e = Fe.fromBytes(_n, pub_bytes, .big) catch return error.CertificatePublicKeyInvalid;
            if (!_e.isOdd()) return error.CertificatePublicKeyInvalid;
            const e_v = _e.toPrimitive(u32) catch return error.CertificatePublicKeyInvalid;
            if (e_v < 2) return error.CertificatePublicKeyInvalid;

            return .{
                .n = _n,
                .e = _e,
            };
        }

        pub const ParseDerError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

        pub fn parseDer(pub_key: []const u8) ParseDerError!struct { modulus: []const u8, exponent: []const u8 } {
            const pub_key_seq = try der.Element.parse(pub_key, 0);
            if (pub_key_seq.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
            const modulus_elem = try der.Element.parse(pub_key, pub_key_seq.slice.start);
            if (modulus_elem.identifier.tag != .integer) return error.CertificateFieldHasWrongDataType;
            const exponent_elem = try der.Element.parse(pub_key, modulus_elem.slice.end);
            if (exponent_elem.identifier.tag != .integer) return error.CertificateFieldHasWrongDataType;
            // Skip over meaningless zeroes in the modulus.
            const modulus_raw = pub_key[modulus_elem.slice.start..modulus_elem.slice.end];
            const modulus_offset = for (modulus_raw, 0..) |byte, i| {
                if (byte != 0) break i;
            } else modulus_raw.len;
            return .{
                .modulus = modulus_raw[modulus_offset..],
                .exponent = pub_key[exponent_elem.slice.start..exponent_elem.slice.end],
            };
        }
    };

    const EncryptError = error{MessageTooLong};

    fn encrypt(comptime modulus_len: usize, msg: [modulus_len]u8, public_key: PublicKey) EncryptError![modulus_len]u8 {
        const m = Fe.fromBytes(public_key.n, &msg, .big) catch return error.MessageTooLong;
        const e = public_key.n.powPublic(m, public_key.e) catch unreachable;
        var res: [modulus_len]u8 = undefined;
        e.toBytes(&res, .big) catch unreachable;
        return res;
    }
};

// ---------------------------------------------------------------------------
// P0-16 TLS path & reference-identity remediation — RED-FIRST corpus.
//
// The audited defects these tests pin (docs/security-remediation ledger
// P0-16, forks paths Certificate.zig / Certificate/Bundle.zig):
//
//   D1  `Parsed.verify` checks only issuer-name equality + validity +
//       signature — never Basic Constraints CA:TRUE, keyCertSign, or path
//       length — so a presented chain that terminates through a CA:FALSE
//       "intermediate" (a perfectly valid end-entity certificate the
//       attacker legitimately owns) authenticates a FORGED victim leaf.
//       Pre-fix probe evidence (p016 fixtures, current code): every edge
//       of  root_ca -> intermediate -> attacker_ee -> forged_victim  verifies
//       and `Bundle.verify(intermediate)` against the trusted root accepts.
//   D2  `parse` decodes only subject_alt_name: Basic Constraints, Key
//       Usage, Extended Key Usage, and Name Constraints are never parsed.
//   D3  The critical boolean is read only to be skipped, and unrecognized
//       extension OIDs are silently `continue`d regardless of criticality —
//       unsupported CRITICAL extensions must fail closed (RFC 5280 §4.2).
//   D4  `Bundle.parseCert` keeps only the FIRST certificate per subject
//       name; `Bundle.verify` tries exactly one candidate — duplicate-
//       subject / cross-signed anchors false-deny, and the behavior is
//       first-match instead of exhaustive path exploration.
//   D6  `verifyHostName` matches only dNSName SANs and falls back to CN;
//       iPAddress SANs are ignored, so an IP literal can match a dNSName
//       SAN carrying the dotted-quad string (untyped identity).
//
// The tests below assert the REQUIRED post-remediation behavior. Tests
// referencing the new API surface (the Parsed extension model,
// `verifyPath`, `verifyReferenceIdentity`, `ReferenceIdentity`,
// `Bundle.findAll`) are COMPILE RED until the remediation lands; tests
// using only today's primitives (the D1 edge-verification demonstration)
// pin the pre-conditions of the attack itself.
// ---------------------------------------------------------------------------

const p016 = @import("Certificate/p016_test_fixtures.zig");

fn p016Cert(der_bytes: []const u8) Certificate {
    return .{ .buffer = der_bytes, .index = 0 };
}

/// The shared signature-algorithm policy for the corpus: modern algorithms
/// only. Passed BY THE CALLER — the path builder is a generic mechanism and
/// carries no hardcoded allowlist of its own.
const p016_allowed_algorithms = [_]Algorithm{
    .sha256WithRSAEncryption,
    .sha384WithRSAEncryption,
    .sha512WithRSAEncryption,
    .ecdsa_with_SHA256,
    .ecdsa_with_SHA384,
    .curveEd25519,
};

fn p016VerifyPathOptions(now_sec: i64) VerifyPathOptions {
    return .{
        .now_sec = now_sec,
        .required_eku = .server_auth,
        .allowed_signature_algorithms = &p016_allowed_algorithms,
    };
}

/// Add a DER certificate to an anchor bundle (test-local; `now_sec = 0` so
/// nothing is dropped as expired).
fn p016AddAnchor(anchors: *Bundle, gpa: mem.Allocator, der_bytes: []const u8) Bundle.ParseCertError!void {
    const start: u32 = @intCast(anchors.bytes.items.len);
    try anchors.bytes.appendSlice(gpa, der_bytes);
    try anchors.parseCert(gpa, start, 0);
}

fn p016Anchors(gpa: mem.Allocator, anchor_ders: []const []const u8) Bundle.ParseCertError!Bundle {
    var anchors: Bundle = .empty;
    errdefer anchors.deinit(gpa);
    for (anchor_ders) |der_bytes| try p016AddAnchor(&anchors, gpa, der_bytes);
    return anchors;
}

test "P0-16 D2/D3: Parsed decodes Basic Constraints, Key Usage, Extended Key Usage, Name Constraints, and records unsupported CRITICAL extensions" {
    // Basic Constraints (D2): a critical CA:TRUE,pathlen:1 intermediate.
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const intermediate_bc = intermediate.basic_constraints orelse
        return error.TestBasicConstraintsNotParsed;
    try std.testing.expect(intermediate_bc.is_ca);
    try std.testing.expect(intermediate_bc.critical);
    try std.testing.expectEqual(@as(?u32, 1), intermediate_bc.path_len_constraint);

    // The attacker's perfectly-valid END-ENTITY cert: CA:FALSE.
    const attacker = try parse(p016Cert(&p016.attacker_ee_der));
    const attacker_bc = attacker.basic_constraints orelse
        return error.TestBasicConstraintsNotParsed;
    try std.testing.expect(!attacker_bc.is_ca);

    // A v3 certificate with BC ABSENT parses as null (never implicitly a CA).
    const no_bc = try parse(p016Cert(&p016.no_bc_intermediate_der));
    try std.testing.expectEqual(@as(?BasicConstraints, null), no_bc.basic_constraints);

    // Key Usage (D2): the root carries critical keyCertSign.
    const root = try parse(p016Cert(&p016.root_ca_der));
    const root_ku = root.key_usage orelse return error.TestKeyUsageNotParsed;
    try std.testing.expect(root_ku.critical);
    try std.testing.expect(root_ku.key_cert_sign);

    // Extended Key Usage (D2): the attacker leaf is serverAuth-only.
    const attacker_eku = attacker.extended_key_usage orelse
        return error.TestExtendedKeyUsageNotParsed;
    try std.testing.expect(attacker_eku.server_auth);
    try std.testing.expect(!attacker_eku.client_auth);

    // Name Constraints (D2): decoded enough to be enforceable (raw slice,
    // same allocation-free style as subject_alt_name_slice).
    const nc = try parse(p016Cert(&p016.nc_intermediate_der));
    try std.testing.expect(nc.name_constraints_slice.end > nc.name_constraints_slice.start);

    // Critical-extension policy (D3): an unrecognized CRITICAL extension is
    // RECORDED (fail-closed input), an unrecognized non-critical one is not.
    const crit_unknown = try parse(p016Cert(&p016.crit_unknown_leaf_der));
    try std.testing.expect(crit_unknown.unsupported_critical_extension_count >= 1);
    const noncrit_unknown = try parse(p016Cert(&p016.noncrit_unknown_leaf_der));
    try std.testing.expectEqual(@as(u32, 0), noncrit_unknown.unsupported_critical_extension_count);
    try std.testing.expectEqual(@as(u32, 0), attacker.unsupported_critical_extension_count);
}

test "P0-16 D1: the audited forgery's edges ALL verify with today's primitives — signature-edge success is why the old walk accepted it" {
    // This test uses ONLY the pre-remediation primitives and pins the attack
    // pre-conditions: issuer-name equality, validity, and every signature in
    //  root_ca -> intermediate -> attacker_ee (CA:FALSE) -> forged_victim
    // verifies. The remediation must make these facts IRRELEVANT to the
    // authorization decision (path-based, never edge-based).
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const forged = try parse(p016Cert(&p016.forged_victim_der));
    const attacker = try parse(p016Cert(&p016.attacker_ee_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const now: i64 = @intCast(forged.validity.not_before + 86400);

    // The SAN the attacker chose matches the victim host.
    try forged.verifyHostName("victim.example");
    // Every adjacent edge verifies — including the edge issued by the
    // CA:FALSE end-entity, because `verify` never asks whether the issuer
    // is a CA.
    try forged.verify(attacker, now);
    try attacker.verify(intermediate, now);
    // …and the walk's short-circuit accepts the intermediate against the
    // trusted root. These three accepts ARE the audit's D1 demonstration.
    try anchors.verify(intermediate, now);
}

test "P0-16 T1: verifyPath REJECTS the audited CA:FALSE-issuer forgery (path-based authorization, never edge-based)" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const forged = try parse(p016Cert(&p016.forged_victim_der));
    const attacker = try parse(p016Cert(&p016.attacker_ee_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{ attacker, intermediate };
    const now: i64 = @intCast(forged.validity.not_before + 86400);

    // Every edge verifies (pinned above), yet the path is invalid: the
    // forged leaf's issuer is not a CA.
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateNotCa,
        verifyPath(&path_buffer, forged, &presented, &anchors, p016VerifyPathOptions(now)),
    );
}

test "P0-16 T1 control: verifyPath ACCEPTS the legitimate chain and returns the constructed path, not a bool" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const good = try parse(p016Cert(&p016.good_victim_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{intermediate};
    const now: i64 = @intCast(good.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    const path = try verifyPath(&path_buffer, good, &presented, &anchors, p016VerifyPathOptions(now));
    // Leaf-first through the anchor — the CONSTRUCTED path is the evidence.
    try std.testing.expectEqual(@as(usize, 3), path.certs.len);
}

test "P0-16 T2: an issuer with Basic Constraints ABSENT (v3) can never act as a CA" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const leaf = try parse(p016Cert(&p016.no_bc_leaf_der));
    const no_bc = try parse(p016Cert(&p016.no_bc_intermediate_der));
    const presented = [_]Parsed{no_bc};
    const now: i64 = @intCast(leaf.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateNotCa,
        verifyPath(&path_buffer, leaf, &presented, &anchors, p016VerifyPathOptions(now)),
    );
}

test "P0-16 T3: a CA without keyCertSign Key Usage is rejected as an issuer" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const leaf = try parse(p016Cert(&p016.no_kcs_leaf_der));
    const no_kcs = try parse(p016Cert(&p016.no_kcs_ca_der));
    const presented = [_]Parsed{no_kcs};
    const now: i64 = @intCast(leaf.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateKeyUsageViolation,
        verifyPath(&path_buffer, leaf, &presented, &anchors, p016VerifyPathOptions(now)),
    );
}

test "P0-16 T2: basicConstraints pathLenConstraint is enforced — a pathlen:0 CA cannot issue a subordinate CA" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const leaf = try parse(p016Cert(&p016.pathlen0_leaf_der));
    const sub_ca = try parse(p016Cert(&p016.pathlen0_subca_der));
    const pathlen0_ca = try parse(p016Cert(&p016.pathlen0_ca_der));
    const presented = [_]Parsed{ sub_ca, pathlen0_ca };
    const now: i64 = @intCast(leaf.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificatePathLenExceeded,
        verifyPath(&path_buffer, leaf, &presented, &anchors, p016VerifyPathOptions(now)),
    );
}

test "P0-16 T4: a leaf whose EKU lacks the required purpose is rejected (serverAuth is required for TLS clients)" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const eku_client = try parse(p016Cert(&p016.eku_client_leaf_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{intermediate};
    const now: i64 = @intCast(eku_client.validity.not_before + 86400);

    // clientAuth-only leaf, serverAuth required -> typed purpose mismatch.
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificatePurposeMismatch,
        verifyPath(&path_buffer, eku_client, &presented, &anchors, p016VerifyPathOptions(now)),
    );

    // …but it IS valid for the clientAuth purpose — the parameter is the
    // caller's policy, not a hardcoded constant.
    var client_options = p016VerifyPathOptions(now);
    client_options.required_eku = .client_auth;
    const path = try verifyPath(&path_buffer, eku_client, &presented, &anchors, client_options);
    try std.testing.expectEqual(@as(usize, 3), path.certs.len);
}

test "P0-16 T5: Name Constraints are enforced — permitted-subtree violation and excluded-subtree hit both deny" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const nc_intermediate = try parse(p016Cert(&p016.nc_intermediate_der));
    const presented = [_]Parsed{nc_intermediate};

    const outside = try parse(p016Cert(&p016.nc_outside_leaf_der));
    const now_outside: i64 = @intCast(outside.validity.not_before + 86400);
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateNameConstraintViolation,
        verifyPath(&path_buffer, outside, &presented, &anchors, p016VerifyPathOptions(now_outside)),
    );

    const excluded = try parse(p016Cert(&p016.nc_excluded_leaf_der));
    const now_excluded: i64 = @intCast(excluded.validity.not_before + 86400);
    try std.testing.expectError(
        error.CertificateNameConstraintViolation,
        verifyPath(&path_buffer, excluded, &presented, &anchors, p016VerifyPathOptions(now_excluded)),
    );

    // Control: a leaf inside the permitted subtree validates.
    const ok = try parse(p016Cert(&p016.nc_ok_leaf_der));
    const now_ok: i64 = @intCast(ok.validity.not_before + 86400);
    const path = try verifyPath(&path_buffer, ok, &presented, &anchors, p016VerifyPathOptions(now_ok));
    try std.testing.expectEqual(@as(usize, 3), path.certs.len);
}

test "P0-16 T6/D3: an unrecognized CRITICAL extension anywhere in the path fails closed; non-critical is tolerated" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{intermediate};

    const crit_unknown = try parse(p016Cert(&p016.crit_unknown_leaf_der));
    const now_crit: i64 = @intCast(crit_unknown.validity.not_before + 86400);
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateUnsupportedCriticalExtension,
        verifyPath(&path_buffer, crit_unknown, &presented, &anchors, p016VerifyPathOptions(now_crit)),
    );

    // The SAME unrecognized OID marked non-critical must NOT fail closed.
    const noncrit_unknown = try parse(p016Cert(&p016.noncrit_unknown_leaf_der));
    const now_noncrit: i64 = @intCast(noncrit_unknown.validity.not_before + 86400);
    const path = try verifyPath(&path_buffer, noncrit_unknown, &presented, &anchors, p016VerifyPathOptions(now_noncrit));
    try std.testing.expectEqual(@as(usize, 3), path.certs.len);
}

test "P0-16 T7/D4: ALL duplicate-subject anchor candidates are explored — a path through the second candidate is found (never first-match)" {
    const gpa = std.testing.allocator;
    // rootdup_a is inserted FIRST and shares its subject name with
    // rootdup_b; only rootdup_b's key signed the intermediate. A first-match
    // store false-denies this chain.
    var anchors = try p016Anchors(gpa, &.{ &p016.rootdup_a_der, &p016.rootdup_b_der });
    defer anchors.deinit(gpa);

    const dup_intermediate = try parse(p016Cert(&p016.dup_intermediate_der));
    // The multi-candidate store API: every certificate whose subject matches,
    // never just the first.
    var candidate_buf: [8]u32 = undefined;
    const candidates = anchors.findAll(dup_intermediate.issuer(), &candidate_buf);
    try std.testing.expectEqual(@as(usize, 2), candidates.len);

    const leaf = try parse(p016Cert(&p016.dup_leaf_der));
    const presented = [_]Parsed{dup_intermediate};
    const now: i64 = @intCast(leaf.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    const path = try verifyPath(&path_buffer, leaf, &presented, &anchors, p016VerifyPathOptions(now));
    try std.testing.expectEqual(@as(usize, 3), path.certs.len);
}

test "P0-16 T8: validity is enforced at every hop — a not-yet-valid or expired chain is denied" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const good = try parse(p016Cert(&p016.good_victim_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{intermediate};

    const before_validity: i64 = @intCast(good.validity.not_before - 100);
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateNotYetValid,
        verifyPath(&path_buffer, good, &presented, &anchors, p016VerifyPathOptions(before_validity)),
    );

    const after_validity: i64 = @intCast(good.validity.not_after + 100);
    try std.testing.expectError(
        error.CertificateExpired,
        verifyPath(&path_buffer, good, &presented, &anchors, p016VerifyPathOptions(after_validity)),
    );
}

test "P0-16 T9: the signature-algorithm policy is the caller's parameter — an allowlist that excludes the chain's algorithm denies" {
    const gpa = std.testing.allocator;
    var anchors = try p016Anchors(gpa, &.{&p016.root_ca_der});
    defer anchors.deinit(gpa);

    const good = try parse(p016Cert(&p016.good_victim_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const presented = [_]Parsed{intermediate};
    const now: i64 = @intCast(good.validity.not_before + 86400);

    // The chain is ecdsa_with_SHA256 throughout; an RSA-only allowlist (the
    // caller's policy choice) must deny it — the same generic mechanism that
    // excludes md5-class algorithms.
    const rsa_only = [_]Algorithm{.sha256WithRSAEncryption};
    var options = p016VerifyPathOptions(now);
    options.allowed_signature_algorithms = &rsa_only;
    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateSignatureAlgorithmUnsupported,
        verifyPath(&path_buffer, good, &presented, &anchors, options),
    );
}

test "P0-16: presented intermediates are NEVER anchors — an anchor arriving over the wire does not authorize" {
    const gpa = std.testing.allocator;
    var anchors: Bundle = .empty; // NO anchors at all
    defer anchors.deinit(gpa);

    const good = try parse(p016Cert(&p016.good_victim_der));
    const intermediate = try parse(p016Cert(&p016.intermediate_der));
    const root = try parse(p016Cert(&p016.root_ca_der));
    // The peer presents the root itself: wire bytes are never trust anchors.
    const presented = [_]Parsed{ intermediate, root };
    const now: i64 = @intCast(good.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateIssuerNotFound,
        verifyPath(&path_buffer, good, &presented, &anchors, p016VerifyPathOptions(now)),
    );
}

test "P0-16 F1-perf: the path search is WORK-BOUNDED — a cross-signed clique exhausts the signature-verification budget with a typed denial in bounded CPU" {
    const gpa = std.testing.allocator;
    // No anchor shares the clique subject: the search can never terminate
    // successfully, so it must explore until the work budget stops it.
    var anchors: Bundle = .empty;
    defer anchors.deinit(gpa);

    const leaf = try parse(p016Cert(&p016.clique_leaf_der));
    // 4+4 same-subject CAs: the A-side embeds key A (signed by key B), the
    // B-side embeds key B (signed by key A). The leaf is signed by key A, so
    // EVERY unused opposite-side certificate is a signature-valid issuer
    // candidate at EVERY level — 4·4·3·3·2·2·1·1 complete explorations, ~2.2k
    // signature verifications, growing exponentially with the clique size.
    // The clique fits inside the default depth bound, so depth alone cannot
    // stop it; the critic measured this attack class at 26.3s CPU for one
    // handshake. The budget denies it after 64 verifications.
    const clique_ders = [_][]const u8{
        &p016.clique_a1_der, &p016.clique_a2_der, &p016.clique_a3_der, &p016.clique_a4_der,
        &p016.clique_b1_der, &p016.clique_b2_der, &p016.clique_b3_der, &p016.clique_b4_der,
    };
    var presented_buf: [clique_ders.len]Parsed = undefined;
    for (&clique_ders, 0..) |der_bytes, i| presented_buf[i] = try parse(p016Cert(der_bytes));
    const now: i64 = @intCast(leaf.validity.not_before + 86400);

    var path_buffer: [10]Parsed = undefined;
    try std.testing.expectError(
        error.CertificateVerificationBudgetExceeded,
        verifyPath(&path_buffer, leaf, &presented_buf, &anchors, p016VerifyPathOptions(now)),
    );

    // The budget is the CALLER's parameter: zero permits no verification at
    // all, so the typed denial fires before the first signature gate.
    var zero_budget_options = p016VerifyPathOptions(now);
    zero_budget_options.max_signature_verifications = 0;
    try std.testing.expectError(
        error.CertificateVerificationBudgetExceeded,
        verifyPath(&path_buffer, leaf, &presented_buf, &anchors, zero_budget_options),
    );
}

test "P0-16 T10/D6: typed reference identity — an IP identity matches ONLY exact same-length binary iPAddress SANs" {
    const v4_identity: ReferenceIdentity = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } } };
    const v6_identity: ReferenceIdentity = .{ .ip = .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } } };

    // Exact 4-byte iPAddress SAN: accept.
    const ip_leaf = try parse(p016Cert(&p016.ip_leaf_der));
    try ip_leaf.verifyReferenceIdentity(v4_identity);

    // Exact 16-byte iPAddress SAN: accept.
    const ip6_leaf = try parse(p016Cert(&p016.ip6_leaf_der));
    try ip6_leaf.verifyReferenceIdentity(v6_identity);

    // Cross-family and wrong-value IP identities: reject.
    try std.testing.expectError(error.CertificateHostMismatch, ip_leaf.verifyReferenceIdentity(v6_identity));
    try std.testing.expectError(error.CertificateHostMismatch, ip6_leaf.verifyReferenceIdentity(v4_identity));
    const wrong_v4: ReferenceIdentity = .{ .ip = .{ .v4 = .{ 127, 0, 0, 2 } } };
    try std.testing.expectError(error.CertificateHostMismatch, ip_leaf.verifyReferenceIdentity(wrong_v4));

    // D6: an IP literal present only as a dNSName SAN string must NOT
    // satisfy an IP identity — the namespaces are disjoint.
    const dns_quad = try parse(p016Cert(&p016.dns_quad_leaf_der));
    try std.testing.expectError(error.CertificateHostMismatch, dns_quad.verifyReferenceIdentity(v4_identity));

    // …and present only as the CN must NOT either (no CN fallback for IP).
    const cn_quad = try parse(p016Cert(&p016.cn_quad_leaf_der));
    try std.testing.expectError(error.CertificateHostMismatch, cn_quad.verifyReferenceIdentity(v4_identity));
}

test "P0-16 T10: typed reference identity — a DNS identity uses RFC 6125 dNSName SAN matching, CN fallback only when SAN absent" {
    const good = try parse(p016Cert(&p016.good_victim_der));
    try good.verifyReferenceIdentity(.{ .dns = "victim.example" });
    // Case-insensitive exact match.
    try good.verifyReferenceIdentity(.{ .dns = "VICTIM.example" });
    try std.testing.expectError(
        error.CertificateHostMismatch,
        good.verifyReferenceIdentity(.{ .dns = "www.victim.example" }),
    );

    // Single-label leftmost wildcard.
    const wildcard = try parse(p016Cert(&p016.wildcard_leaf_der));
    try wildcard.verifyReferenceIdentity(.{ .dns = "www.example.com" });
    try std.testing.expectError(
        error.CertificateHostMismatch,
        wildcard.verifyReferenceIdentity(.{ .dns = "deep.www.example.com" }),
    );

    // CN fallback applies ONLY when the SAN extension is absent.
    const cn_quad = try parse(p016Cert(&p016.cn_quad_leaf_der));
    try cn_quad.verifyReferenceIdentity(.{ .dns = "127.0.0.1" });
    try std.testing.expectError(
        error.CertificateHostMismatch,
        cn_quad.verifyReferenceIdentity(.{ .dns = "other.example" }),
    );
}
