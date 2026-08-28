const std = @import("../../../std.zig");

/// Backend-independent Windows atomic transaction state machine.
///
/// `NativeOps` supplies typed Windows operations. This generic is shared by the
/// production Threaded backend and the deterministic executable specification.
pub fn Transaction(comptime NativeOps: type) type {
    return struct {
        const Self = @This();
        const Handle = NativeOps.AtomicHandle;
        const MetadataPlan = NativeOps.AtomicMetadataPlan;
        const DestinationCoordinate = NativeOps.AtomicDestinationCoordinate;
        const PublicationMechanism = NativeOps.AtomicPublicationMechanism;
        const PublicationMode = NativeOps.AtomicPublicationMode;
        const BasicInformation = NativeOps.AtomicBasicInformation;
        const CapabilityKey = NativeOps.AtomicCapabilityKey;
        const CancellationToken = NativeOps.AtomicCancellationToken;

        pub const SubjectPhase = enum {
            initializing,
            writing,
            ready_to_publish,
            published,
            aborted,
        };

        pub const AbortProgress = union(enum) {
            prepare_rollback,
            clear_readonly: BasicInformation,
            try_disposition_ex,
            arm_legacy_disposition,
        };

        pub const InitOptions = struct {
            metadata_plan: MetadataPlan = NativeOps.atomic_default_metadata_plan,
            destination: DestinationCoordinate = .destination,
            mechanism: PublicationMechanism = .rename_ex,
            mode: PublicationMode = .replace,
        };

        native_ops: *NativeOps,
        options: InitOptions,
        current_phase: SubjectPhase = .initializing,
        staging_anchor: ?Handle = null,
        metadata: ?Handle = null,
        publication_abort: ?Handle = null,
        writer: ?Handle = null,
        accepted_capability: ?CapabilityKey = null,
        final_metadata_applied: bool = false,
        final_metadata_verified: bool = false,
        abort_progress: AbortProgress = .prepare_rollback,

        pub fn init(native_ops: *NativeOps, options: InitOptions) Self {
            return .{ .native_ops = native_ops, .options = options };
        }

        pub fn phase(transaction: *const Self) SubjectPhase {
            return transaction.current_phase;
        }

        pub fn updateMetadataPlan(transaction: *Self, metadata_plan: MetadataPlan) !void {
            std.debug.assert(transaction.current_phase == .writing);
            const accepted_capability = transaction.accepted_capability orelse
                return error.UnsupportedAtomicMetadataPostcondition;
            const capability_key = transaction.capabilityKey(
                accepted_capability.provider,
                metadata_plan,
            );
            if (!capabilitySupported(capability_key)) {
                return error.UnsupportedAtomicMetadataPostcondition;
            }
            transaction.options.metadata_plan = metadata_plan;
            transaction.accepted_capability = capability_key;
            transaction.invalidateFinalMetadata();
        }

        pub fn invalidateFinalMetadata(transaction: *Self) void {
            std.debug.assert(transaction.current_phase != .published and
                transaction.current_phase != .aborted);
            transaction.final_metadata_applied = false;
            transaction.final_metadata_verified = false;
        }

        pub fn setup(transaction: *Self) !void {
            const native_ops = transaction.native_ops;
            transaction.staging_anchor = try native_ops.createStagingIdentity(.{
                .role = .staging_anchor,
                .source = .{ .named_path = .staging },
                .access = 0x0011_0080,
                .share = 0x0000_0007,
                .creation = .create,
                .create_attributes = transaction.options.metadata_plan.staging_create,
            });

            const creation_attributes = try native_ops.queryCreationRequirements(transaction.staging_anchor.?);
            const required_create_only = transaction.options.metadata_plan.required_create_only;
            if (creation_attributes & required_create_only != required_create_only) {
                return error.CreationRequirementsNotSatisfied;
            }
            if (comptime @hasDecl(NativeOps, "recordCreationRequirementsVerified")) {
                try native_ops.recordCreationRequirementsVerified(required_create_only);
            }

            transaction.metadata = try native_ops.reopenFile(.{
                .role = .metadata,
                .source = .{ .handle_relative = .{
                    .root_handle = transaction.staging_anchor.?,
                    .object_name_empty = true,
                } },
                .access = 0x0010_0180,
                .share = 0x0000_0007,
                .creation = .open,
                .create_attributes = 0,
            });
            transaction.publication_abort = try native_ops.reopenFile(.{
                .role = .publication_abort,
                .source = .{ .handle_relative = .{
                    .root_handle = transaction.staging_anchor.?,
                    .object_name_empty = true,
                } },
                .access = 0x0011_0000,
                .share = 0x0000_0007,
                .creation = .open,
                .create_attributes = 0,
            });
            transaction.writer = try native_ops.reopenFile(.{
                .role = .writer,
                .source = .{ .handle_relative = .{
                    .root_handle = transaction.staging_anchor.?,
                    .object_name_empty = true,
                } },
                .access = 0x0010_0002,
                .share = 0x0000_0007,
                .creation = .open,
                .create_attributes = 0,
            });

            const staging_identity = try native_ops.queryIdentity(transaction.staging_anchor.?);
            const metadata_identity = try native_ops.queryIdentity(transaction.metadata.?);
            const publication_identity = try native_ops.queryIdentity(transaction.publication_abort.?);
            const writer_identity = try native_ops.queryIdentity(transaction.writer.?);
            if (metadata_identity != staging_identity or
                publication_identity != staging_identity or
                writer_identity != staging_identity)
            {
                return error.FileIdentityMismatch;
            }
            if (comptime @hasDecl(NativeOps, "recordRoleIdentityValidated")) {
                try native_ops.recordRoleIdentityValidated(staging_identity);
            }

            const provider = try native_ops.queryProviderDescriptor(transaction.publication_abort.?);
            const capability_key = transaction.capabilityKey(
                provider,
                transaction.options.metadata_plan,
            );
            const supported = capabilitySupported(capability_key);
            if (comptime @hasDecl(NativeOps, "recordCapabilityDecision")) {
                try native_ops.recordCapabilityDecision(capability_key, supported);
            }
            if (!supported) return error.UnsupportedAtomicMetadataPostcondition;
            transaction.accepted_capability = capability_key;

            try native_ops.closeHandle(transaction.staging_anchor.?);
            transaction.staging_anchor = null;
            if (comptime @hasDecl(NativeOps, "transition")) {
                try native_ops.transition(.writing);
            }
            transaction.current_phase = .writing;
        }

        pub fn finalize(transaction: *Self) !void {
            const native_ops = transaction.native_ops;
            if (transaction.current_phase == .writing) {
                try native_ops.flushWriter(transaction.writer.?);
            }

            if (transaction.current_phase == .writing) {
                try native_ops.closeHandle(transaction.writer.?);
                transaction.writer = null;
                if (comptime @hasDecl(NativeOps, "transition")) {
                    try native_ops.transition(.ready_to_publish);
                }
                transaction.current_phase = .ready_to_publish;
            }

            if (!transaction.final_metadata_applied) {
                try native_ops.setFinalBasicInformation(transaction.metadata.?, .{
                    .set_attributes = transaction.options.metadata_plan.final_set,
                    .clear_attributes = transaction.options.metadata_plan.final_clear,
                    .timestamp_token = transaction.options.metadata_plan.timestamp_token,
                    .combined = true,
                });
                transaction.final_metadata_applied = true;
            }
            if (!transaction.final_metadata_verified) {
                const observed = try native_ops.queryFinalBasicInformation(transaction.metadata.?);
                const metadata_plan = transaction.options.metadata_plan;
                const attributes_match =
                    (observed.attributes & metadata_plan.final_clear) == 0 and
                    (observed.attributes & metadata_plan.final_set) == metadata_plan.final_set and
                    (observed.attributes & metadata_plan.required_create_only) ==
                        metadata_plan.required_create_only;
                if (!attributes_match or observed.timestamp_token != metadata_plan.timestamp_token) {
                    return error.FinalMetadataVerificationFailed;
                }
                if (comptime @hasDecl(NativeOps, "recordFinalBasicInformationVerified")) {
                    try native_ops.recordFinalBasicInformationVerified(observed);
                }
                transaction.final_metadata_verified = true;
            }

            const capability_key = transaction.accepted_capability orelse
                return error.UnsupportedAtomicMetadataPostcondition;
            const cancellation_token: CancellationToken =
                try native_ops.enterCancellationProtection();
            defer native_ops.restoreCancellationProtection(cancellation_token);
            native_ops.publishNamespace(
                transaction.publication_abort.?,
                transaction.options.destination,
                capability_key.mechanism,
                capability_key.mode,
            ) catch |failure| {
                transaction.invalidateFinalMetadata();
                return failure;
            };
            if (comptime @hasDecl(NativeOps, "transition")) {
                try native_ops.transition(.published);
            }
            transaction.current_phase = .published;
            try native_ops.closeHandle(transaction.metadata.?);
            transaction.metadata = null;
            try native_ops.closeHandle(transaction.publication_abort.?);
            transaction.publication_abort = null;
        }

        pub fn abort(transaction: *Self) !void {
            if (transaction.current_phase == .aborted) return;
            std.debug.assert(transaction.current_phase != .published);
            const native_ops = transaction.native_ops;
            const cancellation_token: CancellationToken =
                try native_ops.enterCancellationProtection();
            defer native_ops.restoreCancellationProtection(cancellation_token);

            if (transaction.writer) |writer| {
                try native_ops.closeHandle(writer);
                transaction.writer = null;
            }

            switch (transaction.abort_progress) {
                .prepare_rollback => if (transaction.metadata) |metadata| {
                    const observed = try native_ops.abortQueryBasicInformation(metadata);
                    if (observed.attributes & NativeOps.atomic_attribute_readonly != 0) {
                        transaction.abort_progress = .{ .clear_readonly = observed };
                    }
                },
                else => {},
            }

            switch (transaction.abort_progress) {
                .clear_readonly => |observed| {
                    const metadata = transaction.metadata orelse
                        return error.AbortMetadataAuthorityUnavailable;
                    try native_ops.abortClearReadOnly(
                        metadata,
                        observed,
                        NativeOps.atomic_rollback_readonly_update,
                    );
                },
                else => {},
            }

            switch (transaction.abort_progress) {
                .prepare_rollback, .clear_readonly => {
                    if (transaction.metadata) |metadata| {
                        try native_ops.closeHandle(metadata);
                        transaction.metadata = null;
                    }
                    transaction.abort_progress = .try_disposition_ex;
                },
                else => {},
            }

            if (transaction.current_phase == .initializing and
                transaction.publication_abort != null)
            {
                if (transaction.staging_anchor) |staging_anchor| {
                    try native_ops.closeHandle(staging_anchor);
                    transaction.staging_anchor = null;
                }
            }

            const abort_handle = transaction.publication_abort orelse
                transaction.staging_anchor;
            if (abort_handle) |handle| {
                if (transaction.abort_progress == .try_disposition_ex) {
                    native_ops.armDispositionEx(handle) catch |failure| switch (failure) {
                        error.ExtendedDispositionUnsupported => {
                            transaction.abort_progress = .arm_legacy_disposition;
                        },
                        else => return failure,
                    };
                }

                if (transaction.abort_progress == .arm_legacy_disposition) {
                    try native_ops.armLegacyDisposition(handle);
                }

                try native_ops.closeHandle(handle);
                if (transaction.publication_abort != null) {
                    transaction.publication_abort = null;
                } else {
                    transaction.staging_anchor = null;
                }
            }

            if (comptime @hasDecl(NativeOps, "transition")) {
                try native_ops.transition(.aborted);
            }
            transaction.current_phase = .aborted;
        }

        fn capabilityKey(
            transaction: *const Self,
            provider: @FieldType(CapabilityKey, "provider"),
            metadata_plan: MetadataPlan,
        ) CapabilityKey {
            return .{
                .provider = provider,
                .mechanism = transaction.options.mechanism,
                .mode = transaction.options.mode,
                .required_attribute_postcondition = .{
                    .set = metadata_plan.final_set,
                    .clear = metadata_plan.final_clear,
                    .preserve = metadata_plan.required_create_only,
                },
                .required_timestamp_postcondition = .{
                    .token = metadata_plan.timestamp_token,
                },
                .required_creation_only = metadata_plan.required_create_only,
            };
        }

        fn capabilitySupported(key: CapabilityKey) bool {
            if (!key.provider.rename_ex_supported) return false;
            return switch (key.provider.kind) {
                .none, .unknown => false,
                .ntfs => true,
                .fast_fat => !key.provider.forces_archive_on_publication or
                    key.required_attribute_postcondition.clear & NativeOps.atomic_attribute_archive == 0,
            };
        }
    };
}
