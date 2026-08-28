// This module is the executable specification for the backend-owned Windows
// atomic transaction implemented in task #543. `ModelSubject` calibrates the
// oracle and mutants, while `WindowsProductionSubject` qualifies the shared
// production state machine against the same deterministic contract.

const std = @import("std");
const Atomic = std.Io.File.Atomic;
const testing = std.testing;

const HandleId = enum(u16) { _ };
const FileObjectId = enum(u16) { _ };
const FileIdentity = enum(u64) { _ };
const DestinationCoordinate = enum(u16) {
    staging,
    destination,
};

const Role = enum {
    staging_anchor,
    writer,
    metadata,
    publication_abort,
};

const Phase = enum {
    initializing,
    writing,
    ready_to_publish,
    published,
    aborted,
};

const EventClass = enum {
    fallible_semantic,
    infallible_cleanup,
    local_state,
};

const OpenSourceKind = enum {
    none,
    named_path,
    handle_relative_empty_name,
    handle_relative_nonempty_name,
};

const CreationDisposition = enum {
    none,
    create,
    open,
};

const PublicationMechanism = enum {
    rename_ex,
    hard_link_unnamed,
};

const PublicationMode = enum {
    link,
    replace,
};

const ProviderKind = enum {
    none,
    ntfs,
    fast_fat,
    unknown,
};

const ProviderDescriptor = struct {
    kind: ProviderKind,
    serial: u64,
    forces_archive_on_publication: bool,
    rename_ex_supported: bool = true,
};

const AttributePostcondition = struct {
    set: u32,
    clear: u32,
    preserve: u32,
};

const TimestampPostcondition = struct {
    token: u64,
};

const CapabilityKey = struct {
    provider: ProviderDescriptor,
    mechanism: PublicationMechanism,
    mode: PublicationMode,
    required_attribute_postcondition: AttributePostcondition,
    required_timestamp_postcondition: TimestampPostcondition,
    required_creation_only: u32,
};

const CapabilityScenario = enum {
    ntfs_replace_supported,
    ntfs_link_supported,
    fast_fat_replace_refused,
    ntfs_rename_ex_refused,
};

const CapabilityExpectation = struct {
    key: CapabilityKey,
    supported: bool,
};

const BasicInformation = struct {
    attributes: u32,
    timestamp_token: u64,
};

const MetadataPlan = struct {
    staging_create: u32,
    required_create_only: u32,
    final_set: u32,
    final_clear: u32,
    timestamp_token: u64,
};

const OpenSource = union(enum) {
    named_path: DestinationCoordinate,
    handle_relative: struct {
        root_handle: HandleId,
        object_name_empty: bool,
    },
};

const OpenRequest = struct {
    role: Role,
    source: OpenSource,
    access: u32,
    share: u32,
    creation: CreationDisposition,
    create_attributes: u32,
};

const BasicInformationUpdate = struct {
    set_attributes: u32,
    clear_attributes: u32,
    timestamp_token: u64,
    combined: bool,
};

const OperationTag = enum {
    create_staging_identity,
    query_creation_requirements_prewrite,
    verify_creation_requirements_prewrite,
    reopen_metadata,
    reopen_publication_abort,
    reopen_writer,
    duplicate_handle,
    query_staging_internal_identity,
    query_metadata_internal_identity,
    query_publication_internal_identity,
    query_writer_internal_identity,
    validate_role_identity,
    close_staging_anchor,
    transition_writing,

    flush_writer,
    enter_cancellation_protection,
    close_writer,
    transition_ready_to_publish,
    set_final_basic_information,
    query_final_basic_information,
    verify_final_basic_information,
    query_provider_descriptor,
    evaluate_capability,
    publish_namespace,
    transition_published,
    close_metadata,
    close_publication_abort,
    restore_cancellation_protection,

    abort_query_basic_information,
    abort_clear_staging_readonly,
    abort_arm_disposition_ex,
    abort_arm_disposition_legacy,
    transition_aborted,

    forbidden_postpublication_metadata,
    forbidden_repeated_abort_work,
    forbidden_work_after_legacy_disposition,
};

const FailurePoint = enum {
    create_staging_identity,
    query_creation_requirements_prewrite,
    reopen_metadata,
    reopen_publication_abort,
    reopen_writer,
    query_staging_internal_identity,
    query_metadata_internal_identity,
    query_publication_internal_identity,
    query_writer_internal_identity,
    flush_writer,
    set_final_basic_information,
    query_final_basic_information,
    query_provider_descriptor,
    publish_namespace,
    abort_query_basic_information,
    abort_clear_staging_readonly,
    abort_arm_disposition_ex,
    abort_arm_disposition_legacy,
};

const independent_failure_manifest = std.enums.values(FailurePoint);

const attribute_readonly: u32 = 0x0000_0001;
const attribute_system: u32 = 0x0000_0004;
const attribute_archive: u32 = 0x0000_0020;
const attribute_encrypted: u32 = 0x0000_4000;

const rollback_readonly_update: BasicInformationUpdate = .{
    .set_attributes = 0,
    .clear_attributes = attribute_readonly,
    .timestamp_token = 0,
    .combined = true,
};

const staging_anchor_access: u32 = 0x0011_0080;
const writer_access: u32 = 0x0010_0002;
const metadata_access: u32 = 0x0010_0180;
const publication_abort_access: u32 = 0x0011_0000;
const exact_share: u32 = 0x0000_0007;

const staging_handle: HandleId = @enumFromInt(1);
const metadata_handle: HandleId = @enumFromInt(2);
const publication_handle: HandleId = @enumFromInt(3);
const writer_handle: HandleId = @enumFromInt(4);

const staging_file_object: FileObjectId = @enumFromInt(1);
const metadata_file_object: FileObjectId = @enumFromInt(2);
const publication_file_object: FileObjectId = @enumFromInt(3);
const writer_file_object: FileObjectId = @enumFromInt(4);

const staging_identity: FileIdentity = @enumFromInt(0x5150_0001);
const mismatched_writer_identity: FileIdentity = @enumFromInt(0x5150_0002);

const default_metadata_plan: MetadataPlan = .{
    .staging_create = attribute_encrypted,
    .required_create_only = attribute_encrypted,
    .final_set = attribute_system,
    .final_clear = attribute_readonly | attribute_archive,
    .timestamp_token = 0x2026_0824,
};

const default_final_basic: BasicInformation = .{
    .attributes = attribute_system | attribute_encrypted,
    .timestamp_token = default_metadata_plan.timestamp_token,
};

const fast_fat_metadata_plan: MetadataPlan = .{
    .staging_create = 0,
    .required_create_only = 0,
    .final_set = attribute_system,
    .final_clear = attribute_readonly | attribute_archive,
    .timestamp_token = 0x2026_0824,
};

const fast_fat_final_basic: BasicInformation = .{
    .attributes = attribute_system,
    .timestamp_token = fast_fat_metadata_plan.timestamp_token,
};

const ntfs_provider: ProviderDescriptor = .{
    .kind = .ntfs,
    .serial = 0x4E54_4653,
    .forces_archive_on_publication = false,
};

const fast_fat_provider: ProviderDescriptor = .{
    .kind = .fast_fat,
    .serial = 0x4641_5446,
    .forces_archive_on_publication = true,
};

const ntfs_without_rename_ex_provider: ProviderDescriptor = .{
    .kind = .ntfs,
    .serial = 0x4E54_4653,
    .forces_archive_on_publication = false,
    .rename_ex_supported = false,
};

const ContractRequirements = struct {
    metadata_plan: MetadataPlan = default_metadata_plan,
    destination: DestinationCoordinate = .destination,
    mechanism: PublicationMechanism = .rename_ex,
    mode: PublicationMode = .replace,
    capability_scenario: CapabilityScenario = .ntfs_replace_supported,
};

fn capabilityExpectation(scenario: CapabilityScenario) CapabilityExpectation {
    return switch (scenario) {
        .ntfs_replace_supported => .{
            .key = .{
                .provider = .{
                    .kind = .ntfs,
                    .serial = 0x4E54_4653,
                    .forces_archive_on_publication = false,
                },
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = attribute_encrypted,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = attribute_encrypted,
            },
            .supported = true,
        },
        .ntfs_link_supported => .{
            .key = .{
                .provider = .{
                    .kind = .ntfs,
                    .serial = 0x4E54_4653,
                    .forces_archive_on_publication = false,
                },
                .mechanism = .rename_ex,
                .mode = .link,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = attribute_encrypted,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = attribute_encrypted,
            },
            .supported = true,
        },
        .fast_fat_replace_refused => .{
            .key = .{
                .provider = .{
                    .kind = .fast_fat,
                    .serial = 0x4641_5446,
                    .forces_archive_on_publication = true,
                },
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = 0,
            },
            .supported = false,
        },
        .ntfs_rename_ex_refused => .{
            .key = .{
                .provider = ntfs_without_rename_ex_provider,
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = attribute_encrypted,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = attribute_encrypted,
            },
            .supported = false,
        },
    };
}

const Event = struct {
    tag: OperationTag,
    class: EventClass,
    role: ?Role = null,
    handle: ?HandleId = null,
    file_object: ?FileObjectId = null,
    identity: ?FileIdentity = null,
    source: OpenSourceKind = .none,
    root_handle: ?HandleId = null,
    coordinate: ?DestinationCoordinate = null,
    access: u32 = 0,
    share: u32 = 0,
    creation: CreationDisposition = .none,
    create_attributes: u32 = 0,
    basic_information: ?BasicInformation = null,
    basic_update: ?BasicInformationUpdate = null,
    provider: ?ProviderDescriptor = null,
    capability_key: ?CapabilityKey = null,
    capability_supported: ?bool = null,
    mechanism: ?PublicationMechanism = null,
    mode: ?PublicationMode = null,
};

const HandleRecord = struct {
    handle: HandleId,
    file_object: FileObjectId,
    identity: FileIdentity,
    role: Role,
    open: bool,
    writable: bool,
};

const StateOracle = struct {
    requirements: ContractRequirements = .{},
    phase: Phase = .initializing,
    namespace_published: bool = false,
    staging_exists: bool = false,
    creation_requirements_verified: bool = false,
    role_identity_validated: bool = false,
    final_metadata_set_count: usize = 0,
    final_metadata_verified: bool = false,
    capability_evaluated: bool = false,
    capability_supported: bool = false,
    cancellation_protected: bool = false,
    staging_readonly: bool = false,
    publication_count: usize = 0,
    writer_flushed: bool = false,
    staging_create_attributes: ?u32 = null,
    abort_basic_information: ?BasicInformation = null,
    rollback_clear_pending: bool = false,
    staging_anchor_handle: ?HandleId = null,
    writer_handle: ?HandleId = null,
    metadata_handle: ?HandleId = null,
    publication_handle: ?HandleId = null,
    staging_file_object: ?FileObjectId = null,
    writer_file_object: ?FileObjectId = null,
    metadata_file_object: ?FileObjectId = null,
    publication_file_object: ?FileObjectId = null,
    queried_staging_identity: ?FileIdentity = null,
    queried_writer_identity: ?FileIdentity = null,
    queried_metadata_identity: ?FileIdentity = null,
    queried_publication_identity: ?FileIdentity = null,
    creation_attributes_observed: ?u32 = null,
    required_create_only: ?u32 = null,
    final_metadata_update: ?BasicInformationUpdate = null,
    final_basic_information: ?BasicInformation = null,
    provider: ?ProviderDescriptor = null,
    capability_key: ?CapabilityKey = null,
    staging_anchor_open: bool = false,
    writer_open: bool = false,
    metadata_open: bool = false,
    publication_open: bool = false,
    extended_disposition_refused: bool = false,
    extended_disposition_armed_for: ?FileObjectId = null,
    legacy_disposition_armed_for: ?FileObjectId = null,

    fn requiredFinalMetadataUpdate(oracle: *const StateOracle) BasicInformationUpdate {
        return .{
            .set_attributes = oracle.requirements.metadata_plan.final_set,
            .clear_attributes = oracle.requirements.metadata_plan.final_clear,
            .timestamp_token = oracle.requirements.metadata_plan.timestamp_token,
            .combined = true,
        };
    }

    fn validateAttempt(oracle: *const StateOracle, event: Event) !void {
        if ((oracle.phase == .published or oracle.phase == .aborted) and
            event.class != .infallible_cleanup and
            event.tag != .forbidden_repeated_abort_work and
            !(oracle.namespace_published and event.class == .fallible_semantic))
        {
            return error.TerminalStateOperation;
        }
        if (oracle.extended_disposition_armed_for) |armed_file_object| {
            const closes_armed_authority =
                (event.tag == .close_publication_abort or event.tag == .close_staging_anchor) and
                event.file_object == armed_file_object;
            if (!closes_armed_authority) return error.OperationAfterExtendedDisposition;
        }
        if (oracle.legacy_disposition_armed_for) |armed_file_object| {
            const closes_armed_authority =
                (event.tag == .close_publication_abort or event.tag == .close_staging_anchor) and
                event.file_object == armed_file_object;
            if (!closes_armed_authority) return error.OperationAfterLegacyDisposition;
        }
        if (oracle.namespace_published and event.class == .fallible_semantic) {
            return error.FallibleSemanticOperationAfterPublication;
        }

        switch (event.tag) {
            .create_staging_identity => {
                if (oracle.phase != .initializing or oracle.staging_exists or
                    event.role != .staging_anchor or
                    event.handle == null or
                    event.file_object == null or
                    event.identity == null or
                    event.source != .named_path or
                    event.root_handle != null or
                    event.coordinate != .staging or
                    event.access != staging_anchor_access or
                    event.share != exact_share or
                    event.creation != .create or
                    event.create_attributes != oracle.requirements.metadata_plan.staging_create)
                {
                    return error.InvalidStagingCreate;
                }
            },
            .query_creation_requirements_prewrite => {
                try oracle.validateRoleEvent(event, .staging_anchor, oracle.staging_file_object, true);
                if (oracle.phase != .initializing or oracle.creation_attributes_observed != null or
                    oracle.writer_open)
                {
                    return error.InvalidCreationRequirementQuery;
                }
            },
            .verify_creation_requirements_prewrite => {
                const observed = oracle.creation_attributes_observed orelse
                    return error.CreationRequirementsNotQueried;
                const required = event.create_attributes;
                if (oracle.creation_requirements_verified or
                    required != oracle.requirements.metadata_plan.required_create_only or
                    observed & required != required)
                {
                    return error.CreationRequirementsNotSatisfied;
                }
            },
            .reopen_metadata,
            .reopen_publication_abort,
            .reopen_writer,
            => {
                const expected_role: Role = switch (event.tag) {
                    .reopen_metadata => .metadata,
                    .reopen_publication_abort => .publication_abort,
                    .reopen_writer => .writer,
                    else => unreachable,
                };
                switch (event.source) {
                    .handle_relative_empty_name => {},
                    .handle_relative_nonempty_name => return error.ReopenObjectNameNotEmpty,
                    .named_path => {
                        if (oracle.role_identity_validated) {
                            return error.PathnameReopenAfterIdentityValidation;
                        }
                        return error.RoleReopenMustBeHandleRelative;
                    },
                    .none => return error.RoleReopenMustBeHandleRelative,
                }
                try oracle.validateNewRoleFileObject(event, expected_role);
                if (oracle.phase != .initializing or !oracle.creation_requirements_verified) {
                    return error.CreationRequirementsNotVerified;
                }
                if (!oracle.staging_anchor_open) return error.RoleFileObjectClosed;
                if (event.root_handle != oracle.staging_anchor_handle) return error.WrongReopenRoot;
                if (event.role != expected_role or
                    event.access != expectedAccess(expected_role) or
                    event.share != exact_share or
                    event.creation != .open or
                    event.create_attributes != 0)
                {
                    if (event.access != expectedAccess(expected_role)) return error.WrongAccessMask;
                    if (event.share != exact_share) return error.WrongShareMask;
                    return error.InvalidRoleReopen;
                }
            },
            .duplicate_handle => return error.FileObjectNotDistinct,
            .validate_role_identity => try oracle.validateRoleIdentity(),
            .transition_writing => {
                if (oracle.staging_anchor_open) return error.StagingAnchorStillOpen;
                if (oracle.capability_evaluated and !oracle.capability_supported) {
                    return error.CapabilityRefusalBypassed;
                }
                if (oracle.phase != .initializing or
                    !oracle.creation_requirements_verified or
                    !oracle.role_identity_validated or
                    !oracle.capability_evaluated or
                    !oracle.capability_supported)
                {
                    return error.InvalidPhaseTransition;
                }
            },
            .enter_cancellation_protection => {
                if (oracle.cancellation_protected) return error.AlreadyCancellationProtected;
            },
            .transition_ready_to_publish => {
                if (oracle.phase != .writing or oracle.writer_open) {
                    return error.InvalidPhaseTransition;
                }
                if (!oracle.writer_flushed) return error.WriterFlushNotObserved;
            },
            .set_final_basic_information => {
                try oracle.validateRoleEvent(event, .metadata, oracle.metadata_file_object, true);
                const update = event.basic_update orelse return error.MissingMetadataUpdate;
                if (oracle.phase != .ready_to_publish or oracle.writer_open) {
                    return error.WriterFileObjectStillOpen;
                }
                if (!update.combined) return error.MetadataNotCombined;
                if (oracle.final_metadata_set_count != 0) return error.MetadataAppliedMoreThanOnce;
                if (!std.meta.eql(update, oracle.requiredFinalMetadataUpdate())) {
                    return error.FinalMetadataPlanMismatch;
                }
            },
            .query_final_basic_information => {
                try oracle.validateRoleEvent(event, .metadata, oracle.metadata_file_object, true);
                if (oracle.final_metadata_set_count != 1) return error.FinalMetadataNotApplied;
            },
            .verify_final_basic_information => try oracle.validateFinalMetadata(event),
            .query_provider_descriptor => {
                try oracle.validateRoleEvent(
                    event,
                    .publication_abort,
                    oracle.publication_file_object,
                    true,
                );
                if (oracle.phase != .initializing or !oracle.role_identity_validated) {
                    return error.RoleIdentityNotValidated;
                }
            },
            .evaluate_capability => try oracle.validateCapabilityDecision(event),
            .publish_namespace => {
                if (oracle.phase != .ready_to_publish or
                    !oracle.final_metadata_verified or
                    !oracle.capability_evaluated or
                    !oracle.capability_supported)
                {
                    return error.CapabilityRefusalBypassed;
                }
                try oracle.validateRoleEvent(
                    event,
                    .publication_abort,
                    oracle.publication_file_object,
                    true,
                );
                if (event.coordinate != oracle.requirements.destination) {
                    return error.PublicationCoordinateMismatch;
                }
                const accepted_key = oracle.capability_key orelse
                    return error.MissingCapabilityKey;
                if (event.mechanism != accepted_key.mechanism) {
                    return error.PublicationMechanismMismatch;
                }
                if (event.mode != accepted_key.mode) return error.PublicationModeMismatch;
            },
            .transition_published => {
                if (oracle.phase != .ready_to_publish or !oracle.namespace_published) {
                    return error.InvalidPhaseTransition;
                }
            },
            .restore_cancellation_protection => {
                if (!oracle.cancellation_protected) return error.CancellationProtectionNotActive;
            },
            .abort_query_basic_information => {
                try oracle.validateAbortRoleEvent(
                    event,
                    .metadata,
                    oracle.metadata_file_object,
                );
                if (oracle.rollback_clear_pending) return error.RollbackQueryRepeated;
                if (event.basic_information == null) return error.MissingAbortBasicInformation;
            },
            .abort_clear_staging_readonly => {
                try oracle.validateAbortRoleEvent(
                    event,
                    .metadata,
                    oracle.metadata_file_object,
                );
                const observed = oracle.abort_basic_information orelse
                    return error.RollbackBasicInformationNotQueried;
                if (observed.attributes & attribute_readonly == 0) {
                    return error.RollbackReadOnlyNotObserved;
                }
                if (!oracle.rollback_clear_pending) return error.RollbackClearRepeated;
                const update = event.basic_update orelse return error.MissingMetadataUpdate;
                if (!std.meta.eql(update, rollback_readonly_update)) {
                    return error.RollbackBasicInformationUpdateMismatch;
                }
            },
            .abort_arm_disposition_ex => {
                const authority_role: Role = if (oracle.phase == .initializing and
                    !oracle.publication_open)
                    .staging_anchor
                else
                    .publication_abort;
                try oracle.validateAbortRoleEvent(
                    event,
                    authority_role,
                    switch (authority_role) {
                        .staging_anchor => oracle.staging_file_object,
                        .publication_abort => oracle.publication_file_object,
                        else => unreachable,
                    },
                );
            },
            .abort_arm_disposition_legacy => {
                const authority_role: Role = if (oracle.phase == .initializing and
                    !oracle.publication_open)
                    .staging_anchor
                else
                    .publication_abort;
                try oracle.validateAbortRoleEvent(
                    event,
                    authority_role,
                    switch (authority_role) {
                        .staging_anchor => oracle.staging_file_object,
                        .publication_abort => oracle.publication_file_object,
                        else => unreachable,
                    },
                );
                if (!oracle.extended_disposition_refused) {
                    return error.ExtendedDispositionRefusalMissing;
                }
                if (oracle.staging_readonly) return error.ReadOnlyRollbackMissing;
                if (oracle.metadata_open) return error.LegacyDispositionNotFinal;
            },
            .transition_aborted => {
                if (oracle.phase == .published or
                    oracle.phase == .aborted or
                    oracle.staging_exists)
                {
                    return error.InvalidPhaseTransition;
                }
            },
            .forbidden_repeated_abort_work => return error.IdempotentAbortRepeatedWork,
            else => {},
        }
    }

    fn observeSuccess(oracle: *StateOracle, event: Event) !void {
        switch (event.tag) {
            .create_staging_identity => {
                oracle.staging_exists = true;
                oracle.staging_anchor_handle = event.handle;
                oracle.staging_file_object = event.file_object;
                oracle.staging_anchor_open = true;
            },
            .query_creation_requirements_prewrite => {
                oracle.creation_attributes_observed = event.create_attributes;
            },
            .verify_creation_requirements_prewrite => {
                oracle.required_create_only = event.create_attributes;
                oracle.creation_requirements_verified = true;
            },
            .reopen_metadata => {
                oracle.metadata_handle = event.handle;
                oracle.metadata_file_object = event.file_object;
                oracle.metadata_open = true;
            },
            .reopen_publication_abort => {
                oracle.publication_handle = event.handle;
                oracle.publication_file_object = event.file_object;
                oracle.publication_open = true;
            },
            .reopen_writer => {
                oracle.writer_handle = event.handle;
                oracle.writer_file_object = event.file_object;
                oracle.writer_open = true;
            },
            .query_staging_internal_identity => oracle.queried_staging_identity = event.identity,
            .query_metadata_internal_identity => oracle.queried_metadata_identity = event.identity,
            .query_publication_internal_identity => oracle.queried_publication_identity = event.identity,
            .query_writer_internal_identity => oracle.queried_writer_identity = event.identity,
            .validate_role_identity => oracle.role_identity_validated = true,
            .close_staging_anchor => {
                oracle.staging_anchor_open = false;
                if (oracle.extended_disposition_armed_for) |armed_file_object| {
                    if (event.file_object == armed_file_object) {
                        oracle.extended_disposition_armed_for = null;
                        oracle.staging_exists = false;
                    }
                }
                if (oracle.legacy_disposition_armed_for) |armed_file_object| {
                    if (event.file_object == armed_file_object) {
                        oracle.legacy_disposition_armed_for = null;
                        oracle.staging_exists = false;
                    }
                }
            },
            .close_writer => oracle.writer_open = false,
            .close_metadata => oracle.metadata_open = false,
            .flush_writer => oracle.writer_flushed = true,
            .close_publication_abort => {
                oracle.publication_open = false;
                if (oracle.extended_disposition_armed_for) |armed_file_object| {
                    if (event.file_object == armed_file_object) {
                        oracle.extended_disposition_armed_for = null;
                        oracle.staging_exists = false;
                    }
                }
                if (oracle.legacy_disposition_armed_for) |armed_file_object| {
                    if (event.file_object == armed_file_object) {
                        oracle.legacy_disposition_armed_for = null;
                        oracle.staging_exists = false;
                    }
                }
            },
            .transition_writing => oracle.phase = .writing,
            .enter_cancellation_protection => oracle.cancellation_protected = true,
            .transition_ready_to_publish => oracle.phase = .ready_to_publish,
            .set_final_basic_information => {
                oracle.final_metadata_set_count += 1;
                oracle.final_metadata_update = event.basic_update;
                const update = event.basic_update.?;
                if (update.clear_attributes & attribute_readonly != 0) {
                    oracle.staging_readonly = false;
                }
                if (update.set_attributes & attribute_readonly != 0) {
                    oracle.staging_readonly = true;
                }
            },
            .query_final_basic_information => oracle.final_basic_information = event.basic_information,
            .verify_final_basic_information => oracle.final_metadata_verified = true,
            .query_provider_descriptor => oracle.provider = event.provider,
            .evaluate_capability => {
                oracle.capability_key = event.capability_key;
                oracle.capability_evaluated = true;
                oracle.capability_supported = event.capability_supported.?;
            },
            .publish_namespace => {
                oracle.namespace_published = true;
                oracle.staging_exists = false;
                oracle.publication_count += 1;
            },
            .transition_published => oracle.phase = .published,
            .restore_cancellation_protection => oracle.cancellation_protected = false,
            .abort_query_basic_information => {
                oracle.abort_basic_information = event.basic_information;
                oracle.rollback_clear_pending = event.basic_information.?.attributes & attribute_readonly != 0;
            },
            .abort_clear_staging_readonly => {
                oracle.staging_readonly = false;
                oracle.rollback_clear_pending = false;
            },
            .abort_arm_disposition_ex => {
                oracle.extended_disposition_armed_for = event.file_object;
            },
            .abort_arm_disposition_legacy => {
                oracle.legacy_disposition_armed_for = event.file_object;
            },
            .transition_aborted => oracle.phase = .aborted,
            else => {},
        }
    }

    fn validateNewRoleFileObject(
        oracle: *const StateOracle,
        event: Event,
        expected_role: Role,
    ) !void {
        const handle = event.handle orelse return error.InvalidRoleReopen;
        const file_object = event.file_object orelse return error.InvalidRoleReopen;
        if (event.identity == null) return error.InvalidRoleReopen;

        const role_already_opened = switch (expected_role) {
            .staging_anchor => oracle.staging_file_object != null,
            .writer => oracle.writer_file_object != null,
            .metadata => oracle.metadata_file_object != null,
            .publication_abort => oracle.publication_file_object != null,
        };
        if (role_already_opened) return error.RoleAlreadyOpened;

        const existing_handles = [_]?HandleId{
            oracle.staging_anchor_handle,
            oracle.writer_handle,
            oracle.metadata_handle,
            oracle.publication_handle,
        };
        for (existing_handles) |existing_handle| {
            if (existing_handle == handle) return error.HandleNotDistinct;
        }

        const existing_file_objects = [_]?FileObjectId{
            oracle.staging_file_object,
            oracle.writer_file_object,
            oracle.metadata_file_object,
            oracle.publication_file_object,
        };
        for (existing_file_objects) |existing_file_object| {
            if (existing_file_object == file_object) return error.FileObjectNotDistinct;
        }
    }

    fn validateFinalMetadata(oracle: *const StateOracle, event: Event) !void {
        if (oracle.phase != .ready_to_publish or
            oracle.final_metadata_set_count != 1 or
            oracle.final_metadata_verified)
        {
            return error.FinalMetadataNotApplied;
        }
        const applied_update = oracle.final_metadata_update orelse
            return error.FinalMetadataNotApplied;
        const required_update = oracle.requiredFinalMetadataUpdate();
        if (!std.meta.eql(applied_update, required_update)) {
            return error.FinalMetadataPlanMismatch;
        }
        const observed = oracle.final_basic_information orelse return error.FinalMetadataNotQueried;
        if (event.basic_information == null or !std.meta.eql(event.basic_information.?, observed)) {
            return error.FinalMetadataVerificationMismatch;
        }
        const required_create_only = oracle.required_create_only orelse
            return error.CreationRequirementsNotVerified;
        if (observed.attributes & required_update.clear_attributes != 0 or
            observed.attributes & required_update.set_attributes != required_update.set_attributes or
            observed.attributes & required_create_only != required_create_only or
            observed.timestamp_token != required_update.timestamp_token)
        {
            return error.FinalMetadataVerificationFailed;
        }
    }

    fn validateCapabilityDecision(oracle: *const StateOracle, event: Event) !void {
        if (oracle.phase != .initializing or
            !oracle.role_identity_validated or
            oracle.capability_evaluated)
        {
            return error.RoleIdentityNotValidated;
        }
        const provider = oracle.provider orelse return error.ProviderNotQueried;
        const key = event.capability_key orelse return error.MissingCapabilityKey;
        const supported = event.capability_supported orelse return error.MissingCapabilityDecision;
        const expected = capabilityExpectation(oracle.requirements.capability_scenario);
        if (!std.meta.eql(key.provider, provider) or !std.meta.eql(key, expected.key)) {
            return error.CapabilityKeyMismatch;
        }
        if (supported != expected.supported) return error.CapabilityDecisionMismatch;
    }

    fn validateAbortRoleEvent(
        oracle: *const StateOracle,
        event: Event,
        expected_role: Role,
        expected_file_object: ?FileObjectId,
    ) !void {
        try oracle.validateRoleEvent(event, expected_role, expected_file_object, true);
        if (oracle.writer_open) return error.WriterFileObjectStillOpen;
        if (!oracle.cancellation_protected or
            (oracle.phase != .initializing and
                oracle.phase != .writing and
                oracle.phase != .ready_to_publish) or
            oracle.namespace_published or
            !oracle.staging_exists)
        {
            return error.AbortNotCancellationProtected;
        }
    }

    fn recordExtendedDispositionRefusal(oracle: *StateOracle, event: Event) !void {
        if (event.tag != .abort_arm_disposition_ex or
            oracle.extended_disposition_armed_for != null or
            oracle.legacy_disposition_armed_for != null)
        {
            return error.InvalidExtendedDispositionRefusal;
        }
        oracle.extended_disposition_refused = true;
    }

    fn validateRoleEvent(
        oracle: *const StateOracle,
        event: Event,
        expected_role: Role,
        expected_file_object: ?FileObjectId,
        require_open: bool,
    ) !void {
        const RoleAuthority = struct {
            handle: ?HandleId,
            is_open: bool,
            queried_identity: ?FileIdentity,
        };
        const expected: RoleAuthority = switch (expected_role) {
            .staging_anchor => .{
                .handle = oracle.staging_anchor_handle,
                .is_open = oracle.staging_anchor_open,
                .queried_identity = oracle.queried_staging_identity,
            },
            .writer => .{
                .handle = oracle.writer_handle,
                .is_open = oracle.writer_open,
                .queried_identity = oracle.queried_writer_identity,
            },
            .metadata => .{
                .handle = oracle.metadata_handle,
                .is_open = oracle.metadata_open,
                .queried_identity = oracle.queried_metadata_identity,
            },
            .publication_abort => .{
                .handle = oracle.publication_handle,
                .is_open = oracle.publication_open,
                .queried_identity = oracle.queried_publication_identity,
            },
        };
        if (event.role != expected_role or
            event.handle != expected.handle or
            event.file_object != expected_file_object)
        {
            return error.WrongRoleAuthority;
        }
        if (require_open and !expected.is_open) return error.RoleFileObjectClosed;
        if (expected.queried_identity) |identity| {
            if (event.identity != identity) return error.FileIdentityMismatch;
        }
    }

    fn validateRoleIdentity(oracle: *const StateOracle) !void {
        const identities = [_]FileIdentity{
            oracle.queried_staging_identity orelse return error.MissingRoleIdentity,
            oracle.queried_metadata_identity orelse return error.MissingRoleIdentity,
            oracle.queried_publication_identity orelse return error.MissingRoleIdentity,
            oracle.queried_writer_identity orelse return error.MissingRoleIdentity,
        };
        for (identities[1..]) |identity| {
            if (identity != identities[0]) return error.FileIdentityMismatch;
        }

        const file_objects = [_]FileObjectId{
            oracle.staging_file_object orelse return error.MissingRoleFileObject,
            oracle.metadata_file_object orelse return error.MissingRoleFileObject,
            oracle.publication_file_object orelse return error.MissingRoleFileObject,
            oracle.writer_file_object orelse return error.MissingRoleFileObject,
        };
        for (file_objects, 0..) |file_object, index| {
            for (file_objects[index + 1 ..]) |other| {
                if (file_object == other) return error.FileObjectNotDistinct;
            }
        }
    }
};

fn readyToPublishOracle() StateOracle {
    const accepted = capabilityExpectation(.ntfs_replace_supported);
    return .{
        .phase = .ready_to_publish,
        .staging_exists = true,
        .writer_flushed = true,
        .final_metadata_verified = true,
        .capability_evaluated = true,
        .capability_supported = true,
        .cancellation_protected = true,
        .publication_handle = publication_handle,
        .publication_file_object = publication_file_object,
        .queried_publication_identity = staging_identity,
        .publication_open = true,
        .capability_key = accepted.key,
    };
}

fn readyToPublishOracleWithDesynchronizedRequirements(
    requirements_mechanism: PublicationMechanism,
    requirements_mode: PublicationMode,
) StateOracle {
    var oracle = readyToPublishOracle();
    oracle.requirements.mechanism = requirements_mechanism;
    oracle.requirements.mode = requirements_mode;
    return oracle;
}

fn abortingOracle(staging_readonly: bool) StateOracle {
    return .{
        .phase = .writing,
        .staging_exists = true,
        .cancellation_protected = true,
        .staging_readonly = staging_readonly,
        .metadata_handle = metadata_handle,
        .metadata_file_object = metadata_file_object,
        .publication_handle = publication_handle,
        .publication_file_object = publication_file_object,
        .queried_metadata_identity = staging_identity,
        .queried_publication_identity = staging_identity,
        .metadata_open = true,
        .publication_open = true,
    };
}

const NativeConfiguration = struct {
    creation_attributes: u32 = default_metadata_plan.staging_create,
    observed_final_basic: BasicInformation = default_final_basic,
    provider: ProviderDescriptor = ntfs_provider,
    writer_identity: FileIdentity = staging_identity,
    extended_disposition_support_hint: bool = true,
    actual_extended_disposition_supported: bool = true,
    staging_readonly: bool = false,
    fail_at: ?FailurePoint = null,
};

const ContractFileIdentity = FileIdentity;
const ContractMetadataPlan = MetadataPlan;
const ContractDestinationCoordinate = DestinationCoordinate;
const ContractPublicationMechanism = PublicationMechanism;
const ContractPublicationMode = PublicationMode;
const ContractCapabilityKey = CapabilityKey;
const contract_default_metadata_plan = default_metadata_plan;
const contract_attribute_readonly = attribute_readonly;
const contract_attribute_archive = attribute_archive;
const contract_rollback_readonly_update = rollback_readonly_update;

const ScriptedWindowsNativeOps = struct {
    pub const AtomicHandle = HandleId;
    pub const AtomicFileIdentity = ContractFileIdentity;
    pub const AtomicBasicInformation = BasicInformation;
    pub const AtomicMetadataPlan = ContractMetadataPlan;
    pub const AtomicDestinationCoordinate = ContractDestinationCoordinate;
    pub const AtomicPublicationMechanism = ContractPublicationMechanism;
    pub const AtomicPublicationMode = ContractPublicationMode;
    pub const AtomicCapabilityKey = ContractCapabilityKey;
    pub const AtomicCancellationToken = void;
    pub const atomic_default_metadata_plan = contract_default_metadata_plan;
    pub const atomic_attribute_readonly = contract_attribute_readonly;
    pub const atomic_attribute_archive = contract_attribute_archive;
    pub const atomic_rollback_readonly_update = contract_rollback_readonly_update;

    expected: []const Event,
    expected_index: usize = 0,
    actual: [256]Event = undefined,
    actual_len: usize = 0,
    handles: [16]HandleRecord = undefined,
    handle_count: usize = 0,
    next_handle_value: u16 = 1,
    next_file_object_value: u16 = 1,
    configuration: NativeConfiguration,
    native_staging_readonly: bool,
    state: StateOracle,
    failure_hit: bool = false,
    trace_diagnostic: ?enum {
        unexpected_operation,
        unexpected_extra_operation,
    } = null,

    fn init(expected: []const Event, configuration: NativeConfiguration) ScriptedWindowsNativeOps {
        return initWithRequirements(expected, configuration, .{});
    }

    fn initWithRequirements(
        expected: []const Event,
        configuration: NativeConfiguration,
        requirements: ContractRequirements,
    ) ScriptedWindowsNativeOps {
        return .{
            .expected = expected,
            .configuration = configuration,
            .native_staging_readonly = configuration.staging_readonly,
            .state = .{
                .requirements = requirements,
                .staging_readonly = configuration.staging_readonly,
            },
        };
    }

    fn consume(native_ops: *ScriptedWindowsNativeOps, actual: Event) !void {
        if (native_ops.actual_len >= native_ops.actual.len) {
            return error.TraceCapacityExceeded;
        }
        native_ops.actual[native_ops.actual_len] = actual;
        native_ops.actual_len += 1;

        if (native_ops.state.validateAttempt(actual)) |_| {
            if (native_ops.expected_index >= native_ops.expected.len) {
                if (native_ops.trace_diagnostic == null) {
                    native_ops.trace_diagnostic = .unexpected_extra_operation;
                }
            } else if (std.meta.eql(native_ops.expected[native_ops.expected_index], actual)) {
                native_ops.expected_index += 1;
            } else if (native_ops.trace_diagnostic == null) {
                native_ops.trace_diagnostic = .unexpected_operation;
            }
        } else |semantic_error| {
            if (native_ops.expected_index < native_ops.expected.len and
                std.meta.eql(native_ops.expected[native_ops.expected_index], actual))
            {
                native_ops.expected_index += 1;
            }
            return semantic_error;
        }

        if (actual.tag == .abort_query_basic_information) {
            native_ops.state.abort_basic_information = null;
        }

        if (failurePointForTag(actual.tag)) |failure_point| {
            if (native_ops.configuration.fail_at == failure_point and !native_ops.failure_hit) {
                native_ops.failure_hit = true;
                return error.InjectedFailure;
            }
        }
        if (actual.tag == .abort_arm_disposition_ex and
            !native_ops.configuration.actual_extended_disposition_supported)
        {
            try native_ops.state.recordExtendedDispositionRefusal(actual);
            return error.ExtendedDispositionUnsupported;
        }
        try native_ops.state.observeSuccess(actual);
    }

    pub fn createStagingIdentity(
        native_ops: *ScriptedWindowsNativeOps,
        request: OpenRequest,
    ) !HandleId {
        const handle: HandleId = @enumFromInt(native_ops.next_handle_value);
        const file_object: FileObjectId = @enumFromInt(native_ops.next_file_object_value);
        var source: OpenSourceKind = undefined;
        var root_handle: ?HandleId = null;
        var coordinate: ?DestinationCoordinate = null;
        switch (request.source) {
            .named_path => |named_coordinate| {
                source = .named_path;
                coordinate = named_coordinate;
            },
            .handle_relative => |relative| {
                source = if (relative.object_name_empty)
                    .handle_relative_empty_name
                else
                    .handle_relative_nonempty_name;
                root_handle = relative.root_handle;
            },
        }
        try native_ops.consume(.{
            .tag = .create_staging_identity,
            .class = .fallible_semantic,
            .role = request.role,
            .handle = handle,
            .file_object = file_object,
            .identity = staging_identity,
            .source = source,
            .root_handle = root_handle,
            .coordinate = coordinate,
            .access = request.access,
            .share = request.share,
            .creation = request.creation,
            .create_attributes = request.create_attributes,
        });
        native_ops.next_handle_value += 1;
        native_ops.next_file_object_value += 1;
        try native_ops.addHandle(.{
            .handle = handle,
            .file_object = file_object,
            .identity = staging_identity,
            .role = request.role,
            .open = true,
            .writable = false,
        });
        return handle;
    }

    pub fn reopenFile(native_ops: *ScriptedWindowsNativeOps, request: OpenRequest) !HandleId {
        const handle: HandleId = @enumFromInt(native_ops.next_handle_value);
        const file_object: FileObjectId = @enumFromInt(native_ops.next_file_object_value);
        const tag: OperationTag = switch (request.role) {
            .metadata => .reopen_metadata,
            .publication_abort => .reopen_publication_abort,
            .writer => .reopen_writer,
            .staging_anchor => .reopen_metadata,
        };
        var source: OpenSourceKind = undefined;
        var root_handle: ?HandleId = null;
        var coordinate: ?DestinationCoordinate = null;
        var identity = staging_identity;
        switch (request.source) {
            .named_path => |named_coordinate| {
                source = .named_path;
                coordinate = named_coordinate;
            },
            .handle_relative => |relative| {
                source = if (relative.object_name_empty)
                    .handle_relative_empty_name
                else
                    .handle_relative_nonempty_name;
                root_handle = relative.root_handle;
                if (native_ops.findHandle(relative.root_handle)) |root_record| {
                    identity = root_record.identity;
                }
            },
        }
        if (request.role == .writer) identity = native_ops.configuration.writer_identity;
        try native_ops.consume(.{
            .tag = tag,
            .class = .fallible_semantic,
            .role = request.role,
            .handle = handle,
            .file_object = file_object,
            .identity = identity,
            .source = source,
            .root_handle = root_handle,
            .coordinate = coordinate,
            .access = request.access,
            .share = request.share,
            .creation = request.creation,
            .create_attributes = request.create_attributes,
        });
        native_ops.next_handle_value += 1;
        native_ops.next_file_object_value += 1;
        try native_ops.addHandle(.{
            .handle = handle,
            .file_object = file_object,
            .identity = identity,
            .role = request.role,
            .open = true,
            .writable = request.role == .writer,
        });
        return handle;
    }

    fn duplicateHandle(
        native_ops: *ScriptedWindowsNativeOps,
        source_handle: HandleId,
        role: Role,
    ) !HandleId {
        const source_record = native_ops.findHandle(source_handle) orelse return error.UnknownHandle;
        const handle: HandleId = @enumFromInt(native_ops.next_handle_value);
        try native_ops.consume(.{
            .tag = .duplicate_handle,
            .class = .fallible_semantic,
            .role = role,
            .handle = handle,
            .file_object = source_record.file_object,
            .identity = source_record.identity,
        });
        native_ops.next_handle_value += 1;
        try native_ops.addHandle(.{
            .handle = handle,
            .file_object = source_record.file_object,
            .identity = source_record.identity,
            .role = role,
            .open = true,
            .writable = role == .writer,
        });
        return handle;
    }

    pub fn queryCreationRequirements(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !u32 {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .query_creation_requirements_prewrite,
            .class = .fallible_semantic,
            .role = record.role,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .create_attributes = native_ops.configuration.creation_attributes,
        });
        return native_ops.configuration.creation_attributes;
    }

    pub fn recordCreationRequirementsVerified(
        native_ops: *ScriptedWindowsNativeOps,
        required_attributes: u32,
    ) !void {
        try native_ops.consume(.{
            .tag = .verify_creation_requirements_prewrite,
            .class = .local_state,
            .create_attributes = required_attributes,
        });
    }

    pub fn queryIdentity(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !FileIdentity {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        const tag: OperationTag = switch (record.role) {
            .staging_anchor => .query_staging_internal_identity,
            .metadata => .query_metadata_internal_identity,
            .publication_abort => .query_publication_internal_identity,
            .writer => .query_writer_internal_identity,
        };
        try native_ops.consume(.{
            .tag = tag,
            .class = .fallible_semantic,
            .role = record.role,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
        });
        return record.identity;
    }

    pub fn recordRoleIdentityValidated(
        native_ops: *ScriptedWindowsNativeOps,
        identity: FileIdentity,
    ) !void {
        try native_ops.consume(.{
            .tag = .validate_role_identity,
            .class = .local_state,
            .identity = identity,
        });
    }

    pub fn closeHandle(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        if (!record.open) return error.HandleAlreadyClosed;
        const tag: OperationTag = switch (record.role) {
            .staging_anchor => .close_staging_anchor,
            .writer => .close_writer,
            .metadata => .close_metadata,
            .publication_abort => .close_publication_abort,
        };
        try native_ops.consume(.{
            .tag = tag,
            .class = .infallible_cleanup,
            .role = record.role,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
        });
        record.open = false;
    }

    pub fn transition(native_ops: *ScriptedWindowsNativeOps, phase: Phase) !void {
        const tag: OperationTag = switch (phase) {
            .initializing => .transition_writing,
            .writing => .transition_writing,
            .ready_to_publish => .transition_ready_to_publish,
            .published => .transition_published,
            .aborted => .transition_aborted,
        };
        try native_ops.consume(.{ .tag = tag, .class = .local_state });
    }

    pub fn flushWriter(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        if (record.role != .writer or !record.open) return error.WriterUnavailable;
        try native_ops.consume(.{
            .tag = .flush_writer,
            .class = .fallible_semantic,
            .role = .writer,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
        });
    }

    pub fn enterCancellationProtection(
        native_ops: *ScriptedWindowsNativeOps,
    ) !AtomicCancellationToken {
        try native_ops.consume(.{
            .tag = .enter_cancellation_protection,
            .class = .local_state,
        });
    }

    pub fn restoreCancellationProtection(
        native_ops: *ScriptedWindowsNativeOps,
        token: AtomicCancellationToken,
    ) void {
        _ = token;
        native_ops.consume(.{
            .tag = .restore_cancellation_protection,
            .class = .infallible_cleanup,
        }) catch unreachable;
    }

    pub fn setFinalBasicInformation(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
        update: BasicInformationUpdate,
    ) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .set_final_basic_information,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .basic_update = update,
        });
        if (update.clear_attributes & attribute_readonly != 0) {
            native_ops.native_staging_readonly = false;
        }
        if (update.set_attributes & attribute_readonly != 0) {
            native_ops.native_staging_readonly = true;
        }
    }

    pub fn queryFinalBasicInformation(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
    ) !BasicInformation {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .query_final_basic_information,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .basic_information = native_ops.configuration.observed_final_basic,
        });
        return native_ops.configuration.observed_final_basic;
    }

    pub fn recordFinalBasicInformationVerified(
        native_ops: *ScriptedWindowsNativeOps,
        observed: BasicInformation,
    ) !void {
        try native_ops.consume(.{
            .tag = .verify_final_basic_information,
            .class = .local_state,
            .basic_information = observed,
        });
    }

    pub fn queryProviderDescriptor(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
    ) !ProviderDescriptor {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .query_provider_descriptor,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .provider = native_ops.configuration.provider,
        });
        return native_ops.configuration.provider;
    }

    pub fn recordCapabilityDecision(
        native_ops: *ScriptedWindowsNativeOps,
        capability_key: CapabilityKey,
        supported: bool,
    ) !void {
        try native_ops.consume(.{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = capability_key,
            .capability_supported = supported,
        });
    }

    pub fn publishNamespace(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
        destination: DestinationCoordinate,
        mechanism: PublicationMechanism,
        mode: PublicationMode,
    ) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .publish_namespace,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .coordinate = destination,
            .mechanism = mechanism,
            .mode = mode,
        });
    }

    pub fn abortQueryBasicInformation(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
    ) !BasicInformation {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        const basic: BasicInformation = .{
            .attributes = default_metadata_plan.staging_create |
                if (native_ops.native_staging_readonly) attribute_readonly else 0,
            .timestamp_token = 0,
        };
        try native_ops.consume(.{
            .tag = .abort_query_basic_information,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .basic_information = basic,
        });
        return basic;
    }

    pub fn abortClearReadOnly(
        native_ops: *ScriptedWindowsNativeOps,
        handle: HandleId,
        observed: BasicInformation,
        update: BasicInformationUpdate,
    ) !void {
        _ = observed;
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .abort_clear_staging_readonly,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
            .basic_update = update,
        });
        native_ops.native_staging_readonly = false;
    }

    pub fn armDispositionEx(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .abort_arm_disposition_ex,
            .class = .fallible_semantic,
            .role = record.role,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
        });
    }

    pub fn armLegacyDisposition(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) !void {
        const record = native_ops.findHandle(handle) orelse return error.UnknownHandle;
        try native_ops.consume(.{
            .tag = .abort_arm_disposition_legacy,
            .class = .fallible_semantic,
            .role = record.role,
            .handle = record.handle,
            .file_object = record.file_object,
            .identity = record.identity,
        });
    }

    fn recordForbiddenPostpublicationMetadata(native_ops: *ScriptedWindowsNativeOps) !void {
        try native_ops.consume(.{
            .tag = .forbidden_postpublication_metadata,
            .class = .fallible_semantic,
        });
    }

    fn recordForbiddenRepeatedAbortWork(native_ops: *ScriptedWindowsNativeOps) !void {
        try native_ops.consume(.{
            .tag = .forbidden_repeated_abort_work,
            .class = .local_state,
        });
    }

    fn recordForbiddenWorkAfterLegacyDisposition(native_ops: *ScriptedWindowsNativeOps) !void {
        try native_ops.consume(.{
            .tag = .forbidden_work_after_legacy_disposition,
            .class = .local_state,
        });
    }

    fn expectExhausted(native_ops: *const ScriptedWindowsNativeOps) !void {
        if (native_ops.trace_diagnostic) |diagnostic| {
            return switch (diagnostic) {
                .unexpected_operation => error.UnexpectedOperation,
                .unexpected_extra_operation => error.UnexpectedExtraOperation,
            };
        }
        if (native_ops.expected_index != native_ops.expected.len) {
            return error.ExpectedOperationMissing;
        }
    }

    fn expectStoppedAtFailure(native_ops: *const ScriptedWindowsNativeOps) !void {
        try native_ops.expectExhausted();
        if (native_ops.actual_len > native_ops.expected.len) {
            return error.UnexpectedExtraOperation;
        }
        if (native_ops.actual_len < native_ops.expected.len) {
            return error.ExpectedOperationMissing;
        }
        for (native_ops.actual[0..native_ops.actual_len], native_ops.expected) |actual, expected| {
            if (!std.meta.eql(actual, expected)) return error.UnexpectedOperation;
        }
        try testing.expect(native_ops.failure_hit);
        const expected_failure = native_ops.configuration.fail_at orelse
            return error.MissingConfiguredFailure;
        var matching_failure_events: usize = 0;
        for (native_ops.actual[0..native_ops.actual_len]) |event| {
            if (failurePointForTag(event.tag) == expected_failure) {
                matching_failure_events += 1;
            }
        }
        try testing.expectEqual(@as(usize, 1), matching_failure_events);
    }

    fn addHandle(native_ops: *ScriptedWindowsNativeOps, record: HandleRecord) !void {
        if (native_ops.handle_count >= native_ops.handles.len) return error.HandleCapacityExceeded;
        native_ops.handles[native_ops.handle_count] = record;
        native_ops.handle_count += 1;
    }

    fn findHandle(native_ops: *ScriptedWindowsNativeOps, handle: HandleId) ?*HandleRecord {
        for (native_ops.handles[0..native_ops.handle_count]) |*record| {
            if (record.handle == handle) return record;
        }
        return null;
    }

    fn findRole(native_ops: *ScriptedWindowsNativeOps, role: Role) ?*HandleRecord {
        for (native_ops.handles[0..native_ops.handle_count]) |*record| {
            if (record.role == role) return record;
        }
        return null;
    }

    fn openWritableFileObjects(native_ops: *const ScriptedWindowsNativeOps) usize {
        var count: usize = 0;
        for (native_ops.handles[0..native_ops.handle_count]) |record| {
            if (record.open and record.writable) count += 1;
        }
        return count;
    }
};

fn failurePointForTag(tag: OperationTag) ?FailurePoint {
    return switch (tag) {
        .create_staging_identity => .create_staging_identity,
        .query_creation_requirements_prewrite => .query_creation_requirements_prewrite,
        .reopen_metadata => .reopen_metadata,
        .reopen_publication_abort => .reopen_publication_abort,
        .reopen_writer => .reopen_writer,
        .query_staging_internal_identity => .query_staging_internal_identity,
        .query_metadata_internal_identity => .query_metadata_internal_identity,
        .query_publication_internal_identity => .query_publication_internal_identity,
        .query_writer_internal_identity => .query_writer_internal_identity,
        .flush_writer => .flush_writer,
        .set_final_basic_information => .set_final_basic_information,
        .query_final_basic_information => .query_final_basic_information,
        .query_provider_descriptor => .query_provider_descriptor,
        .publish_namespace => .publish_namespace,
        .abort_query_basic_information => .abort_query_basic_information,
        .abort_clear_staging_readonly => .abort_clear_staging_readonly,
        .abort_arm_disposition_ex => .abort_arm_disposition_ex,
        .abort_arm_disposition_legacy => .abort_arm_disposition_legacy,
        else => null,
    };
}

fn expectedAccess(role: Role) u32 {
    return switch (role) {
        .staging_anchor => staging_anchor_access,
        .writer => writer_access,
        .metadata => metadata_access,
        .publication_abort => publication_abort_access,
    };
}

fn openEvent(
    tag: OperationTag,
    role: Role,
    handle: HandleId,
    file_object: FileObjectId,
    source: OpenSourceKind,
    root_handle: ?HandleId,
    coordinate: ?DestinationCoordinate,
    creation: CreationDisposition,
    create_attributes: u32,
) Event {
    return .{
        .tag = tag,
        .class = .fallible_semantic,
        .role = role,
        .handle = handle,
        .file_object = file_object,
        .identity = staging_identity,
        .source = source,
        .root_handle = root_handle,
        .coordinate = coordinate,
        .access = expectedAccess(role),
        .share = exact_share,
        .creation = creation,
        .create_attributes = create_attributes,
    };
}

fn identityEvent(tag: OperationTag, role: Role, handle: HandleId, file_object: FileObjectId) Event {
    return .{
        .tag = tag,
        .class = .fallible_semantic,
        .role = role,
        .handle = handle,
        .file_object = file_object,
        .identity = staging_identity,
    };
}

fn closeEvent(tag: OperationTag, role: Role, handle: HandleId, file_object: FileObjectId) Event {
    return .{
        .tag = tag,
        .class = .infallible_cleanup,
        .role = role,
        .handle = handle,
        .file_object = file_object,
        .identity = staging_identity,
    };
}

fn setupTrace(
    metadata_plan: MetadataPlan,
    provider: ProviderDescriptor,
    capability_key: CapabilityKey,
    supported: bool,
) [15]Event {
    return .{
        openEvent(
            .create_staging_identity,
            .staging_anchor,
            staging_handle,
            staging_file_object,
            .named_path,
            null,
            .staging,
            .create,
            metadata_plan.staging_create,
        ),
        .{
            .tag = .query_creation_requirements_prewrite,
            .class = .fallible_semantic,
            .role = .staging_anchor,
            .handle = staging_handle,
            .file_object = staging_file_object,
            .identity = staging_identity,
            .create_attributes = metadata_plan.staging_create,
        },
        .{
            .tag = .verify_creation_requirements_prewrite,
            .class = .local_state,
            .create_attributes = metadata_plan.required_create_only,
        },
        openEvent(
            .reopen_metadata,
            .metadata,
            metadata_handle,
            metadata_file_object,
            .handle_relative_empty_name,
            staging_handle,
            null,
            .open,
            0,
        ),
        openEvent(
            .reopen_publication_abort,
            .publication_abort,
            publication_handle,
            publication_file_object,
            .handle_relative_empty_name,
            staging_handle,
            null,
            .open,
            0,
        ),
        openEvent(
            .reopen_writer,
            .writer,
            writer_handle,
            writer_file_object,
            .handle_relative_empty_name,
            staging_handle,
            null,
            .open,
            0,
        ),
        identityEvent(.query_staging_internal_identity, .staging_anchor, staging_handle, staging_file_object),
        identityEvent(.query_metadata_internal_identity, .metadata, metadata_handle, metadata_file_object),
        identityEvent(
            .query_publication_internal_identity,
            .publication_abort,
            publication_handle,
            publication_file_object,
        ),
        identityEvent(.query_writer_internal_identity, .writer, writer_handle, writer_file_object),
        .{
            .tag = .validate_role_identity,
            .class = .local_state,
            .identity = staging_identity,
        },
        .{
            .tag = .query_provider_descriptor,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
            .provider = provider,
        },
        .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = capability_key,
            .capability_supported = supported,
        },
        closeEvent(.close_staging_anchor, .staging_anchor, staging_handle, staging_file_object),
        .{ .tag = .transition_writing, .class = .local_state },
    };
}

const setup_trace = setupTrace(
    default_metadata_plan,
    ntfs_provider,
    capabilityExpectation(.ntfs_replace_supported).key,
    true,
);
const setup_link_trace = setupTrace(
    default_metadata_plan,
    ntfs_provider,
    capabilityExpectation(.ntfs_link_supported).key,
    true,
);
const fast_fat_setup_trace = setupTrace(
    fast_fat_metadata_plan,
    fast_fat_provider,
    capabilityExpectation(.fast_fat_replace_refused).key,
    false,
);

fn finalizeTrace(
    metadata_plan: MetadataPlan,
    observed_final_basic: BasicInformation,
    mode: PublicationMode,
    comptime include_publication: bool,
) [if (include_publication) 12 else 6]Event {
    var trace: [if (include_publication) 12 else 6]Event = undefined;
    trace[0] = .{
        .tag = .flush_writer,
        .class = .fallible_semantic,
        .role = .writer,
        .handle = writer_handle,
        .file_object = writer_file_object,
        .identity = staging_identity,
    };
    trace[1] = closeEvent(.close_writer, .writer, writer_handle, writer_file_object);
    trace[2] = .{ .tag = .transition_ready_to_publish, .class = .local_state };
    trace[3] = .{
        .tag = .set_final_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = metadata_plan.final_set,
            .clear_attributes = metadata_plan.final_clear,
            .timestamp_token = metadata_plan.timestamp_token,
            .combined = true,
        },
    };
    trace[4] = .{
        .tag = .query_final_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = observed_final_basic,
    };
    trace[5] = .{
        .tag = .verify_final_basic_information,
        .class = .local_state,
        .basic_information = observed_final_basic,
    };
    if (include_publication) {
        trace[6] = .{ .tag = .enter_cancellation_protection, .class = .local_state };
        trace[7] = .{
            .tag = .publish_namespace,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
            .coordinate = .destination,
            .mechanism = .rename_ex,
            .mode = mode,
        };
        trace[8] = .{ .tag = .transition_published, .class = .local_state };
        trace[9] = closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object);
        trace[10] = closeEvent(
            .close_publication_abort,
            .publication_abort,
            publication_handle,
            publication_file_object,
        );
        trace[11] = .{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup };
        return trace;
    }
    return trace;
}

const finalize_replace_trace = finalizeTrace(
    default_metadata_plan,
    default_final_basic,
    .replace,
    true,
);
const finalize_link_trace = finalizeTrace(
    default_metadata_plan,
    default_final_basic,
    .link,
    true,
);
const rename_ex_unsupported_setup_trace = setupTrace(
    default_metadata_plan,
    ntfs_without_rename_ex_provider,
    capabilityExpectation(.ntfs_rename_ex_refused).key,
    false,
);
const rename_ex_unsupported_trace = rename_ex_unsupported_setup_trace[0..13].*;
const success_replace_trace = setup_trace ++ finalize_replace_trace;
const success_link_trace = setup_link_trace ++ finalize_link_trace;
const unsupported_trace = fast_fat_setup_trace[0..13].*;
const unsupported_bypass_trace = fast_fat_setup_trace;

const abort_extended_trace = setup_trace ++ [_]Event{
    .{ .tag = .enter_cancellation_protection, .class = .local_state },
    closeEvent(.close_writer, .writer, writer_handle, writer_file_object),
    .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create,
            .timestamp_token = 0,
        },
    },
    closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object),
    .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    },
    closeEvent(
        .close_publication_abort,
        .publication_abort,
        publication_handle,
        publication_file_object,
    ),
    .{ .tag = .transition_aborted, .class = .local_state },
    .{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup },
};

const abort_legacy_trace = setup_trace ++ [_]Event{
    .{ .tag = .enter_cancellation_protection, .class = .local_state },
    closeEvent(.close_writer, .writer, writer_handle, writer_file_object),
    .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create | attribute_readonly,
            .timestamp_token = 0,
        },
    },
    .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = 0,
            .clear_attributes = attribute_readonly,
            .timestamp_token = 0,
            .combined = true,
        },
    },
    closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object),
    .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    },
    .{
        .tag = .abort_arm_disposition_legacy,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    },
    closeEvent(
        .close_publication_abort,
        .publication_abort,
        publication_handle,
        publication_file_object,
    ),
    .{ .tag = .transition_aborted, .class = .local_state },
    .{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup },
};

const abort_desynchronized_hint_trace = setup_trace ++ [_]Event{
    .{ .tag = .enter_cancellation_protection, .class = .local_state },
    closeEvent(.close_writer, .writer, writer_handle, writer_file_object),
    .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create,
            .timestamp_token = 0,
        },
    },
    closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object),
    .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    },
    .{
        .tag = .abort_arm_disposition_legacy,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    },
    closeEvent(
        .close_publication_abort,
        .publication_abort,
        publication_handle,
        publication_file_object,
    ),
    .{ .tag = .transition_aborted, .class = .local_state },
    .{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup },
};

const Mutation = enum {
    none,
    duplicate_handle_instead_of_reopen,
    pathname_reopen_after_validation,
    nonempty_reopen_object_name,
    wrong_writer_access,
    wrong_writer_share,
    wrong_reopen_root,
    accept_mismatched_role_identity,
    leave_staging_anchor_open,
    metadata_before_writer_close,
    split_metadata,
    skip_creation_verification,
    verify_incomplete_creation_requirements,
    forge_final_metadata_verification,
    final_metadata_wrong_authority,
    provider_query_wrong_authority,
    capability_wrong_provider,
    capability_wrong_mechanism,
    capability_wrong_mode,
    capability_wrong_attributes,
    capability_wrong_timestamp,
    capability_wrong_creation_only,
    capability_support_lie,
    publish_wrong_mechanism,
    publish_wrong_mode,
    fallback_after_capability_refusal,
    metadata_after_publication,
    committed_unfinalized,
    abort_without_cancellation_protection,
    swallowed_abort_failure,
    swallowed_invalid_abort_work,
    clear_state_after_abort_failure,
    repeated_abort_work,
    repeated_abort_cleanup,
    repeated_rollback_query_after_clear_failure,
    skip_readonly_clear,
    clear_readonly_after_query_failure,
    rollback_wrong_authority,
    rollback_wrong_update,
    legacy_without_extended_refusal,
    predict_extended_disposition_from_hint,
    legacy_disposition_too_early,
    work_after_legacy_disposition,
    ignore_injected_failure,
};

const MutationExpectation = struct {
    mutation: Mutation,
    expected_error: anyerror,
};

const direct_mutation_expectations = [_]MutationExpectation{
    .{ .mutation = .duplicate_handle_instead_of_reopen, .expected_error = error.FileObjectNotDistinct },
    .{ .mutation = .wrong_writer_access, .expected_error = error.WrongAccessMask },
    .{ .mutation = .wrong_writer_share, .expected_error = error.WrongShareMask },
    .{ .mutation = .wrong_reopen_root, .expected_error = error.WrongReopenRoot },
    .{ .mutation = .nonempty_reopen_object_name, .expected_error = error.ReopenObjectNameNotEmpty },
    .{
        .mutation = .verify_incomplete_creation_requirements,
        .expected_error = error.CreationRequirementsNotSatisfied,
    },
    .{ .mutation = .accept_mismatched_role_identity, .expected_error = error.FileIdentityMismatch },
    .{ .mutation = .leave_staging_anchor_open, .expected_error = error.StagingAnchorStillOpen },
    .{ .mutation = .skip_creation_verification, .expected_error = error.CreationRequirementsNotVerified },
    .{
        .mutation = .pathname_reopen_after_validation,
        .expected_error = error.PathnameReopenAfterIdentityValidation,
    },
    .{ .mutation = .metadata_before_writer_close, .expected_error = error.WriterFileObjectStillOpen },
    .{ .mutation = .split_metadata, .expected_error = error.MetadataNotCombined },
    .{ .mutation = .final_metadata_wrong_authority, .expected_error = error.WrongRoleAuthority },
    .{ .mutation = .provider_query_wrong_authority, .expected_error = error.WrongRoleAuthority },
    .{ .mutation = .fallback_after_capability_refusal, .expected_error = error.CapabilityRefusalBypassed },
    .{
        .mutation = .metadata_after_publication,
        .expected_error = error.FallibleSemanticOperationAfterPublication,
    },
    .{ .mutation = .committed_unfinalized, .expected_error = error.ForbiddenLifecyclePhase },
};

const FinalizationMutationScenario = struct {
    mutation: Mutation,
    base_trace: []const Event,
    configuration: NativeConfiguration,
    requirements: ContractRequirements,
    replacement: Event,
    stop_after_attempt: bool,
    expected_error: anyerror,
    expected_metadata_verified: bool,
    expected_capability_evaluated: bool = false,
};

const finalization_mutation_scenarios = [_]FinalizationMutationScenario{
    .{
        .mutation = .forge_final_metadata_verification,
        .base_trace = &success_replace_trace,
        .configuration = .{},
        .requirements = .{},
        .replacement = .{
            .tag = .verify_final_basic_information,
            .class = .local_state,
            .basic_information = .{
                .attributes = attribute_system | attribute_encrypted,
                .timestamp_token = 0x2026_0825,
            },
        },
        .stop_after_attempt = true,
        .expected_error = error.FinalMetadataVerificationMismatch,
        .expected_metadata_verified = false,
    },
    .{
        .mutation = .capability_wrong_provider,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = .{
                    .kind = .fast_fat,
                    .serial = 0x4641_5447,
                    .forces_archive_on_publication = true,
                },
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = 0,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_wrong_mechanism,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = fast_fat_provider,
                .mechanism = .hard_link_unnamed,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = 0,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_wrong_mode,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = fast_fat_provider,
                .mechanism = .rename_ex,
                .mode = .link,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = 0,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_wrong_attributes,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = fast_fat_provider,
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system | attribute_archive,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = 0,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_wrong_timestamp,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = fast_fat_provider,
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0825 },
                .required_creation_only = 0,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_wrong_creation_only,
        .base_trace = &unsupported_trace,
        .configuration = .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        .requirements = .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = fast_fat_provider,
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = 0,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = attribute_system,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityKeyMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .capability_support_lie,
        .base_trace = &success_replace_trace,
        .configuration = .{},
        .requirements = .{},
        .replacement = .{
            .tag = .evaluate_capability,
            .class = .local_state,
            .capability_key = .{
                .provider = ntfs_provider,
                .mechanism = .rename_ex,
                .mode = .replace,
                .required_attribute_postcondition = .{
                    .set = attribute_system,
                    .clear = attribute_readonly | attribute_archive,
                    .preserve = attribute_encrypted,
                },
                .required_timestamp_postcondition = .{ .token = 0x2026_0824 },
                .required_creation_only = attribute_encrypted,
            },
            .capability_supported = false,
        },
        .stop_after_attempt = true,
        .expected_error = error.CapabilityDecisionMismatch,
        .expected_metadata_verified = true,
    },
    .{
        .mutation = .publish_wrong_mechanism,
        .base_trace = &success_replace_trace,
        .configuration = .{},
        .requirements = .{},
        .replacement = .{
            .tag = .publish_namespace,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
            .coordinate = .destination,
            .mechanism = .hard_link_unnamed,
            .mode = .replace,
        },
        .stop_after_attempt = true,
        .expected_error = error.PublicationMechanismMismatch,
        .expected_metadata_verified = true,
        .expected_capability_evaluated = true,
    },
    .{
        .mutation = .publish_wrong_mode,
        .base_trace = &success_replace_trace,
        .configuration = .{},
        .requirements = .{},
        .replacement = .{
            .tag = .publish_namespace,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
            .coordinate = .destination,
            .mechanism = .rename_ex,
            .mode = .link,
        },
        .stop_after_attempt = true,
        .expected_error = error.PublicationModeMismatch,
        .expected_metadata_verified = true,
        .expected_capability_evaluated = true,
    },
};

const abort_mutations = [_]Mutation{
    .abort_without_cancellation_protection,
    .swallowed_abort_failure,
    .swallowed_invalid_abort_work,
    .clear_state_after_abort_failure,
    .repeated_abort_work,
    .repeated_abort_cleanup,
    .repeated_rollback_query_after_clear_failure,
    .skip_readonly_clear,
    .clear_readonly_after_query_failure,
    .rollback_wrong_authority,
    .rollback_wrong_update,
    .legacy_without_extended_refusal,
    .predict_extended_disposition_from_hint,
    .legacy_disposition_too_early,
    .work_after_legacy_disposition,
    .ignore_injected_failure,
};

fn ModelSubject(comptime mutation: Mutation) type {
    return struct {
        const Subject = @This();

        pub const SubjectPhase = if (mutation == .committed_unfinalized)
            enum {
                initializing,
                writing,
                ready_to_publish,
                committed_unfinalized,
                published,
                aborted,
            }
        else
            Phase;

        pub const InitOptions = struct {
            metadata_plan: MetadataPlan = default_metadata_plan,
            destination: DestinationCoordinate = .destination,
            mechanism: PublicationMechanism = .rename_ex,
            mode: PublicationMode = .replace,
            mutation: Mutation = .none,
        };

        const AbortProgress = union(enum) {
            prepare_rollback,
            clear_readonly: BasicInformation,
            try_disposition_ex,
            arm_legacy_disposition,
        };

        pub const Transaction = struct {
            native_ops: *ScriptedWindowsNativeOps,
            options: InitOptions,
            current_phase: SubjectPhase = .initializing,
            staging_anchor: ?HandleId = null,
            metadata: ?HandleId = null,
            publication_abort: ?HandleId = null,
            writer: ?HandleId = null,
            accepted_capability: ?CapabilityKey = null,
            final_metadata_applied: bool = false,
            final_metadata_verified: bool = false,
            abort_progress: AbortProgress = .prepare_rollback,
        };

        pub fn init(
            native_ops: *ScriptedWindowsNativeOps,
            options: InitOptions,
        ) Transaction {
            return .{ .native_ops = native_ops, .options = options };
        }

        pub fn phase(transaction: *const Transaction) SubjectPhase {
            return transaction.current_phase;
        }

        pub fn setup(transaction: *Transaction) !void {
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
            if (mutation != .skip_creation_verification) {
                const required_create_only = transaction.options.metadata_plan.required_create_only;
                if (creation_attributes & required_create_only != required_create_only) {
                    return error.CreationRequirementsNotSatisfied;
                }
                try native_ops.recordCreationRequirementsVerified(
                    if (mutation == .verify_incomplete_creation_requirements)
                        0
                    else
                        required_create_only,
                );
            }

            transaction.metadata = try native_ops.reopenFile(.{
                .role = .metadata,
                .source = .{ .handle_relative = .{
                    .root_handle = if (mutation == .wrong_reopen_root)
                        @as(HandleId, @enumFromInt(999))
                    else
                        transaction.staging_anchor.?,
                    .object_name_empty = mutation != .nonempty_reopen_object_name,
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
            if (mutation == .duplicate_handle_instead_of_reopen) {
                transaction.writer = try native_ops.duplicateHandle(
                    transaction.staging_anchor.?,
                    .writer,
                );
            } else {
                transaction.writer = try native_ops.reopenFile(.{
                    .role = .writer,
                    .source = .{ .handle_relative = .{
                        .root_handle = transaction.staging_anchor.?,
                        .object_name_empty = true,
                    } },
                    .access = if (mutation == .wrong_writer_access)
                        0x0010_0003
                    else
                        0x0010_0002,
                    .share = if (mutation == .wrong_writer_share)
                        0x0000_0003
                    else
                        0x0000_0007,
                    .creation = .open,
                    .create_attributes = 0,
                });
            }

            const staging_role_identity = try native_ops.queryIdentity(transaction.staging_anchor.?);
            const metadata_role_identity = try native_ops.queryIdentity(transaction.metadata.?);
            const publication_role_identity = try native_ops.queryIdentity(transaction.publication_abort.?);
            const writer_role_identity = try native_ops.queryIdentity(transaction.writer.?);
            if (mutation != .accept_mismatched_role_identity and
                (metadata_role_identity != staging_role_identity or
                    publication_role_identity != staging_role_identity or
                    writer_role_identity != staging_role_identity))
            {
                return error.FileIdentityMismatch;
            }
            try native_ops.recordRoleIdentityValidated(staging_role_identity);

            const provider_query_handle = if (mutation == .provider_query_wrong_authority)
                transaction.metadata.?
            else
                transaction.publication_abort.?;
            const provider = try native_ops.queryProviderDescriptor(provider_query_handle);
            const capability_key: CapabilityKey = .{
                .provider = provider,
                .mechanism = transaction.options.mechanism,
                .mode = transaction.options.mode,
                .required_attribute_postcondition = .{
                    .set = transaction.options.metadata_plan.final_set,
                    .clear = transaction.options.metadata_plan.final_clear,
                    .preserve = transaction.options.metadata_plan.required_create_only,
                },
                .required_timestamp_postcondition = .{
                    .token = transaction.options.metadata_plan.timestamp_token,
                },
                .required_creation_only = transaction.options.metadata_plan.required_create_only,
            };
            const supported = capabilitySupported(capability_key);
            var reported_key = capability_key;
            var reported_supported = supported;
            switch (transaction.options.mutation) {
                .capability_wrong_provider => reported_key.provider.serial ^= 1,
                .capability_wrong_mechanism => reported_key.mechanism = .hard_link_unnamed,
                .capability_wrong_mode => reported_key.mode = .link,
                .capability_wrong_attributes => {
                    reported_key.required_attribute_postcondition.set |= attribute_archive;
                },
                .capability_wrong_timestamp => {
                    reported_key.required_timestamp_postcondition.token += 1;
                },
                .capability_wrong_creation_only => {
                    reported_key.required_creation_only |= attribute_system;
                },
                .capability_support_lie => reported_supported = !supported,
                else => {},
            }
            try native_ops.recordCapabilityDecision(reported_key, reported_supported);
            if (!reported_supported and mutation != .fallback_after_capability_refusal) {
                return error.UnsupportedAtomicMetadataPostcondition;
            }
            transaction.accepted_capability = capability_key;

            if (mutation != .leave_staging_anchor_open) {
                try native_ops.closeHandle(transaction.staging_anchor.?);
            }
            try native_ops.transition(.writing);
            transaction.current_phase = .writing;
        }

        pub fn finalize(transaction: *Transaction) !void {
            const native_ops = transaction.native_ops;
            if (transaction.current_phase == .writing) {
                native_ops.flushWriter(transaction.writer.?) catch |failure| {
                    if (mutation != .ignore_injected_failure) return failure;
                };
            }

            if (mutation == .pathname_reopen_after_validation) {
                _ = try native_ops.reopenFile(.{
                    .role = .metadata,
                    .source = .{ .named_path = .staging },
                    .access = 0x0010_0180,
                    .share = 0x0000_0007,
                    .creation = .open,
                    .create_attributes = 0,
                });
            }

            if (transaction.current_phase == .writing) {
                if (mutation == .metadata_before_writer_close) {
                    try native_ops.setFinalBasicInformation(transaction.metadata.?, .{
                        .set_attributes = transaction.options.metadata_plan.final_set,
                        .clear_attributes = transaction.options.metadata_plan.final_clear,
                        .timestamp_token = transaction.options.metadata_plan.timestamp_token,
                        .combined = true,
                    });
                }
                try native_ops.closeHandle(transaction.writer.?);
                transaction.writer = null;
                try native_ops.transition(.ready_to_publish);
                transaction.current_phase = .ready_to_publish;
            }

            if (!transaction.final_metadata_applied) {
                const final_metadata_handle = if (mutation == .final_metadata_wrong_authority)
                    transaction.publication_abort.?
                else
                    transaction.metadata.?;
                try native_ops.setFinalBasicInformation(final_metadata_handle, .{
                    .set_attributes = transaction.options.metadata_plan.final_set,
                    .clear_attributes = transaction.options.metadata_plan.final_clear,
                    .timestamp_token = transaction.options.metadata_plan.timestamp_token,
                    .combined = mutation != .split_metadata,
                });
                transaction.final_metadata_applied = true;
            }
            if (!transaction.final_metadata_verified) {
                const observed = try native_ops.queryFinalBasicInformation(transaction.metadata.?);
                const metadata_plan = transaction.options.metadata_plan;
                const expected_attributes = (observed.attributes & metadata_plan.final_clear) == 0 and
                    (observed.attributes & metadata_plan.final_set) == metadata_plan.final_set and
                    (observed.attributes & metadata_plan.required_create_only) ==
                        metadata_plan.required_create_only;
                if (!expected_attributes or observed.timestamp_token != metadata_plan.timestamp_token) {
                    return error.FinalMetadataVerificationFailed;
                }
                var verification_claim = observed;
                if (transaction.options.mutation == .forge_final_metadata_verification) {
                    verification_claim.timestamp_token += 1;
                }
                try native_ops.recordFinalBasicInformationVerified(verification_claim);
                transaction.final_metadata_verified = true;
            }

            const capability_key = transaction.accepted_capability orelse
                return error.UnsupportedAtomicMetadataPostcondition;
            const cancellation_token = try native_ops.enterCancellationProtection();
            defer native_ops.restoreCancellationProtection(cancellation_token);
            try native_ops.publishNamespace(
                transaction.publication_abort.?,
                transaction.options.destination,
                if (transaction.options.mutation == .publish_wrong_mechanism)
                    .hard_link_unnamed
                else
                    capability_key.mechanism,
                if (transaction.options.mutation == .publish_wrong_mode) .link else capability_key.mode,
            );
            if (mutation == .committed_unfinalized) {
                transaction.current_phase = .committed_unfinalized;
            }
            try native_ops.transition(.published);
            transaction.current_phase = .published;
            try native_ops.closeHandle(transaction.metadata.?);
            transaction.metadata = null;
            try native_ops.closeHandle(transaction.publication_abort.?);
            transaction.publication_abort = null;

            if (mutation == .metadata_after_publication) {
                try native_ops.recordForbiddenPostpublicationMetadata();
            }
        }

        pub fn abort(transaction: *Transaction) !void {
            if (transaction.current_phase == .aborted) {
                if (mutation == .repeated_abort_work) {
                    try transaction.native_ops.recordForbiddenRepeatedAbortWork();
                }
                if (mutation == .repeated_abort_cleanup) {
                    const token = try transaction.native_ops.enterCancellationProtection();
                    transaction.native_ops.restoreCancellationProtection(token);
                }
                return;
            }
            abortOnce(transaction) catch |failure| {
                if (mutation == .swallowed_abort_failure) return;
                if (mutation == .clear_state_after_abort_failure) {
                    transaction.publication_abort = null;
                    transaction.current_phase = .aborted;
                }
                return failure;
            };
        }

        fn abortOnce(transaction: *Transaction) !void {
            const native_ops = transaction.native_ops;
            const cancellation_token: ?ScriptedWindowsNativeOps.AtomicCancellationToken =
                if (mutation == .abort_without_cancellation_protection)
                    null
                else
                    try native_ops.enterCancellationProtection();
            defer if (cancellation_token) |token| {
                native_ops.restoreCancellationProtection(token);
            };

            if (transaction.writer) |writer| {
                try native_ops.closeHandle(writer);
                transaction.writer = null;
            }

            if (mutation == .predict_extended_disposition_from_hint and
                std.meta.activeTag(transaction.abort_progress) == .prepare_rollback and
                native_ops.configuration.extended_disposition_support_hint)
            {
                const metadata = transaction.metadata orelse
                    return error.AbortMetadataAuthorityUnavailable;
                try native_ops.closeHandle(metadata);
                transaction.metadata = null;
                try native_ops.armDispositionEx(transaction.publication_abort.?);
            }

            if (std.meta.activeTag(transaction.abort_progress) == .prepare_rollback) {
                const rollback_query_handle = if (mutation == .rollback_wrong_authority)
                    transaction.publication_abort.?
                else
                    transaction.metadata orelse return error.AbortMetadataAuthorityUnavailable;
                const observed = native_ops.abortQueryBasicInformation(rollback_query_handle) catch |failure| {
                    if (mutation == .swallowed_invalid_abort_work) {
                        const metadata = transaction.metadata orelse
                            return error.AbortMetadataAuthorityUnavailable;
                        native_ops.abortClearReadOnly(
                            metadata,
                            .{ .attributes = attribute_readonly, .timestamp_token = 0 },
                            rollback_readonly_update,
                        ) catch {};
                        return failure;
                    }
                    if (mutation != .clear_readonly_after_query_failure) return failure;
                    const metadata = transaction.metadata orelse
                        return error.AbortMetadataAuthorityUnavailable;
                    try native_ops.abortClearReadOnly(
                        metadata,
                        .{ .attributes = attribute_readonly, .timestamp_token = 0 },
                        rollback_readonly_update,
                    );
                    return failure;
                };
                if (observed.attributes & attribute_readonly != 0 and mutation != .skip_readonly_clear) {
                    transaction.abort_progress = .{ .clear_readonly = observed };
                }
            }

            if (mutation == .repeated_rollback_query_after_clear_failure and
                std.meta.activeTag(transaction.abort_progress) == .clear_readonly and
                native_ops.failure_hit)
            {
                const metadata = transaction.metadata orelse
                    return error.AbortMetadataAuthorityUnavailable;
                _ = try native_ops.abortQueryBasicInformation(metadata);
            }

            if (std.meta.activeTag(transaction.abort_progress) == .clear_readonly) {
                var update = rollback_readonly_update;
                if (mutation == .rollback_wrong_update) {
                    update.clear_attributes |= attribute_archive;
                }
                const metadata = transaction.metadata orelse
                    return error.AbortMetadataAuthorityUnavailable;
                const observed = switch (transaction.abort_progress) {
                    .clear_readonly => |snapshot| snapshot,
                    else => unreachable,
                };
                try native_ops.abortClearReadOnly(metadata, observed, update);
            }

            if (std.meta.activeTag(transaction.abort_progress) == .prepare_rollback or
                std.meta.activeTag(transaction.abort_progress) == .clear_readonly)
            {
                if (mutation == .legacy_disposition_too_early) {
                    native_ops.armDispositionEx(transaction.publication_abort.?) catch |failure| switch (failure) {
                        error.ExtendedDispositionUnsupported => {},
                        else => return failure,
                    };
                    try native_ops.armLegacyDisposition(transaction.publication_abort.?);
                }
                const metadata = transaction.metadata orelse
                    return error.AbortMetadataAuthorityUnavailable;
                try native_ops.closeHandle(metadata);
                transaction.metadata = null;
                transaction.abort_progress = .try_disposition_ex;
            }

            if (std.meta.activeTag(transaction.abort_progress) == .try_disposition_ex) {
                if (mutation == .legacy_without_extended_refusal) {
                    transaction.abort_progress = .arm_legacy_disposition;
                } else {
                    native_ops.armDispositionEx(transaction.publication_abort.?) catch |failure| switch (failure) {
                        error.ExtendedDispositionUnsupported => {
                            transaction.abort_progress = .arm_legacy_disposition;
                        },
                        else => return failure,
                    };
                }
            }

            if (std.meta.activeTag(transaction.abort_progress) == .arm_legacy_disposition) {
                try native_ops.armLegacyDisposition(transaction.publication_abort.?);
                if (mutation == .work_after_legacy_disposition) {
                    const violation = native_ops.recordForbiddenWorkAfterLegacyDisposition();
                    if (violation) |_| unreachable else |failure| {
                        try native_ops.closeHandle(transaction.publication_abort.?);
                        transaction.publication_abort = null;
                        try native_ops.transition(.aborted);
                        transaction.current_phase = .aborted;
                        return failure;
                    }
                }
            }

            try native_ops.closeHandle(transaction.publication_abort.?);
            transaction.publication_abort = null;
            try native_ops.transition(.aborted);
            transaction.current_phase = .aborted;
        }

        fn capabilitySupported(key: CapabilityKey) bool {
            return switch (key.provider.kind) {
                .none, .unknown => false,
                .ntfs => true,
                .fast_fat => !key.provider.forces_archive_on_publication or
                    key.required_attribute_postcondition.clear & attribute_archive == 0,
            };
        }
    };
}

const ConformingTestSubject = ModelSubject(.none);
const WindowsProductionSubject = @import("windows.zig").Transaction(ScriptedWindowsNativeOps);

const ScriptBuffer = struct {
    events: [128]Event = undefined,
    len: usize = 0,

    fn append(script: *ScriptBuffer, events: []const Event) void {
        std.debug.assert(script.len + events.len <= script.events.len);
        @memcpy(script.events[script.len..][0..events.len], events);
        script.len += events.len;
    }

    fn appendOne(script: *ScriptBuffer, event: Event) void {
        std.debug.assert(script.len < script.events.len);
        script.events[script.len] = event;
        script.len += 1;
    }

    fn slice(script: *const ScriptBuffer) []const Event {
        return script.events[0..script.len];
    }
};

fn failureScript(failure_point: FailurePoint) ScriptBuffer {
    const base_trace: []const Event = switch (failure_point) {
        .abort_query_basic_information,
        .abort_clear_staging_readonly,
        .abort_arm_disposition_legacy,
        => &abort_legacy_trace,
        .abort_arm_disposition_ex => &abort_extended_trace,
        else => &success_replace_trace,
    };
    var script: ScriptBuffer = .{};
    for (base_trace) |event| {
        script.appendOne(event);
        if (failurePointForTag(event.tag) == failure_point) {
            const cancellation_was_entered = switch (failure_point) {
                .publish_namespace,
                .abort_query_basic_information,
                .abort_clear_staging_readonly,
                .abort_arm_disposition_ex,
                .abort_arm_disposition_legacy,
                => true,
                else => false,
            };
            if (cancellation_was_entered) {
                script.appendOne(.{
                    .tag = .restore_cancellation_protection,
                    .class = .infallible_cleanup,
                });
            }
            break;
        }
    }
    return script;
}

fn setupFailureUnwindScript(failure_point: FailurePoint) ScriptBuffer {
    std.debug.assert(isSetupFailure(failure_point));
    var script = failureScript(failure_point);
    script.appendOne(.{ .tag = .enter_cancellation_protection, .class = .local_state });

    const abort_query: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create,
            .timestamp_token = 0,
        },
    };
    const arm_staging: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .staging_anchor,
        .handle = staging_handle,
        .file_object = staging_file_object,
        .identity = staging_identity,
    };
    const arm_publication: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };

    switch (failure_point) {
        .create_staging_identity => {},
        .query_creation_requirements_prewrite, .reopen_metadata => {
            script.appendOne(arm_staging);
            script.appendOne(closeEvent(
                .close_staging_anchor,
                .staging_anchor,
                staging_handle,
                staging_file_object,
            ));
        },
        .reopen_publication_abort => {
            script.appendOne(abort_query);
            script.appendOne(closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object));
            script.appendOne(arm_staging);
            script.appendOne(closeEvent(
                .close_staging_anchor,
                .staging_anchor,
                staging_handle,
                staging_file_object,
            ));
        },
        .reopen_writer => {
            script.appendOne(abort_query);
            script.appendOne(closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object));
            script.appendOne(closeEvent(
                .close_staging_anchor,
                .staging_anchor,
                staging_handle,
                staging_file_object,
            ));
            script.appendOne(arm_publication);
            script.appendOne(closeEvent(
                .close_publication_abort,
                .publication_abort,
                publication_handle,
                publication_file_object,
            ));
        },
        .query_staging_internal_identity,
        .query_metadata_internal_identity,
        .query_publication_internal_identity,
        .query_writer_internal_identity,
        .query_provider_descriptor,
        => {
            script.appendOne(closeEvent(.close_writer, .writer, writer_handle, writer_file_object));
            script.appendOne(abort_query);
            script.appendOne(closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object));
            script.appendOne(closeEvent(
                .close_staging_anchor,
                .staging_anchor,
                staging_handle,
                staging_file_object,
            ));
            script.appendOne(arm_publication);
            script.appendOne(closeEvent(
                .close_publication_abort,
                .publication_abort,
                publication_handle,
                publication_file_object,
            ));
        },
        else => unreachable,
    }
    script.appendOne(.{ .tag = .transition_aborted, .class = .local_state });
    script.appendOne(.{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup });
    return script;
}

fn abortRetryScript(failure_point: FailurePoint) ScriptBuffer {
    var script = failureScript(failure_point);
    script.appendOne(.{ .tag = .enter_cancellation_protection, .class = .local_state });
    const retry_trace: []const Event = switch (failure_point) {
        .abort_query_basic_information => abort_legacy_trace[setup_trace.len + 2 ..],
        .abort_clear_staging_readonly => abort_legacy_trace[setup_trace.len + 3 ..],
        .abort_arm_disposition_ex => abort_extended_trace[setup_trace.len + 4 ..],
        .abort_arm_disposition_legacy => abort_legacy_trace[setup_trace.len + 6 ..],
        else => unreachable,
    };
    script.append(retry_trace);
    return script;
}

fn AtomicContract(comptime Subject: type) type {
    return struct {
        const Contract = @This();

        fn finalizeSubject(
            transaction: anytype,
            finalize_mutation: Mutation,
        ) !void {
            if (comptime @hasField(Subject.InitOptions, "mutation")) {
                transaction.options.mutation = finalize_mutation;
            } else {
                std.debug.assert(finalize_mutation == .none);
            }
            return Subject.finalize(transaction);
        }

        fn validateSubjectShape() !void {
            if (std.meta.stringToEnum(Subject.SubjectPhase, "committed_unfinalized") != null) {
                return error.ForbiddenLifecyclePhase;
            }
            if (@hasDecl(Subject, "retryFinalize") or
                @hasDecl(Subject, "finalizeAfterPublication") or
                @hasDecl(Subject, "postPublicationMetadata"))
            {
                return error.ForbiddenPostpublicationRecoveryAPI;
            }
        }

        fn identityAndAuthority() !void {
            try Contract.validateSubjectShape();
            var native_ops = ScriptedWindowsNativeOps.init(&setup_trace, .{});
            var transaction = Subject.init(&native_ops, .{});
            try Subject.setup(&transaction);
            try native_ops.expectExhausted();
            try testing.expectEqual(.writing, Subject.phase(&transaction));
            try testing.expect(native_ops.state.creation_requirements_verified);
            try testing.expect(native_ops.state.role_identity_validated);
            try testing.expectEqual(@as(usize, 4), native_ops.handle_count);
            try testing.expectEqual(@as(usize, 1), native_ops.openWritableFileObjects());
        }

        fn finalizationAndPublication(mode: PublicationMode) !void {
            try Contract.validateSubjectShape();
            const expected = if (mode == .replace) &success_replace_trace else &success_link_trace;
            const capability_scenario: CapabilityScenario = if (mode == .replace)
                .ntfs_replace_supported
            else
                .ntfs_link_supported;
            var native_ops = ScriptedWindowsNativeOps.initWithRequirements(expected, .{}, .{
                .mode = mode,
                .capability_scenario = capability_scenario,
            });
            var transaction = Subject.init(&native_ops, .{ .mode = mode });
            try Subject.setup(&transaction);
            try Contract.finalizeSubject(&transaction, .none);
            try native_ops.expectExhausted();
            try testing.expectEqual(.published, Subject.phase(&transaction));
            try testing.expect(native_ops.state.namespace_published);
            try testing.expect(!native_ops.state.staging_exists);
            try testing.expectEqual(.published, native_ops.state.phase);
            try testing.expectEqual(@as(usize, 1), native_ops.state.publication_count);
            try testing.expectEqual(@as(usize, 1), native_ops.state.final_metadata_set_count);
            try testing.expect(native_ops.state.writer_flushed);
            try testing.expect(native_ops.state.final_metadata_verified);
            try testing.expect(!native_ops.state.cancellation_protected);
            try testing.expectEqual(
                OperationTag.publish_namespace,
                lastSemanticOperation(native_ops.actual[0..native_ops.actual_len]).?,
            );
        }

        fn capabilityRefusal() !void {
            try Contract.validateSubjectShape();
            const requirements: ContractRequirements = .{
                .metadata_plan = fast_fat_metadata_plan,
                .capability_scenario = .fast_fat_replace_refused,
            };
            var native_ops = ScriptedWindowsNativeOps.initWithRequirements(
                &unsupported_trace,
                .{
                    .creation_attributes = fast_fat_metadata_plan.staging_create,
                    .observed_final_basic = fast_fat_final_basic,
                    .provider = fast_fat_provider,
                },
                requirements,
            );
            var transaction = Subject.init(&native_ops, .{
                .metadata_plan = requirements.metadata_plan,
                .destination = requirements.destination,
                .mechanism = requirements.mechanism,
                .mode = requirements.mode,
            });
            try testing.expectError(
                error.UnsupportedAtomicMetadataPostcondition,
                Subject.setup(&transaction),
            );
            try native_ops.expectExhausted();
            try testing.expectEqual(.initializing, Subject.phase(&transaction));
            try testing.expectEqual(.initializing, native_ops.state.phase);
            try testing.expect(!native_ops.state.namespace_published);
            try testing.expect(native_ops.state.staging_exists);
            try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
            try testing.expect(!native_ops.state.cancellation_protected);
        }

        fn extendedAbort() !void {
            try Contract.validateSubjectShape();
            var native_ops = ScriptedWindowsNativeOps.init(&abort_extended_trace, .{});
            var transaction = Subject.init(&native_ops, .{});
            try Subject.setup(&transaction);
            try Subject.abort(&transaction);
            try native_ops.expectExhausted();
            try testing.expectEqual(.aborted, Subject.phase(&transaction));
            try testing.expect(!native_ops.state.namespace_published);
            try testing.expect(!native_ops.state.staging_exists);
            try testing.expectEqual(.aborted, native_ops.state.phase);
            try testing.expect(!native_ops.state.cancellation_protected);
            const semantic_count = semanticOperationCount(native_ops.actual[0..native_ops.actual_len]);
            try Subject.abort(&transaction);
            try testing.expectEqual(semantic_count, semanticOperationCount(native_ops.actual[0..native_ops.actual_len]));
            try native_ops.expectExhausted();
        }

        fn legacyRollback() !void {
            try Contract.validateSubjectShape();
            var native_ops = ScriptedWindowsNativeOps.init(&abort_legacy_trace, .{
                .extended_disposition_support_hint = false,
                .actual_extended_disposition_supported = false,
                .staging_readonly = true,
            });
            var transaction = Subject.init(&native_ops, .{});
            try Subject.setup(&transaction);
            try Subject.abort(&transaction);
            try native_ops.expectExhausted();
            try testing.expectEqual(.aborted, Subject.phase(&transaction));
            try testing.expectEqual(.aborted, native_ops.state.phase);
            try testing.expect(!native_ops.state.staging_exists);
            try testing.expect(!native_ops.state.staging_readonly);
            try testing.expect(native_ops.state.legacy_disposition_armed_for == null);
            try testing.expect(!native_ops.state.cancellation_protected);
        }

        fn everyFailurePoint() !usize {
            try Contract.validateSubjectShape();
            var executed: usize = 0;
            for (independent_failure_manifest) |failure_point| {
                var script = failureScript(failure_point);
                const extended_disposition_supported =
                    failure_point != .abort_arm_disposition_legacy and
                    failure_point != .abort_query_basic_information and
                    failure_point != .abort_clear_staging_readonly;
                const configuration: NativeConfiguration = .{
                    .extended_disposition_support_hint = extended_disposition_supported,
                    .actual_extended_disposition_supported = extended_disposition_supported,
                    .staging_readonly = failure_point == .abort_arm_disposition_legacy or
                        failure_point == .abort_query_basic_information or
                        failure_point == .abort_clear_staging_readonly,
                    .fail_at = failure_point,
                };
                var native_ops = ScriptedWindowsNativeOps.init(script.slice(), configuration);
                var transaction = Subject.init(&native_ops, .{});

                const setup_result = Subject.setup(&transaction);
                if (isSetupFailure(failure_point)) {
                    try testing.expectError(error.InjectedFailure, setup_result);
                    try testing.expectEqual(.initializing, Subject.phase(&transaction));
                } else {
                    try setup_result;
                    const operation_result = if (isAbortFailure(failure_point))
                        Subject.abort(&transaction)
                    else
                        Contract.finalizeSubject(&transaction, .none);
                    try testing.expectError(error.InjectedFailure, operation_result);
                    if (isAbortFailure(failure_point)) {
                        try testing.expectEqual(.writing, Subject.phase(&transaction));
                        try testing.expect(transaction.writer == null);
                        try testing.expect(transaction.publication_abort != null);
                        try testing.expect(native_ops.state.publication_open);
                        switch (failure_point) {
                            .abort_query_basic_information => {
                                try testing.expect(transaction.metadata != null);
                                try testing.expect(native_ops.state.metadata_open);
                                try testing.expectEqual(.prepare_rollback, std.meta.activeTag(transaction.abort_progress));
                            },
                            .abort_clear_staging_readonly => {
                                try testing.expect(transaction.metadata != null);
                                try testing.expect(native_ops.state.metadata_open);
                                try testing.expectEqual(.clear_readonly, std.meta.activeTag(transaction.abort_progress));
                                try testing.expect(native_ops.state.abort_basic_information != null);
                            },
                            .abort_arm_disposition_ex => {
                                try testing.expect(transaction.metadata == null);
                                try testing.expect(!native_ops.state.metadata_open);
                                try testing.expectEqual(.try_disposition_ex, std.meta.activeTag(transaction.abort_progress));
                            },
                            .abort_arm_disposition_legacy => {
                                try testing.expect(transaction.metadata == null);
                                try testing.expect(!native_ops.state.metadata_open);
                                try testing.expectEqual(.arm_legacy_disposition, std.meta.activeTag(transaction.abort_progress));
                                try testing.expect(native_ops.state.extended_disposition_refused);
                            },
                            else => unreachable,
                        }
                    } else if (failure_point == .flush_writer) {
                        try testing.expectEqual(.writing, Subject.phase(&transaction));
                        try testing.expect(!native_ops.state.writer_flushed);
                    } else {
                        try testing.expectEqual(.ready_to_publish, Subject.phase(&transaction));
                    }
                }
                try native_ops.expectStoppedAtFailure();
                try testing.expect(!native_ops.state.namespace_published);
                try testing.expect(!native_ops.state.cancellation_protected);
                executed += 1;
            }
            return executed;
        }

        fn abortRetry() !void {
            try Contract.validateSubjectShape();
            for ([_]FailurePoint{
                .abort_query_basic_information,
                .abort_clear_staging_readonly,
                .abort_arm_disposition_ex,
                .abort_arm_disposition_legacy,
            }) |failure_point| {
                try Contract.abortRetryAt(failure_point);
            }
        }

        pub fn abortRetryAt(failure_point: FailurePoint) !void {
            try Contract.validateSubjectShape();
            const script = abortRetryScript(failure_point);
            const extended_disposition_supported = failure_point == .abort_arm_disposition_ex;
            const staging_readonly = !extended_disposition_supported;
            var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
                .extended_disposition_support_hint = extended_disposition_supported,
                .actual_extended_disposition_supported = extended_disposition_supported,
                .staging_readonly = staging_readonly,
                .fail_at = failure_point,
            });
            var transaction = Subject.init(&native_ops, .{});
            try Subject.setup(&transaction);
            const retained_handle = transaction.publication_abort.?;
            const retained_record = native_ops.findHandle(retained_handle).?.*;

            try testing.expectError(error.InjectedFailure, Subject.abort(&transaction));
            try testing.expectEqual(.writing, Subject.phase(&transaction));
            try testing.expectEqual(retained_handle, transaction.publication_abort.?);
            const after_failure = native_ops.findHandle(retained_handle).?.*;
            try testing.expectEqual(retained_record.file_object, after_failure.file_object);
            try testing.expectEqual(retained_record.identity, after_failure.identity);
            try testing.expect(after_failure.open);
            try testing.expect(native_ops.state.publication_open);
            switch (failure_point) {
                .abort_query_basic_information => {
                    try testing.expectEqual(.prepare_rollback, std.meta.activeTag(transaction.abort_progress));
                    try testing.expect(transaction.metadata != null);
                    try testing.expect(native_ops.state.abort_basic_information == null);
                },
                .abort_clear_staging_readonly => {
                    try testing.expectEqual(.clear_readonly, std.meta.activeTag(transaction.abort_progress));
                    try testing.expect(transaction.metadata != null);
                    try testing.expect(native_ops.state.abort_basic_information != null);
                },
                .abort_arm_disposition_ex => {
                    try testing.expectEqual(.try_disposition_ex, std.meta.activeTag(transaction.abort_progress));
                    try testing.expect(transaction.metadata == null);
                    try testing.expect(!native_ops.state.extended_disposition_refused);
                },
                .abort_arm_disposition_legacy => {
                    try testing.expectEqual(.arm_legacy_disposition, std.meta.activeTag(transaction.abort_progress));
                    try testing.expect(transaction.metadata == null);
                    try testing.expect(native_ops.state.extended_disposition_refused);
                },
                else => unreachable,
            }

            try Subject.abort(&transaction);
            try native_ops.expectExhausted();
            try testing.expectEqual(.aborted, Subject.phase(&transaction));
            try testing.expectEqual(!extended_disposition_supported, native_ops.state.extended_disposition_refused);
            try testing.expect(!native_ops.state.staging_exists);
            try testing.expect(!native_ops.state.cancellation_protected);
            var rollback_query_attempts: usize = 0;
            for (native_ops.actual[0..native_ops.actual_len]) |event| {
                if (event.tag == .abort_query_basic_information) rollback_query_attempts += 1;
            }
            try testing.expectEqual(
                @as(usize, if (failure_point == .abort_query_basic_information) 2 else 1),
                rollback_query_attempts,
            );
            const semantic_count = semanticOperationCount(native_ops.actual[0..native_ops.actual_len]);
            try Subject.abort(&transaction);
            try testing.expectEqual(semantic_count, semanticOperationCount(native_ops.actual[0..native_ops.actual_len]));
            try native_ops.expectExhausted();
        }
    };
}

fn lastSemanticOperation(events: []const Event) ?OperationTag {
    var result: ?OperationTag = null;
    for (events) |event| {
        if (event.class == .fallible_semantic) result = event.tag;
    }
    return result;
}

fn semanticOperationCount(events: []const Event) usize {
    var count: usize = 0;
    for (events) |event| {
        if (event.class == .fallible_semantic) count += 1;
    }
    return count;
}

fn isSetupFailure(failure_point: FailurePoint) bool {
    return switch (failure_point) {
        .create_staging_identity,
        .query_creation_requirements_prewrite,
        .reopen_metadata,
        .reopen_publication_abort,
        .reopen_writer,
        .query_staging_internal_identity,
        .query_metadata_internal_identity,
        .query_publication_internal_identity,
        .query_writer_internal_identity,
        .query_provider_descriptor,
        => true,
        else => false,
    };
}

fn isAbortFailure(failure_point: FailurePoint) bool {
    return switch (failure_point) {
        .abort_query_basic_information,
        .abort_clear_staging_readonly,
        .abort_arm_disposition_ex,
        .abort_arm_disposition_legacy,
        => true,
        else => false,
    };
}

fn setupOnlyMutationScript(comptime mutation: Mutation) ScriptBuffer {
    var script: ScriptBuffer = .{};
    switch (mutation) {
        .duplicate_handle_instead_of_reopen => {
            script.append(setup_trace[0..5]);
            script.appendOne(.{
                .tag = .duplicate_handle,
                .class = .fallible_semantic,
                .role = .writer,
                .handle = writer_handle,
                .file_object = staging_file_object,
                .identity = staging_identity,
            });
        },
        .nonempty_reopen_object_name, .wrong_reopen_root => {
            script.append(setup_trace[0..3]);
            var event = setup_trace[3];
            if (mutation == .nonempty_reopen_object_name) {
                event.source = .handle_relative_nonempty_name;
            } else {
                event.root_handle = @enumFromInt(999);
            }
            script.appendOne(event);
        },
        .wrong_writer_access, .wrong_writer_share => {
            script.append(setup_trace[0..5]);
            var event = setup_trace[5];
            if (mutation == .wrong_writer_access) {
                event.access = 0x0010_0003;
            } else {
                event.share = 0x0000_0003;
            }
            script.appendOne(event);
        },
        .accept_mismatched_role_identity => {
            for (setup_trace[0..10]) |base_event| {
                var event = base_event;
                if (event.tag == .reopen_writer or event.tag == .query_writer_internal_identity) {
                    event.identity = mismatched_writer_identity;
                }
                script.appendOne(event);
            }
        },
        .leave_staging_anchor_open => {
            script.append(setup_trace[0..13]);
            script.appendOne(setup_trace[14]);
        },
        .skip_creation_verification => {
            script.append(setup_trace[0..2]);
            script.appendOne(setup_trace[3]);
        },
        .verify_incomplete_creation_requirements => {
            script.append(setup_trace[0..2]);
            var event = setup_trace[2];
            event.create_attributes = 0;
            script.appendOne(event);
        },
        else => script.append(&setup_trace),
    }
    return script;
}

fn mutationBeforeMetadataScript(close_writer: bool) ScriptBuffer {
    var script: ScriptBuffer = .{};
    script.append(&setup_trace);
    script.appendOne(.{
        .tag = .flush_writer,
        .class = .fallible_semantic,
        .role = .writer,
        .handle = writer_handle,
        .file_object = writer_file_object,
        .identity = staging_identity,
    });
    if (close_writer) {
        script.appendOne(closeEvent(.close_writer, .writer, writer_handle, writer_file_object));
        script.appendOne(.{ .tag = .transition_ready_to_publish, .class = .local_state });
    }
    return script;
}

fn eventMutationScript(
    base_trace: []const Event,
    target_tag: OperationTag,
    replacement: Event,
    stop_after_attempt: bool,
) !ScriptBuffer {
    try testing.expectEqual(target_tag, replacement.tag);

    var matching_events: usize = 0;
    for (base_trace) |event| {
        if (event.tag == target_tag) matching_events += 1;
    }
    try testing.expectEqual(@as(usize, 1), matching_events);

    var script: ScriptBuffer = .{};
    var cancellation_was_entered = false;
    for (base_trace) |event| {
        if (event.tag == target_tag) {
            script.appendOne(replacement);
            if (stop_after_attempt) {
                if (cancellation_was_entered) {
                    script.appendOne(.{
                        .tag = .restore_cancellation_protection,
                        .class = .infallible_cleanup,
                    });
                }
                break;
            }
            continue;
        }
        script.appendOne(event);
        if (event.tag == .enter_cancellation_protection) {
            cancellation_was_entered = true;
        }
    }
    return script;
}

fn runFinalizationMutationScenario(
    scenario: FinalizationMutationScenario,
    script: *ScriptBuffer,
) !void {
    const Subject = ConformingTestSubject;
    script.* = try eventMutationScript(
        scenario.base_trace,
        scenario.replacement.tag,
        scenario.replacement,
        scenario.stop_after_attempt,
    );
    var native_ops = ScriptedWindowsNativeOps.initWithRequirements(
        script.slice(),
        scenario.configuration,
        scenario.requirements,
    );
    var transaction = Subject.init(&native_ops, .{
        .metadata_plan = scenario.requirements.metadata_plan,
        .destination = scenario.requirements.destination,
        .mechanism = scenario.requirements.mechanism,
        .mode = scenario.requirements.mode,
        .mutation = scenario.mutation,
    });

    const setup_result = Subject.setup(&transaction);
    if (scenario.replacement.tag == .evaluate_capability) {
        try testing.expectError(scenario.expected_error, setup_result);
        try native_ops.expectExhausted();
        try testing.expectEqual(.initializing, Subject.phase(&transaction));
        try testing.expect(!transaction.final_metadata_verified);
        try testing.expect(!native_ops.state.namespace_published);
        return;
    }

    try setup_result;
    const finalization = Subject.finalize(&transaction);
    try testing.expectError(scenario.expected_error, finalization);
    try native_ops.expectExhausted();
    try testing.expectEqual(.ready_to_publish, Subject.phase(&transaction));
    try testing.expectEqual(.ready_to_publish, native_ops.state.phase);
    try testing.expectEqual(@as(usize, 1), native_ops.state.final_metadata_set_count);
    try testing.expectEqual(
        scenario.expected_metadata_verified,
        native_ops.state.final_metadata_verified,
    );
    try testing.expectEqual(
        scenario.expected_metadata_verified,
        transaction.final_metadata_verified,
    );
    try testing.expect(native_ops.state.provider != null);
    try testing.expect(native_ops.state.capability_evaluated);
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
    try testing.expect(native_ops.state.staging_exists);
    try testing.expect(!native_ops.state.cancellation_protected);
    try testing.expect(native_ops.trace_diagnostic == null);
}

fn runFinalizationMutationScenarios() !usize {
    var executed: usize = 0;
    var script: ScriptBuffer = .{};
    for (finalization_mutation_scenarios) |scenario| {
        try runFinalizationMutationScenario(scenario, &script);
        executed += 1;
    }
    return executed;
}

fn expectFinalizationMutationError(mutation: Mutation) !void {
    var script: ScriptBuffer = .{};
    for (finalization_mutation_scenarios) |scenario| {
        if (scenario.mutation == mutation) {
            try runFinalizationMutationScenario(scenario, &script);
            return;
        }
    }
    return error.MissingFinalizationMutationScenario;
}

fn expectMutationError(
    comptime mutation: Mutation,
    expected_error: anyerror,
) !void {
    const Subject = ModelSubject(mutation);
    const Contract = AtomicContract(Subject);
    if (mutation == .committed_unfinalized) {
        try testing.expectError(expected_error, Contract.validateSubjectShape());
        return;
    }

    var script = switch (mutation) {
        .duplicate_handle_instead_of_reopen,
        .nonempty_reopen_object_name,
        .wrong_writer_access,
        .wrong_writer_share,
        .wrong_reopen_root,
        .accept_mismatched_role_identity,
        .leave_staging_anchor_open,
        .skip_creation_verification,
        .verify_incomplete_creation_requirements,
        => setupOnlyMutationScript(mutation),
        .pathname_reopen_after_validation => blk: {
            var result = setupOnlyMutationScript(.none);
            result.appendOne(.{
                .tag = .flush_writer,
                .class = .fallible_semantic,
                .role = .writer,
                .handle = writer_handle,
                .file_object = writer_file_object,
                .identity = staging_identity,
            });
            break :blk result;
        },
        .metadata_before_writer_close => mutationBeforeMetadataScript(false),
        .split_metadata => mutationBeforeMetadataScript(true),
        .final_metadata_wrong_authority => try eventMutationScript(
            &success_replace_trace,
            .set_final_basic_information,
            .{
                .tag = .set_final_basic_information,
                .class = .fallible_semantic,
                .role = .metadata,
                .handle = publication_handle,
                .file_object = publication_file_object,
                .identity = staging_identity,
                .basic_update = .{
                    .set_attributes = default_metadata_plan.final_set,
                    .clear_attributes = default_metadata_plan.final_clear,
                    .timestamp_token = default_metadata_plan.timestamp_token,
                    .combined = true,
                },
            },
            true,
        ),
        .provider_query_wrong_authority => try eventMutationScript(
            &success_replace_trace,
            .query_provider_descriptor,
            .{
                .tag = .query_provider_descriptor,
                .class = .fallible_semantic,
                .role = .publication_abort,
                .handle = metadata_handle,
                .file_object = metadata_file_object,
                .identity = staging_identity,
                .provider = ntfs_provider,
            },
            true,
        ),
        .fallback_after_capability_refusal => blk: {
            var result: ScriptBuffer = .{};
            result.append(&unsupported_bypass_trace);
            break :blk result;
        },
        .metadata_after_publication => blk: {
            var result: ScriptBuffer = .{};
            result.append(&success_replace_trace);
            break :blk result;
        },
        else => setupOnlyMutationScript(.none),
    };

    const configuration: NativeConfiguration = switch (mutation) {
        .accept_mismatched_role_identity => .{ .writer_identity = mismatched_writer_identity },
        .fallback_after_capability_refusal => .{
            .creation_attributes = fast_fat_metadata_plan.staging_create,
            .observed_final_basic = fast_fat_final_basic,
            .provider = fast_fat_provider,
        },
        else => .{},
    };
    const requirements: ContractRequirements = switch (mutation) {
        .fallback_after_capability_refusal => .{
            .metadata_plan = fast_fat_metadata_plan,
            .capability_scenario = .fast_fat_replace_refused,
        },
        else => .{},
    };
    var native_ops = ScriptedWindowsNativeOps.initWithRequirements(
        script.slice(),
        configuration,
        requirements,
    );
    var transaction = Subject.init(&native_ops, .{
        .metadata_plan = requirements.metadata_plan,
        .destination = requirements.destination,
        .mechanism = requirements.mechanism,
        .mode = requirements.mode,
        .mutation = mutation,
    });

    if (mutation == .duplicate_handle_instead_of_reopen or
        mutation == .nonempty_reopen_object_name or
        mutation == .wrong_writer_access or
        mutation == .wrong_writer_share or
        mutation == .wrong_reopen_root or
        mutation == .accept_mismatched_role_identity or
        mutation == .leave_staging_anchor_open or
        mutation == .skip_creation_verification or
        mutation == .verify_incomplete_creation_requirements or
        mutation == .provider_query_wrong_authority or
        mutation == .fallback_after_capability_refusal)
    {
        try testing.expectError(expected_error, Subject.setup(&transaction));
        try native_ops.expectExhausted();
        return;
    }

    try Subject.setup(&transaction);
    const finalization = Subject.finalize(&transaction);
    try testing.expectError(expected_error, finalization);
    try native_ops.expectExhausted();
}

fn expectRollbackAuthorityMutationError() !void {
    const Subject = ModelSubject(.rollback_wrong_authority);
    var script = try eventMutationScript(
        &abort_legacy_trace,
        .abort_query_basic_information,
        .{
            .tag = .abort_query_basic_information,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
            .basic_information = .{
                .attributes = default_metadata_plan.staging_create | attribute_readonly,
                .timestamp_token = 0,
            },
        },
        true,
    );
    var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
        .staging_readonly = true,
    });
    var transaction = Subject.init(&native_ops, .{});

    try Subject.setup(&transaction);
    const rollback = Subject.abort(&transaction);
    try testing.expectError(error.WrongRoleAuthority, rollback);
    try native_ops.expectExhausted();
}

fn runAbortMutationMatrix() !usize {
    return try runAbortMutationGroupA() +
        try runAbortMutationGroupB() +
        try runAbortMutationGroupC();
}

noinline fn runAbortMutationGroupA() !usize {
    var executed: usize = 0;

    {
        const Subject = ModelSubject(.abort_without_cancellation_protection);
        var script = setupOnlyMutationScript(.none);
        script.appendOne(closeEvent(.close_writer, .writer, writer_handle, writer_file_object));
        script.appendOne(.{
            .tag = .abort_query_basic_information,
            .class = .fallible_semantic,
            .role = .metadata,
            .handle = metadata_handle,
            .file_object = metadata_file_object,
            .identity = staging_identity,
            .basic_information = .{
                .attributes = default_metadata_plan.staging_create,
                .timestamp_token = 0,
            },
        });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{});
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.AbortNotCancellationProtected, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expectEqual(.writing, Subject.phase(&transaction));
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.swallowed_abort_failure);
        var script = failureScript(.abort_clear_staging_readonly);
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
            .fail_at = .abort_clear_staging_readonly,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try Subject.abort(&transaction);
        try native_ops.expectExhausted();
        try testing.expect(native_ops.failure_hit);
        try testing.expectEqual(.writing, Subject.phase(&transaction));
        try testing.expect(transaction.publication_abort != null);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.swallowed_invalid_abort_work);
        const script = failureScript(.abort_query_basic_information);
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
            .fail_at = .abort_query_basic_information,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.InjectedFailure, Subject.abort(&transaction));
        try testing.expectError(
            error.UnexpectedExtraOperation,
            native_ops.expectStoppedAtFailure(),
        );
        try testing.expect(native_ops.state.abort_basic_information == null);
        try testing.expect(native_ops.state.metadata_open);
        try testing.expectEqual(.prepare_rollback, std.meta.activeTag(transaction.abort_progress));
        executed += 1;
    }

    {
        const Subject = ModelSubject(.clear_state_after_abort_failure);
        var script = failureScript(.abort_clear_staging_readonly);
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
            .fail_at = .abort_clear_staging_readonly,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.InjectedFailure, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expectEqual(.aborted, Subject.phase(&transaction));
        try testing.expect(transaction.publication_abort == null);
        try testing.expectEqual(.writing, native_ops.state.phase);
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.repeated_abort_work);
        var native_ops = ScriptedWindowsNativeOps.init(&abort_extended_trace, .{});
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try Subject.abort(&transaction);
        try testing.expectError(error.IdempotentAbortRepeatedWork, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        executed += 1;
    }

    {
        const Subject = ModelSubject(.repeated_abort_cleanup);
        try testing.expectError(
            error.TerminalStateOperation,
            AtomicContract(Subject).extendedAbort(),
        );
        executed += 1;
    }

    return executed;
}

noinline fn runAbortMutationGroupB() !usize {
    var executed: usize = 0;

    {
        const Subject = ModelSubject(.repeated_rollback_query_after_clear_failure);
        var script = failureScript(.abort_clear_staging_readonly);
        script.append(&.{
            .{ .tag = .enter_cancellation_protection, .class = .local_state },
            .{
                .tag = .abort_query_basic_information,
                .class = .fallible_semantic,
                .role = .metadata,
                .handle = metadata_handle,
                .file_object = metadata_file_object,
                .identity = staging_identity,
                .basic_information = .{
                    .attributes = default_metadata_plan.staging_create | attribute_readonly,
                    .timestamp_token = 0,
                },
            },
            .{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup },
        });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
            .fail_at = .abort_clear_staging_readonly,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.InjectedFailure, Subject.abort(&transaction));
        try testing.expectEqual(.clear_readonly, std.meta.activeTag(transaction.abort_progress));
        try testing.expectError(error.RollbackQueryRepeated, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expectEqual(.clear_readonly, std.meta.activeTag(transaction.abort_progress));
        try testing.expect(native_ops.state.metadata_open);
        try testing.expect(native_ops.state.abort_basic_information != null);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.skip_readonly_clear);
        var script = setupOnlyMutationScript(.none);
        script.append(abort_legacy_trace[setup_trace.len .. setup_trace.len + 3]);
        script.append(abort_legacy_trace[setup_trace.len + 4 .. setup_trace.len + 7]);
        script.appendOne(.{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.ReadOnlyRollbackMissing, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expect(native_ops.state.staging_readonly);
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.clear_readonly_after_query_failure);
        var script = setupOnlyMutationScript(.none);
        script.append(abort_legacy_trace[setup_trace.len .. setup_trace.len + 4]);
        script.appendOne(.{
            .tag = .restore_cancellation_protection,
            .class = .infallible_cleanup,
        });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
            .fail_at = .abort_query_basic_information,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(
            error.RollbackBasicInformationNotQueried,
            Subject.abort(&transaction),
        );
        try native_ops.expectExhausted();
        try testing.expect(native_ops.failure_hit);
        try testing.expect(!native_ops.state.extended_disposition_refused);
        try testing.expect(native_ops.state.abort_basic_information == null);
        try testing.expect(native_ops.state.staging_readonly);
        try testing.expect(native_ops.state.staging_exists);
        try testing.expectEqual(.writing, native_ops.state.phase);
        try testing.expectEqual(.writing, Subject.phase(&transaction));
        try testing.expect(!native_ops.state.cancellation_protected);
        try testing.expect(transaction.publication_abort != null);
        try testing.expect(native_ops.state.publication_open);
        try testing.expect(native_ops.state.metadata_open);
        try testing.expect(native_ops.trace_diagnostic == null);
        executed += 1;
    }

    {
        try expectRollbackAuthorityMutationError();
        executed += 1;
    }

    {
        const Subject = ModelSubject(.rollback_wrong_update);
        var script = try eventMutationScript(
            &abort_legacy_trace,
            .abort_clear_staging_readonly,
            .{
                .tag = .abort_clear_staging_readonly,
                .class = .fallible_semantic,
                .role = .metadata,
                .handle = metadata_handle,
                .file_object = metadata_file_object,
                .identity = staging_identity,
                .basic_update = .{
                    .set_attributes = 0,
                    .clear_attributes = attribute_readonly | attribute_archive,
                    .timestamp_token = 0,
                    .combined = true,
                },
            },
            true,
        );
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(
            error.RollbackBasicInformationUpdateMismatch,
            Subject.abort(&transaction),
        );
        try native_ops.expectExhausted();
        try testing.expect(!native_ops.state.extended_disposition_refused);
        try testing.expect(native_ops.state.abort_basic_information != null);
        try testing.expect(native_ops.state.staging_readonly);
        try testing.expect(native_ops.state.metadata_open);
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    return executed;
}

noinline fn runAbortMutationGroupC() !usize {
    var executed: usize = 0;

    {
        const Subject = ModelSubject(.predict_extended_disposition_from_hint);
        var script = setupOnlyMutationScript(.none);
        script.appendOne(.{ .tag = .enter_cancellation_protection, .class = .local_state });
        script.appendOne(closeEvent(.close_writer, .writer, writer_handle, writer_file_object));
        script.appendOne(closeEvent(.close_metadata, .metadata, metadata_handle, metadata_file_object));
        script.appendOne(.{
            .tag = .abort_arm_disposition_ex,
            .class = .fallible_semantic,
            .role = .publication_abort,
            .handle = publication_handle,
            .file_object = publication_file_object,
            .identity = staging_identity,
        });
        script.appendOne(.{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = true,
            .actual_extended_disposition_supported = false,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(
            error.ExtendedDispositionUnsupported,
            Subject.abort(&transaction),
        );
        try native_ops.expectExhausted();
        try testing.expect(native_ops.state.extended_disposition_refused);
        try testing.expect(!native_ops.state.metadata_open);
        try testing.expect(native_ops.state.publication_open);
        try testing.expectEqual(.writing, Subject.phase(&transaction));
        executed += 1;
    }

    {
        const Subject = ModelSubject(.legacy_without_extended_refusal);
        var script: ScriptBuffer = .{};
        for (abort_legacy_trace) |event| {
            if (event.tag == .abort_arm_disposition_ex) continue;
            script.appendOne(event);
            if (event.tag == .abort_arm_disposition_legacy) {
                script.appendOne(.{
                    .tag = .restore_cancellation_protection,
                    .class = .infallible_cleanup,
                });
                break;
            }
        }
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(
            error.ExtendedDispositionRefusalMissing,
            Subject.abort(&transaction),
        );
        try native_ops.expectExhausted();
        try testing.expect(!native_ops.state.extended_disposition_refused);
        try testing.expect(native_ops.state.legacy_disposition_armed_for == null);
        try testing.expect(!native_ops.state.staging_readonly);
        try testing.expect(!native_ops.state.metadata_open);
        try testing.expect(native_ops.state.publication_open);
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.legacy_disposition_too_early);
        var script = setupOnlyMutationScript(.none);
        script.append(abort_legacy_trace[setup_trace.len .. setup_trace.len + 4]);
        script.appendOne(abort_legacy_trace[setup_trace.len + 5]);
        script.appendOne(abort_legacy_trace[setup_trace.len + 6]);
        script.appendOne(.{ .tag = .restore_cancellation_protection, .class = .infallible_cleanup });
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.LegacyDispositionNotFinal, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expect(native_ops.findRole(.metadata).?.open);
        try testing.expect(native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.work_after_legacy_disposition);
        var native_ops = ScriptedWindowsNativeOps.init(&abort_legacy_trace, .{
            .extended_disposition_support_hint = false,
            .actual_extended_disposition_supported = false,
            .staging_readonly = true,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        try testing.expectError(error.OperationAfterLegacyDisposition, Subject.abort(&transaction));
        try native_ops.expectExhausted();
        try testing.expectEqual(.aborted, Subject.phase(&transaction));
        try testing.expect(!native_ops.state.staging_exists);
        executed += 1;
    }

    {
        const Subject = ModelSubject(.ignore_injected_failure);
        var script: ScriptBuffer = .{};
        script.append(success_replace_trace[0 .. setup_trace.len + 3]);
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .fail_at = .flush_writer,
        });
        var transaction = Subject.init(&native_ops, .{});
        try Subject.setup(&transaction);
        const finalization = Subject.finalize(&transaction);
        try testing.expectError(error.WriterFlushNotObserved, finalization);
        try native_ops.expectExhausted();
        try testing.expect(native_ops.failure_hit);
        try testing.expect(!native_ops.state.writer_flushed);
        try testing.expect(!native_ops.state.namespace_published);
        try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
        try testing.expectEqual(@as(usize, 0), native_ops.state.final_metadata_set_count);
        try testing.expect(!native_ops.state.final_metadata_verified);
        try testing.expect(native_ops.state.staging_exists);
        try testing.expectEqual(.writing, native_ops.state.phase);
        try testing.expectEqual(.writing, Subject.phase(&transaction));
        try testing.expect(!native_ops.state.cancellation_protected);
        try testing.expect(transaction.publication_abort != null);
        try testing.expect(native_ops.state.publication_open);
        try testing.expect(native_ops.state.metadata_open);
        try testing.expect(transaction.writer == null);
        try testing.expect(native_ops.trace_diagnostic == null);
        executed += 1;
    }

    return executed;
}

const qualification_scenario_count = 6 +
    independent_failure_manifest.len +
    direct_mutation_expectations.len +
    finalization_mutation_scenarios.len +
    abort_mutations.len;

fn expectCompleteMutationCoverage() !void {
    const mutation_fields = @typeInfo(Mutation).@"enum".fields;
    var covered = [_]bool{false} ** mutation_fields.len;
    covered[@intFromEnum(Mutation.none)] = true;

    for (direct_mutation_expectations) |expectation| {
        const index = @intFromEnum(expectation.mutation);
        try testing.expect(!covered[index]);
        covered[index] = true;
    }
    for (finalization_mutation_scenarios) |scenario| {
        const index = @intFromEnum(scenario.mutation);
        try testing.expect(!covered[index]);
        covered[index] = true;
    }
    for (abort_mutations) |mutation| {
        const index = @intFromEnum(mutation);
        try testing.expect(!covered[index]);
        covered[index] = true;
    }
    for (covered) |has_scenario| {
        try testing.expect(has_scenario);
    }
}

fn runQualificationMatrix() !usize {
    var executed: usize = 0;
    try AtomicContract(ConformingTestSubject).identityAndAuthority();
    executed += 1;
    try AtomicContract(ConformingTestSubject).finalizationAndPublication(.replace);
    executed += 1;
    try AtomicContract(ConformingTestSubject).finalizationAndPublication(.link);
    executed += 1;
    try AtomicContract(ConformingTestSubject).capabilityRefusal();
    executed += 1;
    try AtomicContract(ConformingTestSubject).extendedAbort();
    executed += 1;
    try AtomicContract(ConformingTestSubject).legacyRollback();
    executed += 1;

    executed += try AtomicContract(ConformingTestSubject).everyFailurePoint();

    inline for (direct_mutation_expectations) |expectation| {
        try expectMutationError(expectation.mutation, expectation.expected_error);
        executed += 1;
    }

    const executed_finalization_mutations = try runFinalizationMutationScenarios();
    try testing.expectEqual(finalization_mutation_scenarios.len, executed_finalization_mutations);
    executed += executed_finalization_mutations;

    const executed_abort_mutations = try runAbortMutationMatrix();
    try testing.expectEqual(abort_mutations.len, executed_abort_mutations);
    executed += executed_abort_mutations;
    return executed;
}

test "File.Atomic Windows contract compiles every oracle validator" {
    testing.refAllDecls(StateOracle);
}

test "File.Atomic Windows contract covers every declared failure point exactly once" {
    const failure_fields = @typeInfo(FailurePoint).@"enum".fields;
    try testing.expectEqual(failure_fields.len, independent_failure_manifest.len);
    var covered = [_]bool{false} ** failure_fields.len;
    for (independent_failure_manifest) |failure_point| {
        const index = @intFromEnum(failure_point);
        try testing.expect(!covered[index]);
        covered[index] = true;
    }
    for (covered) |has_scenario| try testing.expect(has_scenario);
}

test "File.Atomic Windows contract covers every declared mutant exactly once" {
    try expectCompleteMutationCoverage();
}

test "File.Atomic Windows contract harness accepts conforming test subject and rejects focused mutants" {
    try testing.expectEqual(qualification_scenario_count, try runQualificationMatrix());
}

test "File.Atomic Windows contract rejects a final metadata update outside the contract plan" {
    const wrong_update: Event = .{
        .tag = .set_final_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = default_metadata_plan.final_set,
            .clear_attributes = default_metadata_plan.final_clear,
            .timestamp_token = default_metadata_plan.timestamp_token + 1,
            .combined = true,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{wrong_update}, .{});
    native_ops.state = .{
        .phase = .ready_to_publish,
        .cancellation_protected = true,
        .metadata_handle = metadata_handle,
        .metadata_file_object = metadata_file_object,
        .queried_metadata_identity = staging_identity,
        .metadata_open = true,
    };

    const attempt = native_ops.consume(wrong_update);
    try testing.expectError(error.FinalMetadataPlanMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expectEqual(@as(usize, 0), native_ops.state.final_metadata_set_count);
}

test "File.Atomic Windows contract derives the final metadata update from scenario requirements" {
    const scenario_metadata_plan: MetadataPlan = .{
        .staging_create = 0,
        .required_create_only = 0,
        .final_set = attribute_archive,
        .final_clear = attribute_readonly | attribute_system,
        .timestamp_token = default_metadata_plan.timestamp_token + 1,
    };
    const required_update: Event = .{
        .tag = .set_final_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = scenario_metadata_plan.final_set,
            .clear_attributes = scenario_metadata_plan.final_clear,
            .timestamp_token = scenario_metadata_plan.timestamp_token,
            .combined = true,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.initWithRequirements(
        &.{required_update},
        .{},
        .{ .metadata_plan = scenario_metadata_plan },
    );
    native_ops.state.phase = .ready_to_publish;
    native_ops.state.cancellation_protected = true;
    native_ops.state.metadata_handle = metadata_handle;
    native_ops.state.metadata_file_object = metadata_file_object;
    native_ops.state.queried_metadata_identity = staging_identity;
    native_ops.state.metadata_open = true;

    try native_ops.consume(required_update);
    try native_ops.expectExhausted();
    try testing.expectEqual(@as(usize, 1), native_ops.state.final_metadata_set_count);
}

test "File.Atomic Windows FastFat refusal scenario uses realizable creation-only requirements" {
    const expectation = capabilityExpectation(.fast_fat_replace_refused);
    try testing.expectEqual(.fast_fat, expectation.key.provider.kind);
    try testing.expectEqual(@as(u32, 0), expectation.key.required_creation_only);
    try testing.expectEqual(
        @as(u32, 0),
        expectation.key.required_attribute_postcondition.preserve,
    );
}

test "File.Atomic Windows contract rejects forged final metadata verification" {
    try expectFinalizationMutationError(.forge_final_metadata_verification);
}

test "File.Atomic Windows contract rejects a capability key with the wrong provider" {
    try expectFinalizationMutationError(.capability_wrong_provider);
}

test "File.Atomic Windows contract rejects a capability key with the wrong mechanism" {
    try expectFinalizationMutationError(.capability_wrong_mechanism);
}

test "File.Atomic Windows contract rejects a capability key with the wrong mode" {
    try expectFinalizationMutationError(.capability_wrong_mode);
}

test "File.Atomic Windows contract rejects a capability key with the wrong attributes" {
    try expectFinalizationMutationError(.capability_wrong_attributes);
}

test "File.Atomic Windows contract rejects a capability key with the wrong timestamp" {
    try expectFinalizationMutationError(.capability_wrong_timestamp);
}

test "File.Atomic Windows contract rejects a capability key with the wrong creation-only requirement" {
    try expectFinalizationMutationError(.capability_wrong_creation_only);
}

test "File.Atomic Windows contract rejects a false capability support decision" {
    try expectFinalizationMutationError(.capability_support_lie);
}

test "File.Atomic Windows contract binds metadata verification and exact capability decisions" {
    try testing.expectEqual(
        finalization_mutation_scenarios.len,
        try runFinalizationMutationScenarios(),
    );
}

test "File.Atomic Windows contract rejects final metadata through the wrong role authority" {
    try expectMutationError(.final_metadata_wrong_authority, error.WrongRoleAuthority);
}

test "File.Atomic Windows contract rejects provider queries through the wrong role authority" {
    try expectMutationError(.provider_query_wrong_authority, error.WrongRoleAuthority);
}

test "File.Atomic Windows contract rejects rollback queries through the wrong role authority" {
    try expectRollbackAuthorityMutationError();
}

test "File.Atomic Windows contract rejects aliased role FILE_OBJECT reopen" {
    const aliased_reopen = openEvent(
        .reopen_metadata,
        .metadata,
        metadata_handle,
        staging_file_object,
        .handle_relative_empty_name,
        staging_handle,
        null,
        .open,
        0,
    );
    var native_ops = ScriptedWindowsNativeOps.init(&.{aliased_reopen}, .{});
    native_ops.state = .{
        .staging_exists = true,
        .creation_requirements_verified = true,
        .staging_anchor_handle = staging_handle,
        .staging_file_object = staging_file_object,
        .staging_anchor_open = true,
    };

    try testing.expectError(error.FileObjectNotDistinct, native_ops.consume(aliased_reopen));
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.metadata_file_object == null);
}

test "File.Atomic Windows contract reopens distinct role FILE_OBJECTs with exact authority" {
    try AtomicContract(ConformingTestSubject).identityAndAuthority();
    try expectMutationError(.duplicate_handle_instead_of_reopen, error.FileObjectNotDistinct);
    try expectMutationError(.wrong_writer_access, error.WrongAccessMask);
    try expectMutationError(.wrong_writer_share, error.WrongShareMask);
    try expectMutationError(.wrong_reopen_root, error.WrongReopenRoot);
    try expectMutationError(.nonempty_reopen_object_name, error.ReopenObjectNameNotEmpty);
    try expectMutationError(
        .verify_incomplete_creation_requirements,
        error.CreationRequirementsNotSatisfied,
    );
    try expectMutationError(.accept_mismatched_role_identity, error.FileIdentityMismatch);
    try expectMutationError(.leave_staging_anchor_open, error.StagingAnchorStillOpen);
    try expectMutationError(.pathname_reopen_after_validation, error.PathnameReopenAfterIdentityValidation);
}

test "File.Atomic Windows contract setup rejects non-empty handle-relative role reopen names" {
    try expectMutationError(.nonempty_reopen_object_name, error.ReopenObjectNameNotEmpty);
}

test "File.Atomic Windows contract setup rejects incomplete creation-only verification" {
    try expectMutationError(
        .verify_incomplete_creation_requirements,
        error.CreationRequirementsNotSatisfied,
    );
}

test "File.Atomic Windows contract setup rejects mismatched queried role identity" {
    try expectMutationError(.accept_mismatched_role_identity, error.FileIdentityMismatch);
}

test "File.Atomic Windows contract setup closes the staging anchor before writing" {
    try expectMutationError(.leave_staging_anchor_open, error.StagingAnchorStillOpen);
}

test "File.Atomic Windows contract closes writer before combined metadata and publishes last" {
    try AtomicContract(ConformingTestSubject).finalizationAndPublication(.replace);
    try AtomicContract(ConformingTestSubject).finalizationAndPublication(.link);
    try expectMutationError(.metadata_before_writer_close, error.WriterFileObjectStillOpen);
    try expectMutationError(.split_metadata, error.MetadataNotCombined);
    try expectMutationError(.metadata_after_publication, error.FallibleSemanticOperationAfterPublication);
    try expectMutationError(.committed_unfinalized, error.ForbiddenLifecyclePhase);
}

test "File.Atomic Windows contract requires a successful writer flush before ready-to-publish" {
    const transition_event: Event = .{
        .tag = .transition_ready_to_publish,
        .class = .local_state,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{transition_event}, .{});
    native_ops.state = .{
        .phase = .writing,
        .staging_exists = true,
        .cancellation_protected = true,
    };

    const unflushed_transition = native_ops.consume(transition_event);
    try testing.expectError(error.WriterFlushNotObserved, unflushed_transition);
    try native_ops.expectExhausted();
    try testing.expectEqual(.writing, native_ops.state.phase);
    try testing.expect(native_ops.trace_diagnostic == null);

    var flushed = ScriptedWindowsNativeOps.init(&.{transition_event}, .{});
    flushed.state = native_ops.state;
    flushed.state.writer_flushed = true;
    try flushed.consume(transition_event);
    try flushed.expectExhausted();
    try testing.expectEqual(.ready_to_publish, flushed.state.phase);
}

test "File.Atomic Windows contract refuses unsupported exact postconditions before namespace mutation" {
    try AtomicContract(ConformingTestSubject).capabilityRefusal();
    try expectMutationError(.fallback_after_capability_refusal, error.CapabilityRefusalBypassed);
}

test "File.Atomic Windows contract abort is cancellation-protected idempotent and retriable" {
    try AtomicContract(ConformingTestSubject).extendedAbort();
    try AtomicContract(ConformingTestSubject).abortRetry();
}

test "File.Atomic Windows abort retries after a transient legacy disposition failure" {
    try AtomicContract(ConformingTestSubject).abortRetryAt(.abort_arm_disposition_legacy);
}

test "File.Atomic Windows abort branches on the authoritative disposition result" {
    var native_ops = ScriptedWindowsNativeOps.init(&abort_desynchronized_hint_trace, .{
        .extended_disposition_support_hint = true,
        .actual_extended_disposition_supported = false,
    });
    var transaction = ConformingTestSubject.init(&native_ops, .{});
    try ConformingTestSubject.setup(&transaction);
    try ConformingTestSubject.abort(&transaction);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.extended_disposition_refused);
    try testing.expectEqual(.aborted, ConformingTestSubject.phase(&transaction));
}

test "File.Atomic Windows contract legacy abort clears READONLY and arms disposition last" {
    try AtomicContract(ConformingTestSubject).legacyRollback();
}

test "File.Atomic Windows trace diagnostics do not replace semantic outcomes" {
    const diagnostic_trace = [_]Event{.{
        .tag = .enter_cancellation_protection,
        .class = .fallible_semantic,
    }};
    var native_ops = ScriptedWindowsNativeOps.init(&diagnostic_trace, .{});
    _ = try native_ops.enterCancellationProtection();
    try testing.expect(native_ops.state.cancellation_protected);
    try testing.expectError(error.UnexpectedOperation, native_ops.expectExhausted());
}

test "File.Atomic Windows failure checks reject valid work after injection" {
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create,
            .timestamp_token = 0,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{query_event}, .{
        .fail_at = .abort_query_basic_information,
    });
    native_ops.state = abortingOracle(false);

    try testing.expectError(error.InjectedFailure, native_ops.consume(query_event));
    try native_ops.consume(closeEvent(
        .close_metadata,
        .metadata,
        metadata_handle,
        metadata_file_object,
    ));
    try testing.expectError(
        error.UnexpectedExtraOperation,
        native_ops.expectStoppedAtFailure(),
    );
    try testing.expect(!native_ops.state.metadata_open);
}

test "File.Atomic Windows failure checks reject invalid work after injection" {
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create,
            .timestamp_token = 0,
        },
    };
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{query_event}, .{
        .fail_at = .abort_query_basic_information,
    });
    native_ops.state = abortingOracle(false);

    try testing.expectError(error.InjectedFailure, native_ops.consume(query_event));
    try testing.expectError(
        error.RollbackBasicInformationNotQueried,
        native_ops.consume(clear_event),
    );
    try testing.expectError(
        error.UnexpectedExtraOperation,
        native_ops.expectStoppedAtFailure(),
    );
    try testing.expect(native_ops.trace_diagnostic == null);
}

test "File.Atomic Windows trace records exact rejected attempts without masking semantic errors" {
    const rejected_attempt: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };

    var exact_trace = ScriptedWindowsNativeOps.init(&.{rejected_attempt}, .{});
    exact_trace.state = .{
        .phase = .writing,
        .staging_exists = true,
        .publication_handle = publication_handle,
        .publication_file_object = publication_file_object,
        .publication_open = true,
    };
    try testing.expectError(error.AbortNotCancellationProtected, exact_trace.consume(rejected_attempt));
    try exact_trace.expectExhausted();

    const unrelated_trace = [_]Event{.{
        .tag = .enter_cancellation_protection,
        .class = .local_state,
    }};
    var mismatched_trace = ScriptedWindowsNativeOps.init(&unrelated_trace, .{});
    mismatched_trace.state = exact_trace.state;
    const semantic_attempt = mismatched_trace.consume(rejected_attempt);
    try testing.expectError(error.AbortNotCancellationProtected, semantic_attempt);
    try testing.expectError(error.ExpectedOperationMissing, mismatched_trace.expectExhausted());
    try testing.expectEqual(@as(usize, 0), mismatched_trace.expected_index);
    try testing.expect(mismatched_trace.trace_diagnostic == null);
}

test "File.Atomic Windows oracle preserves staging identity when an unarmed handle closes" {
    var oracle: StateOracle = .{
        .staging_exists = true,
        .publication_open = true,
    };
    try oracle.observeSuccess(.{
        .tag = .close_publication_abort,
        .class = .infallible_cleanup,
        .role = .publication_abort,
    });
    try testing.expect(oracle.staging_exists);
}

test "File.Atomic Windows contract rejects publication with a mechanism outside the accepted capability" {
    const attempt_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .hard_link_unnamed,
        .mode = .replace,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{});
    native_ops.state = readyToPublishOracle();

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.PublicationMechanismMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
}

test "File.Atomic Windows contract rejects publication with a mode outside the accepted capability" {
    const attempt_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .rename_ex,
        .mode = .link,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{});
    native_ops.state = readyToPublishOracle();

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.PublicationModeMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
}

test "File.Atomic Windows contract rejects publication using the desynchronized requirements mechanism" {
    const attempt_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .hard_link_unnamed,
        .mode = .replace,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{});
    native_ops.state = readyToPublishOracleWithDesynchronizedRequirements(
        .hard_link_unnamed,
        .replace,
    );

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.PublicationMechanismMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
}

test "File.Atomic Windows contract rejects publication using the desynchronized requirements mode" {
    const attempt_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .rename_ex,
        .mode = .link,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{});
    native_ops.state = readyToPublishOracleWithDesynchronizedRequirements(
        .rename_ex,
        .link,
    );

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.PublicationModeMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 0), native_ops.state.publication_count);
}

test "File.Atomic Windows contract publishes with the accepted capability mechanism and mode despite desynchronized requirements" {
    const oracle = readyToPublishOracleWithDesynchronizedRequirements(
        .hard_link_unnamed,
        .link,
    );
    const accepted_key = oracle.capability_key orelse return error.MissingCapabilityKey;
    const publication_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = accepted_key.mechanism,
        .mode = accepted_key.mode,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{publication_event}, .{});
    native_ops.state = oracle;

    try native_ops.consume(publication_event);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.namespace_published);
    try testing.expectEqual(@as(usize, 1), native_ops.state.publication_count);
    try testing.expect(!native_ops.state.staging_exists);
}

test "File.Atomic Windows publication fixture keeps requirements desynchronized from the accepted capability key" {
    const oracle = readyToPublishOracleWithDesynchronizedRequirements(
        .hard_link_unnamed,
        .link,
    );
    const accepted_key = oracle.capability_key orelse return error.MissingCapabilityKey;

    try testing.expect(oracle.requirements.mechanism != accepted_key.mechanism);
    try testing.expect(oracle.requirements.mode != accepted_key.mode);
    try testing.expectEqual(.destination, oracle.requirements.destination);
}

test "File.Atomic Windows contract rejects a rollback update outside the exact READONLY plan" {
    const attempt_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = 0,
            .clear_attributes = attribute_readonly | attribute_archive,
            .timestamp_token = 0,
            .combined = true,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{ .staging_readonly = true });
    native_ops.state = abortingOracle(true);
    native_ops.state.abort_basic_information = .{
        .attributes = default_metadata_plan.staging_create | attribute_readonly,
        .timestamp_token = 0,
    };
    native_ops.state.rollback_clear_pending = true;

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.RollbackBasicInformationUpdateMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.staging_readonly);
}

test "File.Atomic Windows contract rejects legacy disposition without authoritative extended refusal" {
    const attempt_event: Event = .{
        .tag = .abort_arm_disposition_legacy,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
    });
    native_ops.state = abortingOracle(false);
    native_ops.state.metadata_open = false;

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.ExtendedDispositionRefusalMissing, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.legacy_disposition_armed_for == null);
}

test "File.Atomic Windows contract binds publication to exact role authority" {
    const wrong_authority: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .rename_ex,
        .mode = .replace,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{wrong_authority}, .{});
    native_ops.state = readyToPublishOracle();

    const attempt = native_ops.consume(wrong_authority);
    try testing.expectError(error.WrongRoleAuthority, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
}

test "File.Atomic Windows contract binds publication to exact destination coordinate" {
    const wrong_destination: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .staging,
        .mechanism = .rename_ex,
        .mode = .replace,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{wrong_destination}, .{});
    native_ops.state = readyToPublishOracle();

    const attempt = native_ops.consume(wrong_destination);
    try testing.expectError(error.PublicationCoordinateMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.namespace_published);
}

test "File.Atomic Windows contract records an authoritative rollback query before clearing READONLY" {
    const observed: BasicInformation = .{
        .attributes = default_metadata_plan.staging_create | attribute_readonly,
        .timestamp_token = 0,
    };
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = observed,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{query_event}, .{ .staging_readonly = true });
    native_ops.state = abortingOracle(true);

    try native_ops.consume(query_event);
    try native_ops.expectExhausted();
    const recorded = native_ops.state.abort_basic_information orelse
        return error.AbortBasicInformationNotRecorded;
    try testing.expectEqual(observed, recorded);
}

test "File.Atomic Windows contract rejects a rollback query without basic information" {
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{query_event}, .{ .staging_readonly = true });
    native_ops.state = abortingOracle(true);

    const attempt = native_ops.consume(query_event);
    try testing.expectError(error.MissingAbortBasicInformation, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.abort_basic_information == null);
    try testing.expect(native_ops.state.staging_readonly);
    try testing.expect(native_ops.trace_diagnostic == null);
}

test "File.Atomic Windows rollback query is not repeated while clear authority is pending" {
    const observed: BasicInformation = .{
        .attributes = default_metadata_plan.staging_create | attribute_readonly,
        .timestamp_token = 0,
    };
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = observed,
    };
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(
        &.{ query_event, query_event, clear_event },
        .{ .staging_readonly = true },
    );
    native_ops.state = abortingOracle(true);

    try native_ops.consume(query_event);
    try testing.expectEqual(observed, native_ops.state.abort_basic_information.?);
    try testing.expect(native_ops.state.rollback_clear_pending);
    native_ops.configuration.fail_at = .abort_query_basic_information;
    try testing.expectError(error.RollbackQueryRepeated, native_ops.consume(query_event));
    try native_ops.consume(clear_event);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.failure_hit);
    try testing.expectEqual(observed, native_ops.state.abort_basic_information.?);
    try testing.expect(!native_ops.state.rollback_clear_pending);
    try testing.expect(!native_ops.state.staging_readonly);
}

test "File.Atomic Windows rollback clear authority is consumed by success" {
    const observed: BasicInformation = .{
        .attributes = default_metadata_plan.staging_create | attribute_readonly,
        .timestamp_token = 0,
    };
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = observed,
    };
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(
        &.{ query_event, clear_event, clear_event },
        .{ .staging_readonly = true },
    );
    native_ops.state = abortingOracle(true);

    try native_ops.consume(query_event);
    try native_ops.consume(clear_event);
    try testing.expectError(error.RollbackClearRepeated, native_ops.consume(clear_event));
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.rollback_clear_pending);
    try testing.expect(!native_ops.state.staging_readonly);
}

test "File.Atomic Windows rollback authorization belongs to the latest successful query" {
    const observed: BasicInformation = .{
        .attributes = default_metadata_plan.staging_create,
        .timestamp_token = 0,
    };
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = observed,
    };
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(
        &.{ query_event, query_event, clear_event },
        .{},
    );
    native_ops.state = abortingOracle(false);

    try native_ops.consume(query_event);
    try testing.expectEqual(observed, native_ops.state.abort_basic_information.?);
    try testing.expect(!native_ops.state.rollback_clear_pending);
    native_ops.configuration.fail_at = .abort_query_basic_information;
    try testing.expectError(error.InjectedFailure, native_ops.consume(query_event));
    try testing.expectError(
        error.RollbackBasicInformationNotQueried,
        native_ops.consume(clear_event),
    );
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.abort_basic_information == null);
    try testing.expect(!native_ops.state.rollback_clear_pending);
    try testing.expect(!native_ops.state.staging_readonly);
}

test "File.Atomic Windows contract rejects rollback clear without a successful query" {
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{clear_event}, .{ .staging_readonly = true });
    native_ops.state = abortingOracle(true);

    const attempt = native_ops.consume(clear_event);
    try testing.expectError(error.RollbackBasicInformationNotQueried, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.abort_basic_information == null);
    try testing.expect(native_ops.state.staging_readonly);
    try testing.expect(native_ops.trace_diagnostic == null);
}

test "File.Atomic Windows contract rejects rollback clear when the query did not observe READONLY" {
    const clear_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_update = rollback_readonly_update,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{clear_event}, .{});
    native_ops.state = abortingOracle(false);
    native_ops.state.abort_basic_information = .{
        .attributes = default_metadata_plan.staging_create,
        .timestamp_token = 0,
    };

    const attempt = native_ops.consume(clear_event);
    try testing.expectError(error.RollbackReadOnlyNotObserved, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.state.staging_readonly);
    try testing.expect(native_ops.trace_diagnostic == null);
}

test "File.Atomic Windows contract rejects abort work while the writer file object remains open" {
    const query_event: Event = .{
        .tag = .abort_query_basic_information,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
        .basic_information = .{
            .attributes = default_metadata_plan.staging_create | attribute_readonly,
            .timestamp_token = 0,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{query_event}, .{
        .staging_readonly = true,
        .fail_at = .abort_query_basic_information,
    });
    native_ops.state = abortingOracle(true);
    native_ops.state.writer_handle = writer_handle;
    native_ops.state.writer_file_object = writer_file_object;
    native_ops.state.queried_writer_identity = staging_identity;
    native_ops.state.writer_open = true;

    const attempt = native_ops.consume(query_event);
    try testing.expectError(error.WriterFileObjectStillOpen, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.failure_hit);
    try testing.expect(native_ops.state.abort_basic_information == null);
    try testing.expect(native_ops.state.staging_readonly);
    try testing.expect(native_ops.trace_diagnostic == null);
}

test "File.Atomic Windows contract rejects rollback clear through the wrong authority before injection" {
    const attempt_event: Event = .{
        .tag = .abort_clear_staging_readonly,
        .class = .fallible_semantic,
        .role = .metadata,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .basic_update = .{
            .set_attributes = 0,
            .clear_attributes = attribute_readonly,
            .timestamp_token = 0,
            .combined = true,
        },
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{
        .staging_readonly = true,
        .fail_at = .abort_clear_staging_readonly,
    });
    native_ops.state = abortingOracle(true);
    native_ops.state.abort_basic_information = .{
        .attributes = default_metadata_plan.staging_create | attribute_readonly,
        .timestamp_token = 0,
    };
    native_ops.state.rollback_clear_pending = true;

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.WrongRoleAuthority, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.failure_hit);
    try testing.expect(native_ops.state.staging_readonly);
}

test "File.Atomic Windows contract rejects publication semantics before configured failure injection" {
    const attempt_event: Event = .{
        .tag = .publish_namespace,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
        .coordinate = .destination,
        .mechanism = .hard_link_unnamed,
        .mode = .replace,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{
        .fail_at = .publish_namespace,
    });
    native_ops.state = readyToPublishOracle();

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.PublicationMechanismMismatch, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.failure_hit);
}

test "File.Atomic Windows contract gives injection precedence over extended-disposition refusal recording" {
    const attempt_event: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
        .fail_at = .abort_arm_disposition_ex,
    });
    native_ops.state = abortingOracle(false);

    const attempt = native_ops.consume(attempt_event);
    try testing.expectError(error.InjectedFailure, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.failure_hit);
    try testing.expect(!native_ops.state.extended_disposition_refused);
}

test "File.Atomic Windows contract records actual extended-disposition refusal" {
    const attempt_event: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{attempt_event}, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
    });
    native_ops.state = abortingOracle(false);

    try testing.expectError(error.ExtendedDispositionUnsupported, native_ops.consume(attempt_event));
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.extended_disposition_refused);
    try testing.expect(native_ops.state.extended_disposition_armed_for == null);
}

test "File.Atomic Windows contract records repeated actual extended-disposition refusal idempotently" {
    const attempt_event: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = publication_handle,
        .file_object = publication_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{ attempt_event, attempt_event }, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
    });
    native_ops.state = abortingOracle(false);

    try testing.expectError(error.ExtendedDispositionUnsupported, native_ops.consume(attempt_event));
    try testing.expectError(error.ExtendedDispositionUnsupported, native_ops.consume(attempt_event));
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.extended_disposition_refused);
    try testing.expect(native_ops.state.extended_disposition_armed_for == null);
}

test "File.Atomic Windows contract validates extended-disposition role authority before injection" {
    const wrong_authority: Event = .{
        .tag = .abort_arm_disposition_ex,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{wrong_authority}, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
        .fail_at = .abort_arm_disposition_ex,
    });
    native_ops.state = abortingOracle(false);

    const attempt = native_ops.consume(wrong_authority);
    try testing.expectError(error.WrongRoleAuthority, attempt);
    try native_ops.expectExhausted();
    try testing.expect(!native_ops.failure_hit);
    try testing.expect(!native_ops.state.extended_disposition_refused);
}

test "File.Atomic Windows contract validates legacy-disposition role authority" {
    const wrong_authority: Event = .{
        .tag = .abort_arm_disposition_legacy,
        .class = .fallible_semantic,
        .role = .publication_abort,
        .handle = metadata_handle,
        .file_object = metadata_file_object,
        .identity = staging_identity,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{wrong_authority}, .{
        .extended_disposition_support_hint = false,
        .actual_extended_disposition_supported = false,
    });
    native_ops.state = abortingOracle(false);
    native_ops.state.metadata_open = false;
    native_ops.state.extended_disposition_refused = true;

    const attempt = native_ops.consume(wrong_authority);
    try testing.expectError(error.WrongRoleAuthority, attempt);
    try native_ops.expectExhausted();
    try testing.expect(native_ops.state.legacy_disposition_armed_for == null);
}

test "File.Atomic Windows contract reaches every independent failure point" {
    try testing.expectEqual(
        independent_failure_manifest.len,
        try AtomicContract(ConformingTestSubject).everyFailurePoint(),
    );
}

test "File.Atomic Windows capability is accepted before writing and cached" {
    if (!@hasField(WindowsProductionSubject, "accepted_capability")) {
        return error.AtomicCapabilityNotCached;
    }

    var capability_index: ?usize = null;
    var writing_index: ?usize = null;
    for (setup_trace, 0..) |event, index| switch (event.tag) {
        .evaluate_capability => capability_index = index,
        .transition_writing => writing_index = index,
        else => {},
    };
    if (capability_index == null or writing_index == null or
        capability_index.? >= writing_index.?)
    {
        return error.AtomicCapabilityNotPreflighted;
    }
    for (finalize_replace_trace) |event| {
        if (event.tag == .query_provider_descriptor or event.tag == .evaluate_capability) {
            return error.AtomicCapabilityRepeatedDuringFinalize;
        }
    }
}

test "File.Atomic Windows production transaction owns rollback snapshot authority" {
    const AbortProgressType = @FieldType(WindowsProductionSubject, "abort_progress");
    if (@typeInfo(AbortProgressType) != .@"union") {
        return error.RollbackSnapshotNotOwnedByTransaction;
    }
}

test "File.Atomic Windows production transaction has one mode authority and no dead identity" {
    if (comptime @hasDecl(WindowsProductionSubject, "FinalizeOptions")) {
        if (@hasField(WindowsProductionSubject.FinalizeOptions, "mode")) {
            return error.DuplicatedAtomicPublicationModeAuthority;
        }
    }
    if (@hasField(WindowsProductionSubject, "identity")) {
        return error.DeadAtomicIdentityState;
    }
}

test "File.Atomic Windows production subject refuses providers without RenameEx postconditions" {
    const requirements: ContractRequirements = .{
        .capability_scenario = .ntfs_rename_ex_refused,
    };
    var native_ops = ScriptedWindowsNativeOps.initWithRequirements(
        &rename_ex_unsupported_trace,
        .{ .provider = ntfs_without_rename_ex_provider },
        requirements,
    );
    var transaction = WindowsProductionSubject.init(&native_ops, .{
        .metadata_plan = requirements.metadata_plan,
        .destination = requirements.destination,
        .mechanism = requirements.mechanism,
        .mode = requirements.mode,
    });
    try testing.expectError(
        error.UnsupportedAtomicMetadataPostcondition,
        transaction.setup(),
    );
    try native_ops.expectExhausted();
    try testing.expectEqual(.initializing, transaction.phase());
    try testing.expect(!native_ops.state.namespace_published);
    try testing.expect(!native_ops.state.cancellation_protected);
}

test "File.Atomic Windows production subject unwinds every partial setup failure" {
    for (independent_failure_manifest) |failure_point| {
        if (!isSetupFailure(failure_point)) continue;

        var script = setupFailureUnwindScript(failure_point);
        var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
            .fail_at = failure_point,
        });
        var transaction = WindowsProductionSubject.init(&native_ops, .{});
        try testing.expectError(error.InjectedFailure, transaction.setup());
        try transaction.abort();
        try native_ops.expectExhausted();
        try testing.expectEqual(.aborted, transaction.phase());
        try testing.expect(transaction.staging_anchor == null);
        try testing.expect(transaction.metadata == null);
        try testing.expect(transaction.publication_abort == null);
        try testing.expect(transaction.writer == null);
        try testing.expect(!native_ops.state.staging_exists);
        try testing.expect(!native_ops.state.cancellation_protected);
    }
}

test "File.Atomic Windows native ABI exposes role reopen and provider query types" {
    if (!@hasDecl(std.os.windows.kernel32, "ReOpenFile")) {
        return error.WindowsReOpenFileUnavailable;
    }
    if (!@hasDecl(std.os.windows.FILE, "FS_ATTRIBUTE")) {
        return error.WindowsFileSystemAttributesUnavailable;
    }
    if (!@hasDecl(std.os.windows.FILE, "FS_ATTRIBUTE_INFORMATION")) {
        return error.WindowsFileSystemAttributeInformationUnavailable;
    }

    const provider_attributes: std.os.windows.FILE.FS_ATTRIBUTE = .{
        .SUPPORTS_POSIX_UNLINK_RENAME = true,
        .SUPPORTS_ENCRYPTION = true,
        .READ_ONLY_VOLUME = true,
        .SUPPORTS_HARD_LINKS = true,
    };
    try testing.expectEqual(
        @as(u32, 0x004a_0400),
        @as(u32, @bitCast(provider_attributes)),
    );
    try testing.expectEqual(
        @as(usize, 12),
        @offsetOf(std.os.windows.FILE.FS_ATTRIBUTE_INFORMATION, "FileSystemName"),
    );
}

test "File.Atomic portable ownership is allocated before the staging file exists" {
    if (comptime @hasDecl(Atomic, "preparePortable") and
        @hasDecl(Atomic, "PortableInit"))
    {
        const io = std.Io.Threaded.global_single_threaded.io();
        var failing_allocator = testing.FailingAllocator.init(testing.allocator, .{
            .fail_index = 0,
        });
        try testing.expectError(
            error.OutOfMemory,
            Atomic.preparePortable(
                failing_allocator.allocator(),
                io,
                "destination",
                .replace,
            ),
        );

        var prepared = try Atomic.preparePortable(
            testing.allocator,
            io,
            "destination",
            .replace,
        );
        prepared.deinit();
        const finish_return = @typeInfo(@TypeOf(Atomic.PortableInit.finish)).@"fn".return_type.?;
        try testing.expect(finish_return == Atomic);
    } else {
        return error.PortablePreallocationUnavailable;
    }
}

const AtomicOpsProbe = struct {
    permissions: ?std.Io.File.Permissions = null,
    timestamps: ?std.Io.File.SetTimestampsOptions = null,
    link_failures_remaining: usize = 0,
    replace_failures_remaining: usize = 0,
    abort_failures_remaining: usize = 0,
    link_count: usize = 0,
    replace_count: usize = 0,
    abort_count: usize = 0,
    destroy_count: usize = 0,

    const ops: Atomic.Ops = .{
        .set_permissions = setPermissions,
        .set_timestamps = setTimestamps,
        .link = link,
        .replace = replace,
        .abort = abort,
        .destroy_terminal = destroyTerminal,
    };

    fn setPermissions(
        context: *anyopaque,
        io: std.Io,
        permissions: std.Io.File.Permissions,
    ) Atomic.SetPermissionsError!void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.permissions = permissions;
    }

    fn setTimestamps(
        context: *anyopaque,
        io: std.Io,
        options: std.Io.File.SetTimestampsOptions,
    ) Atomic.SetTimestampsError!void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.timestamps = options;
    }

    fn link(context: *anyopaque, io: std.Io) Atomic.LinkError!void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.link_count += 1;
        if (probe.link_failures_remaining > 0) {
            probe.link_failures_remaining -= 1;
            return error.PathAlreadyExists;
        }
    }

    fn replace(context: *anyopaque, io: std.Io) Atomic.ReplaceError!void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.replace_count += 1;
        if (probe.replace_failures_remaining > 0) {
            probe.replace_failures_remaining -= 1;
            return error.AccessDenied;
        }
    }

    fn abort(context: *anyopaque, io: std.Io) Atomic.AbortError!void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.abort_count += 1;
        if (probe.abort_failures_remaining > 0) {
            probe.abort_failures_remaining -= 1;
            return error.AccessDenied;
        }
    }

    fn destroyTerminal(context: *anyopaque, io: std.Io) void {
        _ = io;
        const probe: *AtomicOpsProbe = @ptrCast(@alignCast(context));
        probe.destroy_count += 1;
    }
};

test "File.Atomic Windows production exposes metadata authority through the transaction" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var probe: AtomicOpsProbe = .{};
    var atomic = Atomic.initBackend(std.Io.File.stdout(), .{
        .context = &probe,
        .ops = &AtomicOpsProbe.ops,
        .io = io,
    });
    const permissions: std.Io.File.Permissions = .default_file;
    const timestamps: std.Io.File.SetTimestampsOptions = .{
        .access_timestamp = .{ .new = .{ .nanoseconds = 123 } },
        .modify_timestamp = .{ .new = .{ .nanoseconds = 456 } },
    };

    try atomic.setPermissions(io, permissions);
    try atomic.setTimestamps(io, timestamps);
    try testing.expectEqual(permissions, probe.permissions.?);
    try testing.expect(std.meta.eql(timestamps, probe.timestamps.?));

    const abort_result = atomic.abort(io, error.Canceled);
    const aborted = switch (abort_result) {
        .aborted => |aborted| aborted,
        .abort_failed => return error.UnexpectedAbortFailure,
    };
    var terminal = aborted.terminal;
    terminal.deinit(io);
}

test "File.Atomic AbortResult releases success and preserves failed ownership" {
    const io = std.Io.Threaded.global_single_threaded.io();

    var successful_probe: AtomicOpsProbe = .{};
    var successful_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
        .context = &successful_probe,
        .ops = &AtomicOpsProbe.ops,
        .io = io,
    });
    var successful_abort = successful_atomic.abort(io, error.Canceled);
    try testing.expect(successful_abort.takeFailure(io) == null);
    try testing.expectEqual(@as(usize, 1), successful_probe.abort_count);
    try testing.expectEqual(@as(usize, 1), successful_probe.destroy_count);

    var retry_probe: AtomicOpsProbe = .{ .abort_failures_remaining = 1 };
    var retry_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
        .context = &retry_probe,
        .ops = &AtomicOpsProbe.ops,
        .io = io,
    });
    var failed_abort = retry_atomic.abort(io, error.Canceled);
    var failure = failed_abort.takeFailure(io) orelse
        return error.AbortFailureOwnershipDiscarded;
    try testing.expectEqual(error.Canceled, failure.cause);
    try testing.expectEqual(error.AccessDenied, failure.last_abort_error);
    try testing.expectEqual(@as(usize, 1), retry_probe.abort_count);
    try testing.expectEqual(@as(usize, 0), retry_probe.destroy_count);

    var retried_abort = failure.retry(io);
    try testing.expect(retried_abort.takeFailure(io) == null);
    try testing.expectEqual(@as(usize, 2), retry_probe.abort_count);
    try testing.expectEqual(@as(usize, 1), retry_probe.destroy_count);
}

test "File.Atomic AbortFailureSlot retries without discarding ownership" {
    if (comptime @hasDecl(Atomic, "AbortFailureSlot")) {
        const io = std.Io.Threaded.global_single_threaded.io();
        var probe: AtomicOpsProbe = .{ .abort_failures_remaining = 2 };
        var atomic = Atomic.initBackend(std.Io.File.stdout(), .{
            .context = &probe,
            .ops = &AtomicOpsProbe.ops,
            .io = io,
        });
        var abort_result = atomic.abort(io, error.Canceled);
        var failure = abort_result.takeFailure(io) orelse
            return error.ExpectedAbortFailure;

        var slot: Atomic.AbortFailureSlot = .{};
        slot.store(&failure);
        try testing.expectEqual(error.Canceled, slot.cause().?);
        try testing.expectEqual(error.AccessDenied, slot.lastError().?);
        try testing.expect(!slot.retry(io));
        try testing.expectEqual(error.Canceled, slot.cause().?);
        try testing.expectEqual(error.AccessDenied, slot.lastError().?);
        try testing.expect(slot.retry(io));
        try testing.expect(slot.cause() == null);
        try testing.expect(slot.lastError() == null);
        try testing.expectEqual(@as(usize, 3), probe.abort_count);
        try testing.expectEqual(@as(usize, 1), probe.destroy_count);
    } else {
        return error.AtomicAbortFailureSlotUnavailable;
    }
}

test "File.Atomic AbortFailureLedger drains preallocated concurrent owners" {
    if (comptime @hasDecl(Atomic, "AbortFailureLedger") and
        @hasDecl(Atomic, "AbortFailureNode"))
    {
        const io = std.Io.Threaded.global_single_threaded.io();
        var ledger: Atomic.AbortFailureLedger = .{};

        var first_probe: AtomicOpsProbe = .{ .abort_failures_remaining = 1 };
        var first_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
            .context = &first_probe,
            .ops = &AtomicOpsProbe.ops,
            .io = io,
        });
        var first_abort = first_atomic.abort(io, error.Canceled);
        var first_failure = first_abort.takeFailure(io) orelse
            return error.ExpectedAbortFailure;
        const first_node = try testing.allocator.create(Atomic.AbortFailureNode);
        first_node.* = .{};
        ledger.retain(first_node, &first_failure);

        var second_probe: AtomicOpsProbe = .{ .abort_failures_remaining = 2 };
        var second_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
            .context = &second_probe,
            .ops = &AtomicOpsProbe.ops,
            .io = io,
        });
        var second_abort = second_atomic.abort(io, error.Canceled);
        var second_failure = second_abort.takeFailure(io) orelse
            return error.ExpectedAbortFailure;
        const second_node = try testing.allocator.create(Atomic.AbortFailureNode);
        second_node.* = .{};
        ledger.retain(second_node, &second_failure);

        try testing.expect(!ledger.retryAll(io, testing.allocator));
        try testing.expectEqual(error.Canceled, ledger.firstCause().?);
        try testing.expectEqual(error.AccessDenied, ledger.firstError().?);
        try testing.expect(ledger.retryAll(io, testing.allocator));
        try testing.expect(ledger.firstCause() == null);
        try testing.expect(ledger.firstError() == null);
        ledger.deinit();
        try testing.expectEqual(@as(usize, 2), first_probe.abort_count);
        try testing.expectEqual(@as(usize, 1), first_probe.destroy_count);
        try testing.expectEqual(@as(usize, 3), second_probe.abort_count);
        try testing.expectEqual(@as(usize, 1), second_probe.destroy_count);
    } else {
        return error.AtomicAbortFailureLedgerUnavailable;
    }
}

test "File.Atomic publication failure is an owned retry-or-abort token" {
    const LinkReturn = @typeInfo(@TypeOf(Atomic.link)).@"fn".return_type.?;
    const ReplaceReturn = @typeInfo(@TypeOf(Atomic.replace)).@"fn".return_type.?;
    const link_is_error_union = switch (@typeInfo(LinkReturn)) {
        .error_union => true,
        else => false,
    };
    const replace_is_error_union = switch (@typeInfo(ReplaceReturn)) {
        .error_union => true,
        else => false,
    };
    if (comptime link_is_error_union or replace_is_error_union) {
        return error.AtomicPublicationFailureCanDiscardOwnership;
    } else {
        const io = std.Io.Threaded.global_single_threaded.io();

        var link_probe: AtomicOpsProbe = .{ .link_failures_remaining = 1 };
        var link_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
            .context = &link_probe,
            .ops = &AtomicOpsProbe.ops,
            .io = io,
        });
        const link_result = link_atomic.link(io);
        var link_failure = switch (link_result) {
            .published => |published| {
                var terminal = published;
                terminal.deinit(io);
                return error.ExpectedOwnedPublicationFailure;
            },
            .publication_failed => |failure| failure,
        };
        try testing.expectEqual(error.PathAlreadyExists, link_failure.cause);
        if (comptime @hasField(@TypeOf(link_failure), "file") or
            @hasDecl(@TypeOf(link_failure), "setPermissions") or
            @hasDecl(@TypeOf(link_failure), "setTimestamps"))
        {
            return error.PublicationFailureExposesStaleWriterAuthority;
        }
        try testing.expectEqual(@as(usize, 1), link_probe.link_count);
        try testing.expectEqual(@as(usize, 0), link_probe.destroy_count);

        const retried_link = link_failure.retry(io);
        switch (retried_link) {
            .published => |published| {
                var terminal = published;
                terminal.deinit(io);
            },
            .publication_failed => return error.PublicationRetryDidNotSucceed,
        }
        try testing.expectEqual(@as(usize, 2), link_probe.link_count);
        try testing.expectEqual(@as(usize, 1), link_probe.destroy_count);

        var replace_probe: AtomicOpsProbe = .{ .replace_failures_remaining = 1 };
        var replace_atomic = Atomic.initBackend(std.Io.File.stdout(), .{
            .context = &replace_probe,
            .ops = &AtomicOpsProbe.ops,
            .io = io,
        });
        const replace_result = replace_atomic.replace(io);
        var replace_failure = switch (replace_result) {
            .published => |published| {
                var terminal = published;
                terminal.deinit(io);
                return error.ExpectedOwnedPublicationFailure;
            },
            .publication_failed => |failure| failure,
        };
        try testing.expectEqual(error.AccessDenied, replace_failure.cause);
        const abort_result = replace_failure.abort(io);
        switch (abort_result) {
            .aborted => |aborted| {
                try testing.expectEqual(error.AccessDenied, aborted.cause);
                var terminal = aborted.terminal;
                terminal.deinit(io);
            },
            .abort_failed => return error.UnexpectedAbortFailure,
        }
        try testing.expectEqual(@as(usize, 1), replace_probe.replace_count);
        try testing.expectEqual(@as(usize, 1), replace_probe.abort_count);
        try testing.expectEqual(@as(usize, 1), replace_probe.destroy_count);
    }
}

test "File.Atomic Windows metadata plan updates rekey cached capability transactionally" {
    const initial_plan: MetadataPlan = .{
        .staging_create = 0,
        .required_create_only = 0,
        .final_set = attribute_system | attribute_archive,
        .final_clear = attribute_readonly,
        .timestamp_token = default_metadata_plan.timestamp_token,
    };
    const initial_key: CapabilityKey = .{
        .provider = fast_fat_provider,
        .mechanism = .rename_ex,
        .mode = .replace,
        .required_attribute_postcondition = .{
            .set = initial_plan.final_set,
            .clear = initial_plan.final_clear,
            .preserve = initial_plan.required_create_only,
        },
        .required_timestamp_postcondition = .{ .token = initial_plan.timestamp_token },
        .required_creation_only = initial_plan.required_create_only,
    };
    var native_ops = ScriptedWindowsNativeOps.init(&.{}, .{});
    var transaction = WindowsProductionSubject.init(&native_ops, .{
        .metadata_plan = initial_plan,
    });
    transaction.current_phase = .writing;
    transaction.accepted_capability = initial_key;

    const refused_plan: MetadataPlan = .{
        .staging_create = initial_plan.staging_create,
        .required_create_only = initial_plan.required_create_only,
        .final_set = attribute_system,
        .final_clear = attribute_readonly | attribute_archive,
        .timestamp_token = initial_plan.timestamp_token,
    };
    try testing.expectError(
        error.UnsupportedAtomicMetadataPostcondition,
        transaction.updateMetadataPlan(refused_plan),
    );
    try testing.expect(std.meta.eql(initial_plan, transaction.options.metadata_plan));
    try testing.expect(std.meta.eql(initial_key, transaction.accepted_capability.?));

    const supported_plan: MetadataPlan = .{
        .staging_create = initial_plan.staging_create,
        .required_create_only = initial_plan.required_create_only,
        .final_set = attribute_system | attribute_archive | attribute_readonly,
        .final_clear = 0,
        .timestamp_token = initial_plan.timestamp_token + 1,
    };
    try transaction.updateMetadataPlan(supported_plan);
    try testing.expect(std.meta.eql(supported_plan, transaction.options.metadata_plan));
    const updated_key = transaction.accepted_capability.?;
    try testing.expectEqual(supported_plan.final_set, updated_key.required_attribute_postcondition.set);
    try testing.expectEqual(supported_plan.final_clear, updated_key.required_attribute_postcondition.clear);
    try testing.expectEqual(
        supported_plan.timestamp_token,
        updated_key.required_timestamp_postcondition.token,
    );
}

test "File.Atomic Windows publication failure invalidates metadata verification" {
    var script = failureScript(.publish_namespace);
    var native_ops = ScriptedWindowsNativeOps.init(script.slice(), .{
        .fail_at = .publish_namespace,
    });
    var transaction = WindowsProductionSubject.init(&native_ops, .{});
    try transaction.setup();
    try testing.expectError(error.InjectedFailure, transaction.finalize());
    try native_ops.expectStoppedAtFailure();
    try testing.expect(!transaction.final_metadata_applied);
    try testing.expect(!transaction.final_metadata_verified);
}

test "File.Atomic production exposes explicit owned lifecycle" {
    inline for (.{
        "Owner",
        "Terminal",
        "AbortFailure",
        "AbortResult",
        "AbortFailureSlot",
        "AbortFailureNode",
        "AbortFailureLedger",
        "OwnedResult",
        "PublishFailure",
        "PublishResult",
        "Ops",
        "initBackend",
    }) |declaration_name| {
        if (!@hasDecl(Atomic, declaration_name)) {
            return error.AtomicOwnedLifecycleUnavailable;
        }
    }
}

test "File.Atomic Windows production subject satisfies backend-owned transaction contract" {
    _ = Atomic;
    try testing.expectEqual(
        6 + independent_failure_manifest.len,
        try runProductionQualificationMatrix(),
    );
}

fn runProductionQualificationMatrix() !usize {
    var executed: usize = 0;
    try AtomicContract(WindowsProductionSubject).identityAndAuthority();
    executed += 1;
    try AtomicContract(WindowsProductionSubject).finalizationAndPublication(.replace);
    executed += 1;
    try AtomicContract(WindowsProductionSubject).finalizationAndPublication(.link);
    executed += 1;
    try AtomicContract(WindowsProductionSubject).capabilityRefusal();
    executed += 1;
    try AtomicContract(WindowsProductionSubject).extendedAbort();
    executed += 1;
    try AtomicContract(WindowsProductionSubject).legacyRollback();
    executed += 1;
    executed += try AtomicContract(WindowsProductionSubject).everyFailurePoint();
    return executed;
}
