const Atomic = @This();

const std = @import("../../std.zig");
const Io = std.Io;
const File = std.Io.File;
const Dir = std.Io.Dir;
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

/// Writable staging authority for an atomic file transaction.
///
/// This value is logically move-only. A successful publication or any abort
/// attempt consumes it. If abort fails, ownership is returned in
/// `AbortFailure` rather than being discarded.
file: File,
owner: Owner,

pub const InitError = File.OpenError || File.StatError || error{
    CreationRequirementsNotSatisfied,
    FileIdentityMismatch,
    UnsupportedAtomicMetadataPostcondition,
};

pub const FinalizeError = File.SyncError || File.StatError || File.SetPermissionsError ||
    File.SetTimestampsError || error{
    FinalMetadataVerificationFailed,
    UnsupportedAtomicMetadataPostcondition,
};

pub const MetadataPlanError = error{
    UnsupportedAtomicMetadataPostcondition,
};
pub const SetPermissionsError = MetadataPlanError;
pub const SetTimestampsError = MetadataPlanError;
pub const LinkError = FinalizeError || File.HardLinkError || Dir.RenamePreserveError;
pub const ReplaceError = FinalizeError || Dir.RenameError;
pub const AbortError = Dir.DeleteFileError || error{
    AbortMetadataAuthorityUnavailable,
};

/// Backend operations for one stable atomic transaction context.
///
/// The creating I/O backend owns the context allocation and binds it to this
/// table. Lifecycle operations must preserve the context on failure.
pub const Ops = struct {
    set_permissions: *const fn (*anyopaque, Io, File.Permissions) SetPermissionsError!void,
    set_timestamps: *const fn (*anyopaque, Io, File.SetTimestampsOptions) SetTimestampsError!void,
    link: *const fn (*anyopaque, Io) LinkError!void,
    replace: *const fn (*anyopaque, Io) ReplaceError!void,
    abort: *const fn (*anyopaque, Io) AbortError!void,
    destroy_terminal: *const fn (*anyopaque, Io) void,
};

/// Authoritative ownership of a backend atomic transaction context.
///
/// `Owner` is valid before a writable `Atomic` exists, allowing setup cleanup
/// failures to retain an explicit retry owner.
pub const Owner = struct {
    context: *anyopaque,
    ops: *const Ops,
    io: Io,

    fn assertIo(owner: Owner, io: Io) void {
        assert(owner.io.userdata == io.userdata);
        assert(owner.io.vtable == io.vtable);
    }

    /// Consumes this owner by attempting an abort.
    ///
    /// Success returns a terminal owner. Failure returns an `AbortFailure`
    /// containing the same live backend context and exact retry progress.
    pub fn abort(owner: *Owner, io: Io, cause: anyerror) AbortResult {
        owner.assertIo(io);
        owner.ops.abort(owner.context, io) catch |abort_error| {
            const failure: AbortFailure = .{
                .owner = owner.*,
                .cause = cause,
                .last_abort_error = abort_error,
            };
            owner.* = undefined;
            return .{ .abort_failed = failure };
        };
        const terminal: Terminal = .{ .owner = owner.* };
        owner.* = undefined;
        return .{ .aborted = .{ .terminal = terminal, .cause = cause } };
    }
};

/// Terminal ownership of a published or successfully aborted transaction.
///
/// This is the only atomic owner that can be deinitialized.
pub const Terminal = struct {
    owner: Owner,

    /// Releases terminal backend resources.
    pub fn deinit(terminal: *Terminal, io: Io) void {
        terminal.owner.assertIo(io);
        terminal.owner.ops.destroy_terminal(terminal.owner.context, io);
        terminal.* = undefined;
    }
};

pub const Aborted = struct {
    terminal: Terminal,
    cause: anyerror,
};

/// Explicit ownership retained after an abort failure.
pub const AbortFailure = struct {
    owner: Owner,
    cause: anyerror,
    last_abort_error: AbortError,

    /// Consumes this failure by retrying the same backend abort transaction.
    ///
    /// Another failure returns a new `AbortFailure`; success returns a terminal
    /// owner and the original initiating cause.
    pub fn retry(failure: *AbortFailure, io: Io) AbortResult {
        var owner = failure.owner;
        const cause = failure.cause;
        failure.* = undefined;
        return owner.abort(io, cause);
    }

    /// Replaces the initiating cause without changing transaction ownership.
    pub fn mapCause(failure: *AbortFailure, cause: anyerror) void {
        failure.cause = cause;
    }
};

/// Result of a consuming abort attempt.
pub const AbortResult = union(enum) {
    aborted: Aborted,
    abort_failed: AbortFailure,

    /// Consumes this result. A successfully aborted transaction is released;
    /// failed abort ownership is returned to the caller for retry or transfer.
    pub fn takeFailure(result: *AbortResult, io: Io) ?AbortFailure {
        switch (result.*) {
            .aborted => |aborted| {
                var terminal = aborted.terminal;
                result.* = undefined;
                terminal.deinit(io);
                return null;
            },
            .abort_failed => |failure| {
                result.* = undefined;
                return failure;
            },
        }
    }
};

/// One explicit owner slot for an abort that must be retried later.
pub const AbortFailureSlot = struct {
    failure: ?AbortFailure = null,

    /// Moves one failure into an empty slot.
    pub fn store(slot: *AbortFailureSlot, failure: *AbortFailure) void {
        assert(slot.failure == null);
        slot.failure = failure.*;
        failure.* = undefined;
    }

    /// Consumes an owned result, retaining cleanup ownership on failure.
    pub fn takeValue(
        slot: *AbortFailureSlot,
        comptime T: type,
        owned_result: OwnedResult(T),
    ) error{AtomicAbortPending}!T {
        return switch (owned_result) {
            .value => |value| value,
            .abort_failed => |owned_failure| {
                var failure = owned_failure;
                slot.store(&failure);
                return error.AtomicAbortPending;
            },
        };
    }

    /// Retries the pending abort once. Returns whether the slot is empty.
    pub fn retry(slot: *AbortFailureSlot, io: Io) bool {
        var failure = slot.failure orelse return true;
        slot.failure = null;
        var result = failure.retry(io);
        if (result.takeFailure(io)) |next_failure| {
            slot.failure = next_failure;
            return false;
        }
        return true;
    }

    /// Returns the initiating cause while ownership is pending.
    pub fn cause(slot: *const AbortFailureSlot) ?anyerror {
        return if (slot.failure) |failure| failure.cause else null;
    }

    /// Returns the latest abort error while ownership is pending.
    pub fn lastError(slot: *const AbortFailureSlot) ?AbortError {
        return if (slot.failure) |failure| failure.last_abort_error else null;
    }
};

/// Preallocated node for retaining one failed abort without allocating on the
/// cleanup-failure path.
pub const AbortFailureNode = struct {
    failure: ?AbortFailure = null,
    next: ?*AbortFailureNode = null,
};

/// Externally synchronized collection of pending abort owners.
pub const AbortFailureLedger = struct {
    head: ?*AbortFailureNode = null,

    /// Moves a failure into a preallocated node and retains it.
    pub fn retain(
        ledger: *AbortFailureLedger,
        node: *AbortFailureNode,
        failure: *AbortFailure,
    ) void {
        assert(node.failure == null);
        node.failure = failure.*;
        failure.* = undefined;
        node.next = ledger.head;
        ledger.head = node;
    }

    /// Retries every pending abort once, freeing nodes that become terminal.
    pub fn retryAll(
        ledger: *AbortFailureLedger,
        io: Io,
        allocator: Allocator,
    ) bool {
        var all_resolved = true;
        var node_link = &ledger.head;
        while (node_link.*) |node| {
            var failure = node.failure.?;
            node.failure = null;
            var result = failure.retry(io);
            if (result.takeFailure(io)) |next_failure| {
                node.failure = next_failure;
                all_resolved = false;
                node_link = &node.next;
            } else {
                node_link.* = node.next;
                allocator.destroy(node);
            }
        }
        return all_resolved;
    }

    pub fn firstCause(ledger: *const AbortFailureLedger) ?anyerror {
        const node = ledger.head orelse return null;
        return node.failure.?.cause;
    }

    pub fn firstError(ledger: *const AbortFailureLedger) ?AbortError {
        const node = ledger.head orelse return null;
        return node.failure.?.last_abort_error;
    }

    /// Asserts that no cleanup owner remains.
    pub fn deinit(ledger: *AbortFailureLedger) void {
        assert(ledger.head == null);
        ledger.* = undefined;
    }
};

/// Result that cannot discard a transaction whose abort is still pending.
pub fn OwnedResult(comptime T: type) type {
    return union(enum) {
        value: T,
        abort_failed: AbortFailure,
    };
}

/// Retry-or-abort ownership retained after a publication attempt fails.
///
/// The writable file capability is intentionally absent. Publication may have
/// already closed it, so only retrying the same operation or aborting is valid.
pub fn PublishFailure(comptime PublicationError: type) type {
    return struct {
        owner: Owner,
        operation: *const fn (*anyopaque, Io) PublicationError!void,
        cause: PublicationError,

        const Self = @This();

        /// Consumes this failure by retrying the same publication operation.
        pub fn retry(failure: *Self, io: Io) PublishResult(PublicationError) {
            const owner = failure.owner;
            const operation = failure.operation;
            failure.* = undefined;
            return finishPublication(PublicationError, owner, io, operation);
        }

        /// Consumes this failure by aborting with the latest publication cause.
        pub fn abort(failure: *Self, io: Io) AbortResult {
            var owner = failure.owner;
            const cause = failure.cause;
            failure.* = undefined;
            return owner.abort(io, cause);
        }
    };
}

/// Consuming result of one publication attempt.
pub fn PublishResult(comptime PublicationError: type) type {
    return union(enum) {
        published: Terminal,
        publication_failed: PublishFailure(PublicationError),
    };
}

/// Constructs a writable transaction token from backend-owned state.
pub fn initBackend(file: File, owner: Owner) Atomic {
    return .{ .file = file, .owner = owner };
}

/// Records the permissions to apply after write-data authority is closed and
/// before the transaction is published.
pub fn setPermissions(
    atomic: *Atomic,
    io: Io,
    permissions: File.Permissions,
) SetPermissionsError!void {
    atomic.owner.assertIo(io);
    return atomic.owner.ops.set_permissions(atomic.owner.context, io, permissions);
}

/// Records the timestamps to apply after write-data authority is closed and
/// before the transaction is published.
///
/// A `now` request is resolved when this function is called so publication
/// retries preserve one stable timestamp postcondition.
pub fn setTimestamps(
    atomic: *Atomic,
    io: Io,
    options: File.SetTimestampsOptions,
) SetTimestampsError!void {
    atomic.owner.assertIo(io);
    return atomic.owner.ops.set_timestamps(
        atomic.owner.context,
        io,
        resolveTimestampNow(io, options),
    );
}

fn resolveTimestampNow(io: Io, options: File.SetTimestampsOptions) File.SetTimestampsOptions {
    const needs_now = options.access_timestamp == .now or options.modify_timestamp == .now;
    const now = if (needs_now) Io.Timestamp.now(io, .real) else undefined;
    return .{
        .access_timestamp = switch (options.access_timestamp) {
            .unchanged => .unchanged,
            .now => .{ .new = now },
            .new => |timestamp| .{ .new = timestamp },
        },
        .modify_timestamp = switch (options.modify_timestamp) {
            .unchanged => .unchanged,
            .now => .{ .new = now },
            .new => |timestamp| .{ .new = timestamp },
        },
    };
}

/// Returns backend ownership from a setup failure before a writable token exists.
pub fn abortOwner(owner: *Owner, io: Io, cause: anyerror) AbortResult {
    return owner.abort(io, cause);
}

/// Atomically materializes the file without replacing an existing destination.
///
/// Every attempt consumes the writable token before backend finalization begins.
/// Success returns terminal ownership. Failure returns a retry-or-abort token
/// with no writable file capability.
pub fn link(atomic: *Atomic, io: Io) PublishResult(LinkError) {
    const owner = atomic.owner;
    atomic.* = undefined;
    return finishPublication(LinkError, owner, io, owner.ops.link);
}

/// Atomically materializes the file, replacing an existing destination.
///
/// Every attempt consumes the writable token before backend finalization begins.
/// Success returns terminal ownership. Failure returns a retry-or-abort token
/// with no writable file capability.
pub fn replace(atomic: *Atomic, io: Io) PublishResult(ReplaceError) {
    const owner = atomic.owner;
    atomic.* = undefined;
    return finishPublication(ReplaceError, owner, io, owner.ops.replace);
}

fn finishPublication(
    comptime PublicationError: type,
    owner: Owner,
    io: Io,
    operation: *const fn (*anyopaque, Io) PublicationError!void,
) PublishResult(PublicationError) {
    owner.assertIo(io);
    operation(owner.context, io) catch |cause| return .{ .publication_failed = .{
        .owner = owner,
        .operation = operation,
        .cause = cause,
    } };
    return .{ .published = .{ .owner = owner } };
}

/// Consumes this writable token by attempting an abort.
///
/// The returned value always owns the backend context, either terminally or for
/// a later retry.
pub fn abort(atomic: *Atomic, io: Io, cause: anyerror) AbortResult {
    var owner = atomic.owner;
    atomic.* = undefined;
    return owner.abort(io, cause);
}

/// Publication mode bound when creating an atomic transaction.
pub const PublicationMode = enum {
    link,
    replace,
};

const PortablePhase = enum {
    initializing,
    writing,
    ready_to_publish,
    published,
    aborted,
};

const PortableState = struct {
    allocator: Allocator,
    allocation: []u8,
    io: Io,
    file: File = undefined,
    dir: Dir = undefined,
    dest_sub_path: []u8,
    file_basename_hex: u64 = 0,
    file_open: bool = false,
    file_exists: bool = false,
    mode: PublicationMode,
    pending_permissions: ?File.Permissions = null,
    pending_timestamps: ?File.SetTimestampsOptions = null,
    phase: PortablePhase = .initializing,
};

const portable_ops: Ops = .{
    .set_permissions = portableSetPermissions,
    .set_timestamps = portableSetTimestamps,
    .link = portableLink,
    .replace = portableReplace,
    .abort = portableAbort,
    .destroy_terminal = portableDestroyTerminal,
};

/// Preallocated ownership for a portable atomic transaction before any
/// staging file exists.
pub const PortableInit = struct {
    state: *PortableState,

    /// Releases an unbound preparation. No file or directory ownership has
    /// transferred yet.
    pub fn deinit(preparation: *PortableInit) void {
        assert(preparation.state.phase == .initializing);
        const allocator = preparation.state.allocator;
        allocator.rawFree(
            preparation.state.allocation,
            .of(PortableState),
            @returnAddress(),
        );
        preparation.* = undefined;
    }

    /// Infallibly binds a staging file and independently owned directory,
    /// consuming this preparation and returning the writable transaction.
    pub fn finish(
        preparation: *PortableInit,
        file: File,
        dir: Dir,
        file_basename_hex: u64,
        file_exists: bool,
    ) Atomic {
        const state = preparation.state;
        assert(state.phase == .initializing);
        state.file = file;
        state.dir = dir;
        state.file_basename_hex = file_basename_hex;
        state.file_open = true;
        state.file_exists = file_exists;
        state.phase = .writing;
        const atomic = initBackend(file, .{
            .context = state,
            .ops = &portable_ops,
            .io = state.io,
        });
        preparation.* = undefined;
        return atomic;
    }
};

/// Allocates all portable transaction state before a staging file is created.
pub fn preparePortable(
    allocator: Allocator,
    io: Io,
    dest_sub_path: []const u8,
    mode: PublicationMode,
) Allocator.Error!PortableInit {
    const allocation_size = std.math.add(
        usize,
        @sizeOf(PortableState),
        dest_sub_path.len,
    ) catch return error.OutOfMemory;
    const allocation = try allocator.alignedAlloc(
        u8,
        .of(PortableState),
        allocation_size,
    );
    const state: *PortableState = @ptrCast(allocation.ptr);
    const owned_dest_sub_path = allocation[@sizeOf(PortableState)..];
    @memcpy(owned_dest_sub_path, dest_sub_path);
    state.* = .{
        .allocator = allocator,
        .allocation = allocation,
        .io = io,
        .dest_sub_path = owned_dest_sub_path,
        .mode = mode,
    };
    return .{ .state = state };
}

fn portableState(context: *anyopaque) *PortableState {
    return @ptrCast(@alignCast(context));
}

fn portableSetPermissions(
    context: *anyopaque,
    io: Io,
    permissions: File.Permissions,
) SetPermissionsError!void {
    _ = io;
    const state = portableState(context);
    assert(state.phase == .writing);
    state.pending_permissions = permissions;
}

fn portableSetTimestamps(
    context: *anyopaque,
    io: Io,
    options: File.SetTimestampsOptions,
) SetTimestampsError!void {
    _ = io;
    const state = portableState(context);
    assert(state.phase == .writing);
    state.pending_timestamps = options;
}

fn portablePreparePublication(state: *PortableState, io: Io) FinalizeError!void {
    if (state.phase != .writing) return;
    if (state.pending_timestamps) |options| {
        try state.file.setTimestamps(io, options);
        state.pending_timestamps = null;
    }
    if (state.pending_permissions) |permissions| {
        try state.file.setPermissions(io, permissions);
        state.pending_permissions = null;
    }
    try state.file.sync(io);
    state.phase = .ready_to_publish;
}

fn portableLink(context: *anyopaque, io: Io) LinkError!void {
    const state = portableState(context);
    assert(state.mode == .link);
    try portablePreparePublication(state, io);
    const previous_cancel_protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous_cancel_protection);

    if (state.file_exists) {
        if (state.file_open) {
            state.file.close(io);
            state.file_open = false;
        }
        const tmp_sub_path = std.fmt.hex(state.file_basename_hex);
        try state.dir.renamePreserve(&tmp_sub_path, state.dir, state.dest_sub_path, io);
        state.file_exists = false;
    } else {
        assert(state.file_open);
        try state.file.hardLink(io, state.dir, state.dest_sub_path, .{});
        state.file.close(io);
        state.file_open = false;
    }
    state.phase = .published;
}

fn portableReplace(context: *anyopaque, io: Io) ReplaceError!void {
    const state = portableState(context);
    assert(state.mode == .replace);
    assert(state.file_exists);
    try portablePreparePublication(state, io);
    const previous_cancel_protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous_cancel_protection);

    if (state.file_open) {
        state.file.close(io);
        state.file_open = false;
    }
    const tmp_sub_path = std.fmt.hex(state.file_basename_hex);
    try state.dir.rename(&tmp_sub_path, state.dir, state.dest_sub_path, io);
    state.file_exists = false;
    state.phase = .published;
}

fn portableAbort(context: *anyopaque, io: Io) AbortError!void {
    const state = portableState(context);
    if (state.phase == .aborted) return;
    assert(state.phase != .published);
    const previous_cancel_protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous_cancel_protection);

    if (state.file_open) {
        state.file.close(io);
        state.file_open = false;
    }
    if (state.file_exists) {
        const tmp_sub_path = std.fmt.hex(state.file_basename_hex);
        state.dir.deleteFile(io, &tmp_sub_path) catch |failure| switch (failure) {
            error.FileNotFound => {},
            else => return failure,
        };
        state.file_exists = false;
    }
    state.phase = .aborted;
}

fn portableDestroyTerminal(context: *anyopaque, io: Io) void {
    const state = portableState(context);
    assert(state.phase == .published or state.phase == .aborted);
    assert(!state.file_open);
    assert(!state.file_exists);
    state.dir.close(io);
    const allocator = state.allocator;
    allocator.rawFree(state.allocation, .of(PortableState), @returnAddress());
}

test {
    _ = @import("Atomic/test.zig");
}
