const std = @import("../../../std.zig");
const Io = std.Io;
const Atomic = Io.File.Atomic;

pub fn expectOwnedValue(
    comptime T: type,
    owned_result: Atomic.OwnedResult(T),
    io: Io,
) !T {
    return switch (owned_result) {
        .value => |value| value,
        .abort_failed => |failure| {
            resolveAbortFailure(failure, io);
            return error.UnexpectedAtomicAbortFailure;
        },
    };
}

pub fn abortAndReturnError(
    atomic: *Atomic,
    io: Io,
    cause: anytype,
) @TypeOf(cause)!void {
    var abort_result = atomic.abort(io, cause);
    if (abort_result.takeFailure(io)) |failure| {
        resolveAbortFailure(failure, io);
    }
    return cause;
}

pub fn expectPublished(
    comptime PublicationError: type,
    publication_result: Atomic.PublishResult(PublicationError),
    io: Io,
) PublicationError!void {
    switch (publication_result) {
        .published => |published| {
            var terminal = published;
            terminal.deinit(io);
        },
        .publication_failed => |publication_failure| {
            var failure = publication_failure;
            const cause = failure.cause;
            var abort_result = failure.abort(io);
            if (abort_result.takeFailure(io)) |abort_failure| {
                resolveAbortFailure(abort_failure, io);
            }
            return cause;
        },
    }
}

pub fn expectPublicationError(
    comptime PublicationError: type,
    expected: anyerror,
    publication_result: Atomic.PublishResult(PublicationError),
    io: Io,
) !void {
    switch (publication_result) {
        .published => |published| {
            var terminal = published;
            terminal.deinit(io);
            return error.ExpectedAtomicPublicationFailure;
        },
        .publication_failed => |publication_failure| {
            var failure = publication_failure;
            try std.testing.expectEqual(expected, failure.cause);
            var abort_result = failure.abort(io);
            if (abort_result.takeFailure(io)) |abort_failure| {
                resolveAbortFailure(abort_failure, io);
            }
        },
    }
}

fn resolveAbortFailure(initial_failure: Atomic.AbortFailure, io: Io) void {
    var failure = initial_failure;
    for (0..16) |_| {
        var retry_result = failure.retry(io);
        if (retry_result.takeFailure(io)) |next_failure| {
            failure = next_failure;
            continue;
        }
        return;
    }
    @panic("atomic test cleanup failed after bounded retries");
}
