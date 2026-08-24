const File = @This();

const builtin = @import("builtin");
const native_os = builtin.os.tag;
const is_windows = native_os == .windows;

const std = @import("../std.zig");
const Io = std.Io;
const assert = std.debug.assert;
const Dir = std.Io.Dir;

handle: Handle,
flags: Flags,

pub const Flags = struct {
    /// * true:
    ///   - windows: opened with MODE.IO.ASYNCHRONOUS
    ///   - POSIX: O_NONBLOCK is set
    /// * false:
    ///   - windows: opened with SYNCHRONOUS_ALERT or SYNCHRONOUS_NONALERT, or
    ///     not a file.
    ///   - POSIX: O_NONBLOCK is unset
    nonblocking: bool,
};

pub const Handle = std.posix.fd_t;

pub const Reader = @import("File/Reader.zig");
pub const Writer = @import("File/Writer.zig");
pub const Atomic = @import("File/Atomic.zig");
/// Memory intended to remain consistent with file contents.
pub const MemoryMap = @import("File/MemoryMap.zig");
/// Concurrently read from multiple file streams, eliminating risk of
/// deadlocking.
pub const MultiReader = @import("File/MultiReader.zig");

pub const INode = std.posix.ino_t;
pub const NLink = std.posix.nlink_t;
pub const Uid = std.posix.uid_t;
pub const Gid = std.posix.gid_t;
pub const BlockSize = u32;

pub const Kind = enum {
    block_device,
    character_device,
    directory,
    named_pipe,
    sym_link,
    file,
    unix_domain_socket,
    whiteout,
    door,
    event_port,
    unknown,
};

pub const Stat = struct {
    /// A number that the system uses to point to the file metadata. This
    /// number is not guaranteed to be unique across time, as some file
    /// systems may reuse an inode after its file has been deleted. Some
    /// systems may change the inode of a file over time.
    ///
    /// On Linux, the inode is a structure that stores the metadata, and
    /// the inode _number_ is what you see here: the index number of the
    /// inode.
    ///
    /// The FileIndex on Windows is similar. It is a number for a file that
    /// is unique to each filesystem.
    inode: INode,
    nlink: NLink,
    size: u64,
    permissions: Permissions,
    kind: Kind,
    /// Last access time in nanoseconds, relative to UTC 1970-01-01.
    ///
    /// Filesystems generally find this value problematic to keep updated since
    /// it turns read-only file system accesses into file system mutations.
    /// Some systems report stale values, and some systems explicitly refuse to
    /// report this value. The latter case is handled by `null`.
    atime: ?Io.Timestamp,
    /// Last modification time in nanoseconds, relative to UTC 1970-01-01.
    mtime: Io.Timestamp,
    /// Last status/metadata change time in nanoseconds, relative to UTC 1970-01-01.
    ctime: Io.Timestamp,
    /// Smallest chunk length in bytes appropriate for optimal I/O. This will
    /// be set to `1` for operating systems or file systems that do not
    /// recognize this concept. Not always a power of two.
    block_size: BlockSize,
};

pub fn stdout() File {
    return switch (native_os) {
        .windows => .{
            .handle = std.os.windows.peb().ProcessParameters.hStdOutput,
            .flags = .{ .nonblocking = false },
        },
        else => .{
            .handle = std.posix.STDOUT_FILENO,
            .flags = .{ .nonblocking = false },
        },
    };
}

pub fn stderr() File {
    return switch (native_os) {
        .windows => .{
            .handle = std.os.windows.peb().ProcessParameters.hStdError,
            .flags = .{ .nonblocking = false },
        },
        else => .{
            .handle = std.posix.STDERR_FILENO,
            .flags = .{ .nonblocking = false },
        },
    };
}

pub fn stdin() File {
    return switch (native_os) {
        .windows => .{
            .handle = std.os.windows.peb().ProcessParameters.hStdInput,
            .flags = .{ .nonblocking = false },
        },
        else => .{
            .handle = std.posix.STDIN_FILENO,
            .flags = .{ .nonblocking = false },
        },
    };
}

pub const StatError = error{
    SystemResources,
    /// In WASI, this error may occur when the file descriptor does
    /// not hold the required rights to get its filestat information.
    AccessDenied,
    PermissionDenied,
    /// Attempted to stat a non-file stream.
    Streaming,
} || Io.Cancelable || Io.UnexpectedError;

/// Returns `Stat` containing basic information about the `File`.
pub fn stat(file: File, io: Io) StatError!Stat {
    return io.vtable.fileStat(io.userdata, file);
}

/// Deprecated, renamed to `Dir.OpenFileOptions.Mode`.
pub const OpenMode = Dir.OpenFileOptions.Mode;

pub const Lock = enum {
    none,
    shared,
    exclusive,
};

/// Deprecated, renamed to `Dir.OpenFileOptions`
pub const OpenFlags = Dir.OpenFileOptions;

/// Deprecated, renamed to `Dir.CreateFileOptions`.
pub const CreateFlags = Dir.CreateFileOptions;

pub const OpenError = error{
    PipeBusy,
    NoDevice,
    /// On Windows, `\\server` or `\\server\share` was not found.
    NetworkNotFound,
    /// On Windows, antivirus software is enabled by default. It can be
    /// disabled, but Windows Update sometimes ignores the user's preference
    /// and re-enables it. When enabled, antivirus software on Windows
    /// intercepts file system operations and makes them significantly slower
    /// in addition to possibly failing with this error code.
    AntivirusInterference,
    /// In WASI, this error may occur when the file descriptor does
    /// not hold the required rights to open a new resource relative to it.
    AccessDenied,
    PermissionDenied,
    SymLinkLoop,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    /// Either:
    /// * One of the path components does not exist.
    /// * Cwd was used, but cwd has been deleted.
    /// * The path associated with the open directory handle has been deleted.
    /// * On macOS, multiple processes or threads raced to create the same file
    ///   with `O.EXCL` set to `false`.
    FileNotFound,
    /// The path exceeded `max_path_bytes` bytes.
    /// Insufficient kernel memory was available, or
    /// the named file is a FIFO and per-user hard limit on
    /// memory allocation for pipes has been reached.
    SystemResources,
    /// The file is too large to be opened. This error is unreachable
    /// for 64-bit targets, as well as when opening directories.
    FileTooBig,
    /// Either:
    /// * The path refers to a directory and write permissions were requested.
    /// * The path refers to a directory and `allow_directory` was set to false.
    IsDir,
    /// A new path cannot be created because the device has no room for the new file.
    /// This error is only reachable when the `CREAT` flag is provided.
    NoSpaceLeft,
    /// A component used as a directory in the path was not, in fact, a directory, or
    /// `DIRECTORY` was specified and the path was not a directory.
    NotDir,
    /// The path already exists and the `CREAT` and `EXCL` flags were provided.
    PathAlreadyExists,
    ReadOnlyFileSystem,
    DeviceBusy,
    FileLocksUnsupported,
    /// One of these three things:
    /// * pathname  refers to an executable image which is currently being
    ///   executed and write access was requested.
    /// * pathname refers to a file that is currently in  use  as  a  swap
    ///   file, and the O_TRUNC flag was specified.
    /// * pathname  refers  to  a file that is currently being read by the
    ///   kernel (e.g., for module/firmware loading), and write access was
    ///   requested.
    FileBusy,
    /// Non-blocking was requested and the operation cannot return immediately.
    WouldBlock,
} || Dir.PathNameError || Io.Cancelable || Io.UnexpectedError;

pub fn close(file: File, io: Io) void {
    return io.vtable.fileClose(io.userdata, (&file)[0..1]);
}

pub fn closeMany(io: Io, files: []const File) void {
    return io.vtable.fileClose(io.userdata, files);
}

pub const SyncError = error{
    InputOutput,
    NoSpaceLeft,
    DiskQuota,
    AccessDenied,
} || Io.Cancelable || Io.UnexpectedError;

/// Blocks until all pending file contents and metadata modifications for the
/// file have been synchronized with the underlying filesystem.
///
/// This does not ensure that metadata for the directory containing the file
/// has also reached disk.
pub fn sync(file: File, io: Io) SyncError!void {
    return io.vtable.fileSync(io.userdata, file);
}

/// Test whether the file refers to a terminal (similar to libc "isatty").
///
/// See also:
/// * `enableAnsiEscapeCodes`
/// * `supportsAnsiEscapeCodes`.
pub fn isTty(file: File, io: Io) Io.Cancelable!bool {
    return io.vtable.fileIsTty(io.userdata, file);
}

pub const EnableAnsiEscapeCodesError = error{
    NotTerminalDevice,
} || Io.Cancelable || Io.UnexpectedError;

pub fn enableAnsiEscapeCodes(file: File, io: Io) EnableAnsiEscapeCodesError!void {
    return io.vtable.fileEnableAnsiEscapeCodes(io.userdata, file);
}

/// Test whether ANSI escape codes will be treated as such without
/// attempting to enable support for ANSI escape codes.
pub fn supportsAnsiEscapeCodes(file: File, io: Io) Io.Cancelable!bool {
    return io.vtable.fileSupportsAnsiEscapeCodes(io.userdata, file);
}

pub const SetLengthError = error{
    FileTooBig,
    InputOutput,
    FileBusy,
    AccessDenied,
    PermissionDenied,
    NonResizable,
} || Io.Cancelable || Io.UnexpectedError;

/// Truncates or expands the file, populating any new data with zeroes.
///
/// The file offset after this call is left unchanged.
pub fn setLength(file: File, io: Io, new_length: u64) SetLengthError!void {
    return io.vtable.fileSetLength(io.userdata, file, new_length);
}

pub const LengthError = StatError;

/// Retrieve the ending byte index of the file.
///
/// Sometimes cheaper than `stat` if only the length is needed.
pub fn length(file: File, io: Io) LengthError!u64 {
    return io.vtable.fileLength(io.userdata, file);
}

pub const SetPermissionsError = error{
    AccessDenied,
    PermissionDenied,
    InputOutput,
    SymLinkLoop,
    FileNotFound,
    SystemResources,
    ReadOnlyFileSystem,
} || Io.Cancelable || Io.UnexpectedError;

/// Also known as "chmod".
///
/// The process must have the correct privileges in order to do this
/// successfully, or must have the effective user ID matching the owner of the
/// file.
pub fn setPermissions(file: File, io: Io, new_permissions: Permissions) SetPermissionsError!void {
    return io.vtable.fileSetPermissions(io.userdata, file, new_permissions);
}

pub const SetOwnerError = error{
    AccessDenied,
    PermissionDenied,
    InputOutput,
    SymLinkLoop,
    FileNotFound,
    SystemResources,
    ReadOnlyFileSystem,
} || Io.Cancelable || Io.UnexpectedError;

/// Also known as "chown".
///
/// The process must have the correct privileges in order to do this
/// successfully. The group may be changed by the owner of the file to any
/// group of which the owner is a member. If the owner or group is specified as
/// `null`, the ID is not changed.
pub fn setOwner(file: File, io: Io, owner: ?Uid, group: ?Gid) SetOwnerError!void {
    return io.vtable.fileSetOwner(io.userdata, file, owner, group);
}

/// Cross-platform representation of permissions on a file.
///
/// On POSIX systems this corresponds to "mode" and on Windows this corresponds to "attributes".
pub const Permissions = std.Options.FilePermissions orelse if (is_windows) enum(std.os.windows.DWORD) {
    default_file = 0x80,
    _,

    pub const default_dir: @This() = .default_file;
    pub const executable_file: @This() = .default_file;
    pub const has_executable_bit = false;

    const windows = std.os.windows;

    pub fn toAttributes(self: @This()) windows.FILE.ATTRIBUTE {
        return @bitCast(@intFromEnum(self));
    }

    /// Returns permissions that preserve the exact Windows file attributes.
    pub fn fromAttributes(attributes: windows.FILE.ATTRIBUTE) @This() {
        return @enumFromInt(@as(windows.DWORD, @bitCast(attributes)));
    }

    pub fn readOnly(self: @This()) bool {
        return toAttributes(self).READONLY;
    }

    pub fn setReadOnly(self: @This(), read_only: bool) @This() {
        var attributes = toAttributes(self);
        attributes.READONLY = read_only;
        attributes.NORMAL = false;
        if (@as(windows.DWORD, @bitCast(attributes)) == 0) {
            attributes.NORMAL = true;
        }
        return fromAttributes(attributes);
    }
} else if (std.posix.mode_t != u0) enum(std.posix.mode_t) {
    /// This is the default mode given to POSIX operating systems for creating
    /// files. `0o666` is "-rw-rw-rw-" which is counter-intuitive at first,
    /// since most people would expect "-rw-r--r--", for example, when using
    /// the `touch` command, which would correspond to `0o644`. However, POSIX
    /// libc implementations use `0o666` inside `fopen` and then rely on the
    /// process-scoped "umask" setting to adjust this number for file creation.
    default_file = 0o666,
    /// This is the default mode given to POSIX operating systems for creating
    /// directories. `0o777` is "-rwxrwxrwx" which is counter-intuitive at first,
    /// since most people would expect "-rwxr-xr-x", for example, when using
    /// the `touch` command, which would correspond to `0o755`.
    default_dir = 0o777,
    _,

    pub const has_executable_bit = native_os != .wasi;

    pub const executable_file: @This() = .default_dir;

    pub fn toMode(self: @This()) std.posix.mode_t {
        return @intFromEnum(self);
    }

    pub fn fromMode(mode: std.posix.mode_t) @This() {
        return @enumFromInt(mode);
    }

    /// Returns `true` if and only if no class has write permissions.
    pub fn readOnly(self: @This()) bool {
        const mode = toMode(self);
        return mode & 0o222 == 0;
    }

    /// Enables write permission for all classes.
    pub fn setReadOnly(self: @This(), read_only: bool) @This() {
        const mode = toMode(self);
        const o222 = @as(std.posix.mode_t, 0o222);
        return @enumFromInt(if (read_only) mode & ~o222 else mode | o222);
    }
} else enum(u0) {
    default_file = 0,
    pub const default_dir: @This() = .default_file;
    pub const executable_file: @This() = .default_file;
    pub const has_executable_bit = false;
};

pub const SetTimestampsError = error{
    /// times is NULL, or both nsec values are UTIME_NOW, and either:
    /// *  the effective user ID of the caller does not match the  owner
    ///    of  the  file,  the  caller does not have write access to the
    ///    file, and the caller is not privileged (Linux: does not  have
    ///    either  the  CAP_FOWNER  or the CAP_DAC_OVERRIDE capability);
    ///    or,
    /// *  the file is marked immutable (see chattr(1)).
    AccessDenied,
    /// The caller attempted to change one or both timestamps to a value
    /// other than the current time, or to change one of the  timestamps
    /// to the current time while leaving the other timestamp unchanged,
    /// (i.e., times is not NULL, neither nsec  field  is  UTIME_NOW,
    /// and neither nsec field is UTIME_OMIT) and either:
    /// *  the  caller's  effective  user ID does not match the owner of
    ///    file, and the caller is not privileged (Linux: does not  have
    ///    the CAP_FOWNER capability); or,
    /// *  the file is marked append-only or immutable (see chattr(1)).
    PermissionDenied,
    ReadOnlyFileSystem,
} || Io.Cancelable || Io.UnexpectedError;

pub const SetTimestampsOptions = struct {
    access_timestamp: SetTimestamp = .unchanged,
    modify_timestamp: SetTimestamp = .unchanged,
};

pub const SetTimestamp = union(enum) {
    /// Leave the existing timestamp unmodified.
    unchanged,
    /// Set to current time using `Io.Clock.real`.
    now,
    /// Set to provided timestamp using `Io.Clock.real`.
    new: Io.Timestamp,

    /// Convenience for interacting with `Stat`, in which `null` indicates `unchanged`.
    pub fn init(optional: ?Io.Timestamp) SetTimestamp {
        return if (optional) |t| .{ .new = t } else .unchanged;
    }
};

/// The granularity that ultimately is stored depends on the combination of
/// operating system and file system. When a value as provided that exceeds
/// this range, the value is clamped to the maximum.
pub fn setTimestamps(file: File, io: Io, options: SetTimestampsOptions) SetTimestampsError!void {
    return io.vtable.fileSetTimestamps(io.userdata, file, options);
}

/// Sets the accessed and modification timestamps of `file` to the current wall
/// clock time.
///
/// The granularity that ultimately is stored depends on the combination of
/// operating system and file system.
pub fn setTimestampsNow(file: File, io: Io) SetTimestampsError!void {
    return io.vtable.fileSetTimestamps(io.userdata, file, .{
        .access_timestamp = .now,
        .modify_timestamp = .now,
    });
}

pub const ReadStreamingError = error{EndOfStream} || Reader.Error;

/// May return fewer bytes than buffer space available, including 0.
/// End-of-stream is indicated by `error.EndOfStream`.
///
/// See also:
/// * `reader`
pub fn readStreaming(file: File, io: Io, buffer: []const []u8) ReadStreamingError!usize {
    return (try io.operate(.{ .file_read_streaming = .{
        .file = file,
        .data = buffer,
    } })).file_read_streaming;
}

pub const ReadPositionalError = error{
    InputOutput,
    SystemResources,
    /// Trying to read a directory file descriptor as if it were a file.
    IsDir,
    /// Non-blocking has been enabled, and reading from the file descriptor
    /// would block.
    WouldBlock,
    /// In WASI, this error occurs when the file descriptor does
    /// not hold the required rights to read from it.
    AccessDenied,
    /// Unable to read file due to lock. Depending on the `Io` implementation,
    /// reading from a locked file may return this error, or may ignore the
    /// lock.
    LockViolation,
    /// This file cannot be read positionally.
    Unseekable,
    /// File was not opened with read capability.
    NotOpenForReading,
} || Io.Cancelable || Io.UnexpectedError;

/// Returns 0 on stream end or if `buffer` has no space available for data.
///
/// See also:
/// * `reader`
pub fn readPositional(file: File, io: Io, buffer: []const []u8, offset: u64) ReadPositionalError!usize {
    return io.vtable.fileReadPositional(io.userdata, file, buffer, offset);
}

pub const WritePositionalError = error{
    DiskQuota,
    FileTooBig,
    InputOutput,
    NoSpaceLeft,
    DeviceBusy,
    /// File descriptor does not hold the required rights to write to it.
    AccessDenied,
    PermissionDenied,
    /// File is an unconnected socket, or closed its read end.
    BrokenPipe,
    /// Insufficient kernel memory to read from in_fd.
    SystemResources,
    /// The process cannot access the file because another process has locked
    /// a portion of the file. Windows-only.
    LockViolation,
    /// Non-blocking has been enabled and this operation would block.
    WouldBlock,
    /// This error occurs when a device gets disconnected before or mid-flush
    /// while it's being written to - errno(6): No such device or address.
    NoDevice,
    FileBusy,
    /// This file cannot be written positionally.
    Unseekable,
    /// File was not opened with write capability.
    NotOpenForWriting,
} || Io.Cancelable || Io.UnexpectedError;

/// See also:
/// * `writer`
pub fn writePositional(file: File, io: Io, buffer: []const []const u8, offset: u64) WritePositionalError!usize {
    return io.vtable.fileWritePositional(io.userdata, file, &.{}, buffer, 1, offset);
}

/// Equivalent to creating a positional writer, writing `bytes`, and then flushing.
pub fn writePositionalAll(file: File, io: Io, bytes: []const u8, offset: u64) WritePositionalError!void {
    var index: usize = 0;
    while (index < bytes.len)
        index += try io.vtable.fileWritePositional(io.userdata, file, &.{}, &.{bytes[index..]}, 1, offset + index);
}

pub const SeekError = error{
    Unseekable,
    /// The file descriptor does not hold the required rights to seek on it.
    AccessDenied,
} || Io.Cancelable || Io.UnexpectedError;

pub const WriteFilePositionalError = Writer.WriteFileError || error{Unseekable};

/// Defaults to positional reading; falls back to streaming.
///
/// Positional is more threadsafe, since the global seek position is not
/// affected.
///
/// See also:
/// * `readerStreaming`
pub fn reader(file: File, io: Io, buffer: []u8) Reader {
    return .init(file, io, buffer);
}

/// Equivalent to creating a positional reader and reading multiple times to fill `buffer`.
///
/// Returns number of bytes read into `buffer`. If less than `buffer.len`, end of file occurred.
///
/// See also:
/// * `reader`
pub fn readPositionalAll(file: File, io: Io, buffer: []u8, offset: u64) ReadPositionalError!usize {
    var index: usize = 0;
    while (index != buffer.len) {
        const amt = try file.readPositional(io, &.{buffer[index..]}, offset + index);
        if (amt == 0) break;
        index += amt;
    }
    return index;
}

/// Positional is more threadsafe, since the global seek position is not
/// affected, but when such syscalls are not available, preemptively
/// initializing in streaming mode skips a failed syscall.
///
/// See also:
/// * `reader`
pub fn readerStreaming(file: File, io: Io, buffer: []u8) Reader {
    return .initStreaming(file, io, buffer);
}

/// Defaults to positional reading; falls back to streaming.
///
/// Positional is more threadsafe, since the global seek position is not
/// affected.
pub fn writer(file: File, io: Io, buffer: []u8) Writer {
    return .init(file, io, buffer);
}

/// Positional is more threadsafe, since the global seek position is not
/// affected, but when such syscalls are not available, preemptively
/// initializing in streaming mode will skip a failed syscall.
pub fn writerStreaming(file: File, io: Io, buffer: []u8) Writer {
    return .initStreaming(file, io, buffer);
}

/// This is a low-level API that calls the `Io` interface function directly.
/// For a higher level API, see `writerStreaming`.
pub fn writeStreaming(file: File, io: Io, header: []const u8, data: []const []const u8, splat: usize) Writer.Error!usize {
    return (try io.operate(.{ .file_write_streaming = .{
        .file = file,
        .header = header,
        .data = data,
        .splat = splat,
    } })).file_write_streaming;
}

/// Equivalent to creating a streaming writer, writing `bytes`, and then flushing.
pub fn writeStreamingAll(file: File, io: Io, bytes: []const u8) Writer.Error!void {
    var index: usize = 0;
    while (index < bytes.len) {
        index += try writeStreaming(file, io, &.{}, &.{bytes[index..]}, 1);
    }
}

pub const LockError = error{
    SystemResources,
    FileLocksUnsupported,
} || Io.Cancelable || Io.UnexpectedError;

/// Blocks when an incompatible lock is held by another process. A process may
/// hold only one type of lock (shared or exclusive) on a file. When a process
/// terminates in any way, the lock is released.
///
/// Assumes the file is unlocked.
pub fn lock(file: File, io: Io, l: Lock) LockError!void {
    return io.vtable.fileLock(io.userdata, file, l);
}

/// Assumes the file is locked.
pub fn unlock(file: File, io: Io) void {
    return io.vtable.fileUnlock(io.userdata, file);
}

/// Attempts to obtain a lock, returning `true` if the lock is obtained, and
/// `false` if there was an existing incompatible lock held. A process may hold
/// only one type of lock (shared or exclusive) on a file. When a process
/// terminates in any way, the lock is released.
///
/// Assumes the file is unlocked.
pub fn tryLock(file: File, io: Io, l: Lock) LockError!bool {
    return io.vtable.fileTryLock(io.userdata, file, l);
}

pub const DowngradeLockError = Io.Cancelable || Io.UnexpectedError;

/// Assumes the file is already locked in exclusive mode.
/// Atomically modifies the lock to be in shared mode, without releasing it.
pub fn downgradeLock(file: File, io: Io) LockError!void {
    return io.vtable.fileDowngradeLock(io.userdata, file);
}

pub const RealPathError = error{
    /// This operating system, file system, or `Io` implementation does not
    /// support realpath operations.
    OperationUnsupported,
    /// The full file system path could not fit into the provided buffer, or
    /// due to its length could not be obtained via realpath functions no
    /// matter the buffer size provided.
    NameTooLong,
    FileNotFound,
    AccessDenied,
    PermissionDenied,
    NotDir,
    SymLinkLoop,
    InputOutput,
    FileTooBig,
    IsDir,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    NoDevice,
    SystemResources,
    NoSpaceLeft,
    FileSystem,
    DeviceBusy,
    FileBusy,
    PipeBusy,
    /// On Windows, `\\server` or `\\server\share` was not found.
    NetworkNotFound,
    PathAlreadyExists,
    /// On Windows, antivirus software is enabled by default. It can be
    /// disabled, but Windows Update sometimes ignores the user's preference
    /// and re-enables it. When enabled, antivirus software on Windows
    /// intercepts file system operations and makes them significantly slower
    /// in addition to possibly failing with this error code.
    AntivirusInterference,
    /// On Windows, the volume does not contain a recognized file system. File
    /// system drivers might not be loaded, or the volume may be corrupt.
    UnrecognizedVolume,
} || Io.Cancelable || Io.UnexpectedError;

/// Obtains the canonicalized absolute path name corresponding to an open file
/// handle.
///
/// This function has limited platform support, and using it can lead to
/// unnecessary failures and race conditions. It is generally advisable to
/// avoid this function entirely.
pub fn realPath(file: File, io: Io, out_buffer: []u8) RealPathError!usize {
    return io.vtable.fileRealPath(io.userdata, file, out_buffer);
}

pub const HardLinkOptions = struct {
    follow_symlinks: bool = false,
};

pub const HardLinkError = error{
    AccessDenied,
    PermissionDenied,
    DiskQuota,
    PathAlreadyExists,
    HardwareFailure,
    /// Either the OS or the filesystem does not support hard links.
    OperationUnsupported,
    SymLinkLoop,
    LinkQuotaExceeded,
    FileNotFound,
    SystemResources,
    NoSpaceLeft,
    ReadOnlyFileSystem,
    CrossDevice,
    NotDir,
} || Io.Cancelable || Dir.PathNameError || Io.UnexpectedError;

pub fn hardLink(
    file: File,
    io: Io,
    new_dir: Dir,
    new_sub_path: []const u8,
    options: HardLinkOptions,
) HardLinkError!void {
    return io.vtable.fileHardLink(io.userdata, file, new_dir, new_sub_path, options);
}

pub fn createMemoryMap(file: File, io: Io, options: MemoryMap.CreateOptions) MemoryMap.CreateError!MemoryMap {
    return .create(io, file, options);
}

test "Permissions read-only transition round trips when supported" {
    if (@hasDecl(Permissions, "readOnly") and @hasDecl(Permissions, "setReadOnly")) {
        const writable_permissions = Permissions.default_file.setReadOnly(false);
        try std.testing.expect(!writable_permissions.readOnly());

        const read_only_permissions = writable_permissions.setReadOnly(true);
        try std.testing.expect(read_only_permissions.readOnly());
        try std.testing.expectEqual(
            writable_permissions,
            read_only_permissions.setReadOnly(false),
        );
    }
}

test "Permissions preserves Windows file attributes" {
    if (is_windows) {
        const all_attributes: std.os.windows.FILE.ATTRIBUTE =
            @bitCast(@as(std.os.windows.DWORD, 0xffff_ffff));
        comptime {
            const round_trip = Permissions.fromAttributes(all_attributes).toAttributes();
            if (@as(std.os.windows.DWORD, @bitCast(round_trip)) != 0xffff_ffff) {
                @compileError("all Windows file attribute bits must round trip exactly");
            }
        }
        try std.testing.expectEqualDeep(
            all_attributes,
            Permissions.fromAttributes(all_attributes).toAttributes(),
        );

        const expected: std.os.windows.FILE.ATTRIBUTE = .{
            .READONLY = true,
            .HIDDEN = true,
            .DIRECTORY = true,
            .ARCHIVE = true,
            .REPARSE_POINT = true,
            .ENCRYPTED = true,
            .PINNED = true,
            .Reserved23 = 0b11_1111,
            .STRICTLY_SEQUENTIAL = true,
            .Reserved30 = 0b11,
        };
        comptime {
            const round_trip = Permissions.fromAttributes(expected).toAttributes();
            if (@as(std.os.windows.DWORD, @bitCast(round_trip)) !=
                @as(std.os.windows.DWORD, @bitCast(expected)))
            {
                @compileError("Windows file attributes must round trip exactly");
            }
        }
        const permissions = Permissions.fromAttributes(expected);

        try std.testing.expect(permissions.readOnly());
        try std.testing.expectEqualDeep(expected, permissions.toAttributes());

        var expected_writable = expected;
        expected_writable.READONLY = false;
        const writable_permissions = permissions.setReadOnly(false);
        try std.testing.expect(!writable_permissions.readOnly());
        try std.testing.expectEqualDeep(
            expected_writable,
            writable_permissions.toAttributes(),
        );

        const rich_writable: std.os.windows.FILE.ATTRIBUTE = .{
            .HIDDEN = true,
            .SYSTEM = true,
            .ARCHIVE = true,
            .NOT_CONTENT_INDEXED = true,
            .NO_SCRUB_DATA = true,
            .Reserved23 = 0b10_1010,
            .STRICTLY_SEQUENTIAL = true,
            .Reserved30 = 0b10,
        };
        var expected_rich_read_only = rich_writable;
        expected_rich_read_only.READONLY = true;
        const rich_read_only = Permissions.fromAttributes(rich_writable)
            .setReadOnly(true)
            .toAttributes();
        try std.testing.expectEqualDeep(expected_rich_read_only, rich_read_only);
    }
}

test "Permissions uses NORMAL as the Windows default" {
    if (is_windows) {
        comptime {
            const expected: std.os.windows.FILE.ATTRIBUTE = .{ .NORMAL = true };
            const actual = Permissions.default_file.toAttributes();
            if (@as(std.os.windows.DWORD, @bitCast(actual)) !=
                @as(std.os.windows.DWORD, @bitCast(expected)))
            {
                @compileError("default Windows file permissions must be NORMAL");
            }
        }
    }
}

test "Windows file attributes separate generic copy application from freshness identity" {
    if (is_windows) {
        comptime {
            const windows = std.os.windows;
            const Attribute = windows.FILE.ATTRIBUTE;

            const generic_copy_set_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_COPY_SET_FLAGS,
            ));
            if (generic_copy_set_bits != 0x0000_20a7) {
                @compileError("Windows generic copy application mask is incorrect");
            }

            const generic_update_identity_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_UPDATE_IDENTITY_FLAGS,
            ));
            if (generic_update_identity_bits != 0x0000_00a7) {
                @compileError("Windows generic update identity mask is incorrect");
            }

            const generic_create_only_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_CREATE_ONLY_FLAGS,
            ));
            if (generic_create_only_bits != 0x0000_4000) {
                @compileError("Windows generic create-only attribute mask is incorrect");
            }

            const observed: Attribute = .{
                .READONLY = true,
                .HIDDEN = true,
                .DIRECTORY = true,
                .NORMAL = true,
                .TEMPORARY = true,
                .OFFLINE = true,
                .REPARSE_POINT = true,
                .NOT_CONTENT_INDEXED = true,
                .ENCRYPTED = true,
                .NO_SCRUB_DATA = true,
                .PINNED = true,
                .UNPINNED = true,
                .Reserved23 = 0b11_1111,
            };

            const expected_generic_copy_set: Attribute = .{
                .READONLY = true,
                .HIDDEN = true,
                .NOT_CONTENT_INDEXED = true,
            };
            const generic_copy_set = observed.canonicalForGenericCopySet();
            if (@as(windows.DWORD, @bitCast(generic_copy_set)) !=
                @as(windows.DWORD, @bitCast(expected_generic_copy_set)))
            {
                @compileError("generic byte copies must not replay contextual provider state");
            }

            const expected_update_identity: Attribute = .{
                .READONLY = true,
                .HIDDEN = true,
            };
            const update_identity = observed.canonicalForGenericUpdateIdentity();
            if (@as(windows.DWORD, @bitCast(update_identity)) !=
                @as(windows.DWORD, @bitCast(expected_update_identity)))
            {
                @compileError("portable update identity must exclude best-effort copy metadata");
            }

            const status_only: Attribute = .{
                .DIRECTORY = true,
                .REPARSE_POINT = true,
                .COMPRESSED = true,
            };
            const normal: Attribute = .{ .NORMAL = true };
            for (.{
                status_only.canonicalForGenericCopySet(),
                status_only.canonicalForGenericUpdateIdentity(),
            }) |canonical_status_only| {
                if (@as(windows.DWORD, @bitCast(canonical_status_only)) !=
                    @as(windows.DWORD, @bitCast(normal)))
                {
                    @compileError("empty Windows attribute projections must canonicalize to NORMAL");
                }
            }
        }
    }
}

test "Windows attribute authorities remain operation-specific" {
    if (is_windows) {
        comptime {
            @setEvalBranchQuota(10_000);

            const windows = std.os.windows;
            const Attribute = windows.FILE.ATTRIBUTE;
            const normal: Attribute = .{ .NORMAL = true };
            const normal_bits = @as(windows.DWORD, @bitCast(normal));

            const valid_create_bits = @as(windows.DWORD, @bitCast(
                Attribute.VALID_CREATE_FLAGS,
            ));
            if (valid_create_bits != 0x0000_51a7) {
                @compileError("Windows file creation input mask is incorrect");
            }

            const valid_set_bits = @as(windows.DWORD, @bitCast(
                Attribute.VALID_SET_FLAGS,
            ));
            if (valid_set_bits != 0x001a_31a7) {
                @compileError("Windows user-mode attribute mutation input mask is incorrect");
            }

            const basic_information_mutable_bits = @as(windows.DWORD, @bitCast(
                Attribute.BASIC_INFORMATION_MUTABLE_FLAGS,
            ));
            if (basic_information_mutable_bits != 0x0000_3127) {
                @compileError("Windows basic-information mutable state mask is incorrect");
            }
            if (basic_information_mutable_bits & normal_bits != 0) {
                @compileError("NORMAL is a Basic-information command sentinel, not mutable state");
            }
            if (basic_information_mutable_bits & ~valid_set_bits != 0) {
                @compileError("Basic-information mutable state must be legal mutation input");
            }

            const generic_copy_set_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_COPY_SET_FLAGS,
            ));
            const generic_copy_substantive_bits = generic_copy_set_bits & ~normal_bits;
            if (generic_copy_substantive_bits & ~basic_information_mutable_bits != 0) {
                @compileError("generic copy metadata exceeds Basic-information authority");
            }
            const all_attributes: Attribute = @bitCast(
                @as(windows.DWORD, 0xffff_ffff),
            );
            if (@as(windows.DWORD, @bitCast(all_attributes.canonicalForCreate())) !=
                0x0000_5127)
            {
                @compileError("creation projection must keep only legal substantive attributes");
            }
            if (@as(windows.DWORD, @bitCast(all_attributes.canonicalForSet())) !=
                0x001a_3127)
            {
                @compileError("mutation projection must keep only legal substantive attributes");
            }
            if (@as(windows.DWORD, @bitCast(
                all_attributes.canonicalForBasicInformation(),
            )) != 0x0000_3127) {
                @compileError("Basic-information projection must keep only mutable state");
            }

            for (0..@bitSizeOf(Attribute)) |bit_index| {
                const raw_bit = @as(windows.DWORD, 1) << @intCast(bit_index);
                const observed: Attribute = @bitCast(raw_bit);
                const observed_with_normal: Attribute = @bitCast(raw_bit | normal_bits);

                const create_substantive_bits =
                    raw_bit & valid_create_bits & ~normal_bits;
                const expected_create_bits = if (create_substantive_bits == 0)
                    normal_bits
                else
                    create_substantive_bits;
                const actual_create_bits = @as(
                    windows.DWORD,
                    @bitCast(observed.canonicalForCreate()),
                );
                if (actual_create_bits != expected_create_bits) {
                    @compileError("each raw attribute bit must project exactly for creation");
                }
                if (@as(windows.DWORD, @bitCast(
                    observed_with_normal.canonicalForCreate(),
                )) != actual_create_bits) {
                    @compileError("NORMAL must be neutral in creation projections");
                }

                const set_substantive_bits =
                    raw_bit & valid_set_bits & ~normal_bits;
                const expected_set_bits = if (set_substantive_bits == 0)
                    normal_bits
                else
                    set_substantive_bits;
                const actual_set_bits = @as(
                    windows.DWORD,
                    @bitCast(observed.canonicalForSet()),
                );
                if (actual_set_bits != expected_set_bits) {
                    @compileError("each raw attribute bit must project exactly for mutation");
                }
                if (@as(windows.DWORD, @bitCast(
                    observed_with_normal.canonicalForSet(),
                )) != actual_set_bits) {
                    @compileError("NORMAL must be neutral in mutation projections");
                }

                const basic_information_substantive_bits =
                    raw_bit & basic_information_mutable_bits & ~normal_bits;
                const expected_basic_information_bits =
                    if (basic_information_substantive_bits == 0)
                        normal_bits
                    else
                        basic_information_substantive_bits;
                const actual_basic_information_bits = @as(
                    windows.DWORD,
                    @bitCast(observed.canonicalForBasicInformation()),
                );
                if (actual_basic_information_bits != expected_basic_information_bits) {
                    @compileError(
                        "each raw attribute bit must project exactly for Basic information",
                    );
                }
                if (@as(windows.DWORD, @bitCast(
                    observed_with_normal.canonicalForBasicInformation(),
                )) != actual_basic_information_bits) {
                    @compileError("NORMAL must be neutral in Basic-information projections");
                }
            }

            const status_only: Attribute = .{
                .DIRECTORY = true,
                .DEVICE = true,
                .SPARSE_FILE = true,
                .REPARSE_POINT = true,
                .COMPRESSED = true,
                .INTEGRITY_STREAM = true,
                .VIRTUAL = true,
                .Reserved23 = 0b11_1111,
            };
            for ([_]Attribute{ status_only, .{}, normal }) |empty_application| {
                for (.{
                    empty_application.canonicalForCreate(),
                    empty_application.canonicalForSet(),
                    empty_application.canonicalForBasicInformation(),
                }) |canonical_empty_application| {
                    if (@as(windows.DWORD, @bitCast(canonical_empty_application)) != normal_bits) {
                        @compileError(
                            "empty Windows application projections must use the NORMAL sentinel",
                        );
                    }
                }
            }
        }
    }
}

test "Windows generic copy plan phases metadata and creation requirements" {
    if (is_windows) {
        comptime {
            @setEvalBranchQuota(10_000);

            const windows = std.os.windows;
            const Attribute = windows.FILE.ATTRIBUTE;
            const Plan = Attribute.GenericCopyPlan;
            const PlanCase = struct {
                observed: Attribute,
                expected_staging_create: Attribute,
                expected_required_create_only: Attribute,
                message: []const u8,
            };

            const plan_fields = std.meta.fields(Plan);
            if (plan_fields.len != 4) {
                @compileError("Windows generic copy plans must have exactly four phases");
            }
            for (plan_fields) |field| {
                if (field.type != Attribute) {
                    @compileError("every Windows generic copy plan phase must be an ATTRIBUTE");
                }
            }

            const normal: Attribute = .{ .NORMAL = true };
            // Requirement sets encode absence as zero; NORMAL is an application
            // command and is not a creation requirement.
            const empty_requirements: Attribute = .{};
            const all_attributes: Attribute = @bitCast(
                @as(windows.DWORD, 0xffff_ffff),
            );
            const matrix = [_]PlanCase{
                .{
                    .observed = all_attributes,
                    .expected_staging_create = @as(Attribute, .{ .ENCRYPTED = true }),
                    .expected_required_create_only = @as(Attribute, .{ .ENCRYPTED = true }),
                    .message = "generic copy planning must filter a saturated observation by phase",
                },
                .{
                    .observed = @as(Attribute, .{ .SYSTEM = true, .ENCRYPTED = true }),
                    .expected_staging_create = @as(Attribute, .{ .ENCRYPTED = true }),
                    .expected_required_create_only = @as(Attribute, .{ .ENCRYPTED = true }),
                    .message = "SYSTEM must be deferred when encryption is required",
                },
                .{
                    .observed = @as(Attribute, .{ .SYSTEM = true }),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "SYSTEM without encryption must remain final metadata",
                },
                .{
                    .observed = @as(Attribute, .{ .ENCRYPTED = true }),
                    .expected_staging_create = @as(Attribute, .{ .ENCRYPTED = true }),
                    .expected_required_create_only = @as(Attribute, .{ .ENCRYPTED = true }),
                    .message = "encryption-only copies must canonicalize empty metadata phases",
                },
                .{
                    .observed = @as(Attribute, .{ .READONLY = true }),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "metadata-only copies must canonicalize the empty staging phase",
                },
                .{
                    .observed = @as(Attribute, .{ .ARCHIVE = true }),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "ARCHIVE must remain transferable metadata and update identity",
                },
                .{
                    .observed = @as(Attribute, .{ .NOT_CONTENT_INDEXED = true }),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "best-effort metadata must stay out of update identity",
                },
                .{
                    .observed = @as(Attribute, .{
                        .READONLY = true,
                        .ARCHIVE = true,
                        .NOT_CONTENT_INDEXED = true,
                    }),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "combined mutable metadata must retain per-phase distinctions",
                },
                .{
                    .observed = @as(Attribute, .{}),
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "empty observations must canonicalize only application phases",
                },
                .{
                    .observed = normal,
                    .expected_staging_create = normal,
                    .expected_required_create_only = empty_requirements,
                    .message = "NORMAL observations must not become creation requirements",
                },
            };

            const normal_bits = @as(windows.DWORD, @bitCast(normal));
            const valid_create_bits = @as(windows.DWORD, @bitCast(
                Attribute.VALID_CREATE_FLAGS,
            ));
            const valid_set_bits = @as(windows.DWORD, @bitCast(
                Attribute.VALID_SET_FLAGS,
            ));
            const basic_information_mutable_bits = @as(windows.DWORD, @bitCast(
                Attribute.BASIC_INFORMATION_MUTABLE_FLAGS,
            ));
            const generic_copy_set_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_COPY_SET_FLAGS,
            ));
            const generic_update_identity_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_UPDATE_IDENTITY_FLAGS,
            ));
            const generic_create_only_bits = @as(windows.DWORD, @bitCast(
                Attribute.GENERIC_CREATE_ONLY_FLAGS,
            ));
            if (generic_copy_set_bits != 0x0000_20a7) {
                @compileError("generic copy metadata policy mask is incorrect");
            }
            if (generic_update_identity_bits != 0x0000_00a7) {
                @compileError("generic update identity policy mask is incorrect");
            }
            if (generic_create_only_bits != 0x0000_4000) {
                @compileError("generic creation-only policy mask is incorrect");
            }

            const property_inputs = matrix ++ blk: {
                var single_bits: [@bitSizeOf(Attribute)]PlanCase = undefined;
                for (&single_bits, 0..) |*case, bit_index| {
                    const raw_bit = @as(windows.DWORD, 1) << @intCast(bit_index);
                    const observed: Attribute = @bitCast(raw_bit);
                    const requirement_bits = raw_bit & generic_create_only_bits;
                    const requirements: Attribute = @bitCast(requirement_bits);
                    case.* = .{
                        .observed = observed,
                        .expected_staging_create = if (requirement_bits == 0)
                            normal
                        else
                            requirements,
                        .expected_required_create_only = requirements,
                        .message = "every raw attribute bit must route through the correct phase",
                    };
                }
                break :blk single_bits;
            };
            for (property_inputs) |case| {
                const observed_bits = @as(windows.DWORD, @bitCast(case.observed));
                const expected_final_substantive_bits =
                    observed_bits & generic_copy_set_bits & ~normal_bits;
                const expected_final_bits = if (expected_final_substantive_bits == 0)
                    normal_bits
                else
                    expected_final_substantive_bits;
                const expected_identity_substantive_bits =
                    observed_bits & generic_update_identity_bits & ~normal_bits;
                const expected_identity_bits = if (expected_identity_substantive_bits == 0)
                    normal_bits
                else
                    expected_identity_substantive_bits;

                const actual_final_bits = @as(windows.DWORD, @bitCast(
                    case.observed.canonicalForGenericCopySet(),
                ));
                if (actual_final_bits != expected_final_bits) {
                    @compileError("generic copy metadata projection must match its policy mask");
                }
                const actual_identity_bits = @as(windows.DWORD, @bitCast(
                    case.observed.canonicalForGenericUpdateIdentity(),
                ));
                if (actual_identity_bits != expected_identity_bits) {
                    @compileError("generic update identity projection must match its policy mask");
                }

                const plan: Plan = case.observed.genericCopyPlan();
                const expected: Plan = .{
                    .staging_create = case.expected_staging_create,
                    .final_set = @bitCast(expected_final_bits),
                    .update_identity = @bitCast(expected_identity_bits),
                    .required_create_only = case.expected_required_create_only,
                };
                if (!std.meta.eql(plan, expected)) {
                    @compileError(case.message);
                }

                const observed_with_normal: Attribute = @bitCast(observed_bits | normal_bits);
                if (@as(windows.DWORD, @bitCast(
                    observed_with_normal.canonicalForGenericCopySet(),
                )) != actual_final_bits) {
                    @compileError("NORMAL must be neutral in generic copy projections");
                }
                if (@as(windows.DWORD, @bitCast(
                    observed_with_normal.canonicalForGenericUpdateIdentity(),
                )) != actual_identity_bits) {
                    @compileError("NORMAL must be neutral in generic identity projections");
                }
                if (!std.meta.eql(observed_with_normal.genericCopyPlan(), plan)) {
                    @compileError("NORMAL must be neutral across generic copy phases");
                }

                const staging_bits = @as(windows.DWORD, @bitCast(plan.staging_create));
                const final_bits = @as(windows.DWORD, @bitCast(plan.final_set));
                const identity_bits = @as(windows.DWORD, @bitCast(plan.update_identity));
                const requirement_bits = @as(windows.DWORD, @bitCast(
                    plan.required_create_only,
                ));
                const staging_substantive_bits = staging_bits & ~normal_bits;
                const final_substantive_bits = final_bits & ~normal_bits;
                const identity_substantive_bits = identity_bits & ~normal_bits;

                if (staging_substantive_bits & ~valid_create_bits != 0) {
                    @compileError("generic copy staging exceeds legal creation input");
                }
                if (final_substantive_bits & ~basic_information_mutable_bits != 0) {
                    @compileError("generic copy final metadata exceeds Basic-information authority");
                }
                if (identity_substantive_bits & ~final_substantive_bits != 0) {
                    @compileError("generic copy identity must be a subset of applied metadata");
                }
                if (requirement_bits & (valid_set_bits | final_substantive_bits) != 0) {
                    @compileError("creation-only requirements must not become mutable metadata");
                }
            }
        }
    }
}

test "Permissions canonicalizes Windows normal attribute transitions" {
    if (is_windows) {
        comptime {
            const normal: std.os.windows.FILE.ATTRIBUTE = .{ .NORMAL = true };
            const expected_read_only: std.os.windows.FILE.ATTRIBUTE = .{ .READONLY = true };
            const read_only = Permissions.fromAttributes(normal)
                .setReadOnly(true)
                .toAttributes();
            if (@as(std.os.windows.DWORD, @bitCast(read_only)) !=
                @as(std.os.windows.DWORD, @bitCast(expected_read_only)))
            {
                @compileError("setting read-only must replace the NORMAL attribute");
            }

            const expected_writable: std.os.windows.FILE.ATTRIBUTE = .{ .NORMAL = true };
            const writable = Permissions.fromAttributes(expected_read_only)
                .setReadOnly(false)
                .toAttributes();
            if (@as(std.os.windows.DWORD, @bitCast(writable)) !=
                @as(std.os.windows.DWORD, @bitCast(expected_writable)))
            {
                @compileError("clearing the only attribute must produce NORMAL");
            }
        }
    }
}

test {
    _ = Reader;
    _ = Writer;
    _ = Atomic;
    _ = MemoryMap;
}
