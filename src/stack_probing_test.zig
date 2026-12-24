//! P0-14 — stack-clash protection: the emitted-probe contract.
//!
//! Zap runs user code, its concurrency kernel, and the Zig standard
//! library on POOLED FIBER STACKS whose only overflow defence is a
//! single PROT_NONE guard region at the low end of a back-to-back
//! mapping. That defence is sound only while no function can move SP
//! past the guard in one step: a prologue that decrements SP by more
//! than the guard length and THEN stores writes straight through the
//! guard into whatever mapping sits below — on Zap's pool, the
//! neighbouring fiber's live stack.
//!
//! Establishing that invariant is generic compiler mechanics and lives
//! here, in the fork, not in Zap: it is a property of every object the
//! fork emits for a stack-checked module, on every architecture.
//!
//! ## The three defects these tests pin
//!
//! * **Stack probing is refused outright on aarch64.**
//!   `target.supportsStackProbing` admits `stage2_llvm` only for
//!   `.x86`/`.x86_64`, so `Package.Module.create` either returns
//!   `error.StackCheckUnsupportedByTarget` (explicit request) or
//!   silently resolves `stack_check = false` (inherited). aarch64 is
//!   Zap's primary target, so the protection there is not merely weak,
//!   it is structurally unreachable. Reproduced directly:
//!   `zig build-obj x.zig -target aarch64-macos -O ReleaseFast
//!   -fstack-check` → "the selected target does not support stack
//!   checking".
//!
//! * **The probe attribute is spelled in a form AArch64 cannot lower.**
//!   `codegen/llvm.zig` emits `probe-stack="__zig_probe_stack"`. LLVM's
//!   AArch64 backend accepts only `probe-stack="inline-asm"` and aborts
//!   the compiler on the symbol form ("LLVM ERROR: Unsupported stack
//!   probing method", reproduced through `llc` on
//!   aarch64-apple-macosx11.0.0); and `__zig_probe_stack` is defined by
//!   `compiler_rt/stack_probe.zig` for `.x86`/`.x86_64` ONLY, so on
//!   aarch64 the named symbol does not even exist. Admitting aarch64
//!   without fixing the spelling would trade a silent gap for a crash.
//!
//! * **The emitted code's posture is decided by optimize mode, not by
//!   policy.** On x86_64-linux-gnu with `-fstack-check`, Debug emits an
//!   inline `testl` probe loop while ReleaseSafe/ReleaseFast/
//!   ReleaseSmall each emit a `__zig_probe_stack` PLT call — three
//!   different mechanisms from one flag, one of which (the libcall)
//!   cannot exist on the primary architecture. A memory-safety boundary
//!   must be one mechanism in every mode (INV-11).
//!
//! ## What "correct" means here
//!
//! Probe stride is pinned at 4096 bytes: the minimum page size across
//! supported targets (Linux 4 KiB, Darwin 16 KiB), so a stride that
//! clears a one-page guard is impossible anywhere. Every function
//! participates — a depth bound is unenforceable across a separately
//! linked object graph that includes the standard library and
//! compiler_rt.
//!
//! ### INV-6, as the mechanism actually satisfies it
//!
//! The cost of the policy falls on the frames that create the hazard,
//! but the boundary is NOT the stride. On aarch64 the emitted code
//! probes a frame whose unprobed residue exceeds
//! `AArch64::StackProbeMaxUnprobedStack`, which LLVM 21 fixes at
//! **1024 bytes** and documents as "maximum allowed number of unprobed
//! bytes above SP at an ABI boundary"
//! (`AArch64ISelLowering.h`; the gate is
//! `ResidualSize > StackProbeMaxUnprobedStack` in
//! `AArch64FrameLowering::inlineStackProbeFixed`). That bound is a
//! property of the AArch64 backend, not of `stack-probe-size`:
//! measured on this tree, raising the stride to 8192, 16384, or 65536
//! moves the probe/no-probe boundary not at all — 1024 bytes stay
//! unprobed and 1032 bytes probe in every case.
//!
//! So the honest statement of INV-6, and the one these cells assert,
//! is in three parts:
//!
//!  * a frame at or below 1024 bytes is BYTE-IDENTICAL with and
//!    without the policy — zero cost, the case that covers the
//!    overwhelming majority of functions;
//!  * a frame between 1025 bytes and the stride pays exactly ONE
//!    probe instruction (`str xzr, [sp]`) — a real, bounded,
//!    documented cost, not zero;
//!  * a frame above the stride pays one probe per stride.
//!
//! Claiming zero cost up to the stride would be claiming something
//! this mechanism does not do; a spec invariant that no mechanism
//! satisfies is not a stricter spec, it is a false one. The tighter
//! 1024-byte bound is strictly SAFER than the stride — it is what
//! makes the guarantee hold across an ABI boundary, where a callee's
//! own prologue may descend before touching — so the correct response
//! is to state it, and to test the boundary rather than a frame size
//! far below it.
//!
//! The target shape these cells demand, confirmed through `llc` with
//! `probe-stack="inline-asm"` + `stack-probe-size="4096"`:
//!
//! ```
//!   aarch64:  sub x9, sp, #24, lsl #12     ; the final SP, computed
//!             sub sp, sp, #1, lsl #12      ; one stride at a time
//!             cmp sp, x9
//!             str xzr, [sp]                ; TOUCH before descending
//!             b.ne <loop>
//!   x86_64:   subq $4096, %rsp
//!             movq $0, (%rsp)
//!             cmpq %r11, %rsp
//!             jne <loop>
//! ```
//!
//! The emitted-instruction cells compile through the RUNNING compiler
//! (`std.process.executablePathAlloc`) rather than asserting on IR
//! strings: what protects the guard is the machine code, and only the
//! machine code proves it.

const std = @import("std");
const builtin = @import("builtin");

const target_util = @import("target.zig");
const Package = @import("Package.zig");
const Compilation = @import("Compilation.zig");
const zir_api = @import("zir_api.zig");
const build_options = @import("build_options");

/// The probe stride the policy pins (INV-2): the minimum page size over
/// supported targets, so one probe per stride can never step over a
/// guard region of one OS page on any of them.
const probe_stride_bytes: u64 = 4096;

/// The largest frame AArch64 leaves unprobed — `StackProbeMaxUnprobedStack`
/// in LLVM 21's `AArch64ISelLowering.h`, documented there as the
/// "maximum allowed number of unprobed bytes above SP at an ABI
/// boundary" and applied by `AArch64FrameLowering::inlineStackProbeFixed`
/// as `ResidualSize > StackProbeMaxUnprobedStack`.
///
/// This is NOT the stride and does not follow it: measured on this tree,
/// `stack-probe-size` values of 4096, 8192, 16384, and 65536 all leave
/// 1024 bytes unprobed and all probe at 1032. It is the true INV-6
/// boundary, and it is TIGHTER — i.e. safer — than the stride would be.
const aarch64_max_unprobed_residue_bytes: u64 = 1024;

/// The LLVM function-attribute value that lowers to an inline probe
/// sequence on BOTH supported architectures. The alternative spelling
/// (`__zig_probe_stack`) names a compiler_rt symbol that exists only on
/// x86/x86_64 and makes LLVM's AArch64 backend abort.
const inline_probe_attribute_value = "inline-asm";

// ---------------------------------------------------------------------------
// RED-1 — target admission
// ---------------------------------------------------------------------------

fn resolveQuery(query: std.Target.Query) !std.Target {
    return std.zig.system.resolveTargetQuery(std.testing.io, query);
}

test "P0-14: supportsStackProbing admits aarch64 under the LLVM backend" {
    // aarch64-macos is Zap's PRIMARY target and the one whose fiber
    // stacks the audit demonstrated a live cross-fiber write on. A
    // `false` here is the root cause: it makes `Package.Module.create`
    // pin `stack_check = false` for every aarch64 module, so
    // `codegen/llvm.zig` never reaches its attribute-emission site.
    const macos = try resolveQuery(.{ .cpu_arch = .aarch64, .os_tag = .macos, .abi = .none });
    try std.testing.expect(target_util.supportsStackProbing(&macos, .stage2_llvm));

    // Arch-driven, not OS-driven: the same architecture on Linux must
    // answer identically, or the "fix" is an OS carve-out rather than
    // backend support.
    const linux_gnu = try resolveQuery(.{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu });
    try std.testing.expect(target_util.supportsStackProbing(&linux_gnu, .stage2_llvm));

    // The self-hosted aarch64 backend already emits a probe loop
    // (`codegen/aarch64/Select.zig`); it must keep saying yes.
    try std.testing.expect(target_util.supportsStackProbing(&macos, .stage2_aarch64));

    // INV-12 (matrix parity): x86_64 must not regress while aarch64 is
    // being admitted — one policy knob, both architectures.
    const x86_64_linux_target = try resolveQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu });
    try std.testing.expect(target_util.supportsStackProbing(&x86_64_linux_target, .stage2_llvm));
}

test "P0-14: admission is limited to architectures with an emitted-code cell" {
    // The admitted set must be exactly the set this file DISASSEMBLES.
    // `probe-stack="inline-asm"` is silently ignored by any backend that
    // does not honour it — no diagnostic, just an unprobed prologue — so
    // admitting an architecture because its LLVM sources appear to
    // implement `hasInlineStackProbe` converts a visible refusal
    // (`error.StackCheckUnsupportedByTarget` at module creation) into an
    // invisible false claim. That is the silent-downgrade class the
    // predicate exists to prevent, and reading source cannot rule it
    // out: the attribute may be honoured for dynamic allocations but not
    // fixed frames, gated on a subtarget predicate, or lowered with a
    // different stride.
    //
    // These six DO implement `hasInlineStackProbe` in LLVM 21
    // (`PPCFrameLowering.cpp`, `RISCVFrameLowering.cpp`,
    // `SystemZFrameLowering.cpp`) and spot checks through the C front
    // end do show plausible probe loops on several. That is not the
    // standing disassembly-verified coverage the admitted four carry.
    // To admit one: add its emitted-instruction cell below FIRST, then
    // add the arch to `supportsStackProbing` — in that order.
    for ([_]std.Target.Cpu.Arch{
        .powerpc,
        .powerpc64,
        .powerpc64le,
        .riscv32,
        .riscv64,
        .s390x,
    }) |arch| {
        const unverified = try resolveQuery(.{ .cpu_arch = arch, .os_tag = .linux, .abi = .gnu });
        if (target_util.supportsStackProbing(&unverified, .stage2_llvm)) {
            std.debug.print(
                "\n=== P0-14 UNVERIFIED ADMISSION ({s}) ===\n" ++
                    "`supportsStackProbing` claims this architecture probes, but no\n" ++
                    "emitted-instruction cell in this file disassembles it. An\n" ++
                    "unhonoured `probe-stack` attribute is ignored SILENTLY, so an\n" ++
                    "admission that is not disassembly-verified is a claim the\n" ++
                    "compiler cannot back.\n",
                .{@tagName(arch)},
            );
            return error.TestUnexpectedResult;
        }
    }
}

/// Build a `Compilation.Config` for an object compile at `optimize` on
/// `target`, shaped like the concurrency-kernel object compile
/// (`zir_api.resolveObjectCompilationConfig`) — the object whose
/// stack-check posture INV-3 is actually about.
///
/// `use_llvm` is pinned TRUE and `emit_bin` FALSE so the resolution
/// exercises the LLVM backend's admission predicate in every build of
/// this test binary, including one compiled without the LLVM libraries.
/// Letting the config choose would silently select the self-hosted
/// aarch64 backend — which already supports probing — and the cell
/// would pass while the defect (LLVM refuses aarch64) stood untouched.
/// `emit_bin = false` is what makes `use_llvm = true` legal without the
/// libraries; nothing here emits an artifact, so it costs nothing.
fn llvmBackendObjectConfig(
    resolved_target: Package.Module.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) !Compilation.Config {
    return Compilation.Config.resolve(.{
        .output_mode = .Obj,
        .resolved_target = resolved_target,
        .is_test = false,
        .have_zcu = true,
        .emit_bin = false,
        .root_optimize_mode = optimize,
        .root_strip = false,
        .link_libc = false,
        .link_mode = null,
        .lto = .none,
        .use_llvm = true,
    });
}

fn aarch64MacosTarget() !Package.Module.ResolvedTarget {
    return .{
        .result = try resolveQuery(.{ .cpu_arch = .aarch64, .os_tag = .macos, .abi = .none }),
        .is_native_os = builtin.target.os.tag == .macos,
        .is_native_abi = false,
        .is_explicit_dynamic_linker = false,
    };
}

test "P0-14: Module.create honours an explicit stack_check request on aarch64" {
    // The end-to-end consequence of the predicate above. Today this
    // returns `error.StackCheckUnsupportedByTarget`, which is how an
    // explicit security request becomes a build failure; when inherited
    // rather than explicit, the same predicate silently resolves
    // `stack_check = false`, which is how it becomes a silent hole
    // (INV-8: no target-silent-downgrade).
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved_target = try aarch64MacosTarget();
    const config = try llvmBackendObjectConfig(resolved_target, .ReleaseFast);

    const module = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "std/std.zig",
        },
        .fully_qualified_name = "root",
        .cc_argv = &.{},
        .inherited = .{
            .resolved_target = resolved_target,
            .stack_check = true,
        },
        .global = config,
        .parent = null,
    });

    try std.testing.expect(module.stack_check);
}

test "P0-14: an inherited stack_check request is not silently downgraded on aarch64" {
    // INV-8's other half. A module that inherits `stack_check = true`
    // from its parent must carry it; the pre-fix predicate drops the
    // inherited value on the floor with no diagnostic, which is exactly
    // how the concurrency-kernel object ends up unprobed even once a
    // policy is threaded to its root module.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved_target = try aarch64MacosTarget();
    const config = try llvmBackendObjectConfig(resolved_target, .ReleaseFast);

    const parent = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "std/std.zig",
        },
        .fully_qualified_name = "root",
        .cc_argv = &.{},
        .inherited = .{
            .resolved_target = resolved_target,
            .stack_check = true,
        },
        .global = config,
        .parent = null,
    });

    const child = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "std/heap.zig",
        },
        .fully_qualified_name = "root.child",
        .cc_argv = &.{},
        .inherited = .{},
        .global = config,
        .parent = parent,
    });

    try std.testing.expect(child.stack_check);
}

test "P0-14: the aarch64 stack-check posture is identical in all four optimize modes" {
    // INV-11 (mode-independence). Stack-clash protection is a memory
    // boundary, not a safety check ReleaseFast may elide, so a module
    // that asks for it must get it in every mode — and the ask must not
    // fail in any of them.
    for ([_]std.builtin.OptimizeMode{ .Debug, .ReleaseSafe, .ReleaseFast, .ReleaseSmall }) |optimize| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const resolved_target = try aarch64MacosTarget();
        const config = try llvmBackendObjectConfig(resolved_target, optimize);

        const module = Package.Module.create(arena, .{
            .paths = .{
                .root = Compilation.Path.zig_lib_root,
                .root_src_path = "std/std.zig",
            },
            .fully_qualified_name = "root",
            .cc_argv = &.{},
            .inherited = .{
                .resolved_target = resolved_target,
                .stack_check = true,
            },
            .global = config,
            .parent = null,
        }) catch |err| {
            std.debug.print(
                "\n=== P0-14 ({s}): aarch64 module creation refused stack checking: {s} ===\n",
                .{ @tagName(optimize), @errorName(err) },
            );
            return error.TestUnexpectedResult;
        };

        if (!module.stack_check) {
            std.debug.print(
                "\n=== P0-14 ({s}): aarch64 module SILENTLY resolved stack_check = false ===\n",
                .{@tagName(optimize)},
            );
            return error.TestUnexpectedResult;
        }
    }
}

// ---------------------------------------------------------------------------
// INV-3 / DEFECT-7 — the policy must have an ABI carrier
// ---------------------------------------------------------------------------

test "P0-14: the object-compile ABI carries a stack-check policy" {
    // Stack-check policy is a property of EVERY separately linked
    // object that can execute on a fiber, not of the root module alone:
    // the Zap user binary, the concurrency-kernel object, and the Zig
    // std/compiler_rt modules those pull in must all carry the same
    // effective policy, because a single unprobed object in the link
    // defeats the invariant.
    //
    // Before the fix there was no way to state it:
    // `zap_fork_compile_zig_to_object` — the primitive that builds the
    // kernel object — took debug-info, frame-pointer, CPU-features, and
    // libc decisions, and NO stack-check parameter, while
    // `compileToObjectImpl` passed only `.resolved_target` to
    // `Package.Module.create`. So INV-3 was structurally unreachable
    // regardless of what `target.zig` and `codegen/llvm.zig` did.
    //
    // The carrier follows the established
    // `DebugInfoPolicy`/`FramePointerPolicy` pattern: a u8-backed enum
    // with a `default` zero value, so an older embedder linked against a
    // newer fork keeps historical behaviour rather than aborting.
    const Policy = zir_api.StackCheckPolicy;
    try std.testing.expectEqual(u8, @typeInfo(Policy).@"enum".tag_type);
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(Policy.default));
    // `on` and `off` are the two explicit decisions a caller can pin;
    // `default` defers to the per-module derivation.
    try std.testing.expect(@hasField(Policy, "on"));
    try std.testing.expect(@hasField(Policy, "off"));

    // The carrier must actually reach BOTH separately linked objects,
    // which is the whole point of INV-3. Naming the parameters here
    // means a future refactor that drops one of them fails this cell
    // rather than silently un-probing an object.
    const object_params = @typeInfo(@TypeOf(zir_api.zap_fork_compile_zig_to_object)).@"fn".params;
    comptime var policy_params = 0;
    inline for (object_params) |param| policy_params += @intFromBool(param.type.? == Policy);
    try std.testing.expectEqual(1, policy_params);
    try std.testing.expectEqual(
        u8,
        @FieldType(zir_api.ZirCompilationOptions, "stack_check_policy"),
    );
}

// ---------------------------------------------------------------------------
// RED-13 — the builtin round-trip
// ---------------------------------------------------------------------------

test "P0-14: a builtin module reproduces the stack-check decision it was built from" {
    // `Zcu.PerThread.updateBuiltinModule` asserts that the `Builtin`
    // options it was handed round-trip through the module it
    // synthesises:
    //
    //     const mod = try .createBuiltin(arena, opts, dirs);
    //     assert(mem.eql(u8, &mod.getBuiltinOptions(config).hash(), gop.key_ptr));
    //
    // That identity holds only while every field `getBuiltinOptions`
    // READS is a field `createBuiltin` WROTE from `opts`. Reporting a
    // module's stack-check decision through `builtin` put
    // `stack_check` on both sides of the round trip while
    // `createBuiltin` still pinned it to a constant `false`, so for any
    // module that resolved `stack_check = true` the recovered options
    // differed from the originals and the assert fired — during
    // ANALYSIS, on the very first `@import("builtin")`, for every
    // input on every target whose modules probe. The panic surfaced
    // later and elsewhere (a `pending_codegen_jobs` assert in the same
    // function's `defer`), which is why this cell pins the identity
    // itself rather than any downstream symptom.
    //
    // Every `Builtin` field is exercised, not just `stack_check`: the
    // defect class is "a field was added to one side of the round trip
    // only", and naming just today's field would let the next addition
    // reintroduce it.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved_target = try aarch64MacosTarget();

    for ([_]bool{ true, false }) |stack_check| {
        const config = try llvmBackendObjectConfig(resolved_target, .ReleaseFast);

        const module = try Package.Module.create(arena, .{
            .paths = .{
                .root = Compilation.Path.zig_lib_root,
                .root_src_path = "std/std.zig",
            },
            .fully_qualified_name = "root",
            .cc_argv = &.{},
            .inherited = .{
                .resolved_target = resolved_target,
                .stack_check = stack_check,
            },
            .global = config,
            .parent = null,
        });
        try std.testing.expectEqual(stack_check, module.stack_check);

        const options = module.getBuiltinOptions(config);
        // `createBuiltin` only joins paths under `global_cache`; the
        // round-trip identity is independent of which directories these
        // are, so cwd serves for all four.
        const directories: Compilation.Directories = .{
            .cwd = ".",
            .zig_lib = .cwd(),
            .global_cache = .cwd(),
            .local_cache = .cwd(),
        };
        const builtin_module: *Package.Module = try .createBuiltin(arena, options, directories);
        const recovered = builtin_module.getBuiltinOptions(config);

        // The identity `updateBuiltinModule` asserts. Compared field by
        // field first so a failure names the field that broke it
        // instead of printing two opaque digests.
        inline for (@typeInfo(@TypeOf(options)).@"struct".fields) |field| {
            if (comptime std.mem.eql(u8, field.name, "target")) continue;
            if (!std.meta.eql(@field(options, field.name), @field(recovered, field.name))) {
                std.debug.print(
                    "\n=== P0-14 BUILTIN ROUND-TRIP ({s} = {any}) ===\n" ++
                        "field '{s}': asked for {any}, recovered {any}.\n" ++
                        "`Package.Module.createBuiltin` does not carry this field from `opts`,\n" ++
                        "so `updateBuiltinModule`'s hash identity cannot hold.\n",
                    .{
                        "stack_check",     stack_check,
                        field.name,        @field(options, field.name),
                        @field(recovered, field.name),
                    },
                );
                return error.TestUnexpectedResult;
            }
        }
        try std.testing.expectEqual(options.hash(), recovered.hash());
    }
}

// ---------------------------------------------------------------------------
// RED-14 — INV-3 across the whole module graph
// ---------------------------------------------------------------------------

/// One reviewed module-creation site that explicitly declines stack
/// probing, identified by the CONSTRUCT that creates it rather than by
/// module name: two of the four sites are generic builders whose module
/// is named "root", so names alone cannot tell them apart.
const DecliningModuleSite = struct {
    /// The enclosing function (and, where a function has several, the
    /// module it builds), as it appears in `Compilation.zig`.
    construct: []const u8,
    /// The `fully_qualified_name` the site passes.
    module_name: []const u8,
    /// Why declining is correct here. This is the review.
    rationale: []const u8,
};

/// `Compilation.zig`'s own text, so the exemption list can be checked
/// against the code it claims to review rather than against memory.
/// Embedded rather than read at runtime: the cell must fail at BUILD
/// time when a site appears, and must not depend on a working directory.
const compilation_source = @embedFile("Compilation.zig");

/// Assert the set of explicit `.stack_check = false` module-creation
/// sites in `Compilation.zig` is exactly the set `reviewed` names.
///
/// Counting is the mechanism because the field assignment is what a new
/// site necessarily writes, and it is greppable without parsing Zig. The
/// enclosing construct for each occurrence is resolved by scanning
/// backwards to the nearest `fn` declaration, so the failure message can
/// name the site a reviewer has to go look at rather than just a count.
fn assertDecliningModuleSitesMatchSource(reviewed: []const DecliningModuleSite) !void {
    var found: usize = 0;
    var search_from: usize = 0;
    while (std.mem.indexOfPos(u8, compilation_source, search_from, ".stack_check = false")) |at| {
        search_from = at + 1;
        found += 1;

        // Resolve the enclosing function by scanning back to the nearest
        // column-zero `fn ` / `pub fn `, so an unreviewed site is
        // reported by NAME.
        var enclosing: []const u8 = "<unknown>";
        var scan = at;
        while (scan > 0) {
            scan -= 1;
            if (compilation_source[scan] != '\n') continue;
            const rest = compilation_source[scan + 1 ..];
            const is_declaration = std.mem.startsWith(u8, rest, "fn ") or
                std.mem.startsWith(u8, rest, "pub fn ");
            if (!is_declaration) continue;
            const line_end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
            const paren = std.mem.indexOfScalar(u8, rest[0..line_end], '(') orelse line_end;
            enclosing = std.mem.trim(u8, rest[0..paren], " \t");
            break;
        }

        var is_reviewed = false;
        for (reviewed) |site| {
            // The reviewed entry names the construct as
            // "Compilation.<fn>" (optionally " / <module>"), so match on
            // the function name appearing in it.
            const fn_name = if (std.mem.lastIndexOfScalar(u8, enclosing, ' ')) |space|
                enclosing[space + 1 ..]
            else
                enclosing;
            if (std.mem.indexOf(u8, site.construct, fn_name) != null) {
                is_reviewed = true;
                break;
            }
        }
        if (!is_reviewed) {
            std.debug.print(
                "\n=== P0-14 INV-3 UNREVIEWED STACK-CHECK EXEMPTION ===\n" ++
                    "Compilation.zig declines stack probing at a module-creation site inside\n" ++
                    "`{s}` that the reviewed exemption list does not name. An unprobed module\n" ++
                    "defeats the guard for every fiber that enters it, so every exemption must\n" ++
                    "be a decision someone recorded — add an entry with its rationale, or\n" ++
                    "remove the `.stack_check = false`.\n",
                .{enclosing},
            );
            return error.TestUnexpectedResult;
        }
    }

    if (found != reviewed.len) {
        std.debug.print(
            "\n=== P0-14 INV-3 STALE EXEMPTION LIST ===\n" ++
                "Compilation.zig has {d} explicit `.stack_check = false` module-creation\n" ++
                "site(s); the reviewed list names {d}. A list that outnumbers the source is a\n" ++
                "claim about code that no longer exists, which reads as review that never\n" ++
                "happened.\n",
            .{ found, reviewed.len },
        );
        return error.TestUnexpectedResult;
    }
}

test "P0-14: every module in a link inherits or explicitly declines the root policy" {
    // INV-3 is a LINK-level property: one unprobed object defeats the
    // guard for every fiber that enters it. `Compilation.create` builds
    // several modules besides the root, and they fall into exactly two
    // groups, which this cell separates and checks differently:
    //
    //  * INHERITING — `std` (`Compilation.zig`, `.inherited = .{}`,
    //    `.parent = options.root_mod`). An empty `inherited` is not "no
    //    policy": `Package.Module.create` resolves
    //    `stack_check` as `inherited orelse parent.stack_check orelse
    //    is_safe_mode`, so an empty struct with a parent means INHERIT.
    //    `std` is on every fiber stack, so it must land probed whenever
    //    the root is. That is asserted here, positively.
    //
    //  * EXPLICITLY DECLINING — `compiler_rt`, `ubsan_rt`, `zigc`, and
    //    the libc/libcxx/libunwind/libtsan builds, each of which passes
    //    `.stack_check = false` at its creation site. Those are
    //    deliberate: they are compiled with `no_builtin` and provide
    //    the primitives a probe sequence itself may lower to, so
    //    probing them risks the infinite-recursion class the
    //    `no-builtins` attribute exists to prevent. Their frames are
    //    also bounded and small by construction (leaf memcpy/memset
    //    shapes, not recursive user code).
    //
    // Naming them here is what makes the second group REVIEWED rather
    // than merely true — but ONLY if the naming is checked against the
    // source. A list that is merely asserted to have some length is
    // decoration: it goes stale the moment someone adds a module, and
    // a stale exemption list on a memory-safety boundary is worse than
    // none, because it reads as review that never happened.
    //
    // So the list is compared, below, against every explicit
    // `.stack_check = false` module-creation site in `Compilation.zig`.
    // Each entry names the site by its enclosing construct, because two
    // of the four are GENERIC builders whose module is literally named
    // "root" — naming them by `fully_qualified_name` would collapse them
    // into one indistinguishable entry and lose exactly the sites a
    // reviewer most needs to see.
    const declining_module_sites = [_]DecliningModuleSite{
        .{
            .construct = "Compilation.create / compiler_rt",
            .module_name = "compiler_rt",
            .rationale = "compiled with no_builtin; provides the primitives a probe sequence itself lowers to, so probing it risks the infinite recursion `no-builtins` exists to prevent. Leaf memcpy/memset shapes: frames bounded and small by construction.",
        },
        .{
            .construct = "Compilation.create / zigc",
            .module_name = "zigc",
            .rationale = "same no_builtin libc-primitive reasoning as compiler_rt.",
        },
        .{
            .construct = "Compilation.buildOutputFromZig",
            .module_name = "root",
            .rationale = "the generic Zig-source RT builder, reached from buildRt and buildLibZigC. Its root module is named \"root\" regardless of which RT it is building, so it must be named here by its BUILDER rather than by module name.",
        },
        .{
            .construct = "Compilation.build_crt_file",
            .module_name = "root",
            .rationale = "the generic C-source CRT builder (musl/glibc/wasi-libc/freebsd/openbsd crt objects). C startup/libc objects, also named \"root\"; the two round-2 critics both noted this site and the one above were missing from the reviewed list.",
        },
    };

    // The set of sites the SOURCE actually has must equal the set the
    // list REVIEWS. Both directions are load-bearing: a site with no
    // entry is an unreviewed exemption, and an entry with no site is a
    // stale claim about code that no longer exists.
    try assertDecliningModuleSitesMatchSource(&declining_module_sites);

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resolved_target = try aarch64MacosTarget();
    const config = try llvmBackendObjectConfig(resolved_target, .ReleaseFast);

    const root = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "std/std.zig",
        },
        .fully_qualified_name = "root",
        .cc_argv = &.{},
        .inherited = .{
            .resolved_target = resolved_target,
            .stack_check = true,
        },
        .global = config,
        .parent = null,
    });
    try std.testing.expect(root.stack_check);

    // The `std` shape: empty `inherited`, root as parent. This is the
    // module the INV-3 concern is really about, because std code runs
    // on every fiber and its frames are neither small nor bounded.
    const std_like = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "std/std.zig",
        },
        .fully_qualified_name = "std",
        .cc_argv = &.{},
        .inherited = .{},
        .global = config,
        .parent = root,
    });
    if (!std_like.stack_check) {
        std.debug.print(
            "\n=== P0-14 INV-3 GAP ===\n" ++
                "a module created the way `Compilation.create` creates `std`\n" ++
                "(empty `inherited`, root as parent) did NOT inherit the root's\n" ++
                "stack-check policy. std code runs on every fiber stack, so an\n" ++
                "unprobed std defeats the guard for the whole link.\n",
            .{},
        );
        return error.TestUnexpectedResult;
    }

    // And the declining shape stays declined — an explicit `false` is
    // honoured rather than overridden by the parent, which is what
    // makes the exemption a decision instead of an accident.
    const declining = try Package.Module.create(arena, .{
        .paths = .{
            .root = Compilation.Path.zig_lib_root,
            .root_src_path = "compiler_rt.zig",
        },
        .fully_qualified_name = declining_module_sites[0].module_name,
        .cc_argv = &.{},
        .inherited = .{
            .stack_check = false,
            .stack_protector = 0,
            .no_builtin = true,
        },
        .global = config,
        .parent = root,
    });
    try std.testing.expect(!declining.stack_check);
}

// ---------------------------------------------------------------------------
// RED-2 — attribute spelling
// ---------------------------------------------------------------------------

/// The single probe-attribute emission site, read as source. The
/// spelling is not observable from a unit test without standing up a
/// whole LLVM module, and the emitted-code cells below already prove
/// the BEHAVIOUR; this cell pins the MECHANISM so a future edit cannot
/// reintroduce the symbol form — which aborts LLVM on aarch64 — while
/// the behavioural cells happen to be skipped (a no-LLVM build).
fn readLlvmCodegenSource(allocator: std.mem.Allocator) ![]u8 {
    var src_dir = try std.Io.Dir.cwd().openDir(std.Options.debug_io, "src/codegen", .{});
    defer src_dir.close(std.Options.debug_io);
    return src_dir.readFileAlloc(std.Options.debug_io, "llvm.zig", allocator, .limited(32 * 1024 * 1024));
}

test "P0-14: the probe attribute is emitted as inline-asm with a pinned stride" {
    const allocator = std.testing.allocator;
    const source = readLlvmCodegenSource(allocator) catch return error.SkipZigTest;
    defer allocator.free(source);

    // `probe-stack="inline-asm"` is the ONLY spelling AArch64 lowers;
    // it also removes x86_64's compiler_rt dependency, so one mechanism
    // serves the whole matrix (INV-12).
    try std.testing.expect(std.mem.indexOf(u8, source, "\"" ++ inline_probe_attribute_value ++ "\"") != null);

    // The stride must be stated, not left to LLVM's per-target default
    // (a full page — exactly the granularity a one-page guard cannot
    // survive on a 4 KiB-page target).
    try std.testing.expect(std.mem.indexOf(u8, source, "stack-probe-size") != null);

    // NEGATIVE CONTROL: the symbol form must be gone. Emitting it for
    // aarch64 aborts LLVM with "Unsupported stack probing method", and
    // the named symbol is defined by compiler_rt for x86/x86_64 only —
    // so on the primary target it is both fatal and undefined.
    try std.testing.expect(std.mem.indexOf(u8, source, "__zig_probe_stack") == null);
}

// ---------------------------------------------------------------------------
// RED-3 / RED-9 / RED-12 — emitted-instruction proof
// ---------------------------------------------------------------------------
//
// These cells compile through `zap_fork_compile_zig_to_object` — the
// SAME in-process primitive that produces Zap's concurrency-kernel
// object, and therefore the exact path INV-3 is about. Two reasons it
// is the right seam rather than shelling out to an installed compiler:
//
//   * it exercises THIS source tree, so a fix to `target.zig` /
//     `codegen/llvm.zig` is observable without reinstalling, and
//   * DEFECT-7 is precisely that this primitive carries no stack-check
//     policy at all (`compileToObjectImpl` passes only
//     `.resolved_target` to `Package.Module.create`), so the cells
//     below fail today for the structural reason, not an incidental
//     one.

/// The `arch_tag`/`os_tag`/`abi_tag` wire values for one matrix cell.
const ObjectTarget = struct {
    name: []const u8,
    arch: std.Target.Cpu.Arch,
    os: std.Target.Os.Tag,
    abi: std.Target.Abi,

    fn wire(self: ObjectTarget) zir_api.ZapForkTarget {
        return .{
            .arch_tag = @intFromEnum(self.arch),
            .os_tag = @intFromEnum(self.os),
            .abi_tag = @intFromEnum(self.abi),
            ._reserved = 0,
        };
    }
};

/// What a cell asks of the object compile. This is the fork's own ABI
/// carrier — the type whose ABSENCE was the red signal for DEFECT-7, and
/// which the cells now name directly.
const StackCheckRequest = zir_api.StackCheckPolicy;

const aarch64_macos: ObjectTarget = .{ .name = "aarch64-macos", .arch = .aarch64, .os = .macos, .abi = .none };
const aarch64_linux: ObjectTarget = .{ .name = "aarch64-linux-gnu", .arch = .aarch64, .os = .linux, .abi = .gnu };
const x86_64_linux: ObjectTarget = .{ .name = "x86_64-linux-gnu", .arch = .x86_64, .os = .linux, .abi = .gnu };

/// A fixture whose functions span the interesting frame sizes.
///
/// Each buffer's address must genuinely ESCAPE, or the optimizer proves
/// the buffer dead and deletes the frame, and the cell would assert on a
/// prologue that no longer exists. `noinline` alone is NOT enough:
/// interprocedural argument promotion still sees that `p014Sink` only
/// reads two bytes, rewrites the call to pass those bytes by value, and
/// the caller's 96 KiB frame vanishes — measured on this tree, where the
/// whole prologue collapsed to `stp x29, x30, [sp, #-0x10]!`. Storing
/// the pointer through a volatile global is an operation with observable
/// side effects that no interprocedural pass may undo, so the frame is
/// real in every optimize mode. Verified: ReleaseFast then keeps
/// `sub sp, sp, #0x18, lsl #12` (98304 bytes = 24 strides) followed
/// immediately by `strb w0, [sp]` — the exact clash shape.
const frame_fixture_source =
    \\/// Where the escaped pointer lands. Volatile so the store cannot
    \\/// be elided or reasoned through.
    \\var p014Escape: ?*volatile anyopaque = null;
    \\
    \\/// Consumes the buffer so its address escapes observably and the
    \\/// frame is real in every optimize mode.
    \\pub noinline fn p014Sink(pointer: [*]u8, length: usize) u8 {
    \\    @as(*volatile ?*volatile anyopaque, &p014Escape).* = @ptrCast(pointer);
    \\    return pointer[0] +% pointer[length - 1];
    \\}
    \\
    \\/// 96 KiB — 24 probe strides.
    \\pub export fn p014FrameSmallDeep(seed: u8) u8 {
    \\    var buffer: [96 * 1024]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
    \\
    \\/// 1 MiB — 256 probe strides, the whole production fiber stack.
    \\pub export fn p014FrameVeryDeep(seed: u8) u8 {
    \\    var buffer: [1024 * 1024]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
    \\
    \\/// Far below the unprobed-residue bound: ZERO probes, and
    \\/// byte-identical to the unprobed control (INV-6 / RED-12a).
    \\pub export fn p014FrameBelowStride(seed: u8) u8 {
    \\    var buffer: [64]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
    \\
    \\/// Buffer sized AT the unprobed-residue bound (1024 on aarch64).
    \\/// The FRAME is larger — spill slots, canary, frame record — and
    \\/// by how much depends on the optimize mode, so which side of the
    \\/// bound this lands on is MEASURED by the cell rather than assumed.
    \\/// Its job is to place a frame near the boundary, which is what
    \\/// makes INV-6 non-vacuous: a 64-byte buffer sits so far below any
    \\/// plausible threshold that it would stay identical under almost
    \\/// any policy.
    \\pub export fn p014FrameAtUnprobedBound(seed: u8) u8 {
    \\    var buffer: [1024]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
    \\
    \\/// Past the unprobed-residue bound in every mode, and still below
    \\/// the 4096-byte stride — so a "free below the stride" reading of
    \\/// INV-6 would demand this be identical to the control. It is not,
    \\/// and that is what proves the restated invariant is the true one.
    \\pub export fn p014FramePastUnprobedBound(seed: u8) u8 {
    \\    var buffer: [1040]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
    \\
    \\/// Just below the stride, well past the unprobed-residue bound:
    \\/// one probe, no SP step over a stride.
    \\pub export fn p014FrameJustBelowStride(seed: u8) u8 {
    \\    var buffer: [4088]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014Sink(&buffer, buffer.len);
    \\}
;

/// Compile `frame_fixture_source` for `target` at `optimize` through
/// the kernel-object primitive, returning the object path (owned by the
/// caller; NUL-terminated because the primitive takes a C string).
///
/// `stack_check` reaches the primitive as its own trailing parameter —
/// the ABI carrier whose absence was DEFECT-7. Passing `.on` here is
/// exactly what Zap's build must be able to say about the concurrency
/// kernel object, so these cells exercise the production seam rather
/// than a test-only shortcut.
fn compileFixtureObject(
    allocator: std.mem.Allocator,
    tmp: *std.testing.TmpDir,
    target: ObjectTarget,
    optimize: zir_api.ZapForkOptimize,
    stack_check: StackCheckRequest,
) ![:0]u8 {
    const io = std.testing.io;

    const source_name = "p014_frames.zig";
    try tmp.dir.writeFile(io, .{ .sub_path = source_name, .data = frame_fixture_source });

    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(tmp_path);

    const source_path = try std.fs.path.joinZ(allocator, &.{ tmp_path, source_name });
    defer allocator.free(source_path);

    const object_name = try std.fmt.allocPrint(allocator, "p014-{s}-{s}-{s}.o", .{
        target.name,
        @tagName(optimize),
        @tagName(stack_check),
    });
    defer allocator.free(object_name);
    const object_path = try std.fs.path.joinZ(allocator, &.{ tmp_path, object_name });
    errdefer allocator.free(object_path);

    const zig_lib_dir = try testRepoLibDir(allocator, io);
    defer allocator.free(zig_lib_dir);

    const cache_dir = try std.fs.path.joinZ(allocator, &.{ tmp_path, "cache" });
    defer allocator.free(cache_dir);
    try tmp.dir.createDirPath(io, "cache");

    var diagnostic_buffer: [4096]u8 = undefined;
    @memset(&diagnostic_buffer, 0);

    const wire_target = target.wire();
    const result = zir_api.zap_fork_compile_zig_to_object(
        source_path.ptr,
        &wire_target,
        optimize,
        object_path.ptr,
        diagnostic_buffer[0..].ptr,
        diagnostic_buffer.len,
        zig_lib_dir.ptr,
        cache_dir.ptr,
        cache_dir.ptr,
        null,
        .default,
        stack_check,
        null,
        null,
    );
    if (result != .Ok) {
        std.debug.print(
            "\n=== P0-14 ({s} {s} stack_check={s}): object compile failed: {s} ===\n{s}\n",
            .{
                target.name,
                @tagName(optimize),
                @tagName(stack_check),
                @tagName(result),
                std.mem.sliceTo(diagnostic_buffer[0..].ptr, 0),
            },
        );
        return error.TestUnexpectedResult;
    }

    return object_path;
}

/// The repo's `lib/` directory as a NUL-terminated path, so it can be
/// passed straight to the C-ABI object-compile primitive. Mirrors
/// `zir_api.testRepoLibDir`, which its own cells use for the same
/// purpose; both fall back to a path derived from `@src()` so the cells
/// work when the test binary's cwd is not the repo root.
fn testRepoLibDir(allocator: std.mem.Allocator, io: std.Io) ![:0]u8 {
    const cwd = std.Io.Dir.cwd();
    return cwd.realPathFileAlloc(io, "lib", allocator) catch |err| switch (err) {
        error.FileNotFound => blk: {
            const src_dir = std.fs.path.dirname(@src().file) orelse break :blk error.FileNotFound;
            const lib_path = try std.fs.path.join(allocator, &.{ src_dir, "..", "lib" });
            defer allocator.free(lib_path);
            break :blk cwd.realPathFileAlloc(io, lib_path, allocator);
        },
        else => err,
    };
}

/// One decoded SP decrement, in bytes. `dynamic` marks a
/// register-operand form (`sub sp, sp, x9` / `subq %rax, %rsp` /
/// `mov sp, x0`) whose size is a runtime value — unbounded, so it can
/// only ever be safe behind a probe loop (INV-5).
const SpStep = struct {
    address: u64,
    bytes: u64,
    dynamic: bool,
    text: []const u8,
};

fn parseListingAddress(line: []const u8) u64 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return 0;
    const address_text = std.mem.trim(u8, line[0..colon], " \t");
    return std.fmt.parseInt(u64, address_text, 16) catch 0;
}

// ---------------------------------------------------------------------------
// The `mov sp, xN` dynamic-frame shape
// ---------------------------------------------------------------------------
//
// A decoder that recognises only `sub sp, sp, xN` is blind to the
// DOMINANT AArch64 dynamic-frame lowering. The backend does not subtract
// into SP for a runtime-sized frame; it computes the destination in a
// general register and then INSTALLS it:
//
//     mov  x8, sp
//     sub  x0, x8, x9          ; x9 = the runtime size
//     mov  sp, x0              ; <-- SP moves here, by an unknown amount
//
// Confirmed on this tree by compiling a C VLA for aarch64-macos at -O2:
// both `p014Vla` (`sub x0, x8, x9`) and `p014BigVla`
// (`sub x0, x8, x0, lsl #12`) install SP with `mov sp, x0` and contain
// NO `sub sp, sp` at all. A gate blind to this shape reports zero
// violations on a function that moves SP by an unbounded runtime amount
// — the exact case INV-5 exists for.
//
// But `mov sp, xN` is NOT always a descent, and this is where a naive
// rule does real damage. The same instruction spells three different
// things:
//
//   1. The epilogue's frame-pointer restore (`mov sp, x29`) — SP moves
//      UP, back to a frame that was already probed on the way down.
//   2. A STACK SWITCH: SP is installed from a value that came out of
//      MEMORY, not from the current SP. Zap's fiber context switch is
//      exactly this (`ldp x4, x29, [x2]` then `mov sp, x4`), and there
//      are 54 of them in the shipped concurrency-kernel object across 25
//      functions. The new stack is a different mapping with its own
//      guard; the instruction does not descend within the current frame,
//      so no probe could be meaningful and demanding one would be
//      demanding something incoherent.
//   3. A genuine DESCENT: SP installed from a value DERIVED FROM THE
//      CURRENT SP — the VLA shape above. Unbounded, and a real hazard.
//
// So the classifier follows the source register's provenance backwards.
// It is deliberately CONSERVATIVE — it answers `descent` unless the
// chain provably reaches a non-SP origin — because the failure
// directions are not symmetric: a missed descent is a silent hole in a
// memory-safety boundary, while a misclassified switch is a loud, visible
// test failure someone will investigate.
//
// Measured on the shipped kernel object (7.7 MB, 1045 functions, 232576
// listing lines): all 54 `mov sp, x4` classify as `stack_switch`, and
// both VLA fixtures classify as `descent`. The classification is
// therefore non-vacuous in both directions on real code.

/// What a `mov sp, xN` does to the stack pointer.
const SpInstallKind = enum {
    /// SP restored from the frame pointer — the epilogue moving UP.
    frame_pointer_restore,
    /// SP replaced by a value loaded from memory: a switch to a
    /// DIFFERENT stack, not a descent within this one.
    stack_switch,
    /// SP installed from a value derived from the current SP — a
    /// runtime-sized descent within this frame.
    descent,
};

/// The general register that an instruction INSTALLS INTO SP names as
/// its first source, if the line is such an instruction.
///
/// Deliberately general rather than a list of mnemonics. AArch64 writes
/// SP from a general register in more spellings than `mov`, and each one
/// is a complete descent when its source is SP-derived:
///
///     mov  sp, x0                       ; the dynamic-frame install
///     orr  sp, x9, xzr                  ; `mov`'s canonical alias
///     and  sp, x9, #0xffff...ffff0000   ; the OVER-ALIGNED frame
///     add  sp, x9, x10                  ; register-form addition
///     sub  sp, x29, #0x20               ; the over-aligned epilogue
///
/// So the recogniser is structural: ANY instruction whose destination
/// field is exactly `sp` and whose first source field is a general
/// register installs SP from that register, and the reaching-definition
/// classifier decides whether the value it carries descends within this
/// frame or moves to another stack.
///
/// The one form deliberately excluded is `sub sp, sp, ...`, whose source
/// is SP itself: that is the ordinary fixed-frame decrement, and
/// `collectSpSteps` decodes its magnitude directly rather than sending
/// it through provenance analysis it does not need.
///
/// Generalising this way is what makes the decoder complete rather than
/// a list of spellings someone remembered. A backend that starts
/// emitting a spelling nobody anticipated still routes through the
/// classifier, and an unresolvable chain there answers `.descent` — a
/// loud failure rather than a silent hole.
fn movIntoStackPointerSource(line: []const u8) ?u8 {
    const parts = splitInstruction(line) orelse return null;
    return switch (syntaxOf(parts.operands)) {
        .aarch64 => aarch64MovIntoStackPointerSource(parts.operands),
        .x86_att => x86MovIntoStackPointerSource(parts.mnemonic, parts.operands),
    };
}

fn aarch64MovIntoStackPointerSource(operands: []const u8) ?u8 {
    // The destination must be exactly `sp`. A looser "mentions sp" test
    // would match `add x29, sp, #0x20` (which writes x29) and every
    // `[sp, #imm]` memory operand, none of which move the stack pointer.
    const comma = std.mem.indexOfScalar(u8, operands, ',') orelse return null;
    const destination = std.mem.trim(u8, operands[0..comma], " \t\r");
    if (!std.mem.eql(u8, destination, "sp")) return null;

    const rest = operands[comma + 1 ..];
    const source_end = std.mem.indexOfScalar(u8, rest, ',') orelse rest.len;
    const source = std.mem.trim(u8, rest[0..source_end], " \t\r");

    // `sub sp, sp, ...` — the fixed-frame decrement, decoded by
    // magnitude elsewhere.
    if (std.mem.eql(u8, source, "sp")) return null;

    if (source.len < 2 or source[0] != 'x') return null;
    var end: usize = 1;
    while (end < source.len and std.ascii.isDigit(source[end])) end += 1;
    if (end != source.len) return null;
    return std.fmt.parseInt(u8, source[1..end], 10) catch null;
}

/// Split an objdump instruction line into its mnemonic and operands.
/// objdump separates address, encoding, mnemonic, and operands with REAL
/// TABS; a line with fewer fields is not an instruction.
fn splitInstruction(line: []const u8) ?struct { mnemonic: []const u8, operands: []const u8 } {
    var field_iter = std.mem.splitScalar(u8, line, '\t');
    _ = field_iter.next() orelse return null; // address
    const second = field_iter.next() orelse return null;
    const third = field_iter.next() orelse return null;
    // Mach-O listings carry an encoding column between the address and
    // the mnemonic; ELF listings from some objdump versions do not. The
    // encoding is hex byte pairs separated by spaces, which no mnemonic
    // is.
    const looks_like_encoding = std.mem.indexOfScalar(u8, second, ' ') != null;
    const mnemonic = if (looks_like_encoding) third else second;
    const operands = if (looks_like_encoding)
        (field_iter.next() orelse "")
    else
        third;
    return .{
        .mnemonic = std.mem.trim(u8, mnemonic, " \t\r"),
        .operands = std.mem.trim(u8, operands, " \t\r"),
    };
}

// ---------------------------------------------------------------------------
// Architecture-agnostic instruction shape
// ---------------------------------------------------------------------------

/// Which assembly syntax an objdump line is written in.
///
/// The two admitted architecture families do not merely spell registers
/// differently — they put the DESTINATION in opposite places. AArch64
/// writes `sub x9, x9, x11` (destination first); x86 in AT&T syntax
/// writes `subq %rcx, %r11` (destination LAST, and also a source). Every
/// piece of the provenance walk that asks "is this field written or
/// read" has to know which it is looking at, so the question is answered
/// once, here, from the operand text.
///
/// The `%` register sigil is the discriminator: objdump prints it on
/// every x86 register and on no AArch64 one.
const InstructionSyntax = enum { aarch64, x86_att };

fn syntaxOf(operands: []const u8) InstructionSyntax {
    return if (std.mem.indexOfScalar(u8, operands, '%') != null) .x86_att else .aarch64;
}

/// True when `name` is an x86 stack-pointer register in either width.
/// The 32-bit `%esp` and the 64-bit `%rsp` are the same architectural
/// register; a decoder that knew only one would be blind to an entire
/// admitted target (`.x86`).
fn isX86StackPointer(name: []const u8) bool {
    return std.mem.eql(u8, name, "%rsp") or std.mem.eql(u8, name, "%esp");
}

/// Strip objdump's trailing `# imm = 0x18000` annotation from an operand
/// field. Wide x86 immediates always carry it, and parsing it as operand
/// text would make the destination check fail on exactly the largest —
/// most dangerous — steps.
///
/// The `#` must be followed by whitespace to count as a comment. That
/// restriction is load-bearing, not defensive: AArch64 spells its
/// IMMEDIATES with the same character (`sub sp, x29, #0x20`), so a rule
/// of "cut at the first `#`" silently truncates every AArch64 operand
/// list that carries one — including the over-aligned epilogue whose
/// `#0x20` is what proves it restores upward rather than descending.
/// objdump always renders the annotation as `# imm = ...`, with the
/// space; an AArch64 immediate never has one.
fn withoutObjdumpComment(operands: []const u8) []const u8 {
    var search_from: usize = 0;
    while (std.mem.indexOfScalarPos(u8, operands, search_from, '#')) |hash| {
        if (hash + 1 >= operands.len or std.ascii.isWhitespace(operands[hash + 1])) {
            return std.mem.trim(u8, operands[0..hash], " \t\r");
        }
        search_from = hash + 1;
    }
    return operands;
}

/// Iterate an operand list's comma-separated FIELDS, treating a memory
/// operand as one field however many commas it contains.
///
/// A naive split on ',' tears `-0x1000(%rsp,%rax)` into `-0x1000(%rsp`
/// and `%rax)`, which makes the last field — the destination, in AT&T
/// syntax — a fragment. The same hazard exists on AArch64 with
/// `[sp, #0x10]`. Both bracket styles are therefore tracked.
const OperandFieldIterator = struct {
    text: []const u8,
    index: usize = 0,

    fn next(self: *OperandFieldIterator) ?[]const u8 {
        if (self.index >= self.text.len) return null;
        const start = self.index;
        var depth: usize = 0;
        while (self.index < self.text.len) : (self.index += 1) {
            switch (self.text[self.index]) {
                '(', '[' => depth += 1,
                ')', ']' => if (depth > 0) {
                    depth -= 1;
                },
                ',' => if (depth == 0) {
                    const field = self.text[start..self.index];
                    self.index += 1;
                    return field;
                },
                else => {},
            }
        }
        return self.text[start..];
    }
};

fn operandFields(operands: []const u8) OperandFieldIterator {
    const text = if (std.mem.indexOfScalar(u8, operands, ';')) |comment|
        operands[0..comment]
    else
        operands;
    return .{ .text = withoutObjdumpComment(text) };
}

fn operandFieldCount(operands: []const u8) usize {
    var iter = operandFields(operands);
    var count: usize = 0;
    while (iter.next()) |_| count += 1;
    return count;
}

/// The BASE register named by an operand field, whether the field is a
/// bare register (`x9`, `%r11`) or a memory operand (`[sp, #0x10]`,
/// `-0x1000(%rsp,%rax)`).
fn operandBaseRegisterText(field: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, field, " \t\r!");
    if (std.mem.indexOfAny(u8, trimmed, "([")) |open| {
        const rest = trimmed[open + 1 ..];
        const end = std.mem.indexOfAny(u8, rest, ",)]") orelse rest.len;
        return std.mem.trim(u8, rest[0..end], " \t\r");
    }
    return std.mem.trim(u8, trimmed, "[]");
}

/// True when an operand field is a MEMORY reference rather than a
/// register or an immediate. On x86 there is no `ld` mnemonic to key
/// on — a load is a `mov` whose source happens to be a memory operand —
/// so the shape has to be read off the operand itself.
fn fieldIsMemoryReference(field: []const u8) bool {
    return std.mem.indexOfAny(u8, std.mem.trim(u8, field, " \t\r"), "([") != null;
}

/// True when an x86 mnemonic READS its destination as well as writing
/// it. x86 is two-operand: `subq %rcx, %r11` computes `r11 -= rcx`, so
/// `%r11`'s own prior value is part of the result's provenance. Losing
/// that edge is how a genuine SP-derived descent gets mistaken for a
/// stack switch. The exceptions are the pure writers: the `mov` family
/// and `lea` compute their result entirely from the source operand.
/// True when an x86 mnemonic DEREFERENCES a memory operand — reads or
/// writes the bytes the operand addresses — rather than computing the
/// address itself.
///
/// The distinction decides whether an SP-based memory operand carries
/// the stack pointer's VALUE into the result. For a dereferencing
/// instruction it does not: `movq 0x8(%rsp), %rax` yields whatever was
/// stored there, which is data with its own unrelated provenance. For
/// `lea` it does: the instruction's entire purpose is to compute the
/// address, and an address formed from `%rsp` is SP arithmetic.
///
/// `lea` is the only x86 instruction that takes a memory operand and
/// does not touch memory — which is exactly why it is the one the
/// blanket skip got wrong.
fn x86MnemonicDereferencesMemory(mnemonic: []const u8) bool {
    return !std.mem.startsWith(u8, mnemonic, "lea");
}

fn x86MnemonicReadsDestination(mnemonic: []const u8) bool {
    if (std.mem.startsWith(u8, mnemonic, "mov")) return false;
    if (std.mem.startsWith(u8, mnemonic, "lea")) return false;
    return true;
}

/// True when an x86 mnemonic writes NO register — its last field is a
/// source, not a destination.
fn x86MnemonicWritesNothing(mnemonic: []const u8) bool {
    const writes_nothing = [_][]const u8{
        "cmp",  "cmpq",  "cmpl",  "cmpw", "cmpb",
        "test", "testq", "testl", "testw", "testb",
        "push", "pushq", "pushl", "jmp",  "call",
        "callq", "ret",  "retq",  "nop",  "nopl",
        "nopw", "ud2",
    };
    for (writes_nothing) |name| if (std.mem.eql(u8, mnemonic, name)) return true;
    if (mnemonic.len >= 2 and mnemonic[0] == 'j') return true;
    return false;
}

/// Map an x86 register NAME to a stable number, collapsing the width
/// views of one architectural register onto one value.
///
/// Provenance has to survive width changes, and x86 changes width by
/// changing the NAME rather than the prefix: `%rax`, `%eax`, `%ax`,
/// `%al`, and `%ah` are all the same architectural register, and the
/// self-hosted backend genuinely mixes them — `movl $0x18008, %eax`
/// defines the value that `subq %rax, %rsp` then consumes. A walk that
/// treated `%eax` and `%rax` as different registers would find no
/// definition for `%rax`, conclude "incoming parameter", and answer
/// `stack_switch` on a real descent.
fn parseX86RegisterNumber(text: []const u8) ?u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r[]()!");
    if (trimmed.len < 2 or trimmed[0] != '%') return null;
    const name = trimmed[1..];

    const Alias = struct { names: []const []const u8, number: u8 };
    const aliases = [_]Alias{
        .{ .names = &.{ "rax", "eax", "ax", "al", "ah" }, .number = 0 },
        .{ .names = &.{ "rcx", "ecx", "cx", "cl", "ch" }, .number = 1 },
        .{ .names = &.{ "rdx", "edx", "dx", "dl", "dh" }, .number = 2 },
        .{ .names = &.{ "rbx", "ebx", "bx", "bl", "bh" }, .number = 3 },
        .{ .names = &.{ "rsp", "esp", "sp", "spl" }, .number = 4 },
        .{ .names = &.{ "rbp", "ebp", "bp", "bpl" }, .number = 5 },
        .{ .names = &.{ "rsi", "esi", "si", "sil" }, .number = 6 },
        .{ .names = &.{ "rdi", "edi", "di", "dil" }, .number = 7 },
    };
    for (aliases) |alias| {
        for (alias.names) |candidate| {
            if (std.mem.eql(u8, name, candidate)) return alias.number;
        }
    }

    // `%r8`..`%r15` and their `d`/`w`/`b` width views.
    if (name.len >= 2 and name[0] == 'r' and std.ascii.isDigit(name[1])) {
        var end: usize = 1;
        while (end < name.len and std.ascii.isDigit(name[end])) end += 1;
        const number = std.fmt.parseInt(u8, name[1..end], 10) catch return null;
        if (number < 8 or number > 15) return null;
        if (end == name.len) return number;
        if (end + 1 == name.len and (name[end] == 'd' or name[end] == 'w' or name[end] == 'b')) {
            return number;
        }
        return null;
    }
    return null;
}

/// True when the instruction is an x86 LOAD — a `mov` whose SOURCE is a
/// memory operand. x86 has no `ld` mnemonic to key on, so the load arm
/// of the provenance classifier reads the shape off the operands.
fn x86InstructionIsLoad(mnemonic: []const u8, operands: []const u8) bool {
    if (!std.mem.startsWith(u8, mnemonic, "mov")) return false;
    if (operandFieldCount(operands) < 2) return false;
    var iter = operandFields(operands);
    const source = iter.next() orelse return false;
    return fieldIsMemoryReference(source);
}

/// The x86/x86_64 SP install: an instruction whose destination field is
/// exactly `%rsp`/`%esp` and whose first source is a general register.
///
///     movq %r11, %rsp                   ; the over-aligned / VLA install
///     movq %rbp, %rsp                   ; the epilogue restore
///     leaq -0x8(%rbp), %rsp             ; the same, `lea` spelling
///     addq %r11, %rsp                   ; register-form addition
///     movl %eax, %esp                   ; the 32-bit spellings
///
/// `subq`/`andq` into SP are deliberately excluded: those are the
/// in-place decrements `collectSpSteps` decodes directly, and routing
/// them here as well would double-count every fixed-frame prologue.
fn x86MovIntoStackPointerSource(mnemonic: []const u8, operands: []const u8) ?u8 {
    if (x86MnemonicWritesNothing(mnemonic)) return null;
    // `subq`/`andq` into SP are the in-place decrements: the step
    // decoder owns them, and routing them here as well would
    // double-count every fixed-frame prologue.
    //
    // `add` is deliberately NOT excluded wholesale. `addq $-imm, %rsp`
    // is an in-place descent the step decoder owns, but `addq %r11,
    // %rsp` is a REGISTER-source install whose magnitude lives in the
    // register — the x86 twin of `add sp, x9, x10` — and excluding it
    // here would lose the only arm that can classify it. The immediate
    // form is filtered below by the same `%`-prefix test that already
    // rejects `addq $0x18000, %rsp`.
    if (std.mem.startsWith(u8, mnemonic, "sub")) return null;
    if (std.mem.startsWith(u8, mnemonic, "and")) return null;

    const field_count = operandFieldCount(operands);
    if (field_count < 2) return null;

    var iter = operandFields(operands);
    var first_source: ?[]const u8 = null;
    var destination: []const u8 = "";
    var index: usize = 0;
    while (iter.next()) |field| : (index += 1) {
        if (index + 1 == field_count) {
            destination = std.mem.trim(u8, field, " \t\r");
        } else if (first_source == null) {
            first_source = field;
        }
    }
    if (!isX86StackPointer(destination)) return null;

    const source = first_source orelse return null;
    const base = operandBaseRegisterText(source);
    if (base.len == 0 or base[0] != '%') return null;

    // An SP-BASED source is not an install: the value being written IS
    // the stack pointer plus a displacement this line carries, which the
    // step decoder reads directly. `leaq -0x18000(%rsp), %rsp` reaches
    // here with a base of `%rsp`, and answering `.rsp` sends a bounded
    // 98304-byte descent into a provenance walk with nothing to walk —
    // which resolves to `stack_switch` and reports no step at all. The
    // step decoder owns every self-referential SP write.
    if (isX86StackPointer(base)) return null;

    return parseX86RegisterNumber(base);
}

/// Parse a general register of either width (`x12`/`w12`) at the start of
/// `text`, returning its NUMBER. The `w` view and the `x` view are the
/// same architectural register, so provenance tracks the number.
fn parseAnyWidthRegisterNumber(text: []const u8) ?u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r[]!");
    if (trimmed.len < 2) return null;
    if (trimmed[0] == '%') return parseX86RegisterNumber(trimmed);
    if (trimmed[0] != 'x' and trimmed[0] != 'w') return null;
    var end: usize = 1;
    while (end < trimmed.len and std.ascii.isDigit(trimmed[end])) end += 1;
    if (end == 1) return null;
    return std.fmt.parseInt(u8, trimmed[1..end], 10) catch null;
}

/// How many leading operand fields an instruction WRITES rather than
/// reads. Stores, compares, branches, and `ret` write no general
/// register, so their first field is a source; treating it as a
/// destination would sever a live value's provenance.
fn destinationFieldCountOf(mnemonic: []const u8) usize {
    const writes_nothing = [_][]const u8{
        "cmp", "cmn", "tst", "ret", "br", "brk", "b", "bl", "blr", "nop",
    };
    for (writes_nothing) |name| if (std.mem.eql(u8, mnemonic, name)) return 0;
    if (std.mem.startsWith(u8, mnemonic, "b.")) return 0;
    const two_way = [_][]const u8{ "cbz", "cbnz", "tbz", "tbnz" };
    for (two_way) |name| if (std.mem.eql(u8, mnemonic, name)) return 0;
    if (std.mem.startsWith(u8, mnemonic, "st")) return 0;
    // The paired load writes two registers.
    if (std.mem.eql(u8, mnemonic, "ldp")) return 2;
    return 1;
}

/// Whether this instruction defines general register `register`.
fn instructionDefines(mnemonic: []const u8, operands: []const u8, register: u8) bool {
    switch (syntaxOf(operands)) {
        .aarch64 => {
            const destination_count = destinationFieldCountOf(mnemonic);
            if (destination_count == 0) return false;
            var field_iter = operandFields(operands);
            var field_index: usize = 0;
            while (field_iter.next()) |field| : (field_index += 1) {
                if (field_index >= destination_count) break;
                if (parseAnyWidthRegisterNumber(field)) |defined| {
                    if (defined == register) return true;
                }
            }
            return false;
        },
        .x86_att => {
            // AT&T puts the destination LAST, and only when the mnemonic
            // writes one at all. A memory destination (`movq %rax,
            // 0x8(%rsp)`) writes RAM, not a register.
            if (x86MnemonicWritesNothing(mnemonic)) return false;
            const field_count = operandFieldCount(operands);
            if (field_count < 2) return false;
            var field_iter = operandFields(operands);
            var field_index: usize = 0;
            while (field_iter.next()) |field| : (field_index += 1) {
                if (field_index + 1 != field_count) continue;
                if (fieldIsMemoryReference(field)) return false;
                if (parseX86RegisterNumber(field)) |defined| return defined == register;
            }
            return false;
        },
    }
}

/// Whether this instruction READS `sp` as a source operand — the marker
/// that its result is derived from the current stack pointer.
fn instructionReadsStackPointer(mnemonic: []const u8, operands: []const u8) bool {
    switch (syntaxOf(operands)) {
        .aarch64 => {
            const destination_count = destinationFieldCountOf(mnemonic);
            var field_iter = operandFields(operands);
            var field_index: usize = 0;
            while (field_iter.next()) |field| : (field_index += 1) {
                if (field_index < destination_count) continue;
                if (std.mem.eql(u8, std.mem.trim(u8, field, " \t\r[]!"), "sp")) return true;
            }
            return false;
        },
        .x86_att => {
            const field_count = operandFieldCount(operands);
            var field_iter = operandFields(operands);
            var field_index: usize = 0;
            while (field_iter.next()) |field| : (field_index += 1) {
                const is_last = field_index + 1 == field_count;
                // The last field is a source TOO when the mnemonic reads
                // its destination (`subq %rcx, %r11` is `r11 -= rcx`) —
                // the two-operand edge whose loss would turn a real
                // descent into a stack switch.
                if (is_last and field_count >= 2 and !x86MnemonicReadsDestination(mnemonic)) {
                    continue;
                }
                // A memory operand based on SP is skipped only when the
                // mnemonic DEREFERENCES it. `movq 0x8(%rsp), %rax` loads
                // what is STORED at that address, so its result is data
                // rather than SP; the load arm handles it, and treating
                // it as SP-derived would call every frame reload a
                // descent — and every fiber context switch too.
                //
                // `lea` is the exception, and dropping the edge for it
                // was a live hole: `lea` does not dereference anything.
                // Its result IS the address, and the address of
                // `-0x18000(%rsp)` is the stack pointer minus 98304. A
                // blanket skip made `leaq -0x18000(%rsp), %r11` followed
                // by `movq %r11, %rsp` classify as a stack SWITCH — a 24
                // guard-page unprobed descent read as a jump to an
                // unrelated stack.
                if (fieldIsMemoryReference(field) and x86MnemonicDereferencesMemory(mnemonic)) {
                    continue;
                }
                if (isX86StackPointer(operandBaseRegisterText(field))) return true;
            }
            return false;
        },
    }
}

/// Whether a load's base register is the frame (`sp` or `x29`). A load
/// from the frame is still SP-relative data, so it cannot be treated as
/// an unrelated stack the way a load through a heap pointer can.
fn loadBaseIsFrame(operands: []const u8) bool {
    const open = std.mem.indexOfAny(u8, operands, "[(") orelse return false;
    const rest = operands[open + 1 ..];
    const end = std.mem.indexOfAny(u8, rest, ",)]") orelse rest.len;
    const base = std.mem.trim(u8, rest[0..end], " \t\r");
    return std.mem.eql(u8, base, "sp") or std.mem.eql(u8, base, "x29") or
        std.mem.eql(u8, base, "%rsp") or std.mem.eql(u8, base, "%rbp") or
        std.mem.eql(u8, base, "%esp") or std.mem.eql(u8, base, "%ebp");
}

/// The nearest definition of `register` strictly before `before_index`,
/// or null when none exists in this function (an incoming parameter, or a
/// callee-saved value established before entry).
fn nearestDefinitionBefore(
    instruction_lines: []const []const u8,
    before_index: usize,
    register: u8,
) ?usize {
    var scan = before_index;
    while (scan > 0) {
        scan -= 1;
        const parts = splitInstruction(instruction_lines[scan]) orelse continue;
        if (instructionDefines(parts.mnemonic, parts.operands, register)) return scan;
    }
    return null;
}

/// True when an instruction is an UNMODIFIED copy of the stack pointer
/// into a general register (`mov x29, sp`).
///
/// This is the one shape that lets a later `mov sp, x29` be a RESTORE
/// rather than a descent: SP is being set to a value SP itself already
/// held, so it cannot land below where it already was. Every other way of
/// reaching SP — any arithmetic on the copy — can descend, and the walk
/// treats it as such.
fn isPlainStackPointerCopy(mnemonic: []const u8, operands: []const u8) bool {
    switch (syntaxOf(operands)) {
        .aarch64 => {
            if (!std.mem.eql(u8, mnemonic, "mov")) return false;
            const comma = std.mem.indexOfScalar(u8, operands, ',') orelse return false;
            const source = std.mem.trim(u8, operands[comma + 1 ..], " \t\r");
            return std.mem.eql(u8, source, "sp");
        },
        .x86_att => {
            // `movq %rsp, %rbp` — the SOURCE (first field in AT&T) is
            // the bare stack pointer, and the mnemonic is a pure copy.
            if (!std.mem.startsWith(u8, mnemonic, "mov")) return false;
            if (operandFieldCount(operands) != 2) return false;
            var iter = operandFields(operands);
            const source = std.mem.trim(u8, iter.next() orelse return false, " \t\r");
            return isX86StackPointer(source);
        },
    }
}

/// True when an instruction establishes a frame pointer at a FIXED
/// POSITIVE offset ABOVE the current stack pointer (`add x29, sp,
/// #0x20`) — the over-aligned function's frame-record anchor.
///
/// This is the second shape that makes a later SP install a RESTORE
/// rather than a descent. `add x29, sp, #imm` puts x29 strictly at or
/// above the entry SP, so the epilogue's `sub sp, x29, #imm` lands at or
/// above where SP already was and cannot descend past anything.
///
/// The `add`-with-IMMEDIATE restriction is load-bearing in both
/// directions. `add x29, sp, x9` (a REGISTER offset) could carry any
/// runtime value including a negative one, so it is deliberately not
/// accepted; and `sub x29, sp, #imm` moves DOWN, which is a descent the
/// classifier must keep reporting. Only the fixed upward offset is safe,
/// and only that one is matched.
fn isFixedOffsetAboveStackPointer(mnemonic: []const u8, operands: []const u8) bool {
    switch (syntaxOf(operands)) {
        .aarch64 => {
            if (!std.mem.eql(u8, mnemonic, "add")) return false;
            var field_iter = operandFields(operands);
            _ = field_iter.next() orelse return false; // destination
            const base = std.mem.trim(u8, field_iter.next() orelse return false, " \t\r");
            if (!std.mem.eql(u8, base, "sp")) return false;
            const offset = std.mem.trim(u8, field_iter.next() orelse return false, " \t\r");
            if (offset.len == 0 or offset[0] != '#') return false;
            // A shifted immediate is still a fixed positive offset, but
            // it is not a shape the frame-record anchor uses, and
            // admitting spellings this analysis has not seen on real
            // output is the wrong direction to be loose in.
            return field_iter.next() == null;
        },
        .x86_att => {
            // `leaq <disp>(%rsp), %reg` with a non-negative displacement
            // and NO index register. An index register makes the offset
            // a runtime value that could be negative; a negative
            // displacement moves DOWN, which is a descent the classifier
            // must keep reporting.
            if (!std.mem.startsWith(u8, mnemonic, "lea")) return false;
            if (operandFieldCount(operands) != 2) return false;
            var iter = operandFields(operands);
            const source = std.mem.trim(u8, iter.next() orelse return false, " \t\r");
            const open = std.mem.indexOfScalar(u8, source, '(') orelse return false;
            const close = std.mem.indexOfScalar(u8, source, ')') orelse return false;
            const inside = source[open + 1 .. close];
            if (std.mem.indexOfScalar(u8, inside, ',') != null) return false;
            if (!isX86StackPointer(std.mem.trim(u8, inside, " \t\r"))) return false;
            const displacement = std.mem.trim(u8, source[0..open], " \t\r");
            return displacement.len == 0 or displacement[0] != '-';
        },
    }
}

/// Classify the `mov sp, xN` at `install_index` in `instruction_lines` by
/// walking the source register's reaching definitions backwards.
///
/// The walk is keyed on (register, POSITION), not on register alone: a
/// register-only visited set stops at the first definition it finds and
/// never examines the older definition that explains it, which for
/// `sub x29, x29, x9` → `mov x29, sp` would lose the SP origin entirely
/// and call a genuine descent a switch.
///
/// Fail-closed: any chain the walk cannot resolve to a non-SP origin
/// answers `.descent`. See the block comment above for why the polarity
/// is that way round.
///
/// SCOPE: the walk follows the LINEAR instruction stream, taking the
/// nearest textually preceding definition. That is exact only while no
/// control-flow join sits between a definition and the install —
/// otherwise another path could reach the install carrying a different
/// value.
///
/// Justified by measurement rather than assumption: across all 54
/// `mov sp` installs in Zap's shipped concurrency-kernel object, ZERO
/// have a branch target between the definition and the use. Both shapes
/// the backend emits — the dynamic-frame prologue and the context
/// switch — are contiguous sequences.
///
/// The failure direction if that stops holding is the safe one: a join
/// introduces definitions the walk does not see, an unseen definition
/// leaves the chain unresolved, and an unresolved chain answers
/// `.descent` — a loud failure, not a silent pass.
fn classifyStackPointerInstall(
    instruction_lines: []const []const u8,
    install_index: usize,
) SpInstallKind {
    const source_register = movIntoStackPointerSource(instruction_lines[install_index]) orelse
        return .descent;

    // The frame-pointer restore, decided by what the source register's
    // reaching definition IS rather than by its number. Recognising it
    // as "x29" would accept a function that uses x29 as an ordinary
    // temporary and descends through it; recognising it as "a plain copy
    // of SP" is the property that actually makes the move safe, and it
    // holds for whatever register the backend happened to pick.
    if (nearestDefinitionBefore(instruction_lines, install_index, source_register)) |defined_at| {
        const parts = splitInstruction(instruction_lines[defined_at]);
        if (parts) |definition| {
            if (isPlainStackPointerCopy(definition.mnemonic, definition.operands)) {
                return .frame_pointer_restore;
            }
            // The over-aligned function's epilogue: `add x29, sp, #imm`
            // in the prologue anchored the frame record ABOVE the entry
            // SP, and `sub sp, x29, #imm` here walks back to it. Both
            // ends are at or above the entry SP, so nothing descends.
            if (isFixedOffsetAboveStackPointer(definition.mnemonic, definition.operands)) {
                return .frame_pointer_restore;
            }
        }
    }

    const Query = struct { register: u8, before_index: usize };
    var pending: [64]Query = undefined;
    var pending_length: usize = 1;
    pending[0] = .{ .register = source_register, .before_index = install_index };

    var visited: [64]Query = undefined;
    var visited_length: usize = 0;

    var resolved_to_foreign_origin = false;
    while (pending_length > 0) {
        pending_length -= 1;
        const query = pending[pending_length];

        var already_seen = false;
        for (visited[0..visited_length]) |seen| {
            if (seen.register == query.register and seen.before_index == query.before_index) {
                already_seen = true;
                break;
            }
        }
        if (already_seen) continue;
        // A chain longer than the bounded worklist is a chain this
        // analysis cannot vouch for: answer `.descent` rather than
        // truncate into a silent pass.
        if (visited_length == visited.len) return .descent;
        visited[visited_length] = query;
        visited_length += 1;

        const defined_at = nearestDefinitionBefore(
            instruction_lines,
            query.before_index,
            query.register,
        ) orelse {
            // No definition in this function: an incoming parameter or a
            // callee-saved value established before entry. Not SP-derived
            // here, so it does not make this a descent on its own.
            resolved_to_foreign_origin = true;
            continue;
        };

        const parts = splitInstruction(instruction_lines[defined_at]) orelse return .descent;
        if (instructionReadsStackPointer(parts.mnemonic, parts.operands)) return .descent;

        const definition_syntax = syntaxOf(parts.operands);
        const is_load = switch (definition_syntax) {
            .aarch64 => std.mem.startsWith(u8, parts.mnemonic, "ld"),
            // x86 has no `ld` mnemonic: a load is a `mov` whose source
            // is a memory operand, so the shape is read off the operand.
            .x86_att => x86InstructionIsLoad(parts.mnemonic, parts.operands),
        };
        if (is_load) {
            // A value loaded THROUGH the frame is still this stack's
            // data; a value loaded through any other pointer is a
            // foreign stack (the fiber-switch shape).
            if (loadBaseIsFrame(parts.operands)) return .descent;
            resolved_to_foreign_origin = true;
            continue;
        }
        const is_call = switch (definition_syntax) {
            .aarch64 => std.mem.eql(u8, parts.mnemonic, "bl") or
                std.mem.eql(u8, parts.mnemonic, "blr"),
            .x86_att => std.mem.startsWith(u8, parts.mnemonic, "call"),
        };
        if (is_call) {
            resolved_to_foreign_origin = true;
            continue;
        }

        // Transparent definition: its sources carry the provenance.
        // AArch64 writes destinations FIRST; AT&T writes the destination
        // LAST, and that last field is ALSO a source when the mnemonic
        // reads what it overwrites.
        const destination_count = destinationFieldCountOf(parts.mnemonic);
        const field_count = operandFieldCount(parts.operands);
        var had_source = false;
        var field_iter = operandFields(parts.operands);
        var field_index: usize = 0;
        while (field_iter.next()) |field| : (field_index += 1) {
            const is_source = switch (definition_syntax) {
                .aarch64 => field_index >= destination_count,
                .x86_att => field_index + 1 != field_count or
                    field_count < 2 or
                    x86MnemonicReadsDestination(parts.mnemonic),
            };
            if (!is_source) continue;
            const source = parseAnyWidthRegisterNumber(field) orelse continue;
            had_source = true;
            if (pending_length == pending.len) return .descent;
            pending[pending_length] = .{ .register = source, .before_index = defined_at };
            pending_length += 1;
        }
        // A source-less definition is an immediate: an absolute SP, which
        // is not a descent from THIS frame.
        if (!had_source) resolved_to_foreign_origin = true;
    }

    return if (resolved_to_foreign_origin) .stack_switch else .descent;
}

/// Split a function listing into its instruction lines, in order.
/// Caller owns the returned slice; the lines borrow `listing`.
fn instructionLinesOf(allocator: std.mem.Allocator, listing: []const u8) ![][]const u8 {
    var lines: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer lines.deinit(allocator);
    var line_iter = std.mem.splitScalar(u8, listing, '\n');
    while (line_iter.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const is_label = line.len != 0 and line[line.len - 1] == ':' and
            std.mem.indexOfScalar(u8, line, '\t') == null;
        if (is_label) continue;
        if (splitInstruction(line) == null) continue;
        try lines.append(allocator, line);
    }
    return lines.toOwnedSlice(allocator);
}

/// Every SP decrement in an `objdump -d` listing, for either supported
/// architecture. The AArch64 immediate form carries an optional
/// `lsl #12`; the x86_64 form is `subq $<imm>, %rsp`. A register
/// operand on either becomes a `dynamic` step, as does an AArch64
/// `mov sp, xN` the provenance classifier calls a `.descent` (see
/// `classifyStackPointerInstall` — the dominant dynamic-frame lowering,
/// which a `sub`-only decoder does not see at all).
///
/// `listing` must be ONE function's disassembly: the `mov sp` classifier
/// reasons about definitions within a single function, and a
/// whole-object listing would let one function's instructions explain
/// another's stack pointer.
/// Decode an x86/x86_64 IN-PLACE stack-pointer decrement: a two-operand
/// instruction whose destination is exactly `%rsp`/`%esp` and whose
/// source is the stack pointer itself.
///
/// The `and` MASK is why this is not just "add `subl` to the `subq`
/// case". On AArch64 the over-aligned frame is `and sp, x9, #imm` — a
/// register source, so it routes through the provenance classifier. On
/// x86 the same operation is `andq $-0x1000, %rsp`: source and
/// destination are both SP, there is no register whose provenance could
/// be walked, and the immediate is a MASK rather than a distance. It
/// descends by up to `align - 1` bytes with nothing touched on the way,
/// so it decodes as UNBOUNDED. Reading the mask as a magnitude would be
/// worse than not decoding it at all.
fn decodeX86InPlaceSpStep(line: []const u8) ?SpStep {
    const parts = splitInstruction(line) orelse return null;
    if (syntaxOf(parts.operands) != .x86_att) return null;
    const operands = withoutObjdumpComment(parts.operands);

    // A memory DESTINATION (`subq $0x10, 0x8(%rsp)`) does not move the
    // stack pointer; requiring the last field to be the bare register
    // rejects it.
    const comma = std.mem.lastIndexOfScalar(u8, operands, ',') orelse return null;
    const destination = std.mem.trim(u8, operands[comma + 1 ..], " \t\r");
    if (!isX86StackPointer(destination)) return null;

    const source = std.mem.trim(u8, operands[0..comma], " \t\r");

    if (std.mem.eql(u8, parts.mnemonic, "subq") or std.mem.eql(u8, parts.mnemonic, "subl")) {
        if (source.len == 0) return null;
        if (source[0] != '$') {
            // A register source: the magnitude is a runtime value, the
            // x86 twin of `sub sp, sp, x9`.
            return .{
                .address = parseListingAddress(line),
                .bytes = std.math.maxInt(u64),
                .dynamic = true,
                .text = line,
            };
        }
        // A NEGATIVE immediate under `sub` is an ASCENT — `rsp -= -n` is
        // `rsp += n` — and is deliberately not a step. This early return
        // is the MIRROR IMAGE of the `add` arm below, where a negative
        // immediate is a DESCENT. The asymmetry is why the two arms are
        // written separately rather than sharing a magnitude parser: a
        // shared `|imm|` reading would turn this ascent into a reported
        // violation and the `add` descent into silence, which is exactly
        // backwards in both directions at once.
        if (source.len < 2 or source[1] == '-') return null;
        const immediate = std.fmt.parseInt(u64, source[1..], 0) catch return null;
        return .{
            .address = parseListingAddress(line),
            .bytes = immediate,
            .dynamic = false,
            .text = line,
        };
    }

    // `addq`/`addl` — the epilogue when the immediate is POSITIVE, and a
    // DESCENT of |imm| when it is negative. objdump renders the negative
    // form signed (`addq $-0x18000, %rsp`), with the unsigned encoding
    // in the annotation already stripped above.
    if (std.mem.eql(u8, parts.mnemonic, "addq") or std.mem.eql(u8, parts.mnemonic, "addl")) {
        if (source.len < 3 or source[0] != '$' or source[1] != '-') return null;
        const immediate = std.fmt.parseInt(u64, source[2..], 0) catch return null;
        return .{
            .address = parseListingAddress(line),
            .bytes = immediate,
            .dynamic = false,
            .text = line,
        };
    }

    // `lea` into SP — the `useLeaForSP` subtargets' spelling of the same
    // frame decrement. LLVM emits it for Atom and Bonnell in place of
    // `sub`, so a decoder that knows only `sub` reads an entire admitted
    // subtarget family's prologues as nothing at all.
    if (std.mem.startsWith(u8, parts.mnemonic, "lea")) {
        return decodeX86LeaSpStep(line, source);
    }

    if (std.mem.eql(u8, parts.mnemonic, "andq") or std.mem.eql(u8, parts.mnemonic, "andl")) {
        return .{
            .address = parseListingAddress(line),
            .bytes = std.math.maxInt(u64),
            .dynamic = true,
            .text = line,
        };
    }

    return null;
}

/// Decode `lea <memory>, %rsp` — an SP write whose new value is the
/// ADDRESS the memory operand names rather than its contents.
///
/// `source` is the already-trimmed memory operand. Three outcomes,
/// decided entirely by its shape:
///
///     leaq -0x18000(%rsp), %rsp   ; bounded descent of 98304 bytes
///     leaq 0x18000(%rsp), %rsp    ; the epilogue — not a step
///     leaq (%rsp,%rax,4), %rsp    ; index register: unbounded descent
///
/// A base register other than SP is NOT decoded here: `leaq -0x8(%rbp),
/// %rsp` installs SP from the frame pointer, whose position relative to
/// the current SP is a provenance question that
/// `movIntoStackPointerSource` and the classifier own.
fn decodeX86LeaSpStep(line: []const u8, source: []const u8) ?SpStep {
    const open = std.mem.indexOfScalar(u8, source, '(') orelse return null;
    const close = std.mem.lastIndexOfScalar(u8, source, ')') orelse return null;
    if (close <= open) return null;

    const inside = source[open + 1 .. close];
    const first_comma = std.mem.indexOfScalar(u8, inside, ',');
    const base = std.mem.trim(u8, inside[0 .. first_comma orelse inside.len], " \t\r");
    if (!isX86StackPointer(base)) return null;

    // An INDEX register makes the distance a runtime value, exactly as
    // `subq %rax, %rsp` does. Unbounded rather than "the displacement",
    // because the index contributes an unknown amount on top of it.
    if (first_comma != null) {
        return .{
            .address = parseListingAddress(line),
            .bytes = std.math.maxInt(u64),
            .dynamic = true,
            .text = line,
        };
    }

    const displacement = std.mem.trim(u8, source[0..open], " \t\r");
    // No displacement at all (`leaq (%rsp), %rsp`) moves SP nowhere.
    if (displacement.len == 0) return null;
    // A POSITIVE displacement is the epilogue: SP moves UP, back through
    // pages already walked on the way down.
    if (displacement[0] != '-') return null;

    const magnitude = std.fmt.parseInt(u64, displacement[1..], 0) catch return null;
    return .{
        .address = parseListingAddress(line),
        .bytes = magnitude,
        .dynamic = false,
        .text = line,
    };
}

fn collectSpSteps(allocator: std.mem.Allocator, listing: []const u8) ![]SpStep {
    var steps: std.ArrayListUnmanaged(SpStep) = .empty;
    errdefer steps.deinit(allocator);

    const instruction_lines = try instructionLinesOf(allocator, listing);
    defer allocator.free(instruction_lines);
    var install_index: usize = 0;

    var line_iter = std.mem.splitScalar(u8, listing, '\n');
    while (line_iter.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");

        // AArch64 dynamic frame: `mov\tsp, x0`. Advance the index into
        // `instruction_lines` in lockstep so the classifier sees this
        // exact instruction's position. Both slices are views into
        // `listing`, so pointer identity locates the line exactly.
        //
        // A line the index cannot locate is reported as a step rather
        // than skipped: an unrecognised `mov sp` is precisely the case
        // where the analysis has nothing to say, and silence there would
        // be a fail-OPEN hole in a memory-safety boundary.
        if (movIntoStackPointerSource(line) != null) {
            while (install_index < instruction_lines.len and
                instruction_lines[install_index].ptr != line.ptr) : (install_index += 1)
            {}
            const located = install_index < instruction_lines.len;
            const kind: SpInstallKind = if (located)
                classifyStackPointerInstall(instruction_lines, install_index)
            else
                .descent;
            if (kind == .descent) {
                try steps.append(allocator, .{
                    .address = parseListingAddress(line),
                    .bytes = std.math.maxInt(u64),
                    .dynamic = true,
                    .text = line,
                });
            }
            continue;
        }

        // AArch64: `sub\tsp, sp, #0x18, lsl #12` or `sub\tsp, sp, x9`.
        if (std.mem.indexOf(u8, line, "sub\tsp, sp, ")) |sub_at| {
            const operand = line[sub_at + "sub\tsp, sp, ".len ..];
            if (operand.len == 0) continue;
            if (operand[0] != '#') {
                try steps.append(allocator, .{
                    .address = parseListingAddress(line),
                    .bytes = std.math.maxInt(u64),
                    .dynamic = true,
                    .text = line,
                });
                continue;
            }
            var end: usize = 1;
            while (end < operand.len and (std.ascii.isHex(operand[end]) or operand[end] == 'x')) end += 1;
            const immediate = std.fmt.parseInt(u64, operand[1..end], 0) catch continue;
            const shifted = std.mem.indexOf(u8, operand, "lsl #12") != null;
            try steps.append(allocator, .{
                .address = parseListingAddress(line),
                .bytes = if (shifted) immediate << 12 else immediate,
                .dynamic = false,
                .text = line,
            });
            continue;
        }

        // x86/x86_64, the IN-PLACE forms — the two-operand shapes whose
        // source is the stack pointer itself:
        //
        //     subq $0x18000, %rsp   ; immediate decrement
        //     subq %rax, %rsp       ; REGISTER decrement (self-hosted)
        //     subl $0x1000, %esp    ; the 32-bit spellings
        //     subl %eax, %esp
        //     andq $-0x1000, %rsp   ; the over-aligned MASK
        //
        // The register-source SP INSTALLS (`movq %r11, %rsp` and its
        // spellings) were already consumed by the branch above, which
        // routes them through the provenance classifier.
        if (decodeX86InPlaceSpStep(line)) |step| {
            try steps.append(allocator, step);
            continue;
        }
    }
    return steps.toOwnedSlice(allocator);
}

/// Extract the disassembly of ONE function from an objdump listing —
/// from the label line naming `symbol` to the next label that starts a
/// DIFFERENT function. Handles both the Mach-O (`_name:`) and ELF
/// (`<name>:`) label spellings.
///
/// "Different function" is the load-bearing part. One address routinely
/// carries several labels: an exported Zig function appears under both
/// its mangled and its `export` name, which objdump prints as two
/// consecutive label lines —
///
/// ```
///   _p014_frames.p014FrameSmallDeep:
///   _p014FrameSmallDeep:
///          0:  ...
/// ```
///
/// A rule of "the next label ends it" therefore returns an EMPTY slice
/// for every exported function, which reads to the caller as "this
/// function has no probes" — a silent false failure, and, had the
/// polarity been reversed, a silently vacuous pass. So a label only ends
/// the function once at least one instruction line has been seen.
fn extractFunctionListing(listing: []const u8, symbol: []const u8) ?[]const u8 {
    var start: ?usize = null;
    var saw_instruction = false;
    var offset: usize = 0;
    var line_iter = std.mem.splitScalar(u8, listing, '\n');
    while (line_iter.next()) |raw_line| {
        const line_start = offset;
        offset += raw_line.len + 1;
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const is_label = line.len != 0 and line[line.len - 1] == ':' and
            std.mem.indexOfScalar(u8, line, '\t') == null;
        if (!is_label) {
            // Instruction lines carry the address/encoding/mnemonic tab
            // separators; blank lines and section banners do not.
            if (start != null and std.mem.indexOfScalar(u8, line, '\t') != null) {
                saw_instruction = true;
            }
            continue;
        }
        if (start != null and saw_instruction) return listing[start.?..line_start];
        if (start == null and std.mem.indexOf(u8, line, symbol) != null) start = offset;
    }
    if (start) |begin| return listing[begin..];
    return null;
}

/// Disassemble an object. `--macho` is selected by the OBJECT's format
/// (the target being compiled for), not the host's: a Mach-O object
/// cross-compiled on Linux still needs the flag, and an ELF object
/// produced on Darwin must not get it.
fn disassembleObject(
    allocator: std.mem.Allocator,
    object_path: []const u8,
    target: ObjectTarget,
) ![]u8 {
    const argv: []const []const u8 = if (target.os == .macos)
        &.{ "objdump", "-d", "--macho", object_path }
    else
        &.{ "objdump", "-d", object_path };
    const result = std.process.run(allocator, std.testing.io, .{
        .argv = argv,
        .stdout_limit = .limited(256 * 1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    }) catch return error.SkipZigTest;
    allocator.free(result.stderr);
    return result.stdout;
}

/// Compare two disassembly listings for INSTRUCTION equality, ignoring
/// everything that encodes WHERE the function was placed.
///
/// A raw `mem.eql` over objdump output compares two kinds of absolute
/// address that shift whenever anything ELSE in the object changes size:
///
///   * the leading address column (`  f5694:`), and
///   * absolute branch targets inside the disassembled text
///     (`b.eq 0xf5738`) — which objdump renders as resolved addresses
///     even though the ENCODED instruction holds a PC-relative offset.
///
/// Neither says anything about the policy under test, so comparing them
/// produces a failure that looks like a real finding and is not. Both
/// were observed here: adding fixture functions shifted every later
/// symbol, and listings identical down to the encoded bytes reported as
/// differing on their address column and their branch targets.
///
/// The ENCODED BYTES are still compared in full, and they are what
/// actually carries the instruction — including the branch's relative
/// displacement, so a branch that genuinely retargets still fails. Only
/// objdump's rendering of absolute addresses is normalised.
fn listingsHaveSameInstructions(left: []const u8, right: []const u8) bool {
    var left_lines = std.mem.splitScalar(u8, left, '\n');
    var right_lines = std.mem.splitScalar(u8, right, '\n');
    while (true) {
        const left_line = left_lines.next();
        const right_line = right_lines.next();
        if (left_line == null or right_line == null) return left_line == null and right_line == null;
        if (!linesHaveSameInstruction(left_line.?, right_line.?)) return false;
    }
}

/// One line's position-independent content.
///
/// Two normalisations are applied, and both are necessary:
///
///   * the leading address column is dropped, and
///   * a branch/call whose target is an absolute address is compared by
///     MNEMONIC only.
///
/// The second is why the encoded bytes cannot simply be compared for
/// every line. A `bl` holds its target as a PC-relative displacement, so
/// its ENCODING changes when the caller moves even though the
/// instruction is unchanged: the same call rendered `97ffffd1` in one
/// object and `97ffffd2` in the other, purely because a fixture added
/// earlier in the file shifted the caller by one instruction. Comparing
/// those bytes answers a question about object layout, not about the
/// policy.
///
/// Everything else — including every SP adjustment, every immediate, and
/// every probe touch, which is the entire subject of these cells — is
/// still compared in full, encoded bytes included.
fn linesHaveSameInstruction(left: []const u8, right: []const u8) bool {
    const left_body = stripListingAddress(left);
    const right_body = stripListingAddress(right);

    const left_stripped = stripBranchTarget(left_body);
    const right_stripped = stripBranchTarget(right_body);
    if (left_stripped.len != left_body.len or right_stripped.len != right_body.len) {
        // At least one side is a branch to an absolute address. Compare
        // the mnemonics, discarding both the resolved target and the
        // position-dependent encoding.
        return std.mem.eql(u8, listingMnemonic(left_stripped), listingMnemonic(right_stripped));
    }
    return std.mem.eql(u8, left_body, right_body);
}

/// The mnemonic field of a listing line whose encoded-byte column has
/// already had its address prefix removed: objdump separates the encoded
/// bytes from the mnemonic with a tab, so this is the text after the
/// last tab.
fn listingMnemonic(line: []const u8) []const u8 {
    const tab_at = std.mem.lastIndexOfScalar(u8, line, '\t') orelse return line;
    return std.mem.trim(u8, line[tab_at + 1 ..], " \t");
}

/// Drop objdump's `  f5694:` address prefix from one listing line,
/// leaving the encoded bytes and disassembled text. Lines with no
/// address column (labels, blanks) are returned unchanged.
fn stripListingAddress(line: []const u8) []const u8 {
    const colon_at = std.mem.indexOfScalar(u8, line, ':') orelse return line;
    const candidate = std.mem.trim(u8, line[0..colon_at], " \t");
    if (candidate.len == 0) return line;
    for (candidate) |byte| {
        if (!std.ascii.isHex(byte)) return line;
    }
    return std.mem.trimStart(u8, line[colon_at + 1 ..], " \t");
}

/// Drop an absolute branch/call target (`0x...` and everything after it,
/// including any `<symbol+offset>` annotation) so `b.eq 0xf5738` and
/// `b.eq 0xf5548`, or `bl 0x3c <p014Sink>` and `bl 0x38 <p014Sink>`,
/// compare equal.
///
/// Both forms are position-dependent renderings of the same
/// instruction: objdump resolves the encoded PC-RELATIVE displacement
/// against wherever the function happened to land. In an OBJECT file a
/// call target additionally reflects the relocation's current value, so
/// it shifts whenever any earlier symbol changes size — which is why
/// two byte-identical small frames reported as differing on nothing but
/// `bl 0x3c` versus `bl 0x38`.
///
/// An absolute address operand is distinguished from an IMMEDIATE by
/// the sigil the disassembler prints in front of it: immediates render
/// as `#0x1b0` on aarch64 and `$0x190` on x86, addresses as a bare
/// `0x...`. Keying on that is what keeps this from silently weakening
/// the comparison — a changed frame-size immediate is still compared in
/// full, which matters because the frame size is the quantity these
/// cells are about.
fn stripBranchTarget(line: []const u8) []const u8 {
    var search_from: usize = 0;
    while (std.mem.indexOfPos(u8, line, search_from, "0x")) |at| {
        // A `0x` at the very start is the encoded-byte column.
        if (at == 0) {
            search_from = at + 2;
            continue;
        }
        switch (line[at - 1]) {
            // An immediate, not an address: keep comparing it.
            '#', '$' => search_from = at + 2,
            else => return std.mem.trimEnd(u8, line[0..at], " \t,"),
        }
    }
    return line;
}

/// True when the listing contains a probe TOUCH: a store or load
/// through the stack pointer whose whole purpose is to fault if the page
/// is a guard.
///
/// LLVM's inline-asm lowering emits `str xzr, [sp]` on aarch64 and a
/// zero store through `%rsp`/`%esp` on x86; the self-hosted aarch64
/// backend uses the `ldr xzr, [sp]` load form. Any of them touches the
/// page, which is all the invariant requires.
///
/// The x86 immediate is matched by prefix rather than in full: objdump
/// renders the zero as `$0x0`, not `$0`, and the addressing mode differs
/// between 32- and 64-bit. Matching the exact rendered string would make
/// this predicate answer "no probe" for genuinely probed code — a
/// false failure here, and a silent pass in any check with the opposite
/// polarity.
///
/// The DISPLACEMENT is checked as well as the value and the base, and it
/// is the round-5 finding. A probe touches the page SP has just ARRIVED
/// at; an access at a positive displacement lands inside space the frame
/// already owns and can fault on nothing. This predicate matched the
/// UNTERMINATED prefixes `"str\txzr, [sp"` / `"ldr\txzr, [sp"`, so
/// `str xzr, [sp, #0x10]` — a `x: u64 = 0` local being zero-initialised
/// — read as a probe. Its consumer is `assertEveryStepWithinStride`,
/// which skips a DYNAMIC step entirely for a "probed" function, so the
/// over-match switched the unbounded-step check off for any function
/// that happens to zero a local.
fn listingHasProbeTouch(listing: []const u8) bool {
    var line_iter = std.mem.splitScalar(u8, listing, '\n');
    while (line_iter.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (aarch64ProbeTouchReachesStackPointer(line, "str\txzr, [sp")) return true;
        if (aarch64ProbeTouchReachesStackPointer(line, "ldr\txzr, [sp")) return true;
        if (lineIsX86ProbeTouch(line)) return true;
    }
    return false;
}

/// True when `line` carries `needle` (an `xzr`-through-SP access) AND
/// the access lands at the page SP has just arrived at.
///
/// The accepted spellings, and why each reaches:
///
///     str xzr, [sp]              ; SP+0
///     str xzr, [sp, #0x0]        ; SP+0, spelled explicitly
///     str xzr, [sp], #-0x10      ; POST-INDEXED — the ACCESS is at
///                                ; SP+0; SP moves afterwards
///
/// And the rejected one, which the standing Zap gate measured at 373
/// instructions across 38 functions of the audited kernel object, none
/// of them a probe:
///
///     str xzr, [sp, #0x10]       ; a zero-initialised local
///
/// A NEGATIVE displacement is accepted: it reaches BELOW the current SP,
/// further into the region a descending frame is walking, so it faults
/// on a guard at least as readily as an SP+0 access.
fn aarch64ProbeTouchReachesStackPointer(line: []const u8, needle: []const u8) bool {
    const at = std.mem.indexOf(u8, line, needle) orelse return false;
    const rest = line[at + needle.len ..];

    // `[sp]` — no displacement. A post-indexed `[sp], #imm` also lands
    // here, and its ACCESS is at SP+0 regardless of the writeback.
    if (std.mem.startsWith(u8, rest, "]")) return true;

    // `[sp, #<imm>]` — the displacement is the whole question.
    if (!std.mem.startsWith(u8, rest, ", #")) return false;
    const immediate_text = rest[3..];
    if (std.mem.startsWith(u8, immediate_text, "-")) return true;
    var end: usize = 0;
    while (end < immediate_text.len and
        (std.ascii.isHex(immediate_text[end]) or immediate_text[end] == 'x')) end += 1;
    const displacement = std.fmt.parseInt(u64, immediate_text[0..end], 0) catch return false;
    return displacement == 0;
}

/// True when an x86 memory operand's access lands at or below the stack
/// pointer — the region a descending frame is reaching into, and the
/// only place a probe can fault on a guard.
///
/// The caller has already established that the operand's BASE is SP. An
/// x86 memory operand is `disp(%base,%index,scale)`, so what remains is
/// THREE syntactic questions — the displacement's SIGN, its MAGNITUDE,
/// and the index's PRESENCE and SCALE — and the accepted set is an
/// exhaustive enumeration over them rather than a list of literal
/// spellings:
///
///   displacement          | index      | effective address | reaches
///   ----------------------|------------|-------------------|--------
///   empty / 0             | none       | SP                | YES
///   empty / 0             | any        | SP + s*idx        | NO
///   negative, any |d|     | none       | SP - |d|          | YES
///   negative, |d| >= 4096 | scale 1    | SP - |d| + idx    | YES
///   negative, |d| <  4096 | any index  | SP - |d| + s*idx  | NO
///   negative, any |d|     | scale != 1 | SP - |d| + s*idx  | NO
///   positive              | any        | SP + d (+ s*idx)  | NO
///
/// The INDEX axis is the round-6 finding. Round 5 terminated the
/// displacement and left `displacement.len == 0` accepting
/// `(%rsp,%rax)`, whose effective address is SP+rax — at or above SP for
/// any non-negative index, which is the same condition the displacement
/// arm rejects. `subq %rax, %rsp` followed by `movq $0x0, (%rsp,%rax)`
/// was a laundering prologue that yielded no violation at all.
///
/// MAGNITUDE and SCALE are the round-7 finding: the same defect one term
/// to the left. Round 6 left the negative test firing BEFORE the index
/// was consulted, admitting any negative displacement of any size with
/// any index at any scale, while the justification written for that row
/// covers exactly ONE shape. `movq $0x0, -0x8(%rsp,%rax,8)` addresses
/// SP - 8 + 8*rax, at or above SP from rax = 1 and climbing.
///
/// The negative-with-index row is load-bearing rather than permissive.
/// `testl %esp, -0x1000(%rsp,%rax)` is the ONLY probe form the
/// self-hosted x86_64 backend emits: the loop walks `%rax` from zero up
/// to the frame size IN STRIDE INCREMENTS, so the negative base bounds
/// the access above by SP+0 at the final iteration, and the
/// instruction's purpose is to fault before it gets there. Rejecting
/// every indexed operand would make every self-hosted-compiled function
/// read as unprobed — the round-3 defect, in the opposite direction.
///
/// That argument has two premises, and the rule now encodes both rather
/// than the conclusion alone:
///
///   * the negative base is AT LEAST ONE STRIDE, which is what puts the
///     first iteration a full page below the frame's SP; a sub-stride
///     base shifts a climbing address down by less than a page and
///     descends past no guard;
///   * the index is UNSCALED, because the loop counts in stride units so
///     the address advances one byte per unit; a scale of 2, 4, or 8
///     multiplies the index's contribution and crosses SP+0 in a
///     fraction of the iterations the base was sized for.
///
/// Where either premise fails the argument for admitting the operand
/// fails with it, and the answer is NO.
fn x86MemoryOperandReachesStackPointer(field: []const u8) bool {
    const trimmed = std.mem.trim(u8, field, " \t\r");
    const open = std.mem.indexOfScalar(u8, trimmed, '(') orelse return false;
    const displacement = std.mem.trim(u8, trimmed[0..open], " \t\r");
    const has_index = x86MemoryOperandHasIndexRegister(trimmed);
    if (displacement.len != 0 and displacement[0] == '-') {
        // A BARE negative lands below SP with nothing climbing back up,
        // so it reaches at any magnitude. With an index present the two
        // counted-loop premises are what make it reach, and both are
        // read off the operand text.
        if (!has_index) return true;
        if (!x86MemoryOperandNegativeDisplacementReachesStride(displacement)) return false;
        return x86MemoryOperandIndexIsUnscaled(trimmed);
    }
    // Empty or explicitly-zero displacement: the effective address is SP
    // itself ONLY when no index register adds an unknown non-negative
    // term to it.
    if (has_index) return false;
    if (displacement.len == 0) return true;
    const value = std.fmt.parseInt(u64, displacement, 0) catch return false;
    return value == 0;
}

/// True when an x86 memory operand carries an INDEX register —
/// `(%rsp,%rax)` or `(%rsp,%rax,8)` — as opposed to a bare base.
///
/// AT&T spells the operand `disp(base,index,scale)`, so the index is the
/// second comma-separated field inside the parentheses. Written as its
/// own predicate rather than inline because both the recogniser and the
/// gate's independent tally have to make the same distinction, and the
/// round-6 finding is precisely that two places modelled it separately
/// and both got it wrong.
fn x86MemoryOperandHasIndexRegister(field: []const u8) bool {
    const open = std.mem.indexOfScalar(u8, field, '(') orelse return false;
    const close = std.mem.indexOfScalarPos(u8, field, open, ')') orelse field.len;
    const inside = field[open + 1 .. close];
    const comma = std.mem.indexOfScalar(u8, inside, ',') orelse return false;
    return std.mem.trim(u8, inside[comma + 1 ..], " \t\r").len != 0;
}

/// True when a NEGATIVE displacement's magnitude is at least one probe
/// stride — the first premise of the counted-loop argument.
///
/// `displacement` is the raw operand text left of the `(`, including its
/// leading `-`. An unparsable magnitude answers FALSE: the premise is
/// what licenses admitting the operand, so a magnitude the analysis
/// cannot read is a premise it cannot establish, and fail-closed is the
/// only sound answer for a security recogniser.
fn x86MemoryOperandNegativeDisplacementReachesStride(displacement: []const u8) bool {
    if (displacement.len < 2 or displacement[0] != '-') return false;
    const magnitude = std.fmt.parseInt(u64, displacement[1..], 0) catch return false;
    return magnitude >= probe_stride_bytes;
}

/// True when an x86 memory operand's index is UNSCALED — the second
/// premise of the counted-loop argument.
///
/// AT&T spells the operand `disp(base,index,scale)`, so the scale is the
/// THIRD comma-separated field inside the parentheses; its absence means
/// scale 1, and an explicit `,1` means the same address. Anything else
/// multiplies the index's contribution, so the negative base no longer
/// bounds the walk by the number of iterations it was sized for.
///
/// An unparsable scale answers FALSE for the same fail-closed reason the
/// magnitude predicate does. A bare base with no index also answers
/// FALSE — the question is meaningless there and the caller must have
/// established index presence with `x86MemoryOperandHasIndexRegister`
/// first, so FALSE keeps a misuse fail-closed.
fn x86MemoryOperandIndexIsUnscaled(field: []const u8) bool {
    const open = std.mem.indexOfScalar(u8, field, '(') orelse return false;
    const close = std.mem.indexOfScalarPos(u8, field, open, ')') orelse field.len;
    const inside = field[open + 1 .. close];
    const first_comma = std.mem.indexOfScalar(u8, inside, ',') orelse return false;
    const after_index = inside[first_comma + 1 ..];
    const second_comma = std.mem.indexOfScalar(u8, after_index, ',') orelse {
        // No scale field: `(%rsp,%rax)` is scale 1 by definition. The
        // index itself must be non-empty, or there is no index to scale.
        return std.mem.trim(u8, after_index, " \t\r").len != 0;
    };
    if (std.mem.trim(u8, after_index[0..second_comma], " \t\r").len == 0) return false;
    const scale_text = std.mem.trim(u8, after_index[second_comma + 1 ..], " \t\r");
    const scale = std.fmt.parseInt(u64, scale_text, 0) catch return false;
    return scale == 1;
}

/// True when ONE x86 line is a probe touch.
///
/// Structural rather than a set of literal strings, because the earlier
/// literal-match version answered NO on the sequence the self-hosted
/// backend actually emits (`testl %esp, -0x1000(%rsp,%rax)`), whose
/// operand text differs per function because of the index register.
///
/// What makes each accepted form a PROBE rather than ordinary frame
/// traffic is that it moves no information — a ZERO store, or a `test`
/// whose result is discarded. A store of a live register through SP is
/// a spill, and accepting it would let any function with one claim to
/// be probed, which is the failure mode that switches a security gate
/// off while leaving it green.
///
/// WHERE it lands is the other half, and it is decided by
/// `x86MemoryOperandReachesStackPointer` over both addressing axes —
/// displacement sign and index presence. See that function for the
/// exhaustive four-case enumeration; the short version is that an
/// access reaches only when its effective address is provably at or
/// below SP, and `(%rsp,%rax)` is not, however empty its displacement.
fn lineIsX86ProbeTouch(line: []const u8) bool {
    const parts = splitInstruction(line) orelse return false;
    if (syntaxOf(parts.operands) != .x86_att) return false;
    if (operandFieldCount(parts.operands) != 2) return false;

    var iter = operandFields(parts.operands);
    const source = std.mem.trim(u8, iter.next() orelse return false, " \t\r");
    const destination = std.mem.trim(u8, iter.next() orelse return false, " \t\r");

    // LLVM: a ZERO-VALUED write through the stack pointer, in either of
    // the two spellings it emits. The zero matters — a non-zero
    // immediate is data being written, not a page being walked.
    //
    //     movq $0x0, (%rsp)   ; the FIXED-frame probe loop
    //     xorq $0x0, (%rsp)   ; the DYNAMIC (alloca/VLA) probe loop
    //
    // Both appear in a SINGLE object compiled from a fixed 96 KiB frame
    // plus a VLA, and the split is by loop shape rather than subtarget:
    // confirmed at `-march=atom` and `-march=skylake` alike. A
    // recogniser that knew only the store read every VLA-containing
    // function as unprobed, which turns each of its dynamic steps into
    // a reported violation on correctly probed code.
    //
    // `xor $0, x` is a probe by the same argument the zero store is: it
    // moves no information (x ^ 0 == x) and its only architectural
    // effect is to touch the page.
    if (std.mem.startsWith(u8, parts.mnemonic, "mov") or
        std.mem.startsWith(u8, parts.mnemonic, "xor"))
    {
        if (!std.mem.eql(u8, source, "$0x0") and !std.mem.eql(u8, source, "$0")) return false;
        if (!fieldIsMemoryReference(destination)) return false;
        if (!isX86StackPointer(operandBaseRegisterText(destination))) return false;
        return x86MemoryOperandReachesStackPointer(destination);
    }

    // Self-hosted x86_64: `testl %esp, <mem through SP>` — a READ whose
    // result is discarded, in either addressing mode (`(%rsp)` for the
    // over-aligned loop, `-0x1000(%rsp,%rax)` for the counted one).
    if (std.mem.startsWith(u8, parts.mnemonic, "test")) {
        if (!isX86StackPointer(source)) return false;
        if (!fieldIsMemoryReference(destination)) return false;
        if (!isX86StackPointer(operandBaseRegisterText(destination))) return false;
        return x86MemoryOperandReachesStackPointer(destination);
    }

    return false;
}

/// Total bytes the function moves SP down by, summed over its static SP
/// decrements.
///
/// Read from the UNPROBED control listing, where a frame is reached in
/// one step (or a few), so the sum is the frame size rather than a count
/// of probe iterations. This is the quantity the unprobed-residue bound
/// applies to — a 1024-byte BUFFER does not make a 1024-byte FRAME,
/// because spill slots, a canary slot, and the saved frame record sit on
/// top of it, and how much they add varies by optimize mode. Measuring
/// it is the difference between asserting the invariant and asserting a
/// guess about the code generator.
///
/// A dynamic (runtime-sized) step makes the frame unbounded, so no
/// static claim can be made about it; those are reported as an error
/// rather than silently skipped.
fn totalStaticFrameBytes(allocator: std.mem.Allocator, function_listing: []const u8) !u64 {
    const steps = try collectSpSteps(allocator, function_listing);
    defer allocator.free(steps);
    var total: u64 = 0;
    for (steps) |step| {
        if (step.dynamic) return error.TestUnexpectedResult;
        total += step.bytes;
    }
    return total;
}

/// Fail on any SP decrement in `function_listing` that exceeds the
/// probe stride, or that moves SP by a runtime amount with no probe
/// loop. Under the policy, a compliant prologue reaches a deep frame by
/// REPEATING a stride-sized step with a touch between each (INV-4), so
/// the large single step must not exist at all.
///
/// The runtime-sized half is conditioned on the function containing a
/// probe touch, matching the standing Zap gate
/// (`tools/fiber_stack_probing_gate_test.zig`, `findGuardViolations`).
/// A runtime-sized SP move is unbounded and therefore a hazard ONLY
/// when nothing walks the pages on the way down; the compliant
/// over-aligned prologue reaches its target through a stride-stepping
/// loop and then installs the already-walked value, and reporting that
/// as a violation would put a permanent false positive on correctly
/// probed code — which is how a security gate gets switched off.
///
/// The exemption is per-FUNCTION rather than per-step because a probe
/// loop's touch and the SP install it validates are different
/// instructions; there is no listing-level way to bind one to the
/// other, and the fork's own emitted-instruction cells assert the
/// pairing directly on compiler output.
fn assertEveryStepWithinStride(
    allocator: std.mem.Allocator,
    function_listing: []const u8,
    label: []const u8,
) !void {
    const steps = try collectSpSteps(allocator, function_listing);
    defer allocator.free(steps);
    const has_probe_touch = listingHasProbeTouch(function_listing);
    for (steps) |step| {
        if (!step.dynamic and step.bytes <= probe_stride_bytes) continue;
        if (step.dynamic and has_probe_touch) continue;
        if (step.dynamic) {
            std.debug.print(
                "\n=== P0-14 UNBOUNDED SP STEP ({s}) ===\n0x{x}: {s}\nmoves SP by a RUNTIME amount with no probe loop; no static bound can cover it.\n",
                .{ label, step.address, step.text },
            );
        } else {
            std.debug.print(
                "\n=== P0-14 UNPROBED SP STEP ({s}) ===\n0x{x}: {s}\nsteps {d} bytes ({d} probe strides) in ONE instruction; the guard is one page.\n",
                .{ label, step.address, step.text, step.bytes, step.bytes / probe_stride_bytes },
            );
        }
        return error.TestUnexpectedResult;
    }
}

fn runFixedFrameCell(target: ObjectTarget, optimize: zir_api.ZapForkOptimize) !void {
    if (!build_options.have_llvm) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const checked_object = try compileFixtureObject(allocator, &tmp, target, optimize, .on);
    defer allocator.free(checked_object);

    const listing = try disassembleObject(allocator, checked_object, target);
    defer allocator.free(listing);

    // (a) Every deep frame carries a probe touch, and (b) no single SP
    // step clears the stride.
    for ([_][]const u8{ "p014FrameSmallDeep", "p014FrameVeryDeep" }) |symbol| {
        const function_listing = extractFunctionListing(listing, symbol) orelse {
            std.debug.print(
                "\n=== P0-14 ({s} {s}): no disassembly for {s} ===\n",
                .{ target.name, @tagName(optimize), symbol },
            );
            return error.TestUnexpectedResult;
        };
        if (!listingHasProbeTouch(function_listing)) {
            std.debug.print(
                "\n=== P0-14 MISSING PROBE ({s} {s}) ===\n{s} moves SP without touching any intervening page:\n{s}\n",
                .{ target.name, @tagName(optimize), symbol, function_listing },
            );
            return error.TestUnexpectedResult;
        }
        try assertEveryStepWithinStride(allocator, function_listing, symbol);
    }

    // (c) INV-6, in the three parts the mechanism actually delivers.
    // Compared against a control object built with the policy OFF, so
    // "free" means literally the same instructions, not merely "no
    // probe found".
    const control_object = try compileFixtureObject(allocator, &tmp, target, optimize, .off);
    defer allocator.free(control_object);

    const control_listing = try disassembleObject(allocator, control_object, target);
    defer allocator.free(control_listing);

    // The invariant is a property of the FRAME, not of the declared
    // buffer. A 1024-byte buffer does not make a 1024-byte frame: Debug
    // adds spill slots, a stack-guard canary slot, and the saved frame
    // record on top, so `p014FrameAtUnprobedBound` genuinely lands over
    // the bound in Debug and legitimately probes there. Asserting from
    // the buffer size would therefore be asserting something false in
    // one mode and true in another.
    //
    // So each fixture's real frame size is READ OUT of the unprobed
    // control's prologue, and the invariant is evaluated against that.
    // The fixtures still exist to place frames on both sides of the
    // bound in at least one mode; which side each lands on is measured,
    // not assumed.
    for ([_][]const u8{
        "p014FrameBelowStride",
        "p014FrameAtUnprobedBound",
        "p014FramePastUnprobedBound",
        "p014FrameJustBelowStride",
    }) |symbol| {
        const checked_small = extractFunctionListing(listing, symbol) orelse
            return error.TestUnexpectedResult;
        const control_small = extractFunctionListing(control_listing, symbol) orelse
            return error.TestUnexpectedResult;

        const frame_bytes = try totalStaticFrameBytes(allocator, control_small);

        // The bound is an AArch64 backend constant; x86's lowering draws
        // its line elsewhere, so only the aarch64 cells can predict which
        // side of it a given frame falls on. Everywhere else the weaker
        // but still meaningful claim holds: a frame well under any
        // plausible bound must be free.
        const bound_is_known = target.arch == .aarch64 or target.arch == .aarch64_be;
        const must_be_free = if (bound_is_known)
            frame_bytes <= aarch64_max_unprobed_residue_bytes
        else
            frame_bytes <= aarch64_max_unprobed_residue_bytes / 2;

        if (must_be_free) {
            // (c1) At or below the bound: identical to the unprobed
            // control, instruction for instruction.
            if (!listingsHaveSameInstructions(checked_small, control_small)) {
                std.debug.print(
                    "\n=== P0-14 SMALL-FRAME COST ({s} {s}) ===\n{s} has a {d}-byte frame — at or below the {d}-byte unprobed-residue bound — but differs from the unprobed control.\nprobed:\n{s}\ncontrol:\n{s}\n",
                    .{
                        target.name,       @tagName(optimize),
                        symbol,            frame_bytes,
                        aarch64_max_unprobed_residue_bytes,
                        checked_small,     control_small,
                    },
                );
                return error.TestUnexpectedResult;
            }
            continue;
        }

        if (!bound_is_known) continue;

        // (c2) Above the bound: the frame MUST probe. This is the part
        // of the cost the spec used to deny; asserting it positively
        // means a future change that makes these frames free again —
        // silently widening the unprobed window at an ABI boundary —
        // fails here rather than passing quietly.
        {
            const function_listing = checked_small;
            if (!listingHasProbeTouch(function_listing)) {
                std.debug.print(
                    "\n=== P0-14 UNPROBED RESIDUE ({s} {s}) ===\n{s} has a {d}-byte frame, above the {d}-byte bound, but leaves it unprobed:\n{s}\n",
                    .{
                        target.name,                        @tagName(optimize),
                        symbol,                             frame_bytes,
                        aarch64_max_unprobed_residue_bytes,
                        function_listing,
                    },
                );
                return error.TestUnexpectedResult;
            }
            // And the cost is BOUNDED: one probe, not a loop.
            try assertEveryStepWithinStride(allocator, function_listing, symbol);
        }
    }
}

// INV-11: the SAME posture in all four modes on the primary target.

test "P0-14 aarch64-macos Debug: deep frames probe, small frames are free" {
    try runFixedFrameCell(aarch64_macos, .Debug);
}

test "P0-14 aarch64-macos ReleaseSafe: deep frames probe, small frames are free" {
    try runFixedFrameCell(aarch64_macos, .ReleaseSafe);
}

test "P0-14 aarch64-macos ReleaseFast: deep frames probe, small frames are free" {
    try runFixedFrameCell(aarch64_macos, .ReleaseFast);
}

test "P0-14 aarch64-macos ReleaseSmall: deep frames probe, small frames are free" {
    try runFixedFrameCell(aarch64_macos, .ReleaseSmall);
}

test "P0-14 aarch64-linux-gnu ReleaseFast: the fix is arch-driven, not OS-driven" {
    try runFixedFrameCell(aarch64_linux, .ReleaseFast);
}

// INV-12 / RED-9: x86_64 must reach the SAME posture through the SAME
// knob. Today Debug emits an inline `testl` loop while the three
// release modes each emit a `__zig_probe_stack` PLT call — two
// mechanisms from one flag, one of which cannot exist on aarch64.

test "P0-14 x86_64-linux-gnu Debug: probing is mode-independent" {
    try runFixedFrameCell(x86_64_linux, .Debug);
}

test "P0-14 x86_64-linux-gnu ReleaseSafe: probing is mode-independent" {
    try runFixedFrameCell(x86_64_linux, .ReleaseSafe);
}

test "P0-14 x86_64-linux-gnu ReleaseFast: probing is mode-independent" {
    try runFixedFrameCell(x86_64_linux, .ReleaseFast);
}

test "P0-14 x86_64-linux-gnu ReleaseSmall: probing is mode-independent" {
    try runFixedFrameCell(x86_64_linux, .ReleaseSmall);
}

// ---------------------------------------------------------------------------
// The decoder's own correctness: the `mov sp, xN` dynamic-frame shape
// ---------------------------------------------------------------------------
//
// Written as quoted strings rather than `\\` multiline literals because
// objdump separates the address, encoding, mnemonic, and operands with
// REAL TAB characters, which the decoder matches on. A multiline literal
// embeds the two characters `\` and `t`, every control would decode to
// nothing, and the cells would be vacuously green.

test "P0-14 decoder: `mov sp, xN` derived from SP is an unbounded step" {
    // THE RED CONTROL. This is the AArch64 dynamic-frame lowering as the
    // backend actually emits it — verbatim from `zig cc -O2
    // -target aarch64-macos` on a C VLA (`char buf[n]`). There is NO
    // `sub sp, sp` anywhere in it, so a decoder that recognises only the
    // `sub` form reports ZERO steps for a function that moves SP by an
    // unbounded runtime amount and then hands the pointer to a callee
    // that writes through it.
    const allocator = std.testing.allocator;

    const vla_listing =
        "_p014Vla:\n" ++
        "       0:\tfd 7b bf a9\tstp\tx29, x30, [sp, #-0x10]!\n" ++
        "       4:\tfd 03 00 91\tmov\tx29, sp\n" ++
        "       8:\te1 03 00 aa\tmov\tx1, x0\n" ++
        "       c:\te8 03 00 91\tmov\tx8, sp\n" ++
        "      10:\t09 3c 00 91\tadd\tx9, x0, #0xf\n" ++
        "      14:\t29 ed 7c 92\tand\tx9, x9, #0xfffffffffffffff0\n" ++
        "      18:\t00 01 09 cb\tsub\tx0, x8, x9\n" ++
        "      1c:\t1f 00 00 91\tmov\tsp, x0\n" ++
        "      20:\t00 00 00 94\tbl\t_sink\n" ++
        "      24:\tbf 03 00 91\tmov\tsp, x29\n" ++
        "      28:\tfd 7b c1 a8\tldp\tx29, x30, [sp], #0x10\n" ++
        "      2c:\tc0 03 5f d6\tret\n";

    const steps = try collectSpSteps(allocator, vla_listing);
    defer allocator.free(steps);

    // Exactly one: the descent at 0x1c. The epilogue's `mov sp, x29` at
    // 0x24 restores the frame pointer and moves SP UP, so it is not a
    // step; counting it would report a violation that does not exist.
    try std.testing.expectEqual(@as(usize, 1), steps.len);
    try std.testing.expect(steps[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x1c), steps[0].address);

    // The shifted variant (`char buf[n * 4096]`), same source, whose
    // descent is computed with an inline `lsl #12`.
    const big_vla_listing =
        "_p014BigVla:\n" ++
        "      30:\tfd 7b bf a9\tstp\tx29, x30, [sp, #-0x10]!\n" ++
        "      34:\tfd 03 00 91\tmov\tx29, sp\n" ++
        "      38:\te1 03 00 aa\tmov\tx1, x0\n" ++
        "      3c:\te8 03 00 91\tmov\tx8, sp\n" ++
        "      40:\t00 31 00 cb\tsub\tx0, x8, x0, lsl #12\n" ++
        "      44:\t1f 00 00 91\tmov\tsp, x0\n" ++
        "      48:\t00 00 00 94\tbl\t_sink\n" ++
        "      4c:\tbf 03 00 91\tmov\tsp, x29\n" ++
        "      50:\tfd 7b c1 a8\tldp\tx29, x30, [sp], #0x10\n" ++
        "      54:\tc0 03 5f d6\tret\n";

    const big_steps = try collectSpSteps(allocator, big_vla_listing);
    defer allocator.free(big_steps);
    try std.testing.expectEqual(@as(usize, 1), big_steps.len);
    try std.testing.expect(big_steps[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x44), big_steps[0].address);

    // And it must be REPORTED, not merely collected: an unbounded move
    // fails the stride assertion regardless of frame size.
    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, vla_listing, "p014Vla"),
    );
}

test "P0-14 decoder: a stack SWITCH through `mov sp, xN` is not a descent" {
    // The other side of the classification, and the reason the rule
    // cannot be "any `mov sp, xN` is a violation". This is Zap's fiber
    // context switch, verbatim from the shipped concurrency-kernel
    // object: SP is installed from a value LOADED OUT OF MEMORY (the
    // saved context), so it is a move to a DIFFERENT stack — which has
    // its own guard — not a descent within this frame. A probe here
    // would be meaningless.
    //
    // Non-vacuous by measurement: the shipped kernel object contains 54
    // of these across 25 functions. A rule that flagged them would put
    // 20 permanent false violations into a standing gate, which is how a
    // security gate gets disabled.
    const allocator = std.testing.allocator;

    const switch_listing =
        "_fiber_context.contextSwitch:\n" ++
        "   39110:\t43 08 40 f9\tldr\tx3, [x2, #0x10]\n" ++
        "   39114:\te4 03 00 91\tmov\tx4, sp\n" ++
        "   39118:\t04 74 00 a9\tstp\tx4, x29, [x0]\n" ++
        "   3911c:\ta5 00 00 10\tadr\tx5, #20\n" ++
        "   39120:\t44 74 40 a9\tldp\tx4, x29, [x2]\n" ++
        "   39124:\t05 08 00 f9\tstr\tx5, [x0, #0x10]\n" ++
        "   39128:\t9f 00 00 91\tmov\tsp, x4\n" ++
        "   3912c:\t60 00 1f d6\tbr\tx3\n";

    const steps = try collectSpSteps(allocator, switch_listing);
    defer allocator.free(steps);
    try std.testing.expectEqual(@as(usize, 0), steps.len);

    // A `mov sp, x29` in a function that never established x29 as its
    // frame pointer is NOT a frame-pointer restore, and the conservative
    // classifier must not accept it as one.
    const impostor_listing =
        "_impostor:\n" ++
        "       0:\tfd 03 00 91\tmov\tx29, sp\n" ++
        "       4:\tbd 03 09 cb\tsub\tx29, x29, x9\n" ++
        "       8:\tbf 03 00 91\tmov\tsp, x29\n";
    const impostor_steps = try collectSpSteps(allocator, impostor_listing);
    defer allocator.free(impostor_steps);
    try std.testing.expectEqual(@as(usize, 1), impostor_steps.len);
    try std.testing.expect(impostor_steps[0].dynamic);
}

// ---------------------------------------------------------------------------
// The `and sp, xN, #-align` over-aligned-frame shape
// ---------------------------------------------------------------------------
//
// The THIRD way AArch64 installs a stack pointer, and the one a decoder
// built around `sub` and `mov` does not see at all.
//
// When a frame contains an object whose alignment exceeds the ABI's
// 16-byte stack alignment, the backend cannot reach the frame by
// subtraction alone — the result has to be rounded down to the object's
// alignment. So it computes a candidate in a general register and
// installs it by MASKING:
//
//     sub  x9, sp, #0x1f, lsl #12      ; candidate = sp - 126976
//     sub  x9, x9, #0xfd0              ;           - 4048
//     and  sp, x9, #0xffffffffffff0000 ; <-- SP moves HERE, rounded down
//
// That is a 65536-byte descent — 16 guard pages on Darwin, 16 on Linux —
// reached in a single SP write with NO probe touch anywhere in the
// function. Verbatim from this tree's installed compiler at ReleaseSafe
// with `-fno-stack-check` on `var buffer: [65536]u8 align(65536)`.
//
// The same masking spelling is also what a compliant prologue uses, and
// this is why the classification cannot be "any `and` into SP is a
// violation": with `-fstack-check` the SAME source lowers to an `and`
// into x9 (a GENERAL register, not SP), a stride-stepping probe loop,
// and only then a `mov sp, x9`. The masking moved off SP entirely. So
// the rule that separates them is the same reaching-definition
// provenance the `mov sp` classifier already applies: an `and` into SP
// whose source is SP-derived is a DESCENT; one whose source came from
// memory or from outside the function is a switch.
//
// Generalising the recogniser to "any register-source write to SP" is
// what makes the decoder complete rather than a list of spellings
// someone remembered: `orr sp, xN, xzr`, the register-form `add sp, xN,
// xM`, and the epilogue's `sub sp, x29, #imm` all install SP from a
// general register and all now route through the same classifier.

test "P0-14 decoder: `and sp, xN, #-align` over-aligned frame is an unbounded step" {
    // THE RED CONTROL for the third SP-install form. Verbatim
    // `objdump -d --macho` output from this tree's installed fork
    // compiler:
    //
    //   zig build-obj andsp.zig -OReleaseSafe \
    //     -target aarch64-macos-none -fno-stack-check
    //
    // on `var buffer: [65536]u8 align(65536)`. There is no `sub sp, sp`
    // and no `mov sp, xN` in the descent, so a decoder that knows only
    // those two forms reports ZERO steps on a function that drops SP
    // 65536 bytes past the guard and immediately stores there.
    const allocator = std.testing.allocator;

    const over_aligned_listing =
        "_p014OverAligned:\n" ++
        "       0:\tfc 6f bd a9\tstp\tx28, x27, [sp, #-0x30]!\n" ++
        "       4:\tf4 4f 01 a9\tstp\tx20, x19, [sp, #0x10]\n" ++
        "       8:\tfd 7b 02 a9\tstp\tx29, x30, [sp, #0x20]\n" ++
        "       c:\tfd 83 00 91\tadd\tx29, sp, #0x20\n" ++
        "      10:\te9 7f 40 d1\tsub\tx9, sp, #0x1f, lsl #12\n" ++
        "      14:\t29 41 3f d1\tsub\tx9, x9, #0xfd0\n" ++
        "      18:\t3f bd 70 92\tand\tsp, x9, #0xffffffffffff0000\n" ++
        "      1c:\tf3 03 00 aa\tmov\tx19, x0\n" ++
        "      4c:\tf3 03 00 39\tstrb\tw19, [sp]\n" ++
        "      90:\tbf 83 00 d1\tsub\tsp, x29, #0x20\n" ++
        "      94:\tfd 7b 42 a9\tldp\tx29, x30, [sp, #0x20]\n" ++
        "      9c:\tfc 6f c3 a8\tldp\tx28, x27, [sp], #0x30\n" ++
        "      a0:\tc0 03 5f d6\tret\n";

    const steps = try collectSpSteps(allocator, over_aligned_listing);
    defer allocator.free(steps);

    // Exactly one step: the `and` at 0x18, whose source x9 traces back
    // through two `sub`s to SP itself. The epilogue's `sub sp, x29,
    // #0x20` at 0x90 also writes SP from a general register, but x29's
    // reaching definition is `add x29, sp, #0x20` — an offset FROM the
    // entry SP, restoring UP — so it must not be counted as a descent.
    try std.testing.expectEqual(@as(usize, 1), steps.len);
    try std.testing.expect(steps[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x18), steps[0].address);

    // And it must FAIL the stride assertion — the point of decoding it.
    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, over_aligned_listing, "p014OverAligned"),
    );
}

test "P0-14 decoder: the probed over-aligned frame yields no violation" {
    // THE NEGATIVE CONTROL, and the reason the rule cannot be "any
    // `and` into SP". Same source, same compiler, same optimize mode —
    // only `-fstack-check` instead of `-fno-stack-check`:
    //
    //   zig build-obj andsp.zig -OReleaseSafe \
    //     -target aarch64-macos-none -fstack-check
    //
    // The masking has moved OFF SP (`and x9, x9, #...` at 0x18), a
    // stride-stepping probe loop walks down to the target with a touch
    // per stride, and SP is finally installed by `mov sp, x9` from a
    // register the loop already validated.
    //
    // A decoder that flagged the masking spelling itself would report a
    // violation here — on correctly probed code — which is how a
    // security gate acquires a permanent false positive and gets turned
    // off. Zero violations is the required answer.
    const allocator = std.testing.allocator;

    const probed_listing =
        "_p014OverAligned:\n" ++
        "       0:\tfc 6f bd a9\tstp\tx28, x27, [sp, #-0x30]!\n" ++
        "       4:\tf4 4f 01 a9\tstp\tx20, x19, [sp, #0x10]\n" ++
        "       8:\tfd 7b 02 a9\tstp\tx29, x30, [sp, #0x20]\n" ++
        "       c:\tfd 83 00 91\tadd\tx29, sp, #0x20\n" ++
        "      10:\te9 7f 40 d1\tsub\tx9, sp, #0x1f, lsl #12\n" ++
        "      14:\t29 41 3f d1\tsub\tx9, x9, #0xfd0\n" ++
        "      18:\t29 bd 70 92\tand\tx9, x9, #0xffffffffffff0000\n" ++
        "      1c:\tff 07 40 d1\tsub\tsp, sp, #0x1, lsl #12\n" ++
        "      20:\tff 63 29 eb\tcmp\tsp, x9\n" ++
        "      24:\tad 00 00 54\tb.le\t0x38\n" ++
        "      28:\tff 03 00 f9\tstr\txzr, [sp]\n" ++
        "      2c:\tff 07 40 d1\tsub\tsp, sp, #0x1, lsl #12\n" ++
        "      30:\tff 63 29 eb\tcmp\tsp, x9\n" ++
        "      34:\tac ff ff 54\tb.gt\t0x28\n" ++
        "      38:\t3f 01 00 91\tmov\tsp, x9\n" ++
        "      3c:\tff 03 40 f9\tldr\txzr, [sp]\n" ++
        "      40:\tf3 03 00 aa\tmov\tx19, x0\n" ++
        "      90:\tbf 83 00 d1\tsub\tsp, x29, #0x20\n" ++
        "      a0:\tc0 03 5f d6\tret\n";

    // Every step the probe loop takes is exactly one stride, and the
    // final `mov sp, x9` installs a value the loop already walked to —
    // so the whole prologue passes the stride bound.
    try assertEveryStepWithinStride(allocator, probed_listing, "p014OverAligned probed");
}

test "P0-14 decoder: every register-source SP-write spelling is classified" {
    // The AUDIT that keeps the decoder from being a list of spellings
    // someone happened to hit. AArch64 can install SP from a general
    // register through more than `mov`: `orr sp, xN, xzr` is the
    // canonical `mov` alias, `add sp, xN, xM` is the register-form
    // addition, and `sub sp, x29, #imm` is what the over-aligned
    // epilogue uses. Each one must reach the same provenance
    // classifier rather than fall through undecoded.
    const allocator = std.testing.allocator;

    // Descents: every spelling installs SP from an SP-derived value.
    const spellings = [_]struct { text: []const u8, address: u64 }{
        .{ .text = "       8:\t3f 00 09 aa\torr\tsp, x9, xzr\n", .address = 0x8 },
        .{ .text = "       8:\t3f 01 0a 8b\tadd\tsp, x9, x10\n", .address = 0x8 },
        .{ .text = "       8:\t3f bd 70 92\tand\tsp, x9, #0xffffffffffff0000\n", .address = 0x8 },
    };
    for (spellings) |spelling| {
        const built = try std.mem.concat(allocator, u8, &.{
            "_spelling:\n",
            "       0:\te9 03 00 91\tmov\tx9, sp\n",
            "       4:\t29 01 0b cb\tsub\tx9, x9, x11\n",
            spelling.text,
        });
        defer allocator.free(built);

        const steps = try collectSpSteps(allocator, built);
        defer allocator.free(steps);
        if (steps.len != 1 or !steps[0].dynamic or steps[0].address != spelling.address) {
            std.debug.print(
                "\n=== P0-14 UNDECODED SP-WRITE SPELLING ===\n{s}" ++
                    "installs SP from an SP-derived register and must classify as a\n" ++
                    "descent; the decoder reported {d} step(s).\n",
                .{ spelling.text, steps.len },
            );
            return error.TestUnexpectedResult;
        }
    }

    // The epilogue's `sub sp, x29, #imm`: x29 is a plain offset from the
    // ENTRY stack pointer, so this restores UP and is not a descent.
    const epilogue_listing =
        "_epilogue:\n" ++
        "       0:\tfd 83 00 91\tadd\tx29, sp, #0x20\n" ++
        "      90:\tbf 83 00 d1\tsub\tsp, x29, #0x20\n" ++
        "      a0:\tc0 03 5f d6\tret\n";
    const epilogue_steps = try collectSpSteps(allocator, epilogue_listing);
    defer allocator.free(epilogue_steps);
    try std.testing.expectEqual(@as(usize, 0), epilogue_steps.len);

    // A switch through the SAME spelling stays a switch: SP installed
    // from a value loaded out of memory is a different stack with its
    // own guard, not a descent within this frame.
    const switch_listing =
        "_switch:\n" ++
        "       0:\t44 74 40 a9\tldp\tx4, x29, [x2]\n" ++
        "       4:\t9f 00 04 aa\torr\tsp, x4, xzr\n";
    const switch_steps = try collectSpSteps(allocator, switch_listing);
    defer allocator.free(switch_steps);
    try std.testing.expectEqual(@as(usize, 0), switch_steps.len);
}

// ---------------------------------------------------------------------------
// x86 and x86_64
// ---------------------------------------------------------------------------
//
// `supportsStackProbing` (src/target.zig) admits four architectures
// under the LLVM backend — `.x86`, `.x86_64`, `.aarch64`, `.aarch64_be`
// — and both self-hosted backends unconditionally. Its doc comment
// states that the admitted set equals the disassembly-verified set. An
// analysis that decodes only AArch64 makes that statement FALSE, and on
// the x86 half it does not merely fail to check: `collectSpSteps`
// returns an empty slice for a listing full of `subq $0x18000, %rsp`,
// so `assertEveryStepWithinStride` passes vacuously.
//
// The forms below were ENUMERATED, not guessed — the frame fixture
// compiled for x86_64-linux-gnu and x86-linux-gnu at Debug /
// ReleaseSafe / ReleaseFast / ReleaseSmall on both the LLVM and the
// self-hosted backend with `-fstack-check`, plus a C VLA at `-O2`,
// taking every instruction whose destination field is exactly
// `%rsp`/`%esp`.
//
// Kept in lockstep with `tools/fiber_stack_probing_gate_test.zig` in
// Zap: the two decoders read the same instruction set, and a spelling
// one sees and the other misses is a hole in whichever misses it.

test "P0-14 decoder: the x86_64 immediate SP decrement is decoded" {
    const allocator = std.testing.allocator;

    // The probe loop's own body, and the wide Debug prologue whose
    // magnitude objdump annotates.
    const listing =
        "_x86_immediate:\n" ++
        "     14f:\t48 81 ec 00 10 00 00\tsubq\t$0x1000, %rsp\n" ++
        "     148:\t49 81 eb 00 80 01 00\tsubq\t$0x18000, %rsp          # imm = 0x18000\n";
    const steps = try collectSpSteps(allocator, listing);
    defer allocator.free(steps);

    try std.testing.expectEqual(@as(usize, 2), steps.len);
    try std.testing.expectEqual(@as(u64, 0x1000), steps[0].bytes);
    try std.testing.expect(!steps[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x18000), steps[1].bytes);
    try std.testing.expect(!steps[1].dynamic);

    // The 32-bit spelling is the same instruction.
    const thirty_two_bit_listing =
        "_x86_32_immediate:\n" ++
        "      fa:\t81 ec 00 10 00 00\tsubl\t$0x1000, %esp\n";
    const thirty_two_bit_steps = try collectSpSteps(allocator, thirty_two_bit_listing);
    defer allocator.free(thirty_two_bit_steps);
    try std.testing.expectEqual(@as(usize, 1), thirty_two_bit_steps.len);
    try std.testing.expectEqual(@as(u64, 0x1000), thirty_two_bit_steps[0].bytes);

    // NEGATIVE CONTROLS: a memory operand that MENTIONS %rsp does not
    // move it, a subtraction into another register is not an SP step,
    // and ADD moves SP UP.
    const negative_listing =
        "_x86_negatives:\n" ++
        "      31:\t48 83 6c 24 08 10\tsubq\t$0x10, 0x8(%rsp)\n" ++
        "     148:\t49 81 eb 00 80 01 00\tsubq\t$0x18000, %r11\n" ++
        "     142:\t48 81 c4 00 80 01 00\taddq\t$0x18000, %rsp\n";
    const negative_steps = try collectSpSteps(allocator, negative_listing);
    defer allocator.free(negative_steps);
    try std.testing.expectEqual(@as(usize, 0), negative_steps.len);
}

test "P0-14 decoder: the x86 register-source and mask SP writes are unbounded" {
    const allocator = std.testing.allocator;

    // `subq %rax, %rsp` — the SELF-HOSTED x86_64 fixed-frame decrement,
    // whose magnitude lives in a register. The x86 twin of
    // `sub sp, sp, x9`.
    const register_listing =
        "_x86_register:\n" ++
        "     1d5:\tb8 08 80 01 00\tmovl\t$0x18008, %eax\n" ++
        "     1da:\t48 29 c4\tsubq\t%rax, %rsp\n";
    const register_steps = try collectSpSteps(allocator, register_listing);
    defer allocator.free(register_steps);
    try std.testing.expectEqual(@as(usize, 1), register_steps.len);
    try std.testing.expect(register_steps[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x1da), register_steps[0].address);

    // `andq $-0x1000, %rsp` — the over-aligned MASK, rewriting SP IN
    // PLACE. Source and destination are both SP, so the AArch64 rule
    // ("source is sp means ordinary decrement, read the magnitude")
    // would drop it: there IS no magnitude, only an alignment mask, and
    // the descent is up to `align - 1` bytes with nothing touched.
    const mask_listing =
        "_x86_mask:\n" ++
        "       5:\t48 81 e4 00 f0 ff ff\tandq\t$-0x1000, %rsp\n";
    const mask_steps = try collectSpSteps(allocator, mask_listing);
    defer allocator.free(mask_steps);
    try std.testing.expectEqual(@as(usize, 1), mask_steps.len);
    try std.testing.expect(mask_steps[0].dynamic);
}

test "P0-14 decoder: every x86 SP-install spelling routes through provenance" {
    // The x86 half of the spelling audit. Each instruction here has
    // `%rsp` as its exact destination and a general register as its
    // source, so each installs SP from a value whose provenance decides
    // whether it descends. The preamble puts an SP-DERIVED value in the
    // source register, making every one a genuine descent.
    const allocator = std.testing.allocator;

    const spellings = [_][]const u8{
        // The LLVM over-aligned install and the self-hosted VLA install.
        "      36:\t4c 89 dc\tmovq\t%r11, %rsp\n",
        // The `lea` spelling of the same move.
        "      36:\t48 8d 24 1c\tleaq\t(%r11,%rbx), %rsp\n",
        // Register-form add into SP.
        "      36:\t4c 01 dc\taddq\t%r11, %rsp\n",
    };
    for (spellings) |spelling| {
        const built = try std.mem.concat(allocator, u8, &.{
            "_x86_spelling:\n",
            "       7:\t49 89 e3\tmovq\t%rsp, %r11\n",
            "       a:\t49 29 cb\tsubq\t%rcx, %r11\n",
            spelling,
        });
        defer allocator.free(built);

        const steps = try collectSpSteps(allocator, built);
        defer allocator.free(steps);
        if (steps.len != 1 or !steps[0].dynamic) {
            std.debug.print(
                "\n=== P0-14 UNDECODED x86 SP-WRITE SPELLING ===\n{s}" ++
                    "installs %rsp from an SP-derived register and must classify as a\n" ++
                    "descent; the decoder reported {d} step(s).\n",
                .{ spelling, steps.len },
            );
            return error.TestUnexpectedResult;
        }
    }

    // NEGATIVE CONTROL 1: the epilogue restore, in both spellings.
    // `movq %rbp, %rsp` occurs 1597 times and `leaq -0x8(%rbp), %rsp`
    // 97 times in the Debug fixture object, so misreporting them would
    // bury every real finding under noise.
    const epilogue_listing =
        "_x86_epilogue:\n" ++
        "       1:\t48 89 e5\tmovq\t%rsp, %rbp\n" ++
        "      33:\t48 89 ec\tmovq\t%rbp, %rsp\n";
    const epilogue_steps = try collectSpSteps(allocator, epilogue_listing);
    defer allocator.free(epilogue_steps);
    try std.testing.expectEqual(@as(usize, 0), epilogue_steps.len);

    const lea_epilogue_listing =
        "_x86_lea_epilogue:\n" ++
        "       1:\t48 89 e5\tmovq\t%rsp, %rbp\n" ++
        "      33:\t48 8d 65 f8\tleaq\t-0x8(%rbp), %rsp\n";
    const lea_epilogue_steps = try collectSpSteps(allocator, lea_epilogue_listing);
    defer allocator.free(lea_epilogue_steps);
    try std.testing.expectEqual(@as(usize, 0), lea_epilogue_steps.len);

    // NEGATIVE CONTROL 2: a stack SWITCH. SP installed from a value
    // loaded out of MEMORY moves to a different mapping with its own
    // guard — the x86 twin of the fiber context switch.
    const switch_listing =
        "_x86_switch:\n" ++
        "       0:\t4c 8b 1f\tmovq\t(%rdi), %r11\n" ++
        "       3:\t4c 89 dc\tmovq\t%r11, %rsp\n";
    const switch_steps = try collectSpSteps(allocator, switch_listing);
    defer allocator.free(switch_steps);
    try std.testing.expectEqual(@as(usize, 0), switch_steps.len);
}

test "P0-14: the x86 probe recogniser accepts every form the backend emits" {
    // `listingHasProbeTouch` gates the "every deep frame carries a
    // probe" half of `runFixedFrameCell`, so a form it does not
    // recognise makes a correctly probed function fail the cell.
    //
    // ENUMERATED across the full matrix — the frame fixture built for
    // x86_64-linux-gnu and x86-linux-gnu at all four optimize modes on
    // BOTH backends with `-fstack-check`:
    //
    //   target      mode          backend       testl-%esp  movq/movl-$0
    //   x86_64      Debug         llvm                   0            78
    //   x86_64      Debug         self-hosted           76             0
    //   x86_64      ReleaseSafe   llvm                   0             5
    //   x86_64      ReleaseSafe   self-hosted           69             0
    //   x86_64      ReleaseFast   llvm                   0             5
    //   x86_64      ReleaseFast   self-hosted            4             0
    //   x86_64      ReleaseSmall  llvm                   0             5
    //   x86_64      ReleaseSmall  self-hosted            4             0
    //   x86 (32)    all four      llvm                   0        94 / 5
    //
    // The split is by BACKEND, not by optimize mode: LLVM lowers the
    // probe to a zero STORE through SP, the self-hosted x86_64 backend
    // to a `testl %esp, <mem>` READ through SP whose result is
    // discarded. Both touch the page, which is all INV-4 requires. The
    // round-2 recogniser knew only the store, so it covered LLVM and
    // missed self-hosted entirely — and the Debug x86_64 probe sequence
    // it was closest to (`testl %esp, disp(%rsp,%reg)`) is exactly the
    // form it answered NO on.

    // --- the LLVM store form, 64- and 32-bit ---
    try std.testing.expect(listingHasProbeTouch(
        "     115:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "     100:\tc7 04 24 00 00 00 00\tmovl\t$0x0, (%esp)",
    ));

    // --- the self-hosted read form, BOTH addressing modes ---
    try std.testing.expect(listingHasProbeTouch(
        "      21:\t85 24 24\ttestl\t%esp, (%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "     1dd:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)",
    ));

    // --- the aarch64 forms must keep working ---
    try std.testing.expect(listingHasProbeTouch("      14:\tff 03 00 f9\tstr\txzr, [sp]"));
    try std.testing.expect(listingHasProbeTouch("      3c:\tff 03 40 f9\tldr\txzr, [sp]"));

    // NEGATIVE CONTROLS. A store of a REAL VALUE through SP is ordinary
    // frame traffic — 4347 `movb %reg, imm(%rsp)` lines in the Debug
    // object alone — and accepting it would let any function with a
    // single spill claim to be probed, which is how a security gate
    // gets switched off while staying green.
    try std.testing.expect(!listingHasProbeTouch(
        "     122:\t40 88 bd 00 80 fe ff\tmovb\t%dil, -0x18000(%rbp)",
    ));
    try std.testing.expect(!listingHasProbeTouch("     1f0:\t40 88 3c 24\tmovb\t%dil, (%rsp)"));
    // A zero store through a GENERAL register proves nothing about
    // where the stack pointer is.
    try std.testing.expect(!listingHasProbeTouch(
        "      69:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rax)",
    ));
    // A NON-ZERO immediate store through SP is data, not a probe.
    try std.testing.expect(!listingHasProbeTouch(
        "      a0:\t48 c7 84 24 20 01 01 00\tmovq\t$0x10000, (%rsp)",
    ));
    // `testl` against a general register does not touch a stack page,
    // and neither does one whose memory operand is based elsewhere.
    try std.testing.expect(!listingHasProbeTouch("      1c:\t85 c0\ttestl\t%eax, %eax"));
    try std.testing.expect(!listingHasProbeTouch(
        "      2c:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rax,%rcx)",
    ));
    // And the aarch64 negative controls.
    try std.testing.expect(!listingHasProbeTouch("      4c:\tf3 03 00 39\tstrb\tw19, [sp]"));
    try std.testing.expect(!listingHasProbeTouch("      28:\t3f 01 00 f9\tstr\txzr, [x9]"));
}

// ---------------------------------------------------------------------------
// Round 4: the SP writes the mnemonic list did not name
// ---------------------------------------------------------------------------
//
// The round-3 enumeration varied optimize mode, target, and backend but
// held `-mcpu` at its default. LLVM's `useLeaForSP` subtargets — Atom
// and Bonnell — lower the SAME frame decrement to a different
// instruction, and the decoder, built from a list of mnemonics that had
// never seen it, read that instruction as nothing at all:
//
//     zig cc -target x86_64-linux-gnu -O2 deep.c
//       subq $0x18000, %rsp                 <-- decoded
//
//     zig cc -target x86_64-linux-gnu -O2 -march=atom deep.c
//       leaq -0x18000(%rsp), %rsp           <-- silence
//
// 98304 bytes is 24 guard pages cleared in one unprobed instruction.
// Nothing about the program changed — only the subtarget, which a
// downstream consumer sets with a flag.
//
// Four distinct escapes, each pinned to output compiled and
// disassembled in this tree. All four appear in ONE object built
// `-O2 -march=atom -fstack-clash-protection` from a fixed 96 KiB frame
// plus a VLA.

test "P0-14 decoder: `lea` into SP is a first-class SP step" {
    // `leaq -<disp>(%rsp), %rsp` is the Atom/Bonnell spelling of
    // `subq $<disp>, %rsp` — same frame, same descent, same guard pages
    // crossed — and before this cell `collectSpSteps` produced nothing
    // for it.
    const allocator = std.testing.allocator;

    const descent_listing =
        "0000000000000000 <lea_descent>:\n" ++
        "       5:\t48 8d a4 24 00 80 fe ff\tleaq\t-0x18000(%rsp), %rsp\n" ++
        "       d:\tc3\tretq\n";
    const descent = try collectSpSteps(allocator, descent_listing);
    defer allocator.free(descent);
    try std.testing.expectEqual(@as(usize, 1), descent.len);
    try std.testing.expect(!descent[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x18000), descent[0].bytes);
    try std.testing.expectEqual(@as(u64, 0x5), descent[0].address);

    // The probe LOOP body in the same object descends one stride per
    // iteration in the same spelling.
    const loop_listing =
        "0000000000000000 <lea_loop>:\n" ++
        "       e:\t48 8d a4 24 00 f0 ff ff\tleaq\t-0x1000(%rsp), %rsp\n" ++
        "      16:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rsp)\n";
    const loop = try collectSpSteps(allocator, loop_listing);
    defer allocator.free(loop);
    try std.testing.expectEqual(@as(usize, 1), loop.len);
    try std.testing.expectEqual(@as(u64, 0x1000), loop[0].bytes);

    // An INDEX register makes the distance a runtime value.
    const indexed_listing =
        "0000000000000000 <lea_indexed>:\n" ++
        "      14:\t48 8d 24 04\tleaq\t(%rsp,%rax), %rsp\n";
    const indexed = try collectSpSteps(allocator, indexed_listing);
    defer allocator.free(indexed);
    try std.testing.expectEqual(@as(usize, 1), indexed.len);
    try std.testing.expect(indexed[0].dynamic);

    // NEGATIVE CONTROLS.
    //
    // A POSITIVE displacement is the epilogue — what the Atom build
    // emits where the default build emits `addq $0x18000, %rsp`. It
    // moves SP UP, through pages already walked on the way down, and
    // decoding it as a step would report a violation on every correctly
    // probed Atom function.
    const epilogue_listing =
        "0000000000000000 <lea_epilogue>:\n" ++
        "      3f:\t48 8d a4 24 00 80 01 00\tleaq\t0x18000(%rsp), %rsp\n";
    const epilogue = try collectSpSteps(allocator, epilogue_listing);
    defer allocator.free(epilogue);
    try std.testing.expectEqual(@as(usize, 0), epilogue.len);

    // A `lea` into a GENERAL register does not move SP at all.
    const into_register_listing =
        "0000000000000000 <lea_into_register>:\n" ++
        "       0:\t4c 8d 9c 24 00 80 fe ff\tleaq\t-0x18000(%rsp), %r11\n";
    const into_register = try collectSpSteps(allocator, into_register_listing);
    defer allocator.free(into_register);
    try std.testing.expectEqual(@as(usize, 0), into_register.len);

    // The frame-pointer establish, which the Atom build spells with
    // `lea` in place of `movq %rsp, %rbp`.
    const frame_pointer_listing =
        "0000000000000000 <lea_frame_pointer>:\n" ++
        "       1:\t48 8d 2c 24\tleaq\t(%rsp), %rbp\n";
    const frame_pointer = try collectSpSteps(allocator, frame_pointer_listing);
    defer allocator.free(frame_pointer);
    try std.testing.expectEqual(@as(usize, 0), frame_pointer.len);
}

test "P0-14 decoder: an SP-based memory operand is an SP derivation" {
    // Split the Atom descent across two instructions and the classifier
    // loses it entirely:
    //
    //     leaq -0x18000(%rsp), %r11    ; r11 = rsp - 98304
    //     movq %r11, %rsp              ; SP descends 98304 bytes
    //
    // `instructionReadsStackPointer` skipped EVERY memory-reference
    // field, on the reasoning that `movq 0x8(%rsp), %rax` loads what is
    // STORED there rather than the address. True for a load. False for
    // `lea`, whose entire purpose is to compute the ADDRESS — and the
    // address of `-0x18000(%rsp)` is SP arithmetic.
    //
    // With the edge dropped the walk reached `%r11`'s definition, found
    // no SP source, and answered `stack_switch`: a 24-guard-page
    // unprobed descent classified as a jump to an unrelated stack.
    const allocator = std.testing.allocator;

    const listing =
        "0000000000000000 <lea_via_register>:\n" ++
        "       0:\t4c 8d 9c 24 00 80 fe ff\tleaq\t-0x18000(%rsp), %r11\n" ++
        "       8:\t4c 89 dc\tmovq\t%r11, %rsp\n" ++
        "       b:\tc3\tretq\n";
    const steps = try collectSpSteps(allocator, listing);
    defer allocator.free(steps);
    try std.testing.expectEqual(@as(usize, 1), steps.len);
    try std.testing.expect(steps[0].dynamic);

    // The unit-level edge, stated directly.
    try std.testing.expect(instructionReadsStackPointer("leaq", "-0x18000(%rsp), %r11"));
    try std.testing.expect(instructionReadsStackPointer("leaq", "(%rsp,%rax,4), %r11"));
    try std.testing.expect(instructionReadsStackPointer("leal", "-0x1000(%esp), %ecx"));

    // NEGATIVE CONTROLS — the skip that must SURVIVE. A genuine
    // dereferencing load through SP yields the STORED value, not SP.
    // The fiber context switch is exactly this shape.
    try std.testing.expect(!instructionReadsStackPointer("movq", "0x8(%rsp), %rax"));
    try std.testing.expect(!instructionReadsStackPointer("movl", "0x8(%esp), %eax"));
    try std.testing.expect(!instructionReadsStackPointer("leaq", "-0x18000(%rbp), %r11"));
    try std.testing.expect(!instructionReadsStackPointer("leaq", "(%rax,%rcx,4), %r11"));

    // And a real switch is still a switch: SP installed from a value
    // LOADED out of memory.
    const switch_listing =
        "0000000000000000 <context_switch>:\n" ++
        "       0:\t4c 8b 1e\tmovq\t(%rsi), %r11\n" ++
        "       3:\t4c 89 dc\tmovq\t%r11, %rsp\n" ++
        "       6:\tc3\tretq\n";
    const switch_steps = try collectSpSteps(allocator, switch_listing);
    defer allocator.free(switch_steps);
    try std.testing.expectEqual(@as(usize, 0), switch_steps.len);
}

test "P0-14 decoder: `add` with a negative immediate is a descent" {
    // A descent spelled as an addition. `addq $-0x18000, %rsp` is
    // `rsp -= 98304`, and the decoder — which treated ALL of `add` as
    // the epilogue — produced nothing for it.
    //
    // Assembled and disassembled in this tree; objdump renders the
    // immediate signed with the unsigned encoding in the annotation:
    //
    //       c: 48 81 c4 00 80 fe ff  addq $-0x18000, %rsp  # imm = 0xFFFE8000
    const allocator = std.testing.allocator;

    const descent_listing =
        "0000000000000000 <add_negative>:\n" ++
        "       c:\t48 81 c4 00 80 fe ff\taddq\t$-0x18000, %rsp         # imm = 0xFFFE8000\n";
    const descent = try collectSpSteps(allocator, descent_listing);
    defer allocator.free(descent);
    try std.testing.expectEqual(@as(usize, 1), descent.len);
    try std.testing.expect(!descent[0].dynamic);
    try std.testing.expectEqual(@as(u64, 0x18000), descent[0].bytes);

    const thirty_two_listing =
        "0000000000000000 <add_negative_32>:\n" ++
        "      2a:\t81 c4 00 f0 ff ff\taddl\t$-0x1000, %esp\n";
    const thirty_two = try collectSpSteps(allocator, thirty_two_listing);
    defer allocator.free(thirty_two);
    try std.testing.expectEqual(@as(usize, 1), thirty_two.len);
    try std.testing.expectEqual(@as(u64, 0x1000), thirty_two[0].bytes);

    // NEGATIVE CONTROLS. A POSITIVE `add` immediate is the epilogue.
    const epilogue_listing =
        "0000000000000000 <add_epilogue>:\n" ++
        "      27:\t48 81 c4 00 80 01 00\taddq\t$0x18000, %rsp          # imm = 0x18000\n";
    const epilogue = try collectSpSteps(allocator, epilogue_listing);
    defer allocator.free(epilogue);
    try std.testing.expectEqual(@as(usize, 0), epilogue.len);

    // `subq $-imm, %rsp` is an ASCENT — `rsp -= -98304` moves SP UP —
    // and must NOT reach the descent path. This is why the two arms
    // cannot share code: the sign means opposite things.
    const sub_negative_listing =
        "0000000000000000 <sub_negative>:\n" ++
        "      14:\t48 81 ec 00 80 fe ff\tsubq\t$-0x18000, %rsp\n";
    const sub_negative = try collectSpSteps(allocator, sub_negative_listing);
    defer allocator.free(sub_negative);
    try std.testing.expectEqual(@as(usize, 0), sub_negative.len);
}

test "P0-14: the xor-zero probe form is recognised" {
    // LLVM emits TWO probe spellings under `-fstack-clash-protection`,
    // one per loop shape, and this tree's probed object contains both:
    //
    //     movq $0x0, (%rsp)      ; the FIXED-frame probe loop
    //     xorq $0x0, (%rsp)      ; the DYNAMIC (alloca/VLA) probe loop
    //
    // Confirmed at `-march=atom` AND `-march=skylake`, so it is the
    // dynamic-alloca lowering rather than a subtarget quirk. The
    // recogniser accepted the store and rejected the xor, which made
    // every function containing a VLA read as UNPROBED — and an
    // unprobed function's dynamic step is a reported violation, so the
    // failure was noisy in the direction that gets a gate disabled.
    //
    // A zero xor through SP is a probe by the same argument the zero
    // store is: it moves no information (x ^ 0 == x) and its only
    // effect is to touch the page.
    try std.testing.expect(listingHasProbeTouch(
        "      6a:\t48 83 34 24 00\txorq\t$0x0, (%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "      82:\t83 34 24 00\txorl\t$0x0, (%esp)",
    ));

    // NEGATIVE CONTROLS. A NON-ZERO xor immediate through SP flips real
    // bits: a data write, not a page walk.
    try std.testing.expect(!listingHasProbeTouch(
        "      6a:\t48 83 34 24 01\txorq\t$0x1, (%rsp)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "      6a:\t48 81 34 24 00 10 00 00\txorq\t$0x1000, (%rsp)",
    ));
    // A zero xor through a GENERAL register proves nothing about where
    // the stack pointer is.
    try std.testing.expect(!listingHasProbeTouch("      6a:\t48 83 30 00\txorq\t$0x0, (%rax)"));
    try std.testing.expect(!listingHasProbeTouch(
        "      6a:\t48 83 75 f8 00\txorq\t$0x0, -0x8(%rbp)",
    ));
    // A register-source xor through SP is a read-modify-write of real
    // data, not a probe.
    try std.testing.expect(!listingHasProbeTouch("      6a:\t48 31 04 24\txorq\t%rax, (%rsp)"));
}

// ---------------------------------------------------------------------------
// Round 5: the OFFSET axis the recogniser never varied
// ---------------------------------------------------------------------------
//
// Rounds 2 through 4 enumerated the probe recogniser's accepted set by
// varying the VALUE stored (`xzr` against a live register, `$0x0` against
// `$0x10000`) and the BASE addressed (`[sp]` against `[x9]`, `(%rsp)`
// against `(%rax)`). The DISPLACEMENT was never varied, and it is the
// axis that decides whether an instruction is a probe at all.
//
// A probe touches the page SP has just arrived at. Its architectural
// purpose is to FAULT when that page is a guard, which requires the
// access to land at SP+0 — the lowest address the frame now owns. An
// access at a POSITIVE displacement lands inside space the frame already
// covers: `str xzr, [sp, #0x10]` is a `x: u64 = 0` local being
// zero-initialised, and `movq $0x0, 0x8(%rsp)` is the same statement on
// x86. Neither can fault on a guard, so neither proves anything about
// where the stack pointer is.
//
// `listingHasProbeTouch` matched the UNTERMINATED prefixes
// `"str\txzr, [sp"` and `"ldr\txzr, [sp"`, and `lineIsX86ProbeTouch`
// accepted any memory-reference destination whose BASE is SP regardless
// of displacement. So every one of those zero-init stores counted.
//
// The consequence in this file is `assertEveryStepWithinStride`: it
// skips a DYNAMIC step entirely when `listingHasProbeTouch` says the
// function is probed. A recogniser that says YES on a zero-init store
// therefore switches off the unbounded-step check for any function that
// happens to zero a local — the same disarming the standing Zap gate
// measured at 38 of 1045 functions in the audited kernel object.
//
// ## What the termination costs on the fixtures this file compiles
//
// The risk of tightening a probe recogniser is the OPPOSITE defect: a
// genuinely probed function reading as unprobed, which turns its dynamic
// steps into false violations on correct code. That risk was measured
// BEFORE the rule was changed, by compiling `frame_fixture_source` on
// every admitted target at every optimize mode and counting the probe
// forms by DISPLACEMENT CLASS:
//
//   target              mode          at SP+0          at a POSITIVE offset
//   aarch64-macos       Debug         119 str xzr,[sp]   242
//   aarch64-macos       ReleaseSafe     5                  0
//   aarch64-macos       ReleaseFast     4                  0
//   aarch64-macos       ReleaseSmall    4                  0
//   aarch64-linux-gnu   Debug         147                635
//   aarch64-linux-gnu   Release*        4                  0
//   x86_64-linux-gnu    Debug          63 testl NEG       387 movq POS
//   x86_64-linux-gnu    Release*        2 movq (%rsp)      0
//   x86-linux-gnu       Debug          92 movl (%esp)    135 movl POS
//   x86-linux-gnu       Release*        2-3 movl (%esp)    0
//
// Every cell has at least one access AT the reaching offset, so no
// target/mode combination loses its probed classification. The Debug
// rows also show the scale of the over-match the termination removes:
// 242 and 635 positive-offset stores that were being counted as probes.
//
// The x86_64 Debug row is why the negative-displacement arm is
// load-bearing rather than lenient: the self-hosted counted probe loop
// (`testl %esp, -0x1000(%rsp,%rax)`) is the ONLY reaching form there,
// and a rule demanding a literal zero would have zeroed that column.

test "P0-14: a probe touch must land at offset zero" {
    // The OFFSET axis, as negative controls in all three accepted
    // spellings. The aarch64 line is one of the 373 positive-offset
    // `str xzr, [sp, #N]` instructions in the kernel object the standing
    // Zap gate audits; none of these is a probe.
    try std.testing.expect(!listingHasProbeTouch("      3c:\tff 0b 00 f9\tstr\txzr, [sp, #0x10]"));
    try std.testing.expect(!listingHasProbeTouch(
        "      6a:\t48 c7 44 24 08 00 00 00 00\tmovq\t$0x0, 0x8(%rsp)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "      82:\t48 83 b4 24 20 01 00 00 00\txorq\t$0x0, 0x120(%rsp)",
    ));
    // The read form is subject to the same rule: a discarded read at a
    // positive displacement reaches nothing new either.
    try std.testing.expect(!listingHasProbeTouch("      21:\t85 64 24 08\ttestl\t%esp, 0x8(%rsp)"));

    // And every genuine form keeps answering YES.
    try std.testing.expect(listingHasProbeTouch("      14:\tff 03 00 f9\tstr\txzr, [sp]"));
    try std.testing.expect(listingHasProbeTouch("      3c:\tff 03 40 f9\tldr\txzr, [sp]"));
    // POST-INDEXED: the ACCESS is at SP+0; the writeback happens after.
    try std.testing.expect(listingHasProbeTouch("      14:\tff 07 1f f8\tstr\txzr, [sp], #-0x10"));
    try std.testing.expect(listingHasProbeTouch(
        "     115:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch("      6a:\t48 83 34 24 00\txorq\t$0x0, (%rsp)"));
    try std.testing.expect(listingHasProbeTouch("      21:\t85 24 24\ttestl\t%esp, (%rsp)"));

    // An EXPLICIT zero displacement addresses the same byte as no
    // displacement, in every syntax that can spell it.
    try std.testing.expect(listingHasProbeTouch("      3c:\tff 03 00 f9\tstr\txzr, [sp, #0x0]"));
    try std.testing.expect(listingHasProbeTouch(
        "     115:\t48 c7 44 24 00 00 00 00 00\tmovq\t$0x0, 0x0(%rsp)",
    ));

    // The SELF-HOSTED counted-loop form must keep working. Its
    // displacement is NEGATIVE with an index register walking back up, so
    // the access lands at or below SP — the page being reached, which is
    // what a probe is. A rule demanding a literal zero would reject the
    // one form the self-hosted x86_64 backend emits, and every
    // self-hosted-compiled function would read as unprobed.
    try std.testing.expect(listingHasProbeTouch(
        "     1dd:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)",
    ));
}

test "P0-14: a zero-init store at a positive offset does not exempt an unbounded step" {
    // THE END-TO-END CELL, through `assertEveryStepWithinStride` — the
    // function whose dynamic-step exemption the recogniser gates.
    //
    // The listing moves SP by a RUNTIME amount and its only SP-based zero
    // store is at `0x8(%rsp)`, an ordinary local initialisation. Under
    // the round-4 rule that store made the function "probed", the
    // dynamic step was skipped, and an unbounded SP move passed.
    const allocator = std.testing.allocator;

    const laundering_listing =
        "0000000000000000 <p014Launderer>:\n" ++
        "       0:\t55                   \tpush   %rbp\n" ++
        "       1:\t48 89 e5             \tmov    %rsp,%rbp\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 44 24 08 00 00 00 00\tmovq\t$0x0, 0x8(%rsp)\n";

    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, laundering_listing, "p014Launderer"),
    );

    // The AArch64 twin, in the spelling the audited kernel object
    // actually contains.
    const aarch64_laundering_listing =
        "0000000000000000 <p014Aarch64Launderer>:\n" ++
        "       0:\tfd 7b bf a9\tstp\tx29, x30, [sp, #-0x10]!\n" ++
        "       4:\t29 00 80 d2\tmov\tx9, #0x1\n" ++
        "       8:\tff 63 29 cb\tsub\tsp, sp, x9\n" ++
        "       c:\tff 0b 00 f9\tstr\txzr, [sp, #0x10]\n";
    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, aarch64_laundering_listing, "p014Aarch64Launderer"),
    );

    // NON-VACUITY. The same listing with a REAL probe touch — the store
    // moved to offset zero — must pass, or the assertions above would
    // hold on an `assertEveryStepWithinStride` that had simply stopped
    // honouring probes at all.
    const probed_listing =
        "0000000000000000 <p014Probed>:\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rsp)\n";
    try assertEveryStepWithinStride(allocator, probed_listing, "p014Probed");
}

// ---------------------------------------------------------------------------
// Round 6: the INDEX axis, which the displacement termination left open
// ---------------------------------------------------------------------------
//
// Round 5 terminated the DISPLACEMENT: an access at a positive
// displacement lands inside space the frame already owns and cannot
// fault on a guard. The rule it installed reads the displacement text
// and stops there — and an x86 memory operand has TWO addressing terms.
//
//     movq $0x0, (%rsp,%rax)
//
// has an EMPTY displacement, so `x86MemoryOperandReachesStackPointer`
// answers YES on `displacement.len == 0`. Its effective address is
// SP + rax, which for any non-negative index is AT OR ABOVE SP — the
// exact condition round 5 rejected one term to the left. The laundering
// prologue
//
//     subq %rax, %rsp                 ; unbounded descent
//     movq $0x0, (%rsp,%rax)          ; "probe" at SP+rax
//
// therefore yields ZERO violations: `assertEveryStepWithinStride` skips
// a DYNAMIC step entirely for a function `listingHasProbeTouch` calls
// probed. INV-4 is disarmed with the offset moved into a register.
//
// ## The rule, over ALL of the operand rather than a list of spellings
//
// An x86 SP-based operand is `disp(%base,%index,scale)`. With the base
// established as SP, the access reaches the page SP arrived at exactly
// when the effective address is provably at or below SP. Round 6
// enumerated displacement SIGN by index PRESENCE and called four rows
// exhaustive; ROUND 7 is that the negative rows were not discriminated
// at all — neither by the displacement's MAGNITUDE nor by the index's
// SCALE, both of which the counted-loop justification silently assumes.
// Discriminated, the enumeration is six rows and no others:
//
//   displacement          | index      | effective address | reaches
//   ----------------------|------------|-------------------|--------
//   empty / 0             | none       | SP                | YES
//   empty / 0             | any        | SP + s*idx        | NO
//   negative, any |d|     | none       | SP - |d|          | YES
//   negative, |d| >= 4096 | scale 1    | SP - |d| + idx    | YES
//   negative, |d| <  4096 | any index  | SP - |d| + s*idx  | NO
//   negative, any |d|     | scale != 1 | SP - |d| + s*idx  | NO
//   positive              | any        | SP + d (+ s*idx)  | NO
//
// Row by row: EMPTY/ZERO with no index is SP itself. EMPTY/ZERO with an
// index is at or above SP (round 6). NEGATIVE with NO index reaches at
// ANY magnitude — nothing climbs back up, so `-0x8(%rsp)` faults on a
// guard exactly as `(%rsp)` does, and the magnitude question exists only
// because an index is present to undo it. NEGATIVE of at least one
// stride with an UNSCALED index is the self-hosted counted loop, and
// both conditions are premises of that argument rather than decoration:
// the loop walks `rax` from 0 up to the frame size IN STRIDE
// INCREMENTS, so the base must be at least a stride for the first
// iteration to land a page below SP, and the scale must be 1 for the
// address to advance one byte per unit. NEGATIVE but SUB-STRIDE climbs
// from less than a page below SP and crosses SP+0 almost immediately.
// NEGATIVE with a SCALED index crosses SP+0 in 1/s of the iterations
// the base was sized for. POSITIVE is round 5.
//
// The negative-with-index row is why the fix is not "reject every
// indexed operand": `-0x1000(%rsp,%rax)` is the ONLY probe form the
// self-hosted x86_64 backend emits, and rejecting it would make every
// self-hosted-compiled function read as unprobed. But it is admitted on
// its premises, not on the leading `-`.
//
// ## What terminating these axes costs on emitted code
//
// The discipline round 5 applied to the displacement and round 6 to the
// index, applied to magnitude and scale: `frame_fixture_source`
// compiled on every admitted target at every optimize mode, every
// SP-based probe operand counted by (displacement class x index
// presence x magnitude x scale). Re-run in round 7 UNDER THE TIGHTENED
// RULE by `tools/p014_probe_operand_sweep.py` in the Zap tree, over the
// same fixture (`tools/p014_frame_fixture.zig` is this source, verbatim).
//
//                                       ADMITTED            REJECTED
//   target            mode        empty  neg  neg+idx | bare-idx  neg+idx  positive
//                                                     | (probe-   bad mag
//                                                     |  shaped)  or scale
//   aarch64-macos     Debug         119    0        0 |        0        0       242
//   aarch64-macos     ReleaseSafe     5    0        0 |        0        0         0
//   aarch64-macos     ReleaseFast     4    0        0 |        0        0         0
//   aarch64-macos     ReleaseSmall    4    0        0 |        0        0         0
//   aarch64-linux-gnu Debug         147    0        0 |        0        0       635
//   aarch64-linux-gnu ReleaseSafe     4    0        0 |        0        0         0
//   aarch64-linux-gnu ReleaseFast     4    0        0 |        0        0         0
//   aarch64-linux-gnu ReleaseSmall    4    0        0 |        0        0         0
//   x86_64-linux-gnu  Debug           5   63        9 |        0        0       589
//   x86_64-linux-gnu  ReleaseSafe     2    0        0 |        0        0         0
//   x86_64-linux-gnu  ReleaseFast     2    0        0 |        0        0         0
//   x86_64-linux-gnu  ReleaseSmall    2    0        0 |        0        0         0
//   x86-linux-gnu     Debug          92    0        0 |        0        0       135
//   x86-linux-gnu     ReleaseSafe     3    0        0 |        0        0         0
//   x86-linux-gnu     ReleaseFast     2    0        0 |        0        0         0
//   x86-linux-gnu     ReleaseSmall    2    0        0 |        0        0         0
//   TOTAL                           401   63        9 |        0        0      1601
//
// MEASURED, not assumed: every one of the sixteen cells keeps at least
// two accesses in the admitted classes, so NO target/mode combination
// loses its probed classification under the tightened rule. Both
// newly-rejecting columns are ZERO everywhere — the shapes round 7
// terminates are not emitted by any admitted backend today, which is
// what makes the tightening free on real output and why the cells that
// pin it are synthetic listings rather than compiler output.
//
// One figure MOVED against the round-6 table and is published as
// measured rather than carried forward: x86_64-linux-gnu Debug's
// POSITIVE column reads 589 here against the 980 round 6 recorded. The
// round-6 count came from a classifier that did not gate on probe SHAPE
// before counting the displacement class, so it swept ordinary indexed
// loads and stores off SP into the positive bucket. The column the
// rule's cost depends on is unaffected — positive operands are rejected
// under both rules — but the number is corrected rather than restated.
//
// The x86_64 Debug row's 9 `neg+idx` accesses are the self-hosted
// counted loop — a full stride, scale 1, admitted by both premises —
// and they are what makes the negative-with-index arm load-bearing.
//
// The BARE-INDEXED column counts probe-SHAPED bare-indexed operands:
// zero-valued writes and discarded reads through an SP-based operand
// with an empty or zero displacement and an index. It is NOT a count of
// bare-indexed SP operands in general — real emission contains many of
// those (ordinary indexed loads and stores off SP, which are not probe
// shaped and which the recogniser never examines). "Zero bare-indexed
// operands" would be a false claim about the disassembly; "zero
// probe-shaped bare-indexed operands" is the true one and is the one
// the rule's cost depends on.

test "P0-14: a bare-indexed SP operand does not reach the page SP arrived at" {
    // The INDEX AXIS, as negative controls in every spelling that puts
    // an unknown non-negative term into the effective address with no
    // negative displacement to bound it. Each has an EMPTY or ZERO
    // displacement, so the round-5 rule answered YES on
    // `displacement.len == 0`.
    try std.testing.expect(!listingHasProbeTouch(
        "       0:\t48 c7 04 04 00 00 00 00\tmovq\t$0x0, (%rsp,%rax)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "       8:\t48 c7 04 c4 00 00 00 00\tmovq\t$0x0, (%rsp,%rax,8)",
    ));
    try std.testing.expect(!listingHasProbeTouch("      10:\t85 24 04\ttestl\t%esp, (%rsp,%rax)"));
    try std.testing.expect(!listingHasProbeTouch(
        "      13:\t48 83 34 04 00\txorq\t$0x0, (%rsp,%rax)",
    ));
    // An EXPLICIT zero displacement with an index is the same address as
    // an empty one with an index.
    try std.testing.expect(!listingHasProbeTouch(
        "      18:\t48 c7 04 84 00 00 00 00\tmovq\t$0x0, 0x0(%rsp,%rax,4)",
    ));
    // The 32-bit spelling, identically.
    try std.testing.expect(!listingHasProbeTouch(
        "       0:\tc7 04 04 00 00 00 00\tmovl\t$0x0, (%esp,%eax)",
    ));

    // AND THE REACHING CLASSES STAY REACHING — the opposite defect, which
    // turns correctly probed code into reported violations.
    try std.testing.expect(listingHasProbeTouch(
        "      23:\t48 c7 04 24 00 00 00 00\tmovq\t$0x0, (%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "       7:\tc7 04 24 00 00 00 00\tmovl\t$0x0, (%esp)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "     115:\t48 c7 44 24 00 00 00 00 00\tmovq\t$0x0, 0x0(%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch("      21:\t85 24 24\ttestl\t%esp, (%rsp)"));
    // The self-hosted counted loop: NEGATIVE displacement WITH an index.
    try std.testing.expect(listingHasProbeTouch(
        "      2b:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "      2b:\t48 c7 84 04 00 f0 ff ff 00 00 00 00\tmovq\t$0x0, -0x1000(%rsp,%rax,1)",
    ));
}

test "P0-14: an indexed zero store does not exempt an unbounded step" {
    // THE END-TO-END CELL, through `assertEveryStepWithinStride` — the
    // function whose dynamic-step exemption the recogniser gates.
    //
    // SP moves by a RUNTIME amount and the only SP-based zero store puts
    // its offset in a REGISTER. Under the round-5 rule the empty
    // displacement made that a probe, the dynamic step was skipped, and
    // an unbounded SP move passed.
    const allocator = std.testing.allocator;

    const laundering_listing =
        "0000000000000000 <p014IndexLaunderer>:\n" ++
        "       0:\t55                   \tpush   %rbp\n" ++
        "       1:\t48 89 e5             \tmov    %rsp,%rbp\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 04 04 00 00 00 00\tmovq\t$0x0, (%rsp,%rax)\n";

    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, laundering_listing, "p014IndexLaunderer"),
    );

    // The SCALED spelling, which addresses even further above SP.
    const scaled_laundering_listing =
        "0000000000000000 <p014ScaledLaunderer>:\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 04 c4 00 00 00 00\tmovq\t$0x0, (%rsp,%rax,8)\n";
    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, scaled_laundering_listing, "p014ScaledLaunderer"),
    );

    // NON-VACUITY, and it is the load-bearing half: the SAME unbounded
    // move with the self-hosted counted-loop probe — negative
    // displacement, same index register — must PASS. If it did not, the
    // assertions above would hold on a rule that had stopped honouring
    // indexed probes at all, and every self-hosted-compiled function
    // would become a reported violation.
    const counted_loop_listing =
        "0000000000000000 <p014CountedLoop>:\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)\n";
    try assertEveryStepWithinStride(allocator, counted_loop_listing, "p014CountedLoop");
}

// ---------------------------------------------------------------------------
// Round 7: the negative arm is a HOLE, not a row
// ---------------------------------------------------------------------------
//
// Round 6 terminated the index axis for an EMPTY displacement and left
// the negative arm as round 5 wrote it:
//
//     if (displacement.len != 0 and displacement[0] == '-') return true;
//
// That test fires BEFORE `x86MemoryOperandHasIndexRegister` is
// consulted, so ANY negative displacement of ANY magnitude with ANY
// index at ANY scale is admitted. The justification above it covers one
// shape — the self-hosted counted loop, whose negative base is at least
// one probe stride and whose index counts back up toward SP+0 in stride
// increments — and the code admits an unbounded superset.
//
//     subq %rax, %rsp                      ; unbounded descent
//     movq $0x0, -0x8(%rsp,%rax,8)         ; "probe" at SP - 8 + 8*rax
//
// SP - 8 + 8*rax is at or above SP for rax >= 1 and climbs eight bytes
// per unit. The eight-byte negative base cannot bound it: the index is
// walking a scaled array, not a stride. Under the round-6 rule
// `assertEveryStepWithinStride` skips the DYNAMIC step entirely, so
// INV-4 is disarmed with the offset in a register and the displacement
// made nominally negative.
//
// ## The rule the justification actually supports
//
// A negative displacement WITH an index reaches only under the two
// arithmetic premises the counted loop supplies:
//
//   * |displacement| >= probe_stride_bytes — the negative base must be
//     at least one full stride, which is what puts the access a stride
//     below the frame's current SP at the first iteration and bounds
//     the walk. A sub-stride base shifts a climbing address down by
//     less than a page and descends past no guard.
//
//   * the index is UNSCALED (scale 1, `(%rsp,%rax)` or `(%rsp,%rax,1)`)
//     — the loop increments its index BY THE STRIDE, so the address
//     moves one byte per unit. Scale 2/4/8 multiplies the index's
//     contribution and crosses SP+0 in a fraction of the iterations the
//     base was sized for.
//
// Neither is a heuristic about what LLVM happens to emit; each is a
// premise the "counted loop" argument rests on, and where either fails
// the argument fails with it.
//
// ## The enumeration, discriminated
//
// The four-row table was not exhaustive as documented — it collapsed
// every negative operand into two rows with no magnitude or scale
// discrimination. Six rows, and no others:
//
//   displacement          | index      | effective address | reaches
//   ----------------------|------------|-------------------|--------
//   empty / 0             | none       | SP                | YES
//   empty / 0             | any        | SP + s*idx        | NO
//   negative, any |d|     | none       | SP - |d|          | YES
//   negative, |d| >= 4096 | scale 1    | SP - |d| + idx    | YES
//   negative, |d| <  4096 | any index  | SP - |d| + s*idx  | NO
//   negative, any |d|     | scale != 1 | SP - |d| + s*idx  | NO
//   positive              | any        | SP + d (+ s*idx)  | NO
//
// The bare-negative row carries NO magnitude condition: with no index
// nothing climbs back up, so `-0x8(%rsp)` lands below SP and reaches
// exactly as `(%rsp)` does. The magnitude question exists only because
// an index is present to undo it.

test "P0-14: a negative displacement does not admit any index at any scale" {
    // RED FIRST. Negative displacement WITH an index, and none of these
    // is the counted loop the row was written for.
    try std.testing.expect(!listingHasProbeTouch(
        "       0:\t48 c7 44 c4 f8 00 00 00 00\tmovq\t$0x0, -0x8(%rsp,%rax,8)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "       9:\t48 c7 44 04 ff 00 00 00 00\tmovq\t$0x0, -0x1(%rsp,%rax)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "      12:\t48 c7 44 c4 ff 00 00 00 00\tmovq\t$0x0, -0x1(%rsp,%rax,8)",
    ));
    // Half a stride: a magnitude that looks substantial and still cannot
    // carry the access past a 4096-byte guard.
    try std.testing.expect(!listingHasProbeTouch(
        "      1b:\t48 c7 84 04 00 f8 ff ff 00 00 00 00\tmovq\t$0x0, -0x800(%rsp,%rax)",
    ));
    // STRIDE magnitude, BAD SCALE: the walk crosses SP+0 in 512
    // iterations rather than the 4096 the base was sized for.
    try std.testing.expect(!listingHasProbeTouch(
        "      24:\t85 a4 c4 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax,8)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "      2d:\t85 64 04 f8\ttestl\t%esp, -0x8(%rsp,%rax)",
    ));
    try std.testing.expect(!listingHasProbeTouch(
        "      31:\tc7 44 84 fc 00 00 00 00\tmovl\t$0x0, -0x4(%esp,%eax,4)",
    ));

    // AND THE COUNTED LOOP STAYS GREEN — the load-bearing half.
    try std.testing.expect(listingHasProbeTouch(
        "      2b:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)",
    ));
    // A different index register: the loop's allocation is per-function,
    // so the rule keys on the SCALE, never on the register name.
    try std.testing.expect(listingHasProbeTouch(
        "      32:\t85 a4 14 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%r10)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "      39:\t48 c7 84 04 00 f0 ff ff 00 00 00 00\tmovq\t$0x0, -0x1000(%rsp,%rax,1)",
    ));
    try std.testing.expect(listingHasProbeTouch(
        "      45:\t85 a4 04 00 e0 ff ff\ttestl\t%esp, -0x2000(%rsp,%rax)",
    ));
    // BARE NEGATIVE: no index, therefore no magnitude condition.
    try std.testing.expect(listingHasProbeTouch(
        "      4c:\t48 c7 44 24 f8 00 00 00 00\tmovq\t$0x0, -0x8(%rsp)",
    ));
    try std.testing.expect(listingHasProbeTouch("      55:\t85 64 24 f8\ttestl\t%esp, -0x8(%rsp)"));
}

test "P0-14: a negative scaled store does not exempt an unbounded step" {
    // THE END-TO-END CELL for the round-7 axis, through
    // `assertEveryStepWithinStride` — the function whose dynamic-step
    // exemption the recogniser gates.
    const allocator = std.testing.allocator;

    const laundering_listing =
        "0000000000000000 <p014NegativeScaledLaunderer>:\n" ++
        "       0:\t55                   \tpush   %rbp\n" ++
        "       1:\t48 89 e5             \tmov    %rsp,%rbp\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 44 c4 f8 00 00 00 00\tmovq\t$0x0, -0x8(%rsp,%rax,8)\n";

    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, laundering_listing, "p014NegativeScaledLaunderer"),
    );

    // The SUB-STRIDE, UNSCALED spelling: the other way the counted-loop
    // premise fails, caught by the magnitude condition rather than the
    // scale one.
    const sub_stride_listing =
        "0000000000000000 <p014SubStrideLaunderer>:\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t48 c7 84 04 00 f8 ff ff 00 00 00 00\tmovq\t$0x0, -0x800(%rsp,%rax)\n";
    try std.testing.expectError(
        error.TestUnexpectedResult,
        assertEveryStepWithinStride(allocator, sub_stride_listing, "p014SubStrideLaunderer"),
    );

    // NON-VACUITY, the load-bearing half: the SAME unbounded move with
    // the genuine counted-loop probe must still PASS.
    const counted_loop_listing =
        "0000000000000000 <p014Round7CountedLoop>:\n" ++
        "       4:\tb8 00 80 01 00       \tmovl\t$0x18000, %eax\n" ++
        "       9:\t48 29 c4             \tsubq\t%rax, %rsp\n" ++
        "       c:\t85 a4 04 00 f0 ff ff\ttestl\t%esp, -0x1000(%rsp,%rax)\n";
    try assertEveryStepWithinStride(allocator, counted_loop_listing, "p014Round7CountedLoop");
}

// ---------------------------------------------------------------------------
// The `-mcpu` axis
// ---------------------------------------------------------------------------

test "P0-14: the admitted targets probe across the -mcpu axis, not just at default" {
    // The round-4 admission finding, and the reason the earlier
    // enumeration was not enough.
    //
    // Rounds 1 through 3 enumerated the emitted output across optimize
    // mode, target, and backend, and every cell in this file that
    // disassembles compiler output holds `-mcpu` at its default. That
    // is not a neutral choice: the CPU MODEL changes instruction
    // selection, and for the stack pointer specifically LLVM keys on
    // `useLeaForSP`, a subtarget feature that the Atom and Bonnell
    // models set. With it on, the frame decrement is spelled `lea`
    // rather than `sub` — and the round-3 decoder, whose arms were
    // enumerated from default-`-mcpu` output, produced NOTHING for it:
    //
    //     -O2                  subq $0x18000, %rsp
    //     -O2 -mcpu=atom       leaq -0x18000(%rsp), %rsp
    //
    // So the coverage claim "the admitted targets probe" was, before
    // this cell, a claim about one point on an axis nobody had varied.
    //
    // This cell varies it. For each (admitted target, CPU model) pair it
    // compiles a 1 MiB frame with `-fstack-check`, disassembles the
    // function, and asserts the two properties that make the policy
    // real: a probe touch is present, and no single SP step clears the
    // stride. Both are read through the SAME decoder the standing gate
    // uses, so a subtarget that spells its prologue in a form the
    // decoder cannot read fails here rather than passing in silence.
    //
    // The models are chosen to bracket the feature rather than to
    // sample it: `atom` and `bonnell` have `useLeaForSP`, the baseline
    // and modern models do not, and the pairs are compiled from the
    // same source so any difference is the subtarget's doing.
    //
    // No `build_options.have_llvm` gate here, deliberately. That flag
    // says whether THIS TEST BINARY was linked against the LLVM
    // libraries, and this cell does not compile in-process: it drives
    // the INSTALLED compiler out of process, whose own capabilities
    // decide what it emits. Gating on the test binary's link would skip
    // the cell in builds where the compiler under test is perfectly
    // able to answer — and a security cell that skips silently in a
    // configuration nobody notices is worse than one that is absent.
    // If no compiler resolves, the cell skips with that stated reason
    // instead.
    const allocator = std.testing.allocator;

    const zig_executable = try resolveZigExecutableForSubtargetCell(allocator);
    defer allocator.free(zig_executable);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.testing.io;
    const source_name = "p014_subtarget_frames.zig";
    try tmp.dir.writeFile(io, .{ .sub_path = source_name, .data = subtarget_fixture_source });

    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(tmp_path);
    const source_path = try std.fs.path.join(allocator, &.{ tmp_path, source_name });
    defer allocator.free(source_path);

    for (subtarget_matrix) |variant| {
        const object_name = try std.fmt.allocPrint(allocator, "p014-{s}-{s}.o", .{
            variant.target,
            variant.cpu,
        });
        defer allocator.free(object_name);
        const object_path = try std.fs.path.join(allocator, &.{ tmp_path, object_name });
        defer allocator.free(object_path);

        const cpu_argument = try std.fmt.allocPrint(allocator, "-mcpu={s}", .{variant.cpu});
        defer allocator.free(cpu_argument);
        const emit_argument = try std.fmt.allocPrint(allocator, "-femit-bin={s}", .{object_path});
        defer allocator.free(emit_argument);

        const compile = std.process.run(allocator, io, .{
            .argv = &.{
                zig_executable,
                "build-obj",
                source_path,
                "-target",
                variant.target,
                cpu_argument,
                "-OReleaseFast",
                emit_argument,
                "-fstack-check",
            },
            .stdout_limit = .limited(8 * 1024 * 1024),
            .stderr_limit = .limited(8 * 1024 * 1024),
        }) catch return error.SkipZigTest;
        defer allocator.free(compile.stdout);
        defer allocator.free(compile.stderr);

        const compiled = switch (compile.term) {
            .exited => |code| code == 0,
            else => false,
        };
        if (!compiled) {
            std.debug.print(
                "\n=== P0-14 SUBTARGET ({s} -mcpu={s}): compile failed ===\n{s}\n",
                .{ variant.target, variant.cpu, compile.stderr },
            );
            return error.TestUnexpectedResult;
        }

        const disassembly_argv: []const []const u8 = if (variant.macho)
            &.{ "objdump", "-d", "--macho", object_path }
        else
            &.{ "objdump", "-d", object_path };
        const disassembly = std.process.run(allocator, io, .{
            .argv = disassembly_argv,
            .stdout_limit = .limited(64 * 1024 * 1024),
            .stderr_limit = .limited(1024 * 1024),
        }) catch return error.SkipZigTest;
        defer allocator.free(disassembly.stdout);
        defer allocator.free(disassembly.stderr);

        const function_listing = if (variant.macho)
            extractFunctionListing(disassembly.stdout, "p014SubtargetVeryDeep")
        else
            extractElfFunctionListing(disassembly.stdout, "p014SubtargetVeryDeep");
        const listing_body = function_listing orelse {
            std.debug.print(
                "\n=== P0-14 SUBTARGET ({s} -mcpu={s}): no disassembly for the deep frame ===\n",
                .{ variant.target, variant.cpu },
            );
            return error.TestUnexpectedResult;
        };

        if (!listingHasProbeTouch(listing_body)) {
            std.debug.print(
                "\n=== P0-14 SUBTARGET MISSING PROBE ({s} -mcpu={s}) ===\n" ++
                    "a 1 MiB frame moves SP without touching any intervening page:\n{s}\n",
                .{ variant.target, variant.cpu, listing_body },
            );
            return error.TestUnexpectedResult;
        }

        const label = try std.fmt.allocPrint(allocator, "{s} -mcpu={s}", .{
            variant.target,
            variant.cpu,
        });
        defer allocator.free(label);
        try assertEveryStepWithinStride(allocator, listing_body, label);
    }
}

/// A 1 MiB frame — 256 probe strides — plus a sink that makes its
/// address escape, so the frame is real in every optimize mode.
const subtarget_fixture_source =
    \\var p014SubtargetEscape: ?*volatile anyopaque = null;
    \\
    \\pub noinline fn p014SubtargetSink(pointer: [*]u8, length: usize) u8 {
    \\    @as(*volatile ?*volatile anyopaque, &p014SubtargetEscape).* = @ptrCast(pointer);
    \\    return pointer[0] +% pointer[length - 1];
    \\}
    \\
    \\pub export fn p014SubtargetVeryDeep(seed: u8) u8 {
    \\    var buffer: [1024 * 1024]u8 = undefined;
    \\    buffer[0] = seed;
    \\    buffer[buffer.len - 1] = seed +% 1;
    \\    return p014SubtargetSink(&buffer, buffer.len);
    \\}
;

const SubtargetVariant = struct {
    target: []const u8,
    cpu: []const u8,
    /// Mach-O objects need `objdump --macho` and carry the leading
    /// underscore on symbol names; ELF needs neither. The two are not
    /// interchangeable — asking objdump for an ELF dump of a Mach-O
    /// object yields no functions at all, which would surface as
    /// "no disassembly for the deep frame" rather than as the format
    /// mismatch it is.
    macho: bool = false,
};

/// The (admitted target, CPU model) pairs the subtarget cell compiles.
///
/// Chosen to BRACKET the `useLeaForSP` feature rather than to sample
/// models at random: `atom` and `bonnell` set it (and are what produced
/// the round-4 finding), the architecture baselines and a modern model
/// do not. Every admitted architecture appears with at least the
/// baseline and one specific model, so a future subtarget-keyed change
/// on any of them has a cell that would see it.
const subtarget_matrix = [_]SubtargetVariant{
    // x86_64 — the `useLeaForSP` models and their controls.
    .{ .target = "x86_64-linux-gnu", .cpu = "atom" },
    .{ .target = "x86_64-linux-gnu", .cpu = "bonnell" },
    .{ .target = "x86_64-linux-gnu", .cpu = "silvermont" },
    .{ .target = "x86_64-linux-gnu", .cpu = "x86_64" },
    .{ .target = "x86_64-linux-gnu", .cpu = "znver3" },
    // x86 (32-bit) — the same feature, the other width.
    .{ .target = "x86-linux-gnu", .cpu = "atom" },
    .{ .target = "x86-linux-gnu", .cpu = "i686" },
    // aarch64, both admitted OSes. No `useLeaForSP` analogue, which is
    // the point of including them: the cell states that the axis was
    // varied on every admitted architecture, not only where it bit.
    .{ .target = "aarch64-linux-gnu", .cpu = "baseline" },
    .{ .target = "aarch64-linux-gnu", .cpu = "cortex_a53" },
    .{ .target = "aarch64-macos-none", .cpu = "apple_m1", .macho = true },
};

/// Resolve a compiler to drive the subtarget cell's out-of-process
/// builds. The cell shells out rather than using the C-ABI object
/// primitive because that primitive's wire target carries arch, OS, and
/// ABI only — there is no CPU-model field, so `-mcpu` cannot be
/// expressed through it. Extending the wire struct would change a
/// published ABI for a test's benefit; driving the CLI asks the same
/// compiler the same question through the interface that already
/// carries the flag.
///
/// Returns a SENTINEL-TERMINATED slice, matching what
/// `realPathFileAlloc` allocates. That is not cosmetic: the allocation
/// is `len + 1` bytes, so declaring `[]u8` and returning the result
/// silently drops the sentinel from the LENGTH while keeping it in the
/// allocation, and the caller's `free` then hands the allocator a
/// shorter slice than it handed out. The testing allocator reports it
/// ("Allocation size 48 bytes does not match free size 47") and fails
/// the cell. Both `getenv` arms therefore duplicate with a sentinel too,
/// so every return path allocates the same shape.
fn resolveZigExecutableForSubtargetCell(allocator: std.mem.Allocator) ![:0]u8 {
    if (std.c.getenv("ZIG_EXE")) |raw| return allocator.dupeZ(u8, std.mem.span(raw));
    if (std.c.getenv("ZAP_GATE_ZIG_EXE")) |raw| return allocator.dupeZ(u8, std.mem.span(raw));

    // The installed binary this test tree builds into.
    const cwd = std.Io.Dir.cwd();
    const candidate = cwd.realPathFileAlloc(std.testing.io, "zig-out/bin/zig", allocator) catch {
        const source_dir = std.fs.path.dirname(@src().file) orelse return error.SkipZigTest;
        const joined = try std.fs.path.join(allocator, &.{ source_dir, "..", "zig-out", "bin", "zig" });
        defer allocator.free(joined);
        return cwd.realPathFileAlloc(std.testing.io, joined, allocator) catch error.SkipZigTest;
    };
    return candidate;
}

/// Extract one function's listing from an ELF `objdump -d` dump.
///
/// Separate from `extractFunctionListing` because that helper handles
/// the Mach-O (`_name:`) and ELF (`<name>:`) label spellings the C-ABI
/// fixture path produces, while the CLI path emits symbols carrying a
/// MODULE PREFIX (`p014_subtarget_frames.p014SubtargetVeryDeep`) in
/// most optimize modes and none in others. Matching on the trailing
/// component resolves both.
fn extractElfFunctionListing(listing: []const u8, symbol: []const u8) ?[]const u8 {
    var start: ?usize = null;
    var offset: usize = 0;
    var line_iter = std.mem.splitScalar(u8, listing, '\n');
    while (line_iter.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const line_start = offset;
        offset += raw_line.len + 1;

        const open = std.mem.indexOfScalar(u8, line, '<') orelse continue;
        const close = std.mem.lastIndexOfScalar(u8, line, '>') orelse continue;
        if (close <= open) continue;
        if (!std.mem.endsWith(u8, line, ">:")) continue;

        const qualified = line[open + 1 .. close];
        const name = if (std.mem.lastIndexOfScalar(u8, qualified, '.')) |dot|
            qualified[dot + 1 ..]
        else
            qualified;

        if (start) |begin| return listing[begin..line_start];
        if (std.mem.eql(u8, name, symbol)) start = line_start;
    }
    if (start) |begin| return listing[begin..];
    return null;
}
