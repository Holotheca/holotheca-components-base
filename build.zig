const std = @import("std");
const bm = @import("build_manifest.zig");

// holotheca-components-base: reusable components (reference implementations).
//   holo-json     dependency-free JSON reader (manifests, control messages)
//   holo-sha256   FIPS 180-4 SHA-256 (pins binaries in plugins.lock)
//   holo-zip      store-mode ZIP32/64 (the .holo container)
//   holo-ed25519  Ed25519 signatures, C ABI over std.crypto (ADR-0012 route B)
//   holo-sig      detached .sig files: magic HOLOSIG1 + 64 bytes (ADR-0012)
//   holo-set      .holoset chunks: HOLOCHN1 + JSON header + payload (ADR-0015)
//   holo-table    row offsets for a delimited table (table facet)
//   holo-store    JSONL node/edge collection (ADR-0015)
//   holo-sql      SELECT-only subset over the store
//   holo-align    token-level LCS alignment (bit-parallel)
//   holo-region-map region table + text-hit -> region/page-image mapping (A03)
//   holo-composition ordered compositions, recursive split, provenance trace (A04)
// Self-test: zig build test.
// The source list, include paths, flags, platform additions and vendored zstd
// inputs live in build-manifest.json (validated by build_manifest.zig).

const Inputs = struct {
    sources: []const []const u8,
    zstd_root: []const u8,
    zstd_sources: []const []const u8,
    include_paths: []const []const u8,
    flags: []const []const u8,
    zig_objects: []const []const u8,
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const c_flags = &.{ "-fno-sanitize=all", "-std=c99" };
    const inputs = loadInputs(b, target);

    // Zig translation units exporting C functions; linked into the C library.
    var zig_objects = std.ArrayList(*std.Build.Step.Compile).empty;
    for (inputs.zig_objects, 0..) |source, i| {
        zig_objects.append(b.allocator, b.addObject(.{
            .name = b.fmt("holo_zig_{d}", .{i}),
            .root_module = b.createModule(.{
                .target = target,
                .optimize = optimize,
                .root_source_file = b.path(source),
            }),
        })) catch @panic("out of memory");
    }

    const lib_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addInputIncludes(b, lib_mod, inputs);
    lib_mod.addCSourceFiles(.{ .root = b.path("."), .files = inputs.sources, .flags = inputs.flags });
    lib_mod.addCSourceFiles(.{ .root = b.path(inputs.zstd_root), .files = inputs.zstd_sources, .flags = inputs.flags });

    const lib = b.addLibrary(.{
        .name = "holobase",
        .linkage = .static,
        .root_module = lib_mod,
    });
    for (zig_objects.items) |object| lib_mod.addObject(object);
    b.installArtifact(lib);

    // C test executables compile the manifest inputs directly; see
    // core/build.zig for why linking the static artifact is avoided.
    const json_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_json.c", "json-tests");
    const sha_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_sha256.c", "sha256-tests");
    const zip_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_zip.c", "zip-tests");
    const zip_extract_list_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_zip_extract_list.c", "zip-extract-list-tests");
    const ed_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_ed25519.c", "ed25519-tests");
    const sig_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_sig.c", "sig-tests");
    const set_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_set.c", "set-tests");
    const table_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_table.c", "table-tests");
    const io_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_io.c", "io-tests");
    const store_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_store.c", "store-tests");
    const store_consistency_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_store_consistency.c", "store-consistency-tests");
    const snapshot_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_snapshot.c", "snapshot-tests");
    const sql_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_sql.c", "sql-tests");
    const sql_compact_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_sql_compact.c", "sql-compact-tests");
    const sql_join_plan_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_sql_join_plan.c", "sql-join-plan-tests");
    const align_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_align.c", "align-tests");
    const object_refs_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_object_refs.c", "object-refs-tests");
    const region_map_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_region_map.c", "region-map-tests");
    const composition_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_composition.c", "composition-tests");
    // WP02: block codec matrix (B02), volume planning (B04), publish transactions (B05)
    const set_codec_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_set_codec.c", "set-codec-tests");
    const volume_plan_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_volume_plan.c", "volume-plan-tests");
    const volume_publish_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_volume_publish.c", "volume-publish-tests");
    // WP03: history retention / restore (C02) and shared-pool references (C04)
    const history_restore_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_history_restore.c", "history-restore-tests");
    const pool_refs_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_pool_refs.c", "pool-refs-tests");
    // WP04: release planning (D01) and clean physical repack (D02)
    const export_plan_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_export_plan.c", "export-plan-tests");
    const export_clean_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_export_clean.c", "export-clean-tests");
    // WP05: index codec (E02), reader (E03), merge/build (E04), mount (E05)
    const index_codec_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_index_codec.c", "index-codec-tests");
    const index_reader_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_index_reader.c", "index-reader-tests");
    const index_merge_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_index_merge.c", "index-merge-tests");
    const index_mount_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_index_mount.c", "index-mount-tests");
    // T02: Unicode text analysis (NFC / NFKC + casefold + NFC / mapping)
    const text_analysis_tests = cTest(b, target, optimize, inputs, zig_objects.items, "test_text_analysis.c", "text-analysis-tests");
    // T03: test-only injected-token fixture host (never part of the production CLI)
    const t03_token_host = cTest(b, target, optimize, inputs, zig_objects.items, "t03_token_host.c", "t03-token-host");
    const t03_host_install = b.addInstallArtifact(t03_token_host, .{});
    const t03_host_step = b.step("t03-host", "Build the T03 test-only injected-token host");
    t03_host_step.dependOn(&t03_host_install.step);
    // T04: test-only transform detail host (original/equiv/rule/range output)
    const t04_transform_host = cTest(b, target, optimize, inputs, zig_objects.items, "t04_transform_host.c", "t04-transform-host");
    const t04_host_install = b.addInstallArtifact(t04_transform_host, .{});
    const t04_host_step = b.step("t04-host", "Build the T04 test-only transform detail host");
    t04_host_step.dependOn(&t04_host_install.step);

    const run_json = b.addRunArtifact(json_tests);
    const run_sha = b.addRunArtifact(sha_tests);
    const run_zip = b.addRunArtifact(zip_tests);
    const run_zip_extract_list = b.addRunArtifact(zip_extract_list_tests);
    const run_ed = b.addRunArtifact(ed_tests);
    const run_sig = b.addRunArtifact(sig_tests);
    const run_set = b.addRunArtifact(set_tests);
    const run_table = b.addRunArtifact(table_tests);
    const run_io = b.addRunArtifact(io_tests);
    const run_store = b.addRunArtifact(store_tests);
    const run_store_consistency = b.addRunArtifact(store_consistency_tests);
    const run_snapshot = b.addRunArtifact(snapshot_tests);
    const run_sql = b.addRunArtifact(sql_tests);
    const run_sql_compact = b.addRunArtifact(sql_compact_tests);
    const run_sql_join_plan = b.addRunArtifact(sql_join_plan_tests);
    const run_align = b.addRunArtifact(align_tests);
    const run_object_refs = b.addRunArtifact(object_refs_tests);
    const run_region_map = b.addRunArtifact(region_map_tests);
    const run_composition = b.addRunArtifact(composition_tests);
    const run_set_codec = b.addRunArtifact(set_codec_tests);
    run_set_codec.addFileArg(b.path("tests/fixtures/codec-matrix.json"));
    const run_volume_plan = b.addRunArtifact(volume_plan_tests);
    const run_volume_publish = b.addRunArtifact(volume_publish_tests);
    const run_history_restore = b.addRunArtifact(history_restore_tests);
    const run_pool_refs = b.addRunArtifact(pool_refs_tests);
    const run_export_plan = b.addRunArtifact(export_plan_tests);
    const run_export_clean = b.addRunArtifact(export_clean_tests);
    const run_index_codec = b.addRunArtifact(index_codec_tests);
    const run_index_reader = b.addRunArtifact(index_reader_tests);
    const run_index_merge = b.addRunArtifact(index_merge_tests);
    const run_index_mount = b.addRunArtifact(index_mount_tests);
    const run_text_analysis = b.addRunArtifact(text_analysis_tests);

    // Zig-level RFC 8032 vectors (the C test covers the exported ABI).
    const ed_zig_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .root_source_file = b.path(inputs.zig_objects[0]),
        }),
    });
    const run_ed_zig = b.addRunArtifact(ed_zig_tests);

    const test_step = b.step("test", "Run holo-json, holo-sha256, holo-zip, holo-ed25519, holo-sig, holo-set and holo-table tests");
    test_step.dependOn(&run_json.step);
    // Vendored zstd smoke test: proves the library links and round-trips before
    // the chunk format starts depending on it (ADR-0017 codec 1).
    const zstd_test_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    addInputIncludes(b, zstd_test_mod, inputs);
    zstd_test_mod.addCSourceFiles(.{ .root = b.path(inputs.zstd_root), .files = inputs.zstd_sources, .flags = inputs.flags });
    zstd_test_mod.addCSourceFiles(.{ .root = b.path("tests"), .files = &.{"test_zstd.c"}, .flags = c_flags });
    const zstd_tests = b.addExecutable(.{ .name = "zstd-tests", .root_module = zstd_test_mod });
    const run_zstd = b.addRunArtifact(zstd_tests);
    test_step.dependOn(&run_zstd.step);
    test_step.dependOn(&run_sha.step);
    test_step.dependOn(&run_zip.step);
    test_step.dependOn(&run_zip_extract_list.step);
    test_step.dependOn(&run_ed.step);
    test_step.dependOn(&run_sig.step);
    test_step.dependOn(&run_set.step);
    test_step.dependOn(&run_table.step);
    test_step.dependOn(&run_io.step);
    test_step.dependOn(&run_store.step);
    test_step.dependOn(&run_store_consistency.step);
    test_step.dependOn(&run_snapshot.step);
    test_step.dependOn(&run_sql.step);
    test_step.dependOn(&run_sql_compact.step);
    test_step.dependOn(&run_sql_join_plan.step);
    test_step.dependOn(&run_align.step);
    test_step.dependOn(&run_object_refs.step);
    test_step.dependOn(&run_region_map.step);
    test_step.dependOn(&run_composition.step);
    test_step.dependOn(&run_set_codec.step);
    test_step.dependOn(&run_volume_plan.step);
    test_step.dependOn(&run_volume_publish.step);
    test_step.dependOn(&run_history_restore.step);
    test_step.dependOn(&run_pool_refs.step);
    test_step.dependOn(&run_export_plan.step);
    test_step.dependOn(&run_export_clean.step);
    test_step.dependOn(&run_index_codec.step);
    test_step.dependOn(&run_index_reader.step);
    test_step.dependOn(&run_index_merge.step);
    test_step.dependOn(&run_index_mount.step);
    test_step.dependOn(&run_text_analysis.step);
    test_step.dependOn(&run_ed_zig.step);

    // The manifest reader itself is tested from the same `zig build test`
    // entry, including a duplicated entry in a copy of this manifest.
    const manifest_reader = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .root_source_file = b.path("build_manifest.zig"),
    });
    const manifest_test_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .root_source_file = b.path("tests/test_build_manifest.zig"),
    });
    manifest_test_mod.addImport("build_manifest", manifest_reader);
    const manifest_tests = b.addTest(.{
        .root_module = manifest_test_mod,
    });
    const run_manifest_tests = b.addRunArtifact(manifest_tests);
    // The Zig test reads the manifest itself; declare it as a run input so a
    // cached test result is not reused after the manifest changes.
    run_manifest_tests.addFileInput(b.path("build-manifest.json"));
    run_manifest_tests.setCwd(b.path("."));
    test_step.dependOn(&run_manifest_tests.step);
    const manifest_step = b.step("manifest-test", "Run component build-manifest parser and duplicate-entry tests");
    manifest_step.dependOn(&run_manifest_tests.step);
}

fn loadInputs(b: *std.Build, target: std.Build.ResolvedTarget) Inputs {
    const manifest_path = b.root.joinString(b.allocator, "build-manifest.json") catch @panic("out of memory");
    // The configure phase reads this file directly, so declare it as a build
    // input: changing, adding or deleting it must re-run configure even when
    // the Zig cache already contains an earlier graph.  Without this, adding a
    // source to the manifest could silently reuse the old source list.
    b.dependOnFileContents(b.path("build-manifest.json"));
    const bytes = std.Io.Dir.cwd().readFileAlloc(b.graph.io, manifest_path, b.allocator, .limited(bm.max_bytes)) catch |err| {
        std.process.fatal("error: component build manifest '{s}' is missing or unreadable: {s}", .{ manifest_path, @errorName(err) });
    };
    const manifest = bm.parse(b.allocator, bytes) catch |err| {
        std.process.fatal("error: component build manifest '{s}' is invalid: {s}", .{ manifest_path, @errorName(err) });
    };
    const platform = manifest.platformFor(target.result.os.tag);
    return .{
        .sources = concatStrings(b.allocator, manifest.sources, platform.sources),
        .zstd_root = manifest.zstd_root,
        .zstd_sources = concatStrings(b.allocator, manifest.zstd_sources, platform.zstd_sources),
        .include_paths = concatStrings(b.allocator, manifest.include_paths, platform.include_paths),
        .flags = concatStrings(b.allocator, manifest.flags, platform.flags),
        .zig_objects = manifest.zig_objects,
    };
}

fn concatStrings(allocator: std.mem.Allocator, base: []const []const u8, extra: []const []const u8) []const []const u8 {
    if (extra.len == 0) return base;
    var out = std.ArrayList([]const u8).empty;
    out.appendSlice(allocator, base) catch @panic("out of memory");
    out.appendSlice(allocator, extra) catch @panic("out of memory");
    return out.toOwnedSlice(allocator) catch @panic("out of memory");
}

fn addInputIncludes(b: *std.Build, module: *std.Build.Module, inputs: Inputs) void {
    for (inputs.include_paths) |path| module.addIncludePath(b.path(path));
}

fn cTest(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    inputs: Inputs,
    extra_objects: []const *std.Build.Step.Compile,
    test_file: []const u8,
    name: []const u8,
) *std.Build.Step.Compile {
    const c_flags = &.{ "-fno-sanitize=all", "-std=c99" };
    const module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addInputIncludes(b, module, inputs);
    module.addCSourceFiles(.{ .root = b.path("."), .files = inputs.sources, .flags = inputs.flags });
    module.addCSourceFiles(.{ .root = b.path(inputs.zstd_root), .files = inputs.zstd_sources, .flags = inputs.flags });
    module.addCSourceFiles(.{ .root = b.path("tests"), .files = &.{test_file}, .flags = c_flags });
    const exe = b.addExecutable(.{ .name = name, .root_module = module });
    for (extra_objects) |object| {
        exe.root_module.addObject(object);
    }
    return exe;
}
