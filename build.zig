//! The build graph. The unit tests run from the repo root, since the layer check
//! reads src/. The e2e tests see vent only as the `vent` module and drive real
//! `basalt kernel` processes: the binary named by `VENT_BASALT`, else `basalt` on
//! the PATH.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Omit debug info from the binary") orelse false;

    const opts = b.addOptions();
    opts.addOption([]const u8, "version", @import("build.zig.zon").version);

    const exe_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .unwind_tables = if (optimize != .Debug) .none else null,
    });
    exe_module.addOptions("build_options", opts);
    const exe = b.addExecutable(.{ .name = "vent", .root_module = exe_module });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    const run_step = b.step("run", "Run the vent CLI");
    run_step.dependOn(&run_cmd.step);

    const filters = b.option([]const []const u8, "test-filter", "Run only the tests whose names contain this text (repeatable)") orelse &.{};

    const unit_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    unit_module.addOptions("build_options", opts);
    const use_llvm = b.option(bool, "llvm", "Build the tests with LLVM, which `--fuzz` needs for its coverage") orelse false;
    const unit_tests = b.addTest(.{ .root_module = unit_module, .filters = filters, .use_llvm = if (use_llvm) true else null });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    run_unit_tests.setCwd(b.path("."));

    const vent_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    vent_module.addOptions("build_options", opts);
    const e2e_tests = b.addTest(.{
        .filters = filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/e2e/run_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "vent", .module = vent_module }},
        }),
    });
    const run_e2e_tests = b.addRunArtifact(e2e_tests);
    run_e2e_tests.setCwd(b.path("."));
    run_e2e_tests.has_side_effects = true;

    const unit_step = b.step("test-unit", "Run the unit tests in src/");
    unit_step.dependOn(&run_unit_tests.step);
    const e2e_step = b.step("test-e2e", "Run the end-to-end tests in tests/e2e/ against real basalt kernels");
    e2e_step.dependOn(&run_e2e_tests.step);
    const test_step = b.step("test", "Run the unit and end-to-end tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_e2e_tests.step);
}
