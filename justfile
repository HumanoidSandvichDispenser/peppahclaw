set positional-arguments

# The intermediate build files, in the main repository's .dev/, found through git's common
# directory so a jj workspace under .workspaces/ shares them too: every checkout compiles
# the dependencies once. Only one cargo builds there at a time; a second waits for the
# lock. The finished binaries stay in each checkout's own backend/target, so a workspace
# never runs another's build.
cargo_build_dir := `echo "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/.dev/cargo-build"`
backend_dir := justfile_directory() / "backend"

# List the recipes.
default:
    @just --list

# Fail early when mold isn't installed: the backend always links with it.
mold:
    @command -v mold >/dev/null || { echo "mold isn't installed" >&2; exit 1; }

cargo *args: mold
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_BUILD_BUILD_DIR="${CARGO_BUILD_BUILD_DIR:-{{cargo_build_dir}}}"
    export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-fuse-ld=mold"
    cd "{{backend_dir}}"
    cargo "$@"

# Build the backend.
build *args:
    just cargo build "$@"

# Test the backend.
test *args:
    just cargo test "$@"
