#!/usr/bin/env bash
# Regenerate the hash-locked CI requirement sets under ci/ (Sonar githubactions:S8544).
#
# Every `pip install` in .github/workflows installs from one of these files with
# `--require-hashes --only-binary=:all:`, so CI resolves exactly the wheels recorded here and
# never runs a package's build script. The sets are universal (one file serves the 3.11 and
# 3.15 test legs and every platform) and are resolved for requires-python's floor.
#
# Run after changing pyproject.toml's dependencies or extras, or to take newer releases:
#   bash scripts/lock-ci.sh
set -euo pipefail

cd "$(dirname "$0")/.."

compile() {
  uv pip compile --universal --generate-hashes --python-version 3.11 --quiet "$@"
}

compile ci/requirements-tooling.in -o ci/requirements-tooling.txt
compile ci/requirements-build.in -o ci/requirements-build.txt
compile ci/requirements-audit.in -o ci/requirements-audit.txt
compile ci/requirements-codegen.in -o ci/requirements-codegen.txt
compile pyproject.toml --extra dev --extra fastapi --extra django -o ci/requirements-dev.txt
compile pyproject.toml ci/requirements-docs.in --extra fastapi --extra django \
  -o ci/requirements-docs.txt
