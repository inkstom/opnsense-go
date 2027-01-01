#!/usr/bin/env bash
# Print the Go packages the integration tests must cover for HEAD compared with <base> (default
# origin/main): ./... when go.mod, core code or the test harness changed, else the packages whose
# Go files or schema/<name>.yml changed, else nothing. Reasons go to stderr.
# Used by go-test-pr.yml and .gitea/workflows/acceptance.yml.
set -euo pipefail
changed=$(git diff --name-only "${1:-origin/main}"...HEAD)

full() { echo "$1: running full suite" >&2; echo ./...; exit 0; }

if grep -qE '^go\.(mod|sum)$' <<<"$changed"; then full "go.mod/go.sum changed"; fi
# The harness decides what "passing" means, and holds no Go code.
if grep -qE '^(scripts/|\.gitea/workflows/|\.github/workflows/(go-test-(pr|reusable)|build-opnsense-image-reusable)\.yml)' <<<"$changed"; then
  full "test harness changed"
fi
go_files=$(grep '\.go$' <<<"$changed" || true)
if [ -z "$go_files" ]; then echo "No Go files changed: skipping tests" >&2; exit 0; fi
if grep -qE '^(pkg/api/|pkg/errs/|pkg/opnsense/|internal/)' <<<"$go_files"; then full "core files changed"; fi
pkgs=$( { grep '^pkg/' <<<"$go_files" | cut -d/ -f2
          grep -E '^schema/.*\.yml$' <<<"$changed" | sed 's|^schema/\(.*\)\.yml$|\1|'; } \
        | sort -u | sed 's|^|./pkg/|; s|$|/...|' | paste -sd' ' - || true)
if [ -z "$pkgs" ]; then echo "No relevant packages detected: skipping tests" >&2; exit 0; fi
echo "Changed packages: $pkgs" >&2
echo "$pkgs"
