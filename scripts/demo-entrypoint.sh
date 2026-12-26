#!/bin/sh
#
# Starts the proxy in the hosted demo's image; see deploy/Dockerfile.
set -eu

AUDIT_DIR="${DEMO_AUDIT_DIR:-/data/audit}"
KEEP_DAYS=30
IN_USE_MINUTES=$((24 * 60))
# Of a 1 GiB share: this much from earlier runs, plus RUN_KIB for each of two
# overlapping containers, leaves room for the budget database. A full share stops
# every call, because neither the charge nor the audit record can be written.
KEEP_KIB="${DEMO_AUDIT_KEEP_KIB:-$((256 * 1024))}"
RUN_KIB="${DEMO_AUDIT_RUN_KIB:-$((256 * 1024))}"

mkdir -p "$AUDIT_DIR"

# Refused calls are audited but not charged to a budget, so the budgets do not
# bound this directory. Oldest first, until what is left fits.
#
# Never a log written to in the last day: it may belong to a proxy that is still
# running, which would go on writing to a deleted file. If those alone take too
# much space they stay, and a full share stops calls rather than losing records.
find "$AUDIT_DIR" -name '*.jsonl' -mtime "+$KEEP_DAYS" -exec rm -f {} +
while [ "$(du -sk "$AUDIT_DIR" | cut -f1)" -gt "$KEEP_KIB" ]; do
  # The names are written below, without spaces, so parsing ls is safe.
  # shellcheck disable=SC2012
  oldest="$(find "$AUDIT_DIR" -name '*.jsonl' -mmin "+$IN_USE_MINUTES" -exec ls -tr {} + | head -n 1)"
  [ -n "$oldest" ] || break
  echo "demo-entrypoint: removing $oldest, the audit logs take too much space" >&2
  rm -f "$oldest"
done

# One run cannot fill the share either. Past this size writing fails, and the
# proxy refuses calls it cannot audit until the next start. The signal is ignored
# because it would kill the proxy instead. ulimit counts blocks of 512 bytes.
trap '' XFSZ
ulimit -f $((RUN_KIB * 2))

# A file per start. While a new version replaces a running one both are writing,
# and on one shared file they would overwrite each other's lines. The time is for
# a container restarted in place, which must not reopen a file that is full.
GUARDRAILS_AUDIT="$AUDIT_DIR/$(hostname)-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
export GUARDRAILS_AUDIT
exec mcp-guardrails "$@"
