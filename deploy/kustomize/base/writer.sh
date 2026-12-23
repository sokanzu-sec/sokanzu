#!/bin/bash
# The Neo4j writer of the daily sync pod (docs/decisions/0003-neo4j-community-ce-2.md).
#
# Runs Neo4j Community on an emptyDir, listening on 127.0.0.1 only, so the only client is the sync
# container of the same pod. When the sync writes $HANDOFF/synced, stop Neo4j and dump the database
# (Community dumps offline only), then write $HANDOFF/dumped for the sync to upload. When the sync
# writes $HANDOFF/failed instead, stop and fail: nothing is uploaded.
set -euo pipefail

HANDOFF=${HANDOFF_DIR:-/handoff}

fail() {
  echo "writer: $*" >&2
  touch "$HANDOFF/writer-failed"
  exit 1
}

neo4j console &
neo4j_pid=$!

while [ ! -e "$HANDOFF/synced" ] && [ ! -e "$HANDOFF/failed" ]; do
  kill -0 "$neo4j_pid" 2>/dev/null || fail "Neo4j exited before the sync finished"
  sleep 5
done

kill -TERM "$neo4j_pid"
wait "$neo4j_pid" || true

[ -e "$HANDOFF/failed" ] && fail "the sync failed; no dump"

neo4j-admin database dump neo4j --to-path="$HANDOFF" || fail "neo4j-admin database dump failed"
touch "$HANDOFF/dumped"
echo "writer: dumped $(stat -c %s "$HANDOFF/neo4j.dump") bytes"
