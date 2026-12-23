#!/bin/bash
# The read-only Neo4j reader (docs/decisions/0003-neo4j-community-ce-2.md).
#
# The init container (`sokanzu fetch-dump`) put the newest map in $DUMP_DIR/neo4j.dump; it fails before the
# first sync, because read-only Neo4j cannot create an empty database. Load the dump, set the
# password, and run with server.databases.default_to_read_only, so the graph refuses every write, for
# every user (Community has no roles).
set -euo pipefail

DUMP_DIR=${DUMP_DIR:-/dump}

neo4j-admin database load neo4j --from-path="$DUMP_DIR" --overwrite-destination=true

# Only takes effect on a new system database, which an emptyDir always is.
neo4j-admin dbms set-initial-password "$NEO4J_PASSWORD"
unset NEO4J_PASSWORD

exec neo4j console
