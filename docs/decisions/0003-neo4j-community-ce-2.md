# 0003. Neo4j Community, two instances: a pod-local writer and a read-only reader (CE-2)

Status: Accepted

## Context

The map is a crown jewel: every role, trust and route an attacker would want. The LLM and people must be able to
query it without being able to change it. Neo4j Community has no roles: "all users have implied administrator
privileges". Role-based access is an Enterprise (or managed-service) feature.

## Options

| Option | Boundary | Cost |
|---|---|---|
| CE-1: one Community instance, read-only by the MCP server's EXPLAIN check and NetworkPolicy | Weak: every user is admin; procedures can bypass an EXPLAIN check | Lowest |
| **CE-2: writer and reader, both Community** | Strong for graph data: the reader's database refuses every write, for every user | Two small workloads; the reader is up to a day old |
| Enterprise, self-hosted | Strong, standard | Commercial licence |
| Managed Neo4j | Strong | Per-GB-hour price; the map of your infrastructure leaves your accounts |
| A Community fork with extra features | Same as CE-1 (no RBAC) | A third-party plugin; Cartography on it unverified |

## Decision

CE-2 on Neo4j 5.26 LTS Community (the version Cartography tests against):

- The **writer** is a container in the nightly sync pod, listening on 127.0.0.1 only, without authentication. No
  other client can reach it by construction. Community dumps only a stopped database, so the writer has to stop
  anyway; the map is rebuilt from nothing each night, so it keeps no state.
- After a complete sync the writer stops and dumps; the dump goes to S3 and is the backup.
- The **reader** loads the newest dump at start and runs with `server.databases.default_to_read_only=true`. It is a
  StatefulSet of one, so the sync can restart exactly `neo4j-reader-0` with a Role that names that pod.
- Both read their whole configuration through `NEO4J_CONF`, so the image's `conf/` and the root filesystem stay
  read-only. No Helm chart: neither needs its volumes, clustering or services.

## Spike (Neo4j 5.26.35 Community)

| Check | Result |
|---|---|
| `default_to_read_only` refuses writes | Pass: CREATE, MERGE, SET, REMOVE, DETACH DELETE, CREATE INDEX and CALL {…} IN TRANSACTIONS all fail with "No write operations are allowed on this database"; ALTER DATABASE … READ WRITE is unsupported on Community. Residual as expected: CREATE USER on the system database succeeds |
| Only `apoc.meta.*` callable via `dbms.security.procedures.allowlist` | Pass (needed only by an MCP consumer; the reader loads no APOC today) |
| The official Neo4j MCP server, read-only mode, on the reader | Pass: only get-schema and read-cypher listed, both work, read-cypher rejects CREATE |
| Cypher network access from the read-only reader | Blocked only by `internal.dbms.cypher_ip_blocklist=0.0.0.0/0,::/0`. Without it, `LOAD CSV FROM 'http://…'` is a read and fetches the URL, so a query could carry graph data out. The public setting names fail strict config validation on 5.26 |
| Dump size and time | Two accounts in one region plus one cluster: thousands of nodes, tens of thousands of relationships, a dump of a few MB written in about 10 s and loaded in under 10 s |

## Consequences

- Read-only comes from the architecture, not a licence. Residual: a reader user is admin of the system database
  (can create users), not of graph data, and the reader is rebuilt from the dump every day.
- The reader is up to a day old: fine for a weekly reasoner.
- If a later Neo4j drops the internal blocklist setting, strict config validation stops the reader from starting
  instead of silently allowing network reads.
