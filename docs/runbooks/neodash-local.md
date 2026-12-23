# NeoDash on a laptop (unmaintained, local only)

NeoDash is a dashboard builder for Neo4j. Its README says it is no longer maintained (last release 2.4.11, August
2025). Use it only on your own machine, against a local map such as `just demo`'s, never in front of a deployed
reader ([0008](../decisions/0008-no-own-ui-yet.md)).

Its image is published for linux/amd64 only:

```bash
docker buildx imagetools inspect neo4jlabs/neodash     # Platform: linux/amd64
```

On an arm64 machine (Apple Silicon), ask for that platform; the engine emulates it (colima and Docker Desktop ship
QEMU emulation):

```bash
docker run -it --rm --platform linux/amd64 --label io.sokanzu.local=neodash -p 127.0.0.1:5005:5005 neo4jlabs/neodash
```

Open http://127.0.0.1:5005 and connect to `bolt://127.0.0.1:17687` (user `neo4j`, password `sokanzu-demo` for the
demo). Stop it with Ctrl-C; `--rm` removes it.
