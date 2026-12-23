# Engine, inbox, prover

The question that started this note: if DefectDojo does not query the graph, what is Sōkanzu for? The answer is a
split of jobs, the same one a logging stack has:

| Logging world | Security world | Job |
|---|---|---|
| log shipper | Cartography + facts | collect |
| log store | Neo4j (the Sōkanzu graph) | store and answer any question |
| the store's explore UI | Neo4j Browser | raw exploration |
| live dashboards | (none yet) | live views over the store |
| alert rules | named Cypher queries | fixed questions on a schedule |
| alert → ticket | DefectDojo | someone owns and fixes it |

DefectDojo is the inbox, not the dashboard. It never queries the graph; it holds copies of the rows the queries
produce. Sōkanzu is the engine: only it knows how things connect. Strix is the prover: it tries the weakness on
staging and returns proof or nothing.

**Why not an own graph UI now.** Every UI over this graph is a new way to read a map of how to break in. The people
who must act already use DefectDojo, so each finding gets a code-drawn path picture there. Engineers explore with
Neo4j Browser. Build more only when a workflow needs it. NeoDash is no longer maintained, and the community Grafana
plugin for Neo4j had not been updated in a long time; neither should stand in front of the identity map.

**Anecdote: the picture that could not be replaced.** DefectDojo's API can add a file to a finding but not delete or
replace one. The first idea was a job that deletes old pictures in DefectDojo's database. The better idea: make the
picture a pure function of the path (pods drawn by kind, no timestamps, a fixed layout) and upload only when its
hash is new. Pod churn no longer changes the picture, and a changed path is a new finding anyway. When you cannot
update a thing, make it never need an update.
