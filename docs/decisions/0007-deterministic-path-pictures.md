# 0007. A path's picture is a pure function of its identity

Status: Accepted

## Context

People act in DefectDojo, so each finding should show its path. DefectDojo renders markdown without diagrams (no
Mermaid; `data:` URIs are stripped), accepts PNG but not SVG as a finding file and shows it as a thumbnail. Its API
(3.6) can add a finding file but has no route to delete or replace one; only the UI can. Re-attaching the picture on
every nightly run would pile up one file per finding per day.

The first idea was a job that deletes old pictures in DefectDojo's database. The better idea: when you cannot
update a thing, make it never need an update.

## Decision

- Each finding's description opens with the path as numbered steps (`` `Label` name -[TYPE]-> `Label` name ``), plain
  markdown, then every hop and edge with its graph id.
- path_picture.py draws a PNG from the row with the standard library only (the Cartography image has no Graphviz,
  Pillow or fonts; the glyphs are an embedded public-domain bitmap font): a box per node (label, name, the account
  of an AWS ARN), an arrow per edge (its type), fixed layout in row order, fixed colours.
- The picture depends on the path's identity only. A query cites one sample pod, node and instance of many, which
  churn while the path does not, so those are drawn by kind (`pods (any workload)`, `nodes`, `EC2 instances`). No
  counts, no dates. The queries pick the same grant statement, ServiceAccount and OIDC provider every run (lowest id).
- The file title is `sokanzu-path-<sha256 prefix>.png`, hashing width, height and raw RGB pixels (not the PNG bytes,
  which may differ between zlib builds). The uploader adds a picture only when the finding has no file of that
  title. Uploads come last in the run, so a failed upload fails the Job but never holds back the hints or the
  completeness baseline; the next run adds what is missing.

## Consequences

- An unchanged path never uploads a second picture. A changed path is a new finding key anyway (new finding, own
  picture; the old finding closes with its picture).
- A picture is superseded on the same finding only when something it shows changes while the key stays the same
  (a different grant statement, ServiceAccount or OIDC provider becoming the cited one). The old picture then stays
  next to the new one until someone deletes it in the UI.
- The picture holds graph facts only, never model text, and the map holds no Secret, so neither does the picture.
