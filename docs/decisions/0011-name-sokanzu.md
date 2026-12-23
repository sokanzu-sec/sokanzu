# 0011. The name Sōkanzu (相関図), `sokanzu` in identifiers

Status: Accepted

## Context

The project was first built under a descriptive working name, "attack paths". That names the concept, not the tool,
and collides with other products' features of the same name.

## Decision

Sōkanzu (相関図, "correlation diagram"): the Japanese word for a chart of how the people or things in a story
relate, which is what the map is for findings. Display name "Sōkanzu (相関図)"; ASCII `sokanzu` in every identifier
(package, image, namespace, roles, buckets, DefectDojo product and report type `Sokanzu`). "Attack path" keeps
naming the concept.

## Consequences

Identifiers never carry the macron or the kanji, so nothing breaks on ASCII-only systems.
