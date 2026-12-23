# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

- `just setup`, then `just test-all` and `just lint` must pass. CI runs the same, plus a secret scan and an image
  build for both architectures.
- A new path query is a file in `src/sokanzu/queries/` with `// title:`, `// severity:` and `// regression:` header
  lines, a real-Neo4j test in `tests/`, and, when it helps, a case in the demo map (`demo/graph.cypher`).
- A change of behaviour that someone could disagree with gets a decision record in `docs/decisions/`.
- Never commit real data: no account ids, ARNs, hostnames, dumps, path files or pictures of a real environment. Use
  the fake accounts `111111111111`, `222222222222` and `333333333333` and `example` names.
- By contributing you agree that your contribution is licensed under Apache-2.0.
