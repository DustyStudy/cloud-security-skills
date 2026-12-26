# Contributing

```bash
pip install --require-hashes -r requirements-dev.txt
bash scripts/check.sh   # ruff, then the tests; CI's `Validate skills` job runs this and shellcheck
claude plugin validate .
```

The tests check the manifests, skill frontmatter, relative links, hidden content, and that
every catalog entry has all of its fields, an ATT&CK link and well-formed NIST IDs.

In Claude Code cloud sessions, a Stop hook (`.claude/hooks/on-stop.sh`) runs
`scripts/check.sh` before Claude finishes and sends failures back to it. `REVIEW.md` sets
the rules for Claude Code Review, and `.github/CODEOWNERS` marks the risky paths.
