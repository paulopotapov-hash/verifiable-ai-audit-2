# Contributing

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v
python demo.py
```

All 141 tests should pass, and `python demo.py` should complete without
error, before you change anything — that's your baseline.

## Before opening a PR

```bash
ruff check audit tests api verify.py demo.py scripts --line-length=120
pytest -v
```

Both have to be clean. If you touched `contracts/AuditAnchor.sol`, see
`scripts/compile_contract.md` to recompile and update
`contracts/compiled/AuditAnchor.json`, and re-run
`tests/test_audit_anchor_contract.py` (uses `eth-tester` — a real local
EVM, not a mock — so this actually exercises the compiled bytecode).

## What earns a place in this repo, and what doesn't

This project has a specific, stated scope (see `docs/ARCHITECTURE.md`
§10 "Risks and trade-offs" — "biggest real risk: scope collapse"). Before
adding a new dependency, service, or abstraction, ask: does this make the
core guarantee (tamper-evident, independently verifiable audit events)
stronger, or is it infrastructure for its own sake? A PR that adds a new
`AnchorProvider` implementation, closes a documented gap in `SECURITY.md`,
or adds a missing test is an easy yes. A PR that adds a new database
backend "for flexibility" with no concrete need driving it is the kind of
scope creep this project has explicitly tried to avoid — see the
disagreement-and-resolution documented at the top of `docs/ARCHITECTURE.md`
for why.

## Every new capability needs

1. A test that fails without the change and passes with it.
2. An honest line in the relevant doc (`SECURITY.md` if it touches a
   threat, `docs/ARCHITECTURE.md` if it touches the design, the module's
   own docstring either way) — including what it does *not* do, if
   that's non-obvious.
