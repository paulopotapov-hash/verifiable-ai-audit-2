# Architecture — Verifiable AI Audit Infrastructure

Status: **Phase 1 (design)**. This document describes the target architecture. The `audit/` module already implements a working, tested core of this (canonicalization, hashing, Merkle batching, pluggable anchoring, tamper detection) — see "What's already built" below. This document is what the next phases build *on top of*, not a from-scratch redesign.

## 1. Executive architecture overview

The system makes AI execution records **tamper-evident** and **independently verifiable**, without claiming they're immutable or that they guarantee the records were true when written. It does this by:

1. Emitting structured, versioned audit events from an LLM governance middleware (request metadata, guardrail decisions, tool calls, cache hits — never raw prompt/response content).
2. Canonicalizing and hashing each event deterministically.
3. Batching event hashes into a Merkle tree per time/count window.
4. Anchoring only the Merkle root on a public blockchain testnet.
5. Exposing a verification path (CLI + API) that anyone — including someone who does not trust the application that produced the events — can run to confirm a specific event's integrity.

The blockchain's job in this system is narrow and specific: **be an external, append-only clock and bulletin board that the log operator does not control.** It is not a database, not a compute layer, and not where any application data lives.

## 2. System architecture diagram

```mermaid
flowchart TD
    A[AI Application / Agent] --> B[LLM Governance Middleware]
    B --> C[Structured Audit Events]
    C --> D[Canonicalization]
    D --> E[Cryptographic Hashing]
    E --> F[Off-chain Event Store<br/>JSONL now, Postgres later]
    E --> G[Merkle Tree / Batch Commitment]
    G --> H[Blockchain Anchor]
    H --> I[Public Testnet<br/>e.g. Ethereum Sepolia]

    J[Verifier<br/>CLI / API] -->|1 fetch event| F
    J -->|2 recompute hash| E
    J -->|3 fetch proof + root| G
    J -->|4 read anchored root| I
    J --> K{Roots match<br/>+ proof valid?}
    K -->|yes| L[VERIFIED]
    K -->|no| M[VERIFICATION FAILED]

    style I fill:#2E5395,color:#fff
    style L fill:#2e7d32,color:#fff
    style M fill:#c62828,color:#fff
```

The verifier is drawn as a separate box deliberately: it must be runnable by someone with **zero trust** in the application (`A`–`H`), using only the off-chain event store (which they audit independently) and the public chain (`I`), which nobody controls unilaterally.

## 3. Threat model

| # | Threat | Attacker capability assumed | Does this system defend against it? |
|---|---|---|---|
| T1 | Log operator retroactively edits/deletes a past event to hide an incident | Full write access to the off-chain event store, *after* the batch was anchored | **Yes** — recomputing the batch's Merkle root from the edited store no longer matches the anchored root. |
| T2 | Log operator writes a false event *at the time of logging* | Full control of the application at write time | **No.** Anchoring proves a value existed at time T; it says nothing about whether that value was true. This is the single most important line in this whole document. |
| T3 | Attacker with network access intercepts/modifies events in transit | Man-in-the-middle between app and event store | Partially — TLS to the event store handles transport; the hash chain / Merkle batching handles detecting it *after* the fact if it did land in the store. |
| T4 | Attacker replays an old, previously-valid event to inflate counts or hide a gap | Write access to the event store | Needs a monotonic per-tenant sequence number + duplicate `event_id` rejection (Phase 3/10) — **not yet implemented**, flagged as a real gap. |
| T5 | Blockchain RPC provider is compromised or lies about chain state | Control of the RPC endpoint used for verification | Mitigated by verifiers being free to use *any* RPC endpoint or run their own node — the chain's consensus, not any single RPC provider, is the actual trust root. Not fully mitigated in this repo yet (single hardcoded RPC per environment). |
| T6 | Private key used to submit anchor transactions is leaked | Access to `AUDIT_PRIVATE_KEY` | Contained by scope: that key can only call `anchor()`, which (currently) has no access control, so a leaked key at worst lets an attacker anchor *extra* garbage roots, not forge history or spend beyond gas. Documented as a reason to add access control (`onlyOwner`) later. |
| T7 | Sensitive data (PII, secrets, raw prompts) ends up on-chain | Careless integration by whoever wires the middleware to this system | Structural mitigation: `AuditLogEntry` has no field for raw content, and only hashes ever reach the anchor. This is a schema-level guarantee, not a runtime check — see Section 5. |
| T8 | Denial of service via flooding the event store with junk events | Ability to call the ingestion path | Not yet addressed — no rate limiting exists yet. Flagged for Phase 11. |

## 4. Trust boundaries

```
┌─────────────────────────────────────────────┐
│ TRUSTED (by the verifier, by definition)      │
│   Public blockchain testnet                    │
│   The verification algorithm itself (open code) │
└─────────────────────────────────────────────┘
┌─────────────────────────────────────────────┐
│ NOT TRUSTED by an independent verifier          │
│   The application / AI agent                     │
│   The off-chain event store                       │
│   The log operator                                  │
│   Any single RPC provider (only the chain itself)     │
└─────────────────────────────────────────────┘
```

The entire design exists to move as much as possible from the bottom box to the top box. Everything in the bottom box is where "tamper-evident, not immutable" actually lives — see T2 above.

## 5. Security assumptions

- SHA-256 remains collision-resistant for the life of this system (standard assumption; if it breaks, so does most of the internet's PKI, not just this).
- The chosen testnet's finality is sufficient before a batch is treated as anchored (a few block confirmations; testnets can reorg more than mainnet — documented risk, not solved here).
- Canonicalization is deterministic and versioned (`schema_version`), so a future format change never silently changes the hash of past events.
- The private key holder is honest **at write time** for events not to be forged (see T2) — the system does not and cannot solve this; it solves *retroactive* tampering only.
- Off-chain storage (wherever `AuditLogEntry` records live — currently JSONL, later Postgres) has its own access control and backup; this system assumes that layer exists and is someone else's job to secure, and only adds the tamper-evidence layer on top.

## 6. Data-flow description — what goes where

| Data | Off-chain event store | Merkle tree (in-memory/DB) | Blockchain |
|---|---|---|---|
| Raw prompt / response content | ❌ Never stored here at all | ❌ | ❌ |
| PII, secrets, API keys | ❌ Never stored here at all | ❌ | ❌ |
| `event_id`, `trace_id`, `timestamp`, `event_type` | ✅ | — (hashed into leaf) | ❌ |
| Guardrail decision (`action`, `guardrail` name) | ✅ | — (hashed into leaf) | ❌ |
| `input_hash` / `output_hash` (hash of prompt/response, computed by the *caller*, before this system ever sees the raw content) | ✅ | — (hashed into leaf) | ❌ |
| Per-event hash (leaf) | ✅ (derivable, may be cached) | ✅ | ❌ |
| Merkle root of a batch | ✅ (recorded alongside batch range) | ✅ | ✅ (this is the *only* thing that reaches the chain) |
| Anchor receipt (tx hash, block, timestamp) | ✅ | — | ✅ (public, by definition) |

The one-line summary that belongs at the top of every README for this kind of system: **the chain only ever sees a 32-byte number. Everything with actual content stays off-chain, under whatever access control the operator runs.**

## 7. Technology choices — and what's justified vs. deferred

| Choice | Status | Justification |
|---|---|---|
| Python 3.12, pytest | ✅ built | Matches the rest of the portfolio (LLM Middleware, Local AI Agent) — consistency has real value across a portfolio, not just per-project. |
| SHA-256 for hashing | ✅ built | Boring, standard, hardware-accelerated, no reason to pick anything more exotic here. |
| Binary Merkle tree, Bitcoin-style odd-node duplication | ✅ built | Well-understood, widely audited construction — reusing it is the correct call for something whose entire job is being trustworthy (a novel tree structure would need its own security review). |
| `web3.py` + Ethereum Sepolia testnet | ✅ built (mocked in tests) | Free, well-documented, huge tooling ecosystem (Remix, faucets, block explorers) — the easiest real chain to demo against. Not yet exercised against the live network in this environment (no outbound RPC access here — see Limitations). |
| Solidity minimal contract | ✅ built | `anchor(bytes32)` + `isAnchored()` — deliberately does nothing else; a bigger contract is a bigger attack surface for no benefit here. |
| JSONL event store | ✅ built (MVP) | Zero setup, human-readable, good enough for a portfolio demo. **Deferred:** Postgres for anything beyond a demo (concurrent writers, querying by `trace_id`, real retention policies). |
| Redis | ⏸️ deferred | Only relevant once there's an ingestion queue worth decoupling (Phase 9/10 territory) — adding it now would be infrastructure with nothing real for it to do yet. |
| FastAPI verification API | ⏸️ deferred | The CLI (`demo.py`, extended into a real `verify` command) is the right first surface — an HTTP API is additive once the verification logic itself is solid, not a prerequisite for it. |
| Prometheus metrics, structured JSON logs | ⏸️ deferred | Real value once there's a long-running service to observe; premature on a batch-oriented CLI/demo. |
| Hypothesis (property-based tests) | 🟡 worth adding early | Genuinely cheap and high-value here specifically: "for any event, verify(hash(event)) == true; for any modified event, verification == false" is exactly the kind of property Hypothesis is built for. Recommended for the next phase, unlike most of the "deferred" row above. |

## 8. Repository structure — right-sized, not maximal

The 23-section spec's `src/{api,domain,audit,crypto,merkle,blockchain,governance,verification,storage,agents,observability}/` layout is the right shape *if this becomes a multi-service product*. For a single-developer portfolio repo, that many empty-ish packages reads as scope-signaling, not architecture. Proposed structure — same ideas, flat enough that every file has real content:

```
verifiable-ai-audit/
├── audit/
│   ├── log_entry.py       # canonical event schema + hashing        (✅ built, upgrade in Phase 3)
│   ├── logger.py           # off-chain event store (JSONL now)       (✅ built)
│   ├── merkle.py             # tree, proofs, verification              (✅ built)
│   ├── batcher.py              # batching + orchestration                (✅ built)
│   └── anchors/
│       ├── base.py               # AnchorProvider interface                (✅ built)
│       ├── local_chain.py          # dependency-free fallback                 (✅ built)
│       └── ethereum_testnet.py       # real chain adapter                      (✅ built)
├── contracts/
│   └── AuditAnchor.sol                 # minimal on-chain contract                (✅ built)
├── verify.py                              # CLI: verify-audit-event <id>            (Phase 8, not yet built)
├── simulate_tampering.py                    # CLI security demo                        (Phase 10, not yet built)
├── demo.py                                    # end-to-end happy-path + tamper demo      (✅ built)
├── tests/
│   ├── test_*.py (unit)                          (✅ built — 42 tests)
│   ├── property/                                   # Hypothesis tests            (Phase 11, recommended)
│   └── security/                                     # explicit adversarial tests    (Phase 11)
├── docs/
│   ├── ARCHITECTURE.md (this file)
│   └── THREAT_MODEL.md
├── README.md
└── SECURITY.md                                          (Phase 14)
```

`governance/`, `agents/` (full tracing graph), `observability/`, a real `api/` service, and a database layer are real Phase 9–15 work, deliberately not scaffolded as empty folders now — an empty `governance/` package with no code is worse for a portfolio than not having the folder at all.

## 9. Definition of "done" — per layer, not one global bar

- **Core integrity (Phases 1–8):** "done" = the demo script's tamper scenario (modify a stored event → re-run verification → it fails, on both the local anchor and a real Sepolia deployment) runs correctly and is covered by tests. **This is the centerpiece and the bar that actually matters for a portfolio.**
- **Agent tracing (Phase 9):** "done" = a `trace_id` groups a real multi-step agent run (reusing the Local AI Agent's ReAct loop) into one reconstructable graph, with a test proving reconstruction from stored events matches the actual execution order.
- **Governance (Phase 10):** "done" = at least one real policy (e.g. "block tool call if not on an allowlist") that itself emits an auditable `POLICY_DECISION` event, with a test that a blocked action produces exactly that event.
- **Everything else in the 23-section spec** (Postgres, Redis, Prometheus, docker-compose, 7 markdown docs, full REST API): explicitly **not** part of "done" for a portfolio-scoped version of this project — see Section 10.

## 10. Risks and trade-offs

- **Biggest real risk: scope collapse.** The full spec is enterprise-product-sized. Attempting all 14 phases risks ending with 20% of everything half-working instead of 100% of the core done well. Recommendation below addresses this directly.
- **Batch-size trade-off** (already discovered empirically while building the core): larger batches cost less to anchor but make a single tampered entry invalidate verification of the *whole* batch, not just that entry — smaller batches cost more in transactions but localize damage. No universally correct answer; needs to be a configuration choice, documented, not hidden.
- **Testnet realism gap:** everything here is tested against a mocked `web3.py` in this environment (no outbound blockchain RPC access from this sandbox). A real Sepolia deployment is real work someone has to actually run and confirm — flagged honestly rather than glossed over.
- **"Verifiable AI" branding risk:** the name invites people to assume more than the system delivers (see T2). Every piece of user-facing copy (README, CLI output) has to keep repeating "tamper-evident, not a truth oracle" or this becomes misleading marketing, not engineering.

---

## What's already built (as of this session)

Canonicalization + hashing (`log_entry.py`), Merkle tree with inclusion proofs (`merkle.py`), the `AnchorProvider` abstraction with two working implementations — a dependency-free local hash-chain and a real Ethereum-testnet adapter via `web3.py` (`anchors/`), batching + end-to-end verification (`batcher.py`), a minimal audited Solidity contract (`contracts/AuditAnchor.sol`), and a working demo (`demo.py`) that anchors a batch, proves an entry genuine, tampers with it, and shows verification correctly fail. **42 automated tests**, including an explicit adversarial test for the exact "delete an incident from the log after anchoring" scenario from Threat T1.

## Recommendation — what to actually do next

Given this is a portfolio piece (not a funded infra team), I'd prioritize, in order:
1. **`verify.py` CLI** (Phase 8) — turns the existing logic into the "VERIFIED / VERIFICATION FAILED" user-facing output the spec describes. High value, cheap, uses only what's already built.
2. **Hypothesis property tests** (Phase 11, partial) — "for any event, tampering breaks verification" as a property test is a strong, cheap addition on top of existing unit tests.
3. **Canonical event schema upgrade** (Phase 3/4) — add `schema_version`, `trace_id`, `parent_event_id`, `sequence_number` to `AuditLogEntry` so it can represent an agent trace, not just isolated requests. Real value, contained scope.
4. **One real agent trace demo** (Phase 9, narrow) — wire this into the Local AI Agent's ReAct loop for one concrete example, not a general tracing API.
5. Everything else in Sections 10–19 of the original spec (Postgres, Redis, Prometheus, policy engine, docker-compose, 5 more markdown docs): **I'd explicitly leave these out of this portfolio version**, and say so plainly in the README, rather than build shallow stubs of all of them.

Tell me which of 1–4 to actually build next (or push back if you disagree with this prioritization) — I'll do Phase-by-phase from there, as instructed, not dump everything at once.
