# Security review

Format: Threat | Impact | Mitigation | Residual risk. This expands on
`docs/ARCHITECTURE.md`'s threat model (T1–T8) with concrete mitigations
and — the part that matters most — what's *left over* after each
mitigation. A security document that doesn't list residual risk is
marketing, not a security document.

| # | Threat | Impact | Mitigation (implemented) | Residual risk |
|---|---|---|---|---|
| 1 | Log operator retroactively edits/deletes a past event | Hides evidence of an incident (e.g. a blocked prompt-injection attempt) | Merkle batching + external anchor (`audit/batcher.py`, `audit/anchors/`); `verify_entry()`/`verify.py` detect it | None for *anchored* batches. Events not yet anchored have no external protection — see #8. |
| 2 | Log operator (or a fully compromised app) writes a false event at write time | A fabricated "everything was fine" record that's indistinguishable from a real one | **None, and none is possible.** Anchoring proves a value existed at time T, not that it was true. | This is not a residual risk to be reduced — it's a permanent, structural limitation. Documented prominently, not buried. |
| 3 | Event forgery: attacker without write access to the log store submits a fabricated event via whatever ingestion path exists | Injects false audit history without needing to compromise the log store itself | Not addressed by this repo's code — no ingestion API exists yet, only direct `AuditLogger.append()` calls from trusted in-process code. | **Real gap.** A production deployment needs authentication on the ingestion path; this project doesn't have one to secure. |
| 4 | Replay: attacker resubmits a previously-valid event (e.g. an old "policy allowed" decision) to make it appear current | Confuses an auditor about *when* something happened, or duplicates a benign-looking event to dilute a suspicious one | `event_id` is a UUID per event; `tests/test_security_adversarial.py::test_duplicate_event_id_is_detected_on_read` demonstrates detecting a duplicate `event_id` within a trace. **Not yet enforced at write time** — `AuditLogger.append()` doesn't currently reject a duplicate `event_id`. | Detection exists after the fact (readable as a red flag); prevention at ingestion time is a real gap, tracked here rather than silently assumed solved. |
| 5 | Timestamp manipulation: operator backdates an event's `timestamp` field | Makes a late cover-up look like it happened earlier | The event's own `timestamp` field is caller-supplied and NOT what anchoring vouches for — only `AnchorReceipt.anchored_at` (chain-derived) is trustworthy timing. Documented in `docs/ARCHITECTURE.md` data-flow table. | The event's *own* claimed timestamp is never verified against anything; only "this event's hash was included in a batch anchored no earlier than block N" is provable. Anyone consuming `timestamp` directly instead of the anchor's timing is trusting the operator. |
| 6 | Log deletion (whole file, not just one entry) | Destroys all audit history at once | Anchored Merkle roots survive on-chain even if the local log is destroyed — but the underlying data needed to *reconstruct* an inclusion proof is gone with it. | Anchoring proves *something* existed; it can't resurrect deleted content. Off-chain backup/retention is a separate, unaddressed operational concern. |
| 7 | Malicious audit payload: oversized or malformed `metadata` dict used to attack downstream consumers (log injection, storage exhaustion) | Denial of service, or injection into whatever eventually renders/queries this data | Pydantic validation on `AuditEvent` catches type errors; **no size limit on `metadata` exists yet**. | Real gap — add a max-size validator before any production ingestion path exists. |
| 8 | Blockchain RPC failure or unavailability during anchoring | Anchoring fails, events accumulate unanchored, and are unprotected against threat #1 while pending | Retry with exponential backoff (`AuditBatcher._anchor_with_retry`); idempotency check before resubmitting (`isAnchored()` pre-check in `EthereumTestnetAnchor.anchor()`) | Events pending anchoring have zero external tamper-evidence until the next successful batch — a determined attacker who knows the anchoring cadence could target that window specifically. Smaller/more frequent batches reduce this window at higher cost (see `docs/DESIGN_DECISIONS.md`). |
| 9 | Private key compromise (`AUDIT_PRIVATE_KEY`) | Attacker can submit arbitrary `anchor()` transactions | Contract-level `onlyOwner` restricts *which* address can call `anchor()` at all (see `contracts/AuditAnchor.sol`); a leaked key limits the attacker to what that one address can do, not arbitrary contract state changes | An attacker with the key can still anchor garbage roots (denial of confidence, not data corruption) until the key is rotated via `transferOwnership()`. Key storage/rotation process itself is out of scope for this repo (env var only, no secrets manager integration). |
| 10 | Secrets/PII leakage into the audit trail itself | The "solution" becomes the vulnerability — sensitive data permanently exposed, potentially on a public chain | `AuditEvent` schema structurally has no field for raw content (see `docs/ARCHITECTURE.md` §6); `input_hash`/`output_hash` are pre-hashed by the caller before this system ever sees them | This is a **contract with the caller**, not a runtime guarantee — nothing stops a careless integration from stuffing raw content into `metadata`. No redaction/scanning of `metadata` exists in this repo. Flagged, not solved. |
| 11 | Denial of service via event flooding | Resource exhaustion, inflated batch sizes, anchoring cost | Not addressed — no rate limiting exists. | Real gap for any production ingestion path. |

## What this document is not

This is not a certification, an audit by a third party, or a claim that
the residual risks above are acceptable for any particular use case —
that's a judgment call for whoever deploys this, informed by their own
threat model. It's an honest inventory of what a careful reviewer would
ask, and what this specific codebase does and does not currently answer.

## Language discipline

This project says **"tamper-evident"** and **"independently verifiable."**
It does not say **"immutable"** (nothing on a blockchain that a majority
of validators could theoretically reorg is truly immutable, and testnets
in particular reorg more readily than mainnet) and does not say
**"trustless"** (threat #2 above is why: something, at write time, always
has to be trusted).
