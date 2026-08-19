# Threat model

This is a pointer, not a duplicate. The full threat model (8 threats,
trust boundaries, security assumptions) lives in
[`ARCHITECTURE.md` §3–5](./ARCHITECTURE.md#3-threat-model), and the
expanded per-threat mitigation/residual-risk analysis (11 threats,
including 3 not in the original architecture doc, found while
implementing Phases 9–12) lives in [`SECURITY.md`](../SECURITY.md).

Splitting into two files was considered and rejected — a threat model
that's out of sync with the security review because they live in
separate documents is worse than one that's simply longer. `ARCHITECTURE.md`
is the design-time threat model (written before implementation);
`SECURITY.md` is the implementation-time security review (written
against the actual code, with actual test references). Read them in that
order if you're new to this repo.

**The one sentence that matters most, repeated here because it's the
easiest thing to accidentally forget while reading code instead of docs:**
this system proves an event's content didn't change *after* it was
anchored. It cannot prove the event was true *when it was written*. See
`ARCHITECTURE.md` Threat T2 / `SECURITY.md` #2.
