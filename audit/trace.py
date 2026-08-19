"""
Reconstructs an agent execution trace from stored events.

An agentic workflow (agent start -> LLM call -> tool call -> tool result
-> ... -> final answer) produces multiple AuditEvents sharing one
`trace_id`. This module turns that flat, arrival-ordered list back into
an ordered execution sequence -- and, separately, into a parent/child
graph via `parent_event_id`, since a linear sequence and a call graph
aren't always the same thing (e.g. an LLM call and a tool call it
triggered are parent/child, not strictly sequential in complex agents).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from audit.events import AuditEvent
from audit.logger import AuditLogger


class TraceIntegrityError(Exception):
    """Raised when a trace's events don't form a consistent sequence/graph."""


@dataclass
class TraceNode:
    event: AuditEvent
    children: list["TraceNode"] = field(default_factory=list)


def reconstruct_trace(logger: AuditLogger, trace_id: str) -> list[AuditEvent]:
    """
    Returns every event for `trace_id`, ordered by `sequence_number`.

    Raises TraceIntegrityError if sequence numbers have gaps or
    duplicates -- both are signs of either a bug in whatever produced the
    trace, or (more interestingly for this project) a deleted/inserted
    event that a verifier should know about, distinct from the
    hash-chain/Merkle tamper detection which operates on the whole log,
    not per-trace ordering.
    """
    events = [e for e in logger.read_all() if e.trace_id == trace_id]
    if not events:
        return []

    numbered = [e for e in events if e.sequence_number is not None]
    if len(numbered) != len(events):
        raise TraceIntegrityError(f"trace_id={trace_id!r} has events with no sequence_number.")

    numbered.sort(key=lambda e: e.sequence_number)
    expected_seq = numbered[0].sequence_number
    for e in numbered:
        if e.sequence_number != expected_seq:
            raise TraceIntegrityError(
                f"trace_id={trace_id!r}: expected sequence_number {expected_seq}, found {e.sequence_number} "
                f"(gap or duplicate -- possible deleted or inserted event)."
            )
        expected_seq += 1

    return numbered


def build_trace_graph(logger: AuditLogger, trace_id: str) -> list[TraceNode]:
    """
    Builds the parent/child graph via `parent_event_id` for one trace.
    Returns the list of root nodes (events with no parent, or whose
    parent isn't in this trace) -- normally exactly one for a
    well-formed agent run, but returning a list rather than assuming
    exactly one root keeps this honest about malformed/concurrent cases
    rather than silently picking one.
    """
    events = reconstruct_trace(logger, trace_id)
    nodes: dict[str, TraceNode] = {e.event_id: TraceNode(event=e) for e in events}

    roots: list[TraceNode] = []
    for event in events:
        node = nodes[event.event_id]
        if event.parent_event_id and event.parent_event_id in nodes:
            nodes[event.parent_event_id].children.append(node)
        else:
            roots.append(node)

    return roots
