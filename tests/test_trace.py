import pytest

from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger
from audit.trace import TraceIntegrityError, build_trace_graph, reconstruct_trace


def test_reconstructs_trace_in_sequence_order_even_if_appended_out_of_order(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    # Append deliberately out of logical order to prove reconstruction
    # sorts by sequence_number, not by append/arrival order.
    logger.append(AuditEvent(event_type=EventType.FINAL_RESPONSE, trace_id="t1", sequence_number=3))
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    logger.append(AuditEvent(event_type=EventType.TOOL_INVOCATION, trace_id="t1", sequence_number=2))

    trace = reconstruct_trace(logger, "t1")

    assert [e.event_type for e in trace] == [
        EventType.AGENT_STEP, EventType.TOOL_INVOCATION, EventType.FINAL_RESPONSE,
    ]


def test_events_from_other_traces_are_excluded(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t2", sequence_number=1))

    trace = reconstruct_trace(logger, "t1")
    assert len(trace) == 1


def test_unknown_trace_id_returns_empty_list(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    assert reconstruct_trace(logger, "does-not-exist") == []


def test_gap_in_sequence_numbers_raises(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=3))  # gap: no 2

    with pytest.raises(TraceIntegrityError, match="expected sequence_number 2"):
        reconstruct_trace(logger, "t1")


def test_duplicate_sequence_number_raises(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))

    with pytest.raises(TraceIntegrityError):
        reconstruct_trace(logger, "t1")


def test_missing_sequence_number_raises(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1))
    logger.append(AuditEvent(event_type=EventType.AGENT_STEP, trace_id="t1"))  # no sequence_number

    with pytest.raises(TraceIntegrityError, match="no sequence_number"):
        reconstruct_trace(logger, "t1")


def test_build_trace_graph_links_children_to_parent(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    root = AuditEvent(event_id="root", event_type=EventType.AGENT_STEP, trace_id="t1", sequence_number=1)
    logger.append(root)
    logger.append(AuditEvent(
        event_id="tool-1", event_type=EventType.TOOL_INVOCATION,
        trace_id="t1", sequence_number=2, parent_event_id="root",
    ))
    logger.append(AuditEvent(
        event_id="tool-2", event_type=EventType.TOOL_INVOCATION,
        trace_id="t1", sequence_number=3, parent_event_id="root",
    ))

    roots = build_trace_graph(logger, "t1")

    assert len(roots) == 1
    assert roots[0].event.event_id == "root"
    child_ids = {child.event.event_id for child in roots[0].children}
    assert child_ids == {"tool-1", "tool-2"}


def test_build_trace_graph_treats_missing_parent_as_root(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(
        event_id="orphan", event_type=EventType.AGENT_STEP,
        trace_id="t1", sequence_number=1, parent_event_id="does-not-exist-in-this-trace",
    ))

    roots = build_trace_graph(logger, "t1")
    assert len(roots) == 1
    assert roots[0].event.event_id == "orphan"
