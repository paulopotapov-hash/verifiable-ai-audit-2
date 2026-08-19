from audit.reliability.dead_letter import DeadLetterQueue


def test_starts_empty(tmp_path):
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    assert dlq.size() == 0
    assert dlq.read_all() == []


def test_record_and_read_back(tmp_path):
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    dlq.record(range_start=0, range_end=5, merkle_root="abc123", reason="RPC timeout after 3 attempts")

    entries = dlq.read_all()
    assert len(entries) == 1
    assert entries[0]["range_start"] == 0
    assert entries[0]["range_end"] == 5
    assert entries[0]["merkle_root"] == "abc123"
    assert entries[0]["reason"] == "RPC timeout after 3 attempts"
    assert "failed_at" in entries[0]


def test_multiple_records_accumulate(tmp_path):
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    dlq.record(range_start=0, range_end=5, merkle_root="a", reason="r1")
    dlq.record(range_start=5, range_end=10, merkle_root="b", reason="r2")
    assert dlq.size() == 2
