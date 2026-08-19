from audit.events import EventType
from audit.logger import AuditLogger
from audit.policy import (
    HumanApprovalRequiredPolicy,
    ModelAllowlistPolicy,
    PolicyEngine,
    TokenBudgetPolicy,
    ToolAllowlistPolicy,
)


def test_model_allowlist_allows_listed_model():
    policy = ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))
    decision = policy.evaluate("model_call", {"model": "claude-sonnet-5"})
    assert decision.allowed is True


def test_model_allowlist_blocks_unlisted_model():
    policy = ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))
    decision = policy.evaluate("model_call", {"model": "some-random-model"})
    assert decision.allowed is False
    assert "not on the allowlist" in decision.reason


def test_tool_allowlist_blocks_unlisted_tool():
    policy = ToolAllowlistPolicy(allowed_tools=frozenset({"read_file"}))
    decision = policy.evaluate("tool_call", {"tool": "delete_everything"})
    assert decision.allowed is False


def test_token_budget_allows_within_budget():
    policy = TokenBudgetPolicy(max_tokens=1000)
    decision = policy.evaluate("model_call", {"estimated_tokens": 500})
    assert decision.allowed is True


def test_token_budget_blocks_over_budget():
    policy = TokenBudgetPolicy(max_tokens=1000)
    decision = policy.evaluate("model_call", {"estimated_tokens": 5000})
    assert decision.allowed is False
    assert "5000" in decision.reason


def test_human_approval_not_required_for_non_high_risk_action():
    policy = HumanApprovalRequiredPolicy(high_risk_actions=frozenset({"financial_transfer"}))
    decision = policy.evaluate("read_data", {})
    assert decision.allowed is True


def test_human_approval_blocks_high_risk_without_approval():
    policy = HumanApprovalRequiredPolicy(high_risk_actions=frozenset({"financial_transfer"}))
    decision = policy.evaluate("financial_transfer", {"human_approved": False})
    assert decision.allowed is False
    assert "requires human approval" in decision.reason


def test_human_approval_allows_high_risk_with_approval():
    policy = HumanApprovalRequiredPolicy(high_risk_actions=frozenset({"financial_transfer"}))
    decision = policy.evaluate("financial_transfer", {"human_approved": True})
    assert decision.allowed is True


# ---- PolicyEngine ----

def test_engine_allows_when_no_policy_objects():
    engine = PolicyEngine([ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))])
    decision = engine.evaluate("model_call", {"model": "claude-sonnet-5"})
    assert decision.allowed is True


def test_engine_blocks_on_first_policy_denial_fail_closed():
    engine = PolicyEngine([
        ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"})),
        TokenBudgetPolicy(max_tokens=100),
    ])
    # Model is fine, but token budget is exceeded -- overall must be blocked.
    decision = engine.evaluate("model_call", {"model": "claude-sonnet-5", "estimated_tokens": 99999})
    assert decision.allowed is False
    assert decision.policy_name == "token_budget"


def test_engine_logs_every_policy_decision(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine([ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))], logger=logger)

    engine.evaluate("model_call", {"model": "claude-sonnet-5"}, trace_id="t1", sequence_number=1)

    entries = logger.read_all()
    assert len(entries) == 1
    assert entries[0].event_type == EventType.POLICY_DECISION
    assert entries[0].metadata["result"] == "allowed"
    assert entries[0].metadata["policy"] == "model_allowlist"


def test_engine_logs_denial_too_not_just_approvals(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine([ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))], logger=logger)

    engine.evaluate("model_call", {"model": "forbidden-model"})

    entries = logger.read_all()
    assert len(entries) == 1
    assert entries[0].metadata["result"] == "blocked"


def test_engine_without_logger_still_evaluates_correctly():
    engine = PolicyEngine([ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"}))])  # no logger
    decision = engine.evaluate("model_call", {"model": "claude-sonnet-5"})
    assert decision.allowed is True  # doesn't crash without a logger
