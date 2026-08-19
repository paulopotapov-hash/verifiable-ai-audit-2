"""
Governance/policy layer.

The key design constraint here (explicit in the original spec, and worth
repeating because it's easy to get backwards): a policy engine that
blocks or allows actions is only auditable-grade if its OWN decisions are
themselves logged as events, not just their side effects. "The agent
didn't call the forbidden tool" is observable; "the agent tried to call
the forbidden tool and was blocked by policy X for reason Y" is what an
auditor actually needs, and only exists if the policy engine emits it.

This is deliberately a small, composable set of policies rather than a
general rules DSL -- a rules engine is its own multi-week project, and a
handful of concrete, real policies demonstrates the pattern (and is
honestly testable) without pretending to be a production policy platform.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger


@dataclass
class PolicyDecision:
    policy_name: str
    allowed: bool
    reason: str


class Policy(Protocol):
    name: str

    def evaluate(self, action: str, context: dict) -> PolicyDecision:
        ...


@dataclass
class ModelAllowlistPolicy:
    """Blocks any request naming a model not on the allowlist."""

    allowed_models: frozenset[str]
    name: str = "model_allowlist"

    def evaluate(self, action: str, context: dict) -> PolicyDecision:
        model = context.get("model")
        if model in self.allowed_models:
            return PolicyDecision(self.name, allowed=True, reason=f"model '{model}' is on the allowlist")
        return PolicyDecision(self.name, allowed=False, reason=f"model '{model}' is not on the allowlist")


@dataclass
class ToolAllowlistPolicy:
    """Blocks any tool invocation not on the allowlist."""

    allowed_tools: frozenset[str]
    name: str = "tool_allowlist"

    def evaluate(self, action: str, context: dict) -> PolicyDecision:
        tool = context.get("tool")
        if tool in self.allowed_tools:
            return PolicyDecision(self.name, allowed=True, reason=f"tool '{tool}' is on the allowlist")
        return PolicyDecision(self.name, allowed=False, reason=f"tool '{tool}' is not on the allowlist")


@dataclass
class TokenBudgetPolicy:
    """Blocks a request that would exceed a maximum token budget."""

    max_tokens: int
    name: str = "token_budget"

    def evaluate(self, action: str, context: dict) -> PolicyDecision:
        requested = context.get("estimated_tokens", 0)
        if requested <= self.max_tokens:
            return PolicyDecision(self.name, allowed=True, reason=f"{requested} tokens within budget of {self.max_tokens}")
        return PolicyDecision(
            self.name, allowed=False, reason=f"{requested} tokens exceeds budget of {self.max_tokens}"
        )


@dataclass
class HumanApprovalRequiredPolicy:
    """Blocks high-risk actions (as tagged by the caller) unless explicitly approved."""

    high_risk_actions: frozenset[str]
    name: str = "human_approval_required"

    def evaluate(self, action: str, context: dict) -> PolicyDecision:
        if action not in self.high_risk_actions:
            return PolicyDecision(self.name, allowed=True, reason=f"'{action}' is not classified high-risk")
        if context.get("human_approved") is True:
            return PolicyDecision(self.name, allowed=True, reason=f"'{action}' is high-risk but was human-approved")
        return PolicyDecision(self.name, allowed=False, reason=f"'{action}' requires human approval, none recorded")


class PolicyEngine:
    def __init__(self, policies: list[Policy], logger: AuditLogger | None = None):
        self.policies = policies
        self.logger = logger

    def evaluate(self, action: str, context: dict, *, trace_id: str | None = None,
                 sequence_number: int | None = None) -> PolicyDecision:
        """
        Runs every policy; the first denial wins (fail-closed: one
        policy saying no is enough to block, regardless of what the
        others say). Every decision -- allow or deny -- gets logged if a
        logger was provided, because "nothing was blocked" is only
        auditable if there's a record that anything was checked at all.
        """
        for policy in self.policies:
            decision = policy.evaluate(action, context)
            if self.logger is not None:
                self.logger.append(AuditEvent(
                    event_type=EventType.POLICY_DECISION,
                    trace_id=trace_id,
                    sequence_number=sequence_number,
                    metadata={
                        "action": action,
                        "policy": decision.policy_name,
                        "result": "allowed" if decision.allowed else "blocked",
                        "reason": decision.reason,
                    },
                ))
            if not decision.allowed:
                return decision

        return PolicyDecision(policy_name="all_policies", allowed=True, reason="no policy objected")
