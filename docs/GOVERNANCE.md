# Governance / policy layer

`audit/policy.py` implements enforcement, not just logging: a
`PolicyEngine` evaluates a fixed list of policies against an action, and
every single decision — allow or deny — is itself written as a
`POLICY_DECISION` audit event. This is the detail that makes it
"governance" rather than just "some if-statements": an auditor can later
answer "was this ever checked" and "what did every policy say", not only
"was this blocked."

## Design: fail-closed, first-denial-wins

```python
for policy in self.policies:
    decision = policy.evaluate(action, context)
    log(decision)              # ALWAYS, allow or deny
    if not decision.allowed:
        return decision          # first "no" stops evaluation
```

One policy objecting is enough to block, regardless of what any other
policy would have said. This is the conservative default for anything
governance-flavored — the alternative (majority vote, or "most permissive
wins") is much harder to reason about and easier to exploit by finding
the one lenient policy in a stack.

## Policies implemented

| Policy | Blocks when | Real-world analogue |
|---|---|---|
| `ModelAllowlistPolicy` | Requested model isn't on an explicit allowlist | "Only these approved models may be used for this workload" |
| `ToolAllowlistPolicy` | An agent tries to invoke a tool not on an explicit allowlist | Same idea as [Local AI Agent](https://github.com/paulopotapov-hash/local-ai-agent)'s shell command allowlist, generalized |
| `TokenBudgetPolicy` | A request's token count would exceed a configured budget | Cost control / abuse prevention |
| `HumanApprovalRequiredPolicy` | An action is tagged as requiring human sign-off and none is present in context | "High-risk actions (financial transactions, destructive operations) need a human in the loop" |

## Deliberately NOT a rules engine

This is a small, composable set of concrete policies, not a general
policy DSL or rules engine — building one of those is its own multi-week
project (OPA/Rego, Cedar, and similar tools exist precisely because it's
hard to get right). Four honest, tested, real policies demonstrate the
governance *pattern* — evaluate, log every decision, fail closed —
without pretending to be a production policy platform. Extending this
means writing a new class satisfying the `Policy` protocol (`name` +
`evaluate(action, context) -> PolicyDecision`), not learning a DSL.

## Example

```python
engine = PolicyEngine(
    policies=[
        ModelAllowlistPolicy(allowed_models=frozenset({"claude-sonnet-5"})),
        TokenBudgetPolicy(max_tokens=4000),
    ],
    logger=audit_logger,  # every decision becomes a POLICY_DECISION event
)

decision = engine.evaluate("chat_completion", context={"model": "gpt-4", "estimated_tokens": 500})
# decision.allowed == False, decision.reason == "model 'gpt-4' is not on the allowlist"
# ...and an event was just appended to audit_logger recording exactly that.
```
