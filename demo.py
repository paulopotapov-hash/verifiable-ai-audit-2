"""
End-to-end demo, runnable with zero setup (no wallet, no network) via the
local hash-chain anchor:

    python demo.py

Walks through: logging guardrail decisions -> anchoring a batch -> proving
one entry was genuinely part of it -> tampering with the raw log file ->
showing verification now fails. Swap `LocalHashChainAnchor` for
`EthereumTestnetAnchor` to anchor on a real testnet instead -- same
AuditBatcher, same verify_entry() call, just a different provider.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from audit.anchors.local_chain import LocalHashChainAnchor
from audit.batcher import AuditBatcher
from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger


def main() -> None:
    workdir = Path(tempfile.mkdtemp(prefix="verifiable_audit_demo_"))
    print(f"(usando pasta temporária: {workdir})\n")

    logger = AuditLogger(workdir / "audit.jsonl")
    anchor = LocalHashChainAnchor(workdir / "chain.jsonl")
    batcher = AuditBatcher(logger, anchor, workdir / "receipts.jsonl")

    print("1. A registar eventos (tal como o LLM Middleware/agente produziria)...")
    logger.append(AuditEvent(
        event_type=EventType.GUARDRAIL_DECISION,
        trace_id="trace-001", sequence_number=1,
        metadata={"guardrail": "pii", "action": "passed"},
    ))
    logger.append(AuditEvent(
        event_type=EventType.PROMPT_INJECTION_DETECTED,
        trace_id="trace-001", sequence_number=2,
        metadata={"action": "blocked", "detail": "instruction override detected"},
    ))
    logger.append(AuditEvent(
        event_type=EventType.CACHE_HIT,
        trace_id="trace-002", sequence_number=1,
        metadata={},
    ))
    print("   3 eventos registados.\n")

    print("2. A verificar a integridade da cadeia local (nível de log, sem custo)...")
    logger.verify_chain_integrity()
    print("   Cadeia intacta.\n")

    print("3. A ancorar o lote (calcula a raiz de Merkle e regista-a)...")
    record = batcher.anchor_pending_entries()
    print(f"   Raiz de Merkle: {record['merkle_root']}")
    print(f"   Âncora: {record['receipt']['provider']} (ref: {record['receipt']['reference']})\n")

    print("4. A chamar anchor_pending_entries() outra vez, sem novos eventos...")
    repeat = batcher.anchor_pending_entries()
    print(f"   Resultado: {repeat} -- nada para ancorar, nenhuma transação duplicada.\n")

    print("5. A verificar a entrada 1 (o bloqueio de prompt injection)...")
    print(f"   Genuína? {batcher.verify_entry(1)}\n")

    print("6. A simular um adversário a apagar essa deteção do log...")
    log_path = workdir / "audit.jsonl"
    lines = log_path.read_text().splitlines()
    tampered = AuditEvent(
        event_type=EventType.PROMPT_INJECTION_DETECTED,
        trace_id="trace-001", sequence_number=2,
        metadata={},  # deteção apagada
    )
    lines[1] = tampered.to_json_line()
    log_path.write_text("\n".join(lines) + "\n")
    print("   Linha 2 do audit.jsonl reescrita para esconder o bloqueio.\n")

    print("7. A verificar de novo (verificação externa, via âncora)...")
    print(f"   Genuína? {batcher.verify_entry(1)}")
    print("   -> A adulteração foi detetada, porque o lote já não reproduz a raiz ancorada.\n")

    print("8. A verificar a integridade da cadeia local outra vez...")
    try:
        logger.verify_chain_integrity()
        print("   Cadeia intacta (inesperado).")
    except Exception as e:
        print(f"   Cadeia partida, como esperado: {e}")

    shutil.rmtree(workdir)


if __name__ == "__main__":
    main()
