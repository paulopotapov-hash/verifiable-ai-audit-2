# Verifiable AI Audit Infrastructure

Infraestrutura que torna a execução de sistemas de IA — decisões de guardrails, chamadas de tools, passos de agentes, decisões de política — **auditável, à prova de adulteração, e verificável de forma independente**, ancorando compromissos criptográficos numa blockchain pública. Não é um brinquedo de blockchain: é um protótipo credível do tipo de infraestrutura que uma empresa precisaria para provar que os seus registos de execução de IA não foram alterados depois do facto.

Extensão do [LLM Middleware](https://github.com/paulopotapov-hash) e do [Local AI Agent](https://github.com/paulopotapov-hash/local-ai-agent) — este projeto é a camada que torna as decisões desses sistemas auditáveis, não só registadas.

## Demo (sem wallet, sem rede)

```bash
pip install -r requirements-dev.txt
python demo.py
```

Regista eventos → verifica integridade da cadeia local → ancora um lote → prova uma entrada genuína → confirma que não duplica a transação → simula um adversário a apagar uma deteção → mostra as **duas camadas de deteção** a falharem corretamente.

```bash
python verify.py --log audit.jsonl --receipts receipts.jsonl --chain chain.jsonl --index 1
uvicorn api.app:app --reload   # ou: make api
```

## O que isto garante (e o que não garante)

**Garante:** que ninguém — incluindo o próprio operador — pode reescrever silenciosamente um evento depois do lote correspondente ter sido ancorado, sem isso ser detetável por qualquer pessoa que reverifique contra a blockchain.

**NÃO garante:** que o evento era verdadeiro no momento em que foi escrito. Estrutural, não uma limitação a resolver — ver `docs/ARCHITECTURE.md` (Ameaça T2) e `SECURITY.md` (#2).

## Arquitetura

```
AuditEvent (schema canónico, versionado, Pydantic)
      │
      ├── Cadeia de hash local (deteção imediata, local)
      └── Batching Merkle + Âncora externa (sobrevive a um operador desonesto)
            ├── LocalHashChainAnchor    -- sem custo (omissão)
            └── EthereumTestnetAnchor    -- Solidity real, testnet Sepolia
                                              │
      Fiabilidade: circuit breaker, dead-letter queue, retry, lock de concorrência
      Observabilidade: métricas Prometheus, logs JSON estruturados
      Governação: motor de políticas (allowlists, orçamento, aprovação humana)
      Rastreio: reconstrução de execuções de agentes multi-passo
      Verificação: CLI + API REST, independentes da aplicação que gerou os eventos
```

## Funcionalidades

- **Eventos canónicos versionados** (`audit/events.py`) — 14 tipos, `trace_id`/`sequence_number`, limite de tamanho no metadata.
- **Duas camadas de integridade** (`audit/logger.py`, `audit/merkle.py`, `audit/batcher.py`) — cadeia de hash local + batching Merkle ancorado externamente. Porquê as duas: `docs/DESIGN_DECISIONS.md`.
- **Fiabilidade** (`audit/reliability/`) — circuit breaker, dead-letter queue, retry com backoff exponencial, prevenção de duplicados (local e on-chain), lock de concorrência entre processos, health checks.
- **Observabilidade** (`audit/observability/`) — métricas Prometheus (7 métricas reais, testadas), logs JSON estruturados.
- **Contrato Solidity com controlo de acesso** (`contracts/AuditAnchor.sol`) — testado com execução real de EVM local via `eth-tester`, não só mocks.
- **CLI + API de verificação independente** (`verify.py`, `api/app.py`) — testada via HTTP real (`TestClient`), incluindo o cenário completo de deteção de adulteração através da própria API.
- **Rastreio de agentes** (`audit/trace.py`) e **motor de políticas** (`audit/policy.py`, falha fechada, cada decisão é ela própria auditável).
- **Testes de propriedade** (Hypothesis) e **testes adversariais explícitos**, referenciados por número de ameaça a partir do `SECURITY.md`.

## Testes

```bash
pytest -v      # ou: make test
```

**141 testes automatizados**, confirmados a correr a partir de um ambiente virtual completamente limpo (não só no ambiente de desenvolvimento) — incluindo o contrato Solidity real executado numa EVM local, a API real via HTTP, e Hypothesis a gerar casos de teste.

## Usar a âncora real (Ethereum Sepolia testnet)

```bash
python scripts/deploy_contract.py
export AUDIT_RPC_URL="https://sepolia.infura.io/v3/SEU_PROJECT_ID"
export AUDIT_PRIVATE_KEY="0x..."      # só ETH de testnet
export AUDIT_CONTRACT_ADDRESS="0x..."
```

Troca `LocalHashChainAnchor` por `EthereumTestnetAnchor` — o resto não muda. Ver `scripts/compile_contract.md` se precisares de recompilar o contrato (este ambiente de desenvolvimento não tinha acesso de rede ao `solc` nativo; documentado o contorno usado).

## Docker

```bash
docker compose up --build
```

Containeriza só o serviço de API — deliberadamente. Postgres/Redis/Prometheus não estão incluídos porque nada no código os usa ainda (ver `docs/ARCHITECTURE.md` §7). **Nota honesta:** este `Dockerfile` não foi testado com uma build real neste ambiente de desenvolvimento (sem `docker` disponível no sandbox) — a sintaxe e os caminhos foram revistos manualmente, mas confirma tu mesmo antes de confiar cegamente.

## Documentação

- `docs/ARCHITECTURE.md` — visão executiva, diagrama Mermaid, modelo de ameaça, fronteiras de confiança, estrutura de repositório, definição de "pronto".
- `docs/DESIGN_DECISIONS.md` — trade-off cadeia de hash vs. Merkle, trade-off do tamanho do lote.
- `docs/GOVERNANCE.md` — o motor de políticas em detalhe.
- `docs/API.md` — todos os endpoints, o que a API deliberadamente não faz.
- `docs/OBSERVABILITY.md` — todas as métricas, o que significam, o que alertar.
- `docs/THREAT_MODEL.md` — ponteiro para `ARCHITECTURE.md` + `SECURITY.md` (não duplicado).
- `SECURITY.md` — 11 ameaças, formato Ameaça/Impacto/Mitigação/Risco residual.
- `CONTRIBUTING.md` — setup, o que é aceite neste repositório e o que é scope creep.

## Limitações conhecidas (honestas, não escondidas)

- Sem caminho de ingestão autenticado — só código de confiança dentro do processo escreve eventos.
- `event_id` duplicado é detetável, não rejeitado na escrita (`SECURITY.md` #4).
- `EthereumTestnetAnchor` nunca correu contra uma Sepolia real neste ambiente (sem acesso de rede a RPC de blockchain) — testado com `web3` mockado; o contrato em si testado numa EVM local real.
- `Dockerfile`/`docker-compose.yml` não testados com build real (sem Docker neste sandbox).
- Sem base de dados persistente nem rate limiting — JSONL chega para demo, não para múltiplos escritores concorrentes a sério.

## Stack

Python, Pydantic, FastAPI, web3.py, Solidity, eth-tester, prometheus_client, filelock, Hypothesis, Pytest, Docker.
