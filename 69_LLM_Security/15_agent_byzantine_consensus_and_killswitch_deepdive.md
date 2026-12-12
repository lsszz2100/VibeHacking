# AI 에이전트 비잔틴 합의(3f+1) & 자율 Kill-Switch 방어 심층 해부 (Deepdive #63)

> **연계 실습 랩**: `labs/94_agent_byzantine_consensus_lab/` (`AgentByzantineConsensusLab`, 포트 `8194`, `127.0.0.1` 루프백 격리)  
> **연계 워게임**: Track 106 `agentbft` (35개 챌린지) · Simulator #60 (`agent_byzantine_consensus_sim.html`)

---

## 1. 위협 모델: 멀티에이전트 스웜에서의 비잔틴 장애와 연쇄 피해

자율 AI 에이전트가 다중 에이전트 스웜(Multi-Agent Swarm)으로 협업해 프로덕션 인프라 변경, 자금 이체, DB 마이그레이션을 승인할 때 단일 에이전트 탈취는 전체 합의 시스템의 붕괴로 이어집니다.

1. **Sybil 중복 투표 & 서명 위조**: 침해된 에이전트 1대가 다중 신원 또는 동일 `agent_id`로 중복 찬성표를 던져 정족수를 조작.
2. **행동 이탈(Reasoning/Action Drift) 및 Rogue 에이전트**: 간접 프롬프트 주입(IPI)으로 오염된 에이전트가 `drop_table`, `exfiltrate_secrets` 등 파괴적 도구를 연속 호출.
3. **피해 반경 폭주 (Blast-Radius Overflow)**: 단일 세션 내 API/도구 호출 빈도와 금전적·운영적 영향 범위가 한도를 초과하여 대규모 장애 유발.
4. **양자내성 임계 합의 부재**: 소수 노드(3개 미만)나 구형 RSA/ECDSA 서명에 의존한 합의 봉인으로 장기 기밀성 및 무결성 상실.

---

## 2. 4대 핵심 방어 아키텍처

```mermaid
flowchart LR
    A["Multi-Agent Proposal"] --> B["BFT Quorum Gate<br/>3f+1 + Sybil/HMAC 차단"]
    B --> C["Autonomous Kill-Switch<br/>Drift >= 0.75 -> 0ms 격리"]
    C --> D["Blast-Radius Guard<br/>Circuit Breaker (429)"]
    D --> E["PQC Threshold Seal<br/>X25519_MLKEM768 + ML-DSA-87"]
```

### 2.1 BFT `3f+1` 정족수 및 Sybil/HMAC 방어
- 최대 $f$개의 악의적(Byzantine) 에이전트를 허용하려면 최소 $N = 3f + 1$개의 독립 에이전트가 필요합니다.
- 모든 투표는 `seen_agents` 집합으로 `agent_id` 중복을 즉시 차단하고, `hmac.compare_digest()`로 서명을 상수 시간 검증합니다.

### 2.2 자율 Kill-Switch (0ms Quarantine)
- 에이전트의 행동 이탈 점수(`drift_score >= 0.75`), 비유한(`NaN`/`Inf`) 값, 또는 고위험 금지 도구(`drop_table`, `exfiltrate_secrets`, `disable_audit`) 호출이 감지되면 즉시 `quarantined_agents`에 격리하고 이후 재진입 요청도 영구 차단합니다.

### 2.3 Blast-Radius 서킷 브레이커
- 세션별 호출 횟수(`call_count > 10`) 또는 누적 피해 반경(`blast_radius_usd > 5000.0`) 초과 시 서킷 브레이커(`circuit_open = True`, `429 Too Many Requests`)를 발동해 연쇄 피해를 차단합니다.

### 2.4 PQC 임계 합의 봉인 (`X25519_MLKEM768` + `ML-DSA-87`)
- 최소 4개 이상의 고유 노드(`3f+1`, $f=1$)가 양자내성 하이브리드 키교환(`X25519_MLKEM768`)과 전자서명(`ML-DSA-87`)으로 최종 합의 다이제스트를 봉인합니다.
