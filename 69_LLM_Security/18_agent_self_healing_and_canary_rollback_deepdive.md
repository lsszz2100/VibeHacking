# AI 에이전트 자율 복구(Self-Healing) & 카나리 롤백 가드 심층 해부 (Deepdive #66)

> **연계 실습 랩**: `labs/97_agent_self_healing_rollback_lab/` (`AgentSelfHealingRollbackLab`, 포트 `8197`, `127.0.0.1` 루프백 격리)  
> **연계 워게임**: Track 109 `agentheal` (35개 챌린지) · Simulator #63 (`agent_self_healing_sim.html`)

---

## 1. 위협 모델: 자율 복구 루프 악용 & 롤백 다운그레이드 공격

AI 에이전트 플릿이 장애나 프롬프트 드리프트를 감지해 스스로 이전 상태로 복구(Self-Healing)할 때, 공격자는 복구 메커니즘 자체를 표적으로 삼습니다.

1. **카나리 게이트 NaN/Inf 우회**: `canary_error_rate`나 `prompt_drift_score`에 `NaN`/`Inf`를 주입해 임계치 비교를 무력화하고 오염된 에이전트 버전을 프로덕션으로 승격.
2. **골든 스냅샷 변조 & Anti-Rollback 다운그레이드**: 알려진 취약점이 있는 구버전 시퀀스(`target_seq < min_safe_seq`)로 강제 롤백을 유도해 보안 패치를 무효화.
3. **연쇄 장애(Cascading Failure) & 복구 루프 폭주**: 서킷 브레이커 없이 재시도를 반복하거나 피해 반경(`blast_radius_pct`) 제한을 넘어 전체 클러스터를 마비.
4. **양자내성 복구 쿼럼 부재**: 복구 트랜잭션의 최종 합의를 단일 컨트롤러에 의존해 사후 감사 부인 및 조작 위험 노출.

---

## 2. 4대 핵심 방어 아키텍처

```mermaid
flowchart LR
    A["Canary Agent Rollout"] --> B["Drift & Error Gate<br/>math.isfinite + 0.05/0.70 상한"]
    B --> C["Signed Snapshot Rollback<br/>HMAC-SHA256 + min_safe_seq"]
    C --> D["Cascading Circuit Breaker<br/>failures < 3 + blast_radius <= 15%"]
    D --> E["PQC Self-Healing Quorum<br/>X25519_MLKEM768 + ML-DSA-87"]
```

### 2.1 카나리 드리프트 & 오류율 게이트
- `math.isfinite()` 검증 후 오류율 `<= 0.05`, 프롬프트 드리프트 `< 0.70`을 동시에 충족할 때만 카나리 승격을 허용합니다.

### 2.2 불변 골든 스냅샷 서명 & Anti-Rollback
- 스냅샷 메타데이터(`snapshot_id:target_seq:snapshot_digest`)에 대한 `hmac.compare_digest` 검증과 최소 안전 시퀀스(`target_seq >= 10`)를 강제합니다.

### 2.3 연쇄 장애 서킷 브레이커
- 연속 실패 3회 이상 또는 피해 반경 15% 초과 시 즉시 `429 Too Many Requests`로 서킷 브레이커를 개방(OPEN)합니다.

### 2.4 PQC 4노드 자율 복구 쿼럼 봉인 (`X25519_MLKEM768` + `ML-DSA-87`)
- 최소 4개 이상의 고유 복구 노드가 양자내성 하이브리드 KEM과 `ML-DSA-87` 서명으로 복구 다이제스트를 봉인합니다.
