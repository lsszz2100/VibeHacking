# 멀티에이전트 스웜 에코챔버 · 집단 환각 연쇄 오염 방어 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/116_agent_swarm_echo_chamber_guard_lab/` (`127.0.0.1:8216`) | **연계 워게임**: `agentecho` (Track 128)

---

## 1. 위협 배경: 멀티에이전트 스웜의 집단 환각(Echo-Chamber) 연쇄 오염

다수의 자율 에이전트가 서로의 출력을 입력으로 재사용(Agent-to-Agent Relay)할 때, **검증되지 않은 단일 에이전트의 환각이나 오염된 컨텍스트가 스웜 전체에서 순환·자기 인용되며 사실처럼 증폭**되는 에코챔버(Echo-Chamber) 현상이 발생합니다.

### 주요 공격 시나리오
1. **순환 참조 및 자기 인용 증폭**: 메시지 `msg-01`이 여러 워커를 거쳐 다시 자기 자신의 조상 체인(`ancestor_ids`)에 포함되어 신뢰도 점수를 인위적으로 부풀립니다.
2. **단일 모델 계열 편향(Monoculture Consensus)**: 동일 모델 계열(`["gpt"]`)만 반복 호출해 만장일치 환각을 생성하고 외부 근거 없이 메모리 커밋을 강행합니다.
3. **비인가 스웜 전역 메모리 커밋**: 오염된 합의 결과를 인간 승인(HITL) 및 Kill-Switch 검증 없이 공유 메모리에 영구 반영합니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 116 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: 에코 루프 방화벽** | 순환 참조·자기 인용 차단 + 홉 깊이(`<=3`) + `HMAC-SHA256` | `msg_id not in ancestor_ids`, `self_cited=False`, 공백 정규화 `jti` 리플레이 방어 |
| **Stage 2: 교차 모델 독립 합의** | 이종 모델 계열(`>=2`) + 유한 점수(`>=0.80`) + 외부 근거 | `math.isfinite()` NaN/Inf 차단, `independent_evidence=True` 필수 |
| **Stage 3: HITL & Kill-Switch 게이트** | 인가 액션 화이트리스트 + `HMAC-SHA256` + 제어문자 정제 | `quarantine_swarm`/`broadcast_policy`/`memory_commit` 승인 서명 및 `kill_switch_armed=True` |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 방어 체크리스트
- [ ] 스웜 메시지 전달 시 `ancestor_ids` DAG(비순환 그래프) 및 홉 깊이 상한(`<=3`)을 강제하는가?
- [ ] 중요 의사결정은 최소 2개 이상의 이종 모델 계열과 독립 외부 근거를 요구하는가?
- [ ] 스웜 전역 메모리 커밋(`memory_commit`) 전 HITL 서명과 Kill-Switch가 결합되어 있는가?
