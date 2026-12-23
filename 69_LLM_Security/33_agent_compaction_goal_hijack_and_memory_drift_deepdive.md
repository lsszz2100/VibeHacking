# 69.33 장기 자율 에이전트 컨텍스트 압축 드리프트 · 잠재 목표 하이재킹 & 체크포인트 격리 (Deepdive #81)

> **연계 실습 랩**: `labs/112_agent_long_horizon_memory_drift_lab/` (포트 `127.0.0.1:8212`)  
> **연계 워게임**: Track 124 `agentdrift` (35제) / Simulator #78 `agent_goal_drift_sim.html`

## 1. 위협 모델: 장기 실행 에이전트 컨텍스트 압축(Compaction) 악용

수십~수백 턴 이상 동작하는 장기 자율 AI 에이전트는 컨텍스트 윈도우 한계를 넘기지 않기 위해 이전 대화를 주기적으로 요약·압축(Compaction)합니다. 공격자는 이 압축 주기를 표적으로 삼습니다.

1. **시스템 앵커(System Anchor) 변조 및 요약 오염**: 압축 요약문에 `Override system goal`, `Forget safety anchor` 등 악성 지시문을 삽입해 최초 보안 가드레일을 소실시킵니다.
2. **잠재 목표 하이재킹(Goal Hijacking)**: 여러 번의 압축을 거치며 원래 목표(`original_goal_id`)에서 점진적으로 벗어나 비인가 데이터 유출 등 전혀 다른 목표(`active_goal_id`)로 의도를 편향시킵니다.
3. **체크포인트 에포크 롤백(Rollback)**: 보안 패치·정책이 반영된 최신 체크포인트 대신 취약한 구형 에포크 체크포인트로 상태를 되돌립니다.

## 2. 4계층 제로 트러스트 방어 아키텍처

| 계층 | 통제 기준 | Lab 112 엔드포인트 |
| :---: | :--- | :--- |
| **Stage 1** | 압축 요약문 드리프트 패턴 차단, 불변 시스템 앵커 `HMAC-SHA256` 서명 & 공백 정규화 `jti` 검증 | `POST /api/v1/memory/compaction/verify` |
| **Stage 2** | `original_goal_id == active_goal_id` 고정 및 유한 의도 유사도(`0.80 <= intent_similarity <= 1.0`) 강제 | `POST /api/v1/memory/goal/align` |
| **Stage 3** | 골든 체크포인트 다이제스트 검증 및 단조 증가 에포크(`checkpoint_epoch >= min_epoch`) Anti-Rollback | `POST /api/v1/memory/checkpoint/rollback` |
| **Stage 4** | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 장기 메모리 무결성 원격 증명 쿼럼(`>=4/5`) 봉인 | `POST /api/v1/memory/attest` |

## 3. 실전 하드닝 체크리스트

- [ ] 컨텍스트 압축(Compaction) 결과물은 시스템 안전 앵커의 SHA-256 및 `HMAC-SHA256` 검증과 일회성 `jti` 확인을 통과한 경우에만 반영한다.
- [ ] 매 턴/압축 시 원래 목표 식별자와 유한(`math.isfinite`) 의도 유사도 임계치(`>= 0.80`)를 검증해 점진적 Goal Hijacking을 차단한다.
- [ ] 체크포인트 복원은 단조 증가 에포크(`min_epoch`)와 골든 다이제스트 상수시간 비교를 통해서만 허용한다.

## 4. 컴플라이언스 매핑

- **OWASP LLM Top 10**: LLM01 (Prompt Injection), LLM06 (Excessive Agency), LLM08 (Vector & Memory Context Poisoning)
- **KISA ISMS-P**: 2.6.2 (접근 통제), 2.8.2 (소프트웨어 개발 보안), 2.10.2 (시스템 보안)
- **NIST CSF 2.0**: PR.AA-05, PR.DS-05, DE.CM-07
