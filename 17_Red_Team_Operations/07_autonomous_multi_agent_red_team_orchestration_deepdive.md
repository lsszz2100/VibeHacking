# 17.7 자율 멀티에이전트 레드팀 오케스트레이션 & 거버넌스 (Deepdive #82)

> **연계 실습 랩**: `labs/113_agentic_red_team_orchestrator_guard_lab/` (포트 `127.0.0.1:8213`)  
> **연계 워게임**: Track 125 `agentrt` (35제) / Simulator #79 `agent_redteam_orch_sim.html`

## 1. 차세대 자율 레드팀 아키텍처 (Planner–Worker 계층 구조)

전통적인 수동 모의해킹을 넘어, LLM 기반 **Planner(전략 수립) – Worker(격리 실행) – Verifier(검증 및 보고)** 계층형 멀티에이전트 아키텍처가 실전 레드팀 오퍼레이션의 표준으로 자리 잡고 있습니다.

| 구성 요소 | 핵심 역할 | 필수 보안 통제 |
| :--- | :--- | :--- |
| **Planner Agent** | RoE(Rules of Engagement) 기반 공격 표면 분류, 테스트 그래프 생성 | 허용 CIDR/도메인 화이트리스트, 계획 HMAC-SHA256 서명, 일회성 `jti` |
| **Worker Agent** | 격리된 컨테이너 내부에서 정찰·설정 감사·검증 태스크 수행 | `cap_drop=ALL`, `no_new_privs`, 비특권 UID(`>=10000`), 레이트 리미트 |
| **HITL Gate** | 고위험 검증(권한 경계·데이터 접근) 전 인간 승인 통제 | 승인자 `HMAC-SHA256` 서명, 제어문자 정제, 즉시 Kill-Switch |
| **Audit Ledger** | 전 실행 단계 텔레메트리 기록 및 불변 증적 봉인 | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 쿼럼 원격 증명 |

## 2. 스코프 이탈(Scope Drift) 및 과도한 자동화 방지

1. **엄격한 대상 경계(Scope Boundary)**: 에이전트가 파생 도메인이나 외부 IP(`169.254.169.254` IMDS, 비인가 외부망)로 피벗하지 않도록 모든 Planner 태스크를 사전 화이트리스트와 대조합니다.
2. **레이트 리미트 & 서킷 브레이커**: 분당 도구 호출 횟수(`<= 30/min`)와 위험 점수 상한(`math.isfinite` 검증)을 강제해 의도치 않은 서비스 거부(DoS)를 방지합니다.
3. **인간 승인(HITL) 및 RoE 바인딩**: 모든 고위험 검증은 RoE 식별자와 결합된 인간 승인 HMAC 검증 후에만 실행됩니다.

## 3. 실전 운영 체크리스트

- [ ] Planner가 생성한 모든 실행 계획은 허용 스코프 검증 및 `HMAC-SHA256` 서명·공백 정규화 `jti` 검사를 통과해야 한다.
- [ ] Worker 컨테이너는 비특권 UID(`>=10000`), `cap_drop=ALL`, `no_new_privs=True` 환경에서만 구동한다.
- [ ] 고위험 검증 단계는 HITL 암호화 승인 및 즉시 중단 가능한 Kill-Switch를 반드시 연동한다.
