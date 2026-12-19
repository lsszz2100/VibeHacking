# 69.28 AI 에이전트 LoRA 어댑터 무결성 & 가중치 제로 트러스트 공급망 방어 (Deepdive #76)

> **연계 실습 랩**: `labs/107_agent_lora_supply_chain_lab/` (포트 `127.0.0.1:8207`)  
> **연계 워게임**: Track 119 `agentlora` (35제) / Simulator #73 `agent_lora_sim.html`

## 1. 위협 모델: LoRA 어댑터 공급망과 멀티테넌트 핫스왑 위험

멀티테넌트 AI 에이전트 서빙 인프라에서는 단일 베이스 모델 위에 고객·업무별 **LoRA(Low-Rank Adaptation) 어댑터**를 동적으로 적재·병합(Hot-Swap Merge)합니다. 이 구조는 다음과 같은 고위험 공격 표면을 형성합니다.

1. **비안전 직렬화 역직렬화(Pickle RCE)**: `.pkl`, `.pt`, `.bin` 포맷에 임의 코드 실행 페이로드가 은닉되어 로딩 즉시 호스트가 장악됩니다.
2. **베이스 모델 불일치/다운그레이드**: 서명되지 않은 어댑터 또는 다른 베이스 모델 해시에 바인딩된 어댑터를 강제 주입합니다.
3. **병합 델타 백도어(Sleeper Trigger)**: 과도한 Rank/Alpha 스케일링이나 비정상 L2 노름 델타로 정상 벤치마크 성능을 유지한 채 특정 트리거에 악성 도구 호출을 유발합니다.
4. **크로스-테넌트 어댑터 잔류(VRAM Bleed)**: 이전 테넌트의 어댑터 슬롯이 제로화되지 않아 다음 테넌트 추론에 민감 도메인 가중치가 혼합됩니다.

## 2. 4계층 제로 트러스트 방어 아키텍처

| 계층 | 통제 기준 | Lab 107 엔드포인트 |
| :---: | :--- | :--- |
| **Stage 1** | `safetensors` 전용 허용, 베이스 모델 SHA-256 핀닝, HMAC-SHA256 상수시간 서명 검증 | `POST /api/v1/lora/adapter/verify` |
| **Stage 2** | Rank `<=64`, 유한 Alpha 스케일 `<=2.0`, L2 노름 델타 `<=5.0`, 트리거 점수 `<0.35` | `POST /api/v1/lora/merge/guard` |
| **Stage 3** | `lora-{tenant_id}` 네임스페이스 격리, 공유 금지, 슬롯 제로화 및 `<=100us` 퇴거 | `POST /api/v1/lora/tenant/isolate` |
| **Stage 4** | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 쿼럼 `>=4/5`, 32바이트 이상 머클 루트 | `POST /api/v1/lora/attest` |

## 3. 실전 하드닝 체크리스트

- [ ] `.pkl`/`.pt`/`.bin` 로딩 경로를 전면 제거하고 `safetensors` 포맷만 화이트리스트로 허용한다.
- [ ] `hmac.compare_digest`로 베이스 모델 핀 해시 및 어댑터 서명을 상수시간 비교한다.
- [ ] `math.isfinite()`로 `NaN`/`Inf` 입력이 상한 검증을 우회하지 못하도록 차단한다.
- [ ] 테넌트 전환 시 `prev_tenant.strip() != next_tenant.strip()` 검증과 VRAM 슬롯 즉시 제로화를 강제한다.
- [ ] 어댑터 레지스트리 변경 내역은 `X25519_MLKEM768` + `ML-DSA-87` 5노드 쿼럼 머클 원장에 봉인한다.

## 4. 컴플라이언스 매핑

- **OWASP LLM Top 10**: LLM03 (Supply Chain), LLM04 (Data & Model Poisoning), LLM06 (Excessive Agency)
- **KISA ISMS-P**: 2.6.2 (정보시스템 개발/도입 보안), 2.10.3 (악성코드 통제), 2.11.5 (암호키 관리)
- **NIST CSF 2.0**: GV.SC-06, PR.DS-06, DE.CM-09
