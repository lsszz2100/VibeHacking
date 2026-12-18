# 27. AI 에이전트 KV-Cache 테넌트 격리 & 추론 측채널 방어 (KV-Cache Isolation & Side-Channel Defense)

> **연계 실습 랩**: `Lab 106 (AgentKvCacheSidechannelLab, 127.0.0.1:8206)` · **연계 워게임**: `Track 118 (agentkvcache)` · **시뮬레이터**: `#72 agent_kv_cache_sim.html`

---

## 1. 위협 모델: 멀티테넌트 LLM 추론 엔진의 KV-Cache 측채널

대규모 AI 에이전트 서빙 환경(vLLM, SGLang, TensorRT-LLM)에서는 추론 지연 시간을 줄이기 위해 **Prefix KV-Cache 공유**와 **투기적 디코딩(Speculative Decoding)**을 사용합니다. 이 과정에서 다음 3대 측채널 위협이 발생합니다.

1. **크로스-테넌트 프리픽스 캐시 히트 프로빙**: 공격자가 시스템 프롬프트 후보를 반복 질의하여 TTFT(Time-To-First-Token) 단축 여부로 타 테넌트의 기밀 시스템 프롬프트·RAG 컨텍스트를 역추론
2. **추론 타이밍 및 블록 길이 누출**: 가변 토큰 패딩으로 인한 연산 시간 편차(`jitter_ms > 2ms`)를 측정해 민감 입력 길이·내용을 추정
3. **HBM 잔존 텐서 & 투기적 드래프트 누출**: 테넌트 전환 시 GPU HBM 페이지가 제로화되지 않거나 드래프트 버퍼가 남아 잔존 토큰 복원 위험 발생

---

## 2. 4계층 KV-Cache 제로 트러스트 방어 아키텍처

```
[Tenant A/B] ──► [1. Salted Namespace & HMAC Key] ──► [2. 64-Token Block Pad & Jitter<=2ms]
                          │                                      │
                          ▼                                      ▼
                   [3. HBM Zeroize & Draft Flush] ──► [4. 5-Node PQC KV Quorum]
```

### 2-1. Stage 1: 테넌트 솔트 HMAC 키 격리
- 모든 KV-Cache 네임스페이스를 `kv-{tenant_id}`로 강제 분리하고 `shared_across_tenants=False` 적용
- 프리픽스 해시에 테넌트 전용 비밀 솔트로 `HMAC-SHA256` 서명을 결합해 `hmac.compare_digest` 상수시간 검증

### 2-2. Stage 2: 상수시간 타이밍 정규화
- 추론 지연 편차를 `0.0 <= jitter_ms <= 2.0` (`math.isfinite` 검증) 범위로 정규화
- 모든 프롬프트 블록을 64토큰 배수(`padded_block_size >= 64`, `% 64 == 0`)로 패딩하고 `constant_time_masking=True` 강제

### 2-3. Stage 3: 테넌트 전환 시 HBM 제로화 & 드래프트 플러시
- `prev_tenant != next_tenant` 전환 시 `hbm_pages_zeroized=True`, `speculative_draft_flushed=True`, 제거 지연 `<= 50μs` 검증

### 2-4. Stage 4: 5노드 PQC 기밀 KV-Cache 쿼럼 증명
- `X25519_MLKEM768` + NIST FIPS 204 `ML-DSA-87` 및 5노드 중 4노드 이상(`>= 4/5`) 쿼럼으로 KV 머클 루트(`>= 32`바이트) 봉인

---

## 3. 실전 점검 체크리스트

- [ ] 테넌트별 KV 네임스페이스와 HMAC 솔트가 분리되어 있는가?
- [ ] 추론 지연 편차(`jitter_ms`)가 `NaN`/`Inf` 차단 및 `<= 2.0ms`로 통제되는가?
- [ ] 테넌트 전환 시 HBM 페이지 제로화 및 투기적 디코딩 드래프트 플러시가 `<= 50μs` 내에 완료되는가?
- [ ] 5노드 PQC 쿼럼 원장이 `X25519_MLKEM768 + ML-DSA-87`로 봉인되는가?
