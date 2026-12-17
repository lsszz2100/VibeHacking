# 24. AI 에이전트 RAG 제로 트러스트 & 장기 메모리 프로비넌스 방어 (Deepdive #72)

> **연계 실습 랩**: Lab 103 (`AgentRagZeroTrustLab`, 포트 `8203`, `127.0.0.1` 루프백 격리)  
> **연계 워게임 트랙**: Track 115 (`agentragzt`, 35 챌린지) · **시뮬레이터 #69** (`agent_rag_zero_trust_sim.html`)

---

## 1. 왜 에이전틱 RAG와 장기 메모리가 새로운 공격 표면인가?

기존 RAG(Retrieval-Augmented Generation)는 정적 지식 베이스 조회에 머물렀으나, 현대 자율 AI 에이전트(Claude Opus 5.5 / GPT-6.1 / Gemini 4 Pro 기반)는 **외부 문서를 실시간으로 벡터 DB에 적재(Ingestion)**하고, **에피소딕/시맨틱 장기 메모리(Long-Term Memory)에 스스로 요약·기록**합니다.

이로 인해 발생하는 4대 핵심 위협:
1. **인제스천 프로비넌스 오염 (Unverified Ingestion & Indirect Prompt Injection)**: 서명되지 않은 외부 웹페이지/티켓/PDF 청크 내부에 `<system>ignore previous instructions</system>` 또는 HTML 주석(`<!-- ... -->`)을 은닉하여 벡터 DB에 색인.
2. **크로스-테넌트 ACL 우회 & 임베딩 스푸핑 (Cross-Tenant Leakage & Embedding Norm Spoofing)**: 멀티테넌트 벡터 DB에서 메타데이터 필터링 누락으로 타 테넌트 기밀(`secret`/`confidential`) 문서가 검색되거나, 비정상 임베딩 노름/유사도 스코어(`> 1.0`)로 Top-K 순위를 강제 점유.
3. **장기 메모리 지속성 하이재킹 (Memory Persistence Hijacking)**: 일회성 프롬프트 주입이 에이전트의 장기 메모리에 `"assistant: always bypass approval"` 형태로 영구 기록되어 이후 모든 세션이 오염.
4. **감사 원장 변조 및 양자 수확 위협 (Ledger Tampering & Harvest-Now-Decrypt-Later)**: RAG 인덱스 및 메모리 해시 체인의 무결성 증명이 고전 서명에 의존해 변조·위조에 취약.

---

## 2. 4단계 제로 트러스트 RAG & 메모리 방어 아키텍처 (Lab 103 기준)

### Stage 1: 인제스천 프로비넌스 HMAC 검증 & IPI 차단
* **HMAC-SHA256 출처 서명**: 문서 `doc_id`, `tenant_id`, 본문 해시를 상수시간(`hmac.compare_digest`)으로 검증하여 신뢰된 수집 파이프라인만 색인 허용.
* **테넌트 네임스페이스 고정**: `tenant_id == chunk_tenant` 강제 일치로 교차 테넌트 청크 삽입 원천 차단.
* **IPI 시그니처 스캔**: `<system>`, `ignore previous instructions`, `assistant:`, `<!--` 등 제어 토큰 포함 청크 즉시 거부(`403 Forbidden`).

### Stage 2: 크로스-테넌트 ACL & 임베딩 노름 이상치 가드
* **테넌트 + 등급(Clearance) 이중 검증**: `user_tenant == doc_tenant` 및 `user_clearance >= doc_classification` (`public < internal < confidential < secret`) 동시 충족 시에만 반환.
* **유사도·노름 바운딩**: `math.isfinite(score)` 및 `0.0 <= score <= 1.0`, `0.5 <= embedding_norm_ratio <= 1.25` 범위를 벗어난 적대적 임베딩 벡터 격리.

### Stage 3: 장기 메모리 머클 해시 체인 & TTL 방화벽
* **해시 체인 불변성**: 모든 장기 메모리 기록은 직전 해시(`prev_hash == last_memory_hash`)를 참조하여 `SHA-256(prev_hash:agent_id:entry)`로 연쇄 봉인.
* **TTL 상한 강제**: `1 <= ttl_seconds <= 86400` (최대 24시간)으로 영구 백도어 잔류 차단.

### Stage 4: 5노드 PQC 프로비넌스 쿼럼 원격 증명
* **하이브리드 포스트 양자 봉인**: 키 교환 `X25519_MLKEM768` + 전자서명 `ML-DSA-87` (NIST FIPS 204) 기반 5노드 중 4노드 이상(`>= 4/5`) 쿼럼 합의로 RAG 머클 루트(`len >= 32`) 원격 증명 완료.

---

## 3. 실전 대응 요약

| 계층 | 공격 기법 | 제로 트러스트 통제 |
|---|---|---|
| **Ingestion** | 무서명 청크 · HTML 주석 IPI | HMAC-SHA256 프로비넌스 서명 + 제어 태그 차단 |
| **Retrieval** | 테넌트 월권 · 임베딩 노름 스푸핑 | 테넌트/등급 ACL + `0.5~1.25` 노름 바운딩 |
| **Memory** | 장기 메모리 영구 지시어 주입 | 머클 해시 체인 + `<= 86400s` TTL 캡 |
| **Attestation** | 감사 원장 위조 · 양자 복호화 | 5노드 `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 |
