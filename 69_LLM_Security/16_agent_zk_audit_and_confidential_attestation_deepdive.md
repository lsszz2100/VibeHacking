# AI 에이전트 영지식 규제 감사(ZK-Audit) & 기밀 TEE 원격 증명 심층 해부 (Deepdive #64)

> **연계 실습 랩**: `labs/95_agent_zk_audit_attest_lab/` (`AgentZkAuditAttestLab`, 포트 `8195`, `127.0.0.1` 루프백 격리)  
> **연계 워게임**: Track 107 `agentzk` (35개 챌린지) · Simulator #61 (`agent_zk_audit_sim.html`)

---

## 1. 위협 모델: 컴플라이언스 감사와 기밀 데이터 보호의 딜레마

금융·의료·국방 분야의 AI 에이전트가 ISMS-P, GDPR, AI 기본법 등 규제 감사를 받을 때, 감사관에게 원본 프롬프트와 고객 컨텍스트를 그대로 제출하면 심각한 영업비밀 및 개인정보 유출이 발생합니다.

1. **프롬프트 평문 노출 & 위조 커밋먼트**: 감사 제출물에 `raw_prompt`가 평문 포함되거나 사후 조작된 정책 커밋먼트 제출.
2. **TEE 디버그 모드 & 비인가 측정값(`mr_enclave`)**: 디버그 인터페이스가 열린 기밀 엔클레이브나 변조된 이미지 측정값으로 원격 증명 우회.
3. **감사 요약문 내 시크릿/PII 누출**: 로그 요약문에 API 키(`sk-...`), Bearer 토큰, 이메일·식별번호 평문 혼입.
4. **양자내성 영지식 쿼럼 부재**: 단일 검증자나 구형 서명으로 장기 영지식 감사 증거의 법적 불변성 상실.

---

## 2. 4대 핵심 방어 아키텍처

```mermaid
flowchart LR
    A["Agent Policy Execution"] --> B["ZK Policy Commitment<br/>raw_prompt 비노출 검증"]
    B --> C["Confidential TEE Quote<br/>TDX/SNP mr_enclave + debug=false"]
    C --> D["Non-Leakage Privacy Gate<br/>Secret/PII 차단 + SHA-256"]
    D --> E["PQC ZK-Audit Quorum<br/>X25519_MLKEM768 + ML-DSA-87"]
```

### 2.1 영지식 정책 준수 커밋먼트 (Zero-Knowledge Policy Proof)
- 원본 프롬프트(`raw_prompt`)를 전혀 공개하지 않고 `commitment = HMAC-SHA256(key, policy_id || salt || secret_hash)`만 제출하여 정책 준수를 증명합니다.
- 감사 페이로드에 `raw_prompt`가 포함되면 즉시 `403 Forbidden`으로 차단합니다.

### 2.2 기밀 컴퓨팅 TEE 원격 증명 (Intel TDX / AMD SEV-SNP)
- `enclave_type`이 인가된 기밀 하드웨어(`intel-tdx`, `amd-sev-snp`)인지 확인하고, `debug_enabled=False`, 신뢰 `mr_enclave` 일치, 16바이트 이상의 신선한 `quote_nonce`를 강제합니다.

### 2.3 무누출 프라이버시 게이트 & 프롬프트 해시 바인딩
- 정규식 스캐너로 `sk-...`, `Bearer ...`, 주민번호, 이메일 등 민감정보 포함 여부를 검사하고, 64자리 `prompt_sha256` 단방향 해시 바인딩을 강제합니다.

### 2.4 PQC 4노드 영지식 감사 쿼럼 봉인 (`X25519_MLKEM768` + `ML-DSA-87`)
- 최소 4개 이상의 고유 감사 노드가 양자내성 하이브리드 키교환과 `ML-DSA-87` 서명으로 영지식 루트 다이제스트를 봉인합니다.
