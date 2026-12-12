# Lab 95: AgentZkAuditAttestLab — AI 에이전트 영지식 규제 감사 & 기밀 TEE 원격 증명 랩

- **Port**: `127.0.0.1:8195` (Loopback Isolated)
- **Stages**:
  1. **ZK Policy Compliance Proof (`/api/v1/zk/verify-proof`)**: 프롬프트 평문 노출/위조 커밋먼트 vs 영지식 정책 준수 커밋먼트 검증
  2. **TEE Enclave Attestation (`/api/v1/tee/attest`)**: 디버그 활성화/비인가 `mr_enclave` vs 기밀 TEE 하드웨어 측정값 원격 증명
  3. **Prompt-Hash Privacy Gate (`/api/v1/privacy/redact-check`)**: API 키/PII 평문 누출 vs 무누출 해시 바인딩 검증
  4. **PQC ZK-Audit Quorum Seal (`/api/v1/pqc/zk-seal`)**: `X25519_MLKEM768` + `ML-DSA-87` 4노드 영지식 감사 쿼럼 봉인
