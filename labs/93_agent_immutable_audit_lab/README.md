# Lab 93: AgentImmutableAuditLab — AI 에이전트 불변 감사 원장 & 포렌식 트리아지 랩

- **Port**: `127.0.0.1:8193` (Loopback Isolated)
- **Stages**:
  1. **Merkle Audit Chain (`/api/v1/audit/append`)**: 도구 호출 로그 변조/삭제 vs SHA-256 머클 해시 체인(`prev_hash`) 무결성 검증
  2. **Reasoning Trace Pinning (`/api/v1/trace/verify`)**: CoT 추론 트레이스 사후 변조 vs HMAC-SHA256 서명 및 단조 타임스탬프 고정
  3. **Forensic WORM Vault (`/api/v1/forensics/triage`)**: 침해 아티팩트 덮어쓰기/PII 노출 vs WORM 불변 격리 볼트 & PII 마스킹
  4. **PQC Audit Quorum (`/api/v1/pqc/quorum`)**: `X25519_MLKEM768` + `ML-DSA-87` 3노드 불변 감사 쿼럼 원격 증명
