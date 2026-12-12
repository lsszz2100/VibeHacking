# Lab 94: AgentByzantineConsensusLab — AI 에이전트 비잔틴 합의 & 자율 Kill-Switch 방어 랩

- **Port**: `127.0.0.1:8194` (Loopback Isolated)
- **Stages**:
  1. **BFT Quorum Consensus (`/api/v1/consensus/vote`)**: Sybil 중복 투표/서명 위조 vs 3f+1 정족수 & HMAC-SHA256 에이전트 합의 검증
  2. **Autonomous Kill-Switch (`/api/v1/killswitch/evaluate`)**: Rogue 에이전트 이상 행동 지속 vs 0ms 자율 격리(Quarantine) & 재진입 차단
  3. **Blast-Radius Circuit Breaker (`/api/v1/guard/blast-radius`)**: 파괴적 도구 폭주·한도 초과 vs 서킷 브레이커 자동 차단
  4. **PQC Threshold Seal (`/api/v1/pqc/consensus-seal`)**: `X25519_MLKEM768` + `ML-DSA-87` 4노드(3f+1) BFT 합의 봉인 원격 증명
