# Lab 91: AgentDelegationChainLab — AI 에이전트 위임 체인 & OAuth RAR/DPoP 권한 경계 방어 랩

- **포트**: `127.0.0.1:8191`
- **난이도**: Expert / Frontier AI Security
- **핵심 방어 4단계**:
  1. **OAuth 2.0 RAR (RFC 9396) 세분화 권한 검증**: 와일드카드(`*`) 및 상위 권한 에스컬레이션 차단
  2. **DPoP (RFC 9449) 발신자 제약 토큰 & JTI 리플레이 방어**: `htm`/`htu`/`jti`/`cnf.jkt` 바인딩 검증
  3. **다중 에이전트 위임 깊이(Depth ≤ 3) & 권한 감쇠(Attenuation)**: 교집합 감쇠 및 순환 위임(`cycle`) 차단
  4. **PQC 하이브리드 (`X25519_MLKEM768` + `ML-DSA-87`) 3노드 위임 쿼럼 원격 증명**

## 실행 및 테스트
```bash
docker compose up -d --build
pytest -q labs/91_agent_delegation_chain_lab/tests/
```
