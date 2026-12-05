# 08. AI 에이전트 공급망 SLSA v1.0 & Sigstore Cosign 보안 심층 해부

> **연계 실습 랩**: `Lab 87 (AgenticSupplyChainSbomLab)` — 포트 `8187` (`vhack lab start 87`)  
> **연계 워게임**: Track 99 `agentsbom` (35문제) & Simulator #53 (`agent_supply_chain_sim.html`)

---

## 1. 에이전틱 공급망(Agentic Supply Chain) 위협

자율 코딩·배포 AI 에이전트는 스스로 패키지를 검색·설치하고 외부 MCP(Model Context Protocol) 도구를 동적으로 연결합니다. 이로 인해 LLM 환각을 노린 **Slopsquatting**, **Typosquatting**, 그리고 **MCP Tool Schema Poisoning**이 치명적 공급망 침투 경로로 부상했습니다.

## 2. 4대 핵심 방어 체계

1. **SHA-256 락파일 고정 & Typosquatting 차단**: 모든 PyPI/NPM 종속성은 정확한 SHA-256 해시 락파일과 프라이빗 레지스트리 네임스페이스 핀닝을 강제합니다.
2. **Sigstore Cosign Keyless OIDC & Rekor 투명성 로그**: 단기 OIDC 워크로드 토큰 기반 키리스 서명과 불변 공개 투명성 로그(Rekor)로 빌드 출처를 검증합니다.
3. **CycloneDX 1.6 SBOM/VEX & MCP 도구 스키마 서명 핀닝**: 서드파티 컴포넌트 취약점을 VEX로 트리아지하고, MCP 도구 JSON 스키마를 암호화 서명으로 고정해 런타임 도구 섀도잉을 차단합니다.
4. **PQC 3노드 공급망 출처 쿼럼 증명**: `X25519_MLKEM768` + `ML-DSA-87` 3노드 합의 쿼럼으로 아티팩트 출처를 최종 보증합니다.
