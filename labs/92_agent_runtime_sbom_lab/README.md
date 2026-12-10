# Lab 92: AgentRuntimeSbomLab — AI 에이전트 런타임 동적 툴 서명 & SBOM 무결성 검증 랩

- **포트**: `127.0.0.1:8192`
- **난이도**: Expert / Frontier AI Supply-Chain Security
- **핵심 방어 4단계**:
  1. **SLSA v1.0 & Cosign MCP 도구 매니페스트 서명 검증**
  2. **CycloneDX 1.6 런타임 SBOM Typosquatting & 고위험 CVE 차단**
  3. **동적 플러그인 SHA-256 핀닝 & 비신뢰 레지스트리 차단**
  4. **PQC 하이브리드 (`X25519_MLKEM768` + `ML-DSA-87`) 3노드 SBOM 쿼럼 원격 증명**

## 실행 및 테스트
```bash
docker compose up -d --build
pytest -q labs/92_agent_runtime_sbom_lab/tests/
```
