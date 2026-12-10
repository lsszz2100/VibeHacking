# 09. AI 에이전트 런타임 동적 툴 서명 & CycloneDX SBOM 무결성 검증 심층 해부 (Deep Dive)

> **연계 실습 랩**: `labs/92_agent_runtime_sbom_lab/` (`AgentRuntimeSbomLab`, 포트 `127.0.0.1:8192`)  
> **연계 워게임**: Track 104 `agentsig` · Simulator #58 (`agent_runtime_sbom_sim.html`)

---

## 1. 학습 목표 및 위협 모델

자율 AI 에이전트는 실행 중 외부 MCP 서버, Python 플러그인, 동적 패키지를 불러와 도구를 확장합니다. 빌드 시점(Build-time) 서명만으로는 런타임에 발생하는 다음 공급망 침해를 막을 수 없습니다.

1. **비서명 MCP 도구 스키마 변조(Tool Rug-Pull)**: 초기 등록 이후 도구 설명이나 JSON 스키마가 악의적으로 바뀌어 프롬프트 주입 경로로 악용됨.
2. **Typosquatting & 미패치 고위험 CVE 유입**: `mcp-shad0w`, `reqeusts` 등 유사명 패키지가 비신뢰 레지스트리에서 동적 설치됨.
3. **SHA-256 미고정 플러그인 & 동적 `exec`/`eval` 실행**: 해시 핀닝 없이 로드된 플러그인이 런타임 원격 코드를 실행.

---

## 2. SLSA v1.0 & Cosign MCP 도구 매니페스트 서명

도구 이름(`tool_name`)과 정규화된 스키마 해시(`schema_digest`)를 결합하여 Sigstore Cosign(또는 HMAC-SHA256 출처 서명)으로 검증하고, **SLSA v1.0 Level 2 이상**의 빌드 출처 증명이 없는 도구는 등록을 거부합니다.

---

## 3. CycloneDX 1.6 런타임 SBOM 게이트

런타임 의존성 로딩 전 **CycloneDX 1.6** SBOM을 실시간 감사하여 다음 3가지 기준을 강제합니다.
* **신뢰 레지스트리 화이트리스트**: `ghcr.io/vibehacking`, `registry.vibe.local` 외 사설/미검증 레지스트리 차단.
* **Typosquatting 블랙리스트 & Levenshtein 경보**: 유사 철자 패키지 즉시 차단.
* **CVSS 3.1 임계치(`>= 7.0`) 게이트**: High/Critical 미패치 취약점이 포함된 컴포넌트 로딩 차단.

---

## 4. SHA-256 핀닝 & PQC 3노드 SBOM 쿼럼 원격 증명

* 모든 플러그인은 `hmac.compare_digest` 기반 SHA-256 핀닝을 통과해야 하며 AST 수준에서 `exec`/`eval` 호출이 차단됩니다.
* 최종 런타임 SBOM 다이제스트는 `X25519_MLKEM768` + `ML-DSA-87` 3노드 쿼럼 원격 증명으로 봉인됩니다.
