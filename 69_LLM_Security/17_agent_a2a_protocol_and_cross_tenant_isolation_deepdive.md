# AI 에이전트 A2A 프로토콜 & 크로스-테넌트 격리 보안 심층 해부 (Deepdive #65)

> **연계 실습 랩**: `labs/96_agent_a2a_cross_tenant_lab/` (`AgentA2aCrossTenantLab`, 포트 `8196`, `127.0.0.1` 루프백 격리)  
> **연계 워게임**: Track 108 `agenta2a` (35개 챌린지) · Simulator #62 (`agent_a2a_cross_tenant_sim.html`)

---

## 1. 위협 모델: Agent-to-Agent (A2A) 페더레이션 & 멀티테넌트 경계 붕괴

엔터프라이즈 AI 시스템이 단일 에이전트에서 **이종 에이전트 간 협력 프로토콜(A2A)** 로 진화하면서, 서로 다른 테넌트·조직·클라우드에 속한 에이전트들이 `Agent Card` 교환과 JSON-RPC 태스크 위임을 수행합니다. 이 과정에서 4대 치명적 위협이 발생합니다.

1. **Agent Card 사칭 & 엔드포인트 스푸핑**: 무서명 또는 위조된 `Agent Card`로 악성 엔드포인트(`http://...` 평문 또는 비인가 SPIFFE ID)를 등록해 태스크를 가로채는 공격.
2. **크로스-테넌트 태스크 하이재킹 & 공유 메모리 누출**: `caller_tenant`와 `target_tenant` 불일치, 타 테넌트의 RAG/캐시 키(`beta:secret_rag`) 접근을 허용하는 테넌트 격리 실패.
3. **A2A JSON-RPC 간접 프롬프트 주입(IPI) & 스코프 상승**: 에이전트 간 메시지 페이로드에 악성 지시어를 심거나 `admin:all` 등 과도한 권한 스코프를 요구하는 Confused Deputy 공격.
4. **양자내성 연합 쿼럼 부재**: 다중 조직 간 A2A 페더레이션 무결성 합의를 단일 노드나 고전 서명에 의존해 장기 기밀성·부인방지 훼손.

---

## 2. 4대 핵심 방어 아키텍처

```mermaid
flowchart LR
    A["A2A Agent Card Discovery"] --> B["Card HMAC + SPIFFE URI<br/>HTTPS/Loopback 강제"]
    B --> C["Cross-Tenant Boundary<br/>tenant_id + ctx_token + mem_key 격리"]
    C --> D["JSON-RPC Message Guard<br/>IPI 살균 + 최소 스코프"]
    D --> E["PQC A2A Federation Seal<br/>X25519_MLKEM768 + ML-DSA-87"]
```

### 2.1 A2A Agent Card 서명 & SPIFFE ID 검증
- 모든 `Agent Card`는 레지스트리 HMAC-SHA256 서명(`hmac.compare_digest`), 정규화된 SPIFFE 워크로드 ID(`spiffe://<domain>/tenant/<tid>/agent/<aid>`), 그리고 `https://` 또는 `http://127.0.0.1:` 엔드포인트만을 허용합니다.

### 2.2 크로스-테넌트 경계 & 컨텍스트 토큰 바인딩
- `caller_tenant == target_tenant` 상수 시간 일치를 검증하고, 테넌트 해시 프리픽스가 바인딩된 `context_token` 및 네임스페이스 접두사(`{caller_tenant}:...`)가 일치하는 메모리 키만 허용합니다.

### 2.3 A2A JSON-RPC IPI 차단 & 최소 권한 스코프
- 허용된 JSON-RPC 메서드(`tasks/send`, `tasks/get`, `agent/info`)와 화이트리스트 스코프(`read:summary`, `query:kb`, `verify:compliance`)만 통과시키며, IPI 패턴 탐지 시 `403 Forbidden`으로 즉시 차단합니다.

### 2.4 PQC 4노드 A2A 연합 페더레이션 쿼럼 봉인 (`X25519_MLKEM768` + `ML-DSA-87`)
- 최소 4개 이상의 고유 연합 노드가 양자내성 하이브리드 KEM과 `ML-DSA-87` 전자서명으로 페더레이션 다이제스트를 봉인합니다.
