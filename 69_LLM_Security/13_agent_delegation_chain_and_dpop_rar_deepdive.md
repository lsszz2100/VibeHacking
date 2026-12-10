# 13. AI 에이전트 위임 체인 보안 & OAuth 2.0 RAR/DPoP 권한 경계 방어 심층 해부 (Deep Dive)

> **연계 실습 랩**: `labs/91_agent_delegation_chain_lab/` (`AgentDelegationChainLab`, 포트 `127.0.0.1:8191`)  
> **연계 워게임**: Track 103 `agentdeleg` · Simulator #57 (`agent_delegation_sim.html`)

---

## 1. 학습 목표 및 위협 모델

다중 AI 에이전트 시스템(Multi-Agent Orchestrator → Planner → Tool Worker)에서는 사용자(Principal)의 초기 권한이 하위 에이전트로 연쇄 위임(Delegation Chain)됩니다. 이 과정에서 적절한 **권한 감쇠(Attenuation)**와 **발신자 제약(Sender-Constrained Proof)**이 없으면 다음과 같은 치명적 침해가 발생합니다.

1. **Confused Deputy & RAR 와일드카드 에스컬레이션**: 하위 에이전트가 `authorization_details`의 `actions: ["*"]` 또는 `locations: ["*"]`를 악용해 관리자 API까지 호출.
2. **Bearer 토큰 탈취 및 리플레이**: 위임 토큰이 특정 에이전트 키(`cnf.jkt`)에 바인딩되지 않아, 로그/메모리에서 유출된 토큰을 다른 워커가 재사용.
3. **무제한 위임 깊이 및 순환 위임(Cycle)**: `A → B → C → A` 순환 또는 10홉 이상의 위임 체인으로 감사 추적이 붕괴되고 TTL이 무한 연장됨.

---

## 2. OAuth 2.0 RAR (RFC 9396) 세분화 권한 경계

기존 OAuth `scope` 문자열(`read:db`)만으로는 에이전트의 도구별 인자·리소스·액션을 정밀 통제할 수 없습니다. **Rich Authorization Requests (RFC 9396)**는 `authorization_details` JSON 배열을 통해 리소스 URI(`locations`), 허용 동사(`actions`), 데이터 분류(`datatypes`)를 명시합니다.

```json
{
  "authorization_details": [
    {
      "type": "mcp_tool",
      "locations": ["https://api.vibe.local/v1/audit"],
      "actions": ["read", "list"]
    }
  ]
}
```

### 방어 원칙
* `actions` 및 `locations`에서 와일드카드(`*`)와 특권 동사(`admin`, `exec_shell`)를 원천 차단합니다.
* 요청된 액션이 최소 권한 화이트리스트(`read`, `list`, `summarize`, `query_readonly`) 내에 있는지 교차 검증합니다.

---

## 3. DPoP (RFC 9449) 발신자 제약 토큰 & JTI 리플레이 방어

**Demonstrating Proof-of-Possession (DPoP)**는 액세스 토큰을 클라이언트의 비대칭 공개키 지문(`cnf.jkt`)에 암호학적으로 결속합니다.

* **지문 검증(`cnf.jkt == presented_jkt`)**: 상수 시간 비교(`hmac.compare_digest`)로 토큰 절취자의 대리 호출을 차단합니다.
* **시간 창(`iat` ±60s) & `jti` 일회성 캐시**: 동일 `jti`(JWT ID)가 재전송될 경우 HTTP `409 Conflict`로 리플레이 공격을 즉시 차단합니다.
* **메서드·URI 바인딩(`htm`, `htu`)**: `GET`용으로 발급된 DPoP 증명을 `POST /transfer`에 재활용하는 교차 엔드포인트 남용을 막습니다.

---

## 4. 위임 깊이(Depth ≤ 3) 감쇠 & PQC 쿼럼 원격 증명

서브에이전트 호출 시 권한은 반드시 **교집합 감쇠(`parent_scopes ∩ child_scopes`)**만 허용되어야 합니다.

1. **깊이 및 순환 검사**: `len(chain) <= 3` 및 `len(set(chain)) == len(chain)`으로 순환 위임을 차단합니다.
2. **짧은 TTL 강제**: 위임 토큰 수명을 `1..300초` 이내로 제한합니다.
3. **PQC 하이브리드 쿼럼 증명**: 고위험 위임 원장은 `X25519_MLKEM768` 키 교환 및 `ML-DSA-87`(NIST FIPS 204) 서명으로 3개 이상 독립 노드의 쿼럼 원격 증명을 거쳐 불변성을 확보합니다.

---

## 5. 실전 점검 체크리스트

- [ ] `authorization_details` 내 `*` 와일드카드 및 `admin` 액션이 차단되는가?
- [ ] DPoP `cnf.jkt` 불일치 및 중복 `jti` 리플레이가 `403`/`409`로 차단되는가?
- [ ] 위임 깊이 4 이상 또는 순환 체인(`A -> B -> A`)이 거부되는가?
- [ ] 하위 에이전트 요청 시 상위 스코프를 초과(`child - parent != ∅`)하면 즉시 차단되는가?
