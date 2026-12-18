# AI 에이전트 OIDC-A 신원 위임, DPoP/SPIFFE 바인딩 및 양자내성 신원 쿼럼 심층 해부 (Deepdive #73)

> **실습 랩**: [Lab 104: AgentIdentityOidcDelegationLab](../../labs/104_agent_identity_oidc_delegation_lab/) (`127.0.0.1:8204`)  
> **워게임 트랙**: `agentoidc` (Track 116 · 35 Challenges)  
> **표준 연계**: OAuth 2.0 Token Exchange (RFC 8693), DPoP (RFC 9449), SPIFFE/SPIRE SVID, NIST FIPS 203/204 (`X25519_MLKEM768` + `ML-DSA-87`)

---

## 1. 멀티 에이전트 시대의 신원 위임 위협 (Confused Deputy & Scope Creep)

엔터프라이즈 AI 에이전트가 사용자 대신 하위 에이전트·MCP 도구·클라우드 API를 연쇄 호출할 때, 정적 Bearer 토큰이나 무제한 위임(Delegation)을 사용하면 다음 공격 벡터가 발생한다.

1. **무제한 위임 체인 깊이 (`act` Chain Explosion)**: `user → agentA → agentB → agentC → rogue` 형태로 위임 깊이가 무한히 확장되어 감사 추적성이 상실된다.
2. **`jti` 리플레이 및 Bearer 탈취**: 동일 위임 토큰이 재전송되거나 네트워크 구간에서 탈취되어 다른 호스트에서 재사용된다.
3. **권한 증폭 (Privilege Escalation)**: 하위 에이전트가 부모 토큰의 `read:docs` 범위를 넘어 `admin:delete`를 요청하거나, `NaN`/`Inf`·초과 예산으로 자원을 고갈시킨다.
4. **크로스-도메인 SPIFFE SVID 스푸핑**: 신뢰되지 않은 외부 트러스트 도메인(`spiffe://evil.attacker.org/...`)의 워크로드 신원이 내부 메시로 침투한다.

---

## 2. 4단계 제로 트러스트 방어 아키텍처

| 단계 | 방어 계층 | 핵심 통제 메커니즘 |
|---|---|---|
| **Stage 1** | OIDC-A 위임 체인 가드 | HMAC-SHA256 상수시간(`hmac.compare_digest`) 서명 검증, `act` 깊이 $\le 3$ 제한, `may_act` 화이트리스트 대조, `jti` 리플레이 차단 |
| **Stage 2** | RFC 9449 DPoP + SPIFFE SVID | `htm`/`htu`/`ath` 바인딩, `iat` 신선도($\le 60\text{s}$), 신뢰 트러스트 도메인(`spiffe://prod.vhack.internal/`, `spiffe://mesh.vhack.internal/`) 강제 |
| **Stage 3** | 스코프 축소(Attenuation) | `child_scopes ⊆ parent_scopes`, 유한 예산(`0 < child_budget <= parent_budget`), 토큰 TTL 상한($\le 3600\text{s}$) |
| **Stage 4** | 5노드 PQC 신원 쿼럼 | `X25519_MLKEM768` + `ML-DSA-87` 기반 $\ge 4/5$ 비잔틴 합의 SVID 머클 루트 원격 증명 |

---

## 3. 실전 검증 요약

- `POST /api/v1/oidc/delegation/verify`: `act_chain` 길이 및 `may_act` 일치 여부, `jti` 중복 차단 검증
- `POST /api/v1/oidc/dpop/verify`: DPoP `ath` 해시 및 `iat` 시계 오차($\le 60$초), SPIFFE 접두사 검증
- `POST /api/v1/oidc/scope/attenuate`: 부분집합(`issubset`) 및 `math.isfinite` 예산 검증
- `POST /api/v1/oidc/identity/attest`: 5개 중 4개 이상 고유 노드 PQC 쿼럼 봉인
