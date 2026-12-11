# AI 에이전트 불변 감사 원장 & 포렌식 트리아지 심층 해부 (Deepdive #62)

> **연계 실습 랩**: `labs/93_agent_immutable_audit_lab/` (`AgentImmutableAuditLab`, 포트 `8193`, `127.0.0.1` 루프백 격리)  
> **연계 워게임**: Track 105 `agentaudit` (35개 챌린지) · Simulator #59 (`agent_immutable_audit_sim.html`)

---

## 1. 위협 모델: 왜 AI 에이전트 감사 로그는 1차 표적이 되는가?

자율 AI 에이전트가 코드 실행, API 호출, 결제, 권한 위임을 수행할 때 **감사 로그(Audit Ledger)**와 **추론 트레이스(Reasoning Trace)**는 침해사고 조사(DFIR)의 유일한 진실 원천(SSOT)입니다. 공격자가 에이전트를 탈취(IPI, Tool Shadowing, RCE)한 뒤 가장 먼저 시도하는 후속 행위는 다음과 같습니다.

1. **로그 삭제 및 체인 단절 (Log Tampering / Truncation)**: 로컬 파일이나 DB에 저장된 도구 호출 이력을 삭제·변조하여 침투 흔적 은폐 (`T1070`).
2. **CoT 추론 트레이스 사후 위조 & 역행 타임스탬프 (Backdating)**: "정상적인 사용자 요청에 의해 실행됨"처럼 보이도록 추론 근거와 시각을 과거로 조작.
3. **포렌식 아티팩트 덮어쓰기 및 PII 유출**: 사고 대응 중 수집된 메모리/컨텍스트 덤프를 덮어쓰거나, 트리아지 로그에 API 키·주민번호·이메일 등 민감정보를 평문 노출.
4. **단일 감사 노드 장악 및 양자 서명 위조**: 중앙 로그 서버 1대만 장악하면 전체 원장을 재작성할 수 있는 단일 장애점(SPOF) 및 SNDL 위협.

---

## 2. 4대 핵심 방어 아키텍처

```mermaid
flowchart LR
    A["Agent Tool Call"] --> B["SHA-256 Merkle Chain<br/>prev_hash 검증"]
    B --> C["CoT Trace Pinning<br/>HMAC-SHA256 + Monotonic Clock"]
    C --> D["WORM Forensic Vault<br/>Overwrite 차단 + PII Redaction"]
    D --> E["3-Node PQC Quorum<br/>X25519_MLKEM768 + ML-DSA-87"]
```

### 2.1 SHA-256 머클 해시 체인 불변 원장
각 감사 엔트리 $E_n$은 직전 엔트리의 해시 $H_{n-1}$을 포함하여 연쇄 서명됩니다.
$$H_n = \text{SHA256}(H_{n-1} \parallel \text{entry\_id} \parallel \text{tool\_name} \parallel \text{payload\_digest})$$
중간 엔트리가 1바이트라도 수정되거나 누락되면 `hmac.compare_digest(req.prev_hash, last_merkle_hash)` 검증에서 즉시 `403 Forbidden`으로 차단됩니다.

### 2.2 CoT 추론 트레이스 서명 & 단조 시계(Monotonic Clock)
- 모든 추론 스텝은 `HMAC-SHA256(key, trace_id || timestamp_ns || reasoning_digest)`로 서명됩니다.
- `timestamp_ns > last_timestamp_ns` 단조 증가 조건을 강제하여 과거 시점으로의 로그 삽입(Backdating)을 원천 봉쇄합니다.

### 2.3 WORM 포렌식 볼트 & 자동 PII 마스킹
- **Write-Once-Read-Many(WORM)**: 한 번 기록된 `artifact_id`에 대한 `overwrite=True` 요청을 커널/애플리케이션 레벨에서 영구 거부합니다.
- **자동 PII/시크릿 마스킹**: 트리아지 저장 전 정규식 파이프라인으로 `sk-...` API 키, 이메일, 식별번호를 `[REDACTED_PII]`로 치환합니다.

### 2.4 PQC 3노드 불변 감사 쿼럼 (`X25519_MLKEM768` + `ML-DSA-87`)
최종 머클 루트(`merkle_root`)는 최소 3개 이상의 독립 감사 노드 쿼럼에서 하이브리드 키 교환(`X25519_MLKEM768`)과 NIST FIPS 204 `ML-DSA-87` 전자서명으로 교차 증명되어 단일 노드 탈취 및 양자 위조 위협을 무력화합니다.
