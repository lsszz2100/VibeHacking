# 23. AI 에이전트 제로 트러스트 MCP 게이트웨이 & 동적 인가 심층 해부 (Deep Dive)

> **실전 연계 랩**: [Lab 102: AgentZeroTrustMcpGatewayLab (`127.0.0.1:8202`)](../labs/102_agent_zero_trust_mcp_gateway_lab/) · **워게임 트랙**: `agentmcpgw` (Track 114) · **시뮬레이터**: `agent_zt_mcp_gateway_sim.html` (#68)

---

## 1. 학습 목표 및 위협 모델

엔터프라이즈 환경에서 다수의 AI 에이전트가 **Model Context Protocol (MCP)** 서버를 통해 사내 데이터베이스, 코드 저장소, 티켓 시스템, 클라우드 API에 연결될 때, 개별 에이전트나 개별 MCP 서버에 보안을 위임하면 정책 파편화·SSRF·권한 상승·크리덴셜 유출이 발생합니다.

본 챕터에서는 **중앙 집중식 제로 트러스트 MCP 게이트웨이(Zero-Trust MCP Gateway)** 아키텍처를 4계층으로 설계합니다:

1. **Ingress Schema & SSRF Inspection**: JSON-RPC 2.0 엄격 검증, 허용 메서드(`tools/list`, `tools/call`, `resources/read`) 및 도구 화이트리스트, 내부 메타데이터 IP(`169.254.169.254`, `127.0.0.1`)·경로/셸 메타문자(`../`, `;`, `&&`, `$(`) 원천 차단.
2. **OAuth 2.0 RAR/DPoP & Tenant Rate-Limiting**: RFC 9396 Rich Authorization Requests(RAR) 최소 권한 액션 검증, RFC 9449 DPoP `cnf.jkt` 키 바인딩, `jti` 1회성 리플레이 방지 및 테넌트별 토큰 버킷 격리.
3. **Egress DLP & IPI Tag Sanitization**: 백엔드 MCP 도구 응답에서 `ghp_`, `sk-`, `AKIA` 등 비밀키를 `[REDACTED_SECRET]`으로 마스킹하고 `<system>`, `ignore previous instructions` 등 간접 프롬프트 주입(IPI) 태그를 무력화.
4. **5-Node PQC Gateway Attestation**: `X25519_MLKEM768` 하이브리드 키 교환과 NIST FIPS 204 `ML-DSA-87` 서명 기반 `>= 4/5` 정족수 원격 증명으로 게이트웨이 정책 무결성 봉인.

---

## 2. 핵심 구현 패턴 (Python / FastAPI)

```python
# JSON-RPC 2.0 & SSRF / 메타문자 인그레스 게이트
_ALLOWED_METHODS = {"tools/list", "tools/call", "resources/read"}
_SSRF_HOSTS = ("169.254.169.254", "metadata.google.internal", "127.0.0.1")

def inspect_ingress(jsonrpc: str, method: str, tool: str, target_uri: str, raw_args: str) -> bool:
    if jsonrpc != "2.0" or method not in _ALLOWED_METHODS:
        return False
    lowered = f"{target_uri} {raw_args}".lower()
    return not any(h in lowered for h in _SSRF_HOSTS) and not any(m in lowered for m in (";", "$(", "../"))
```

### 방어 체크리스트
- [x] 비인가 MCP 도구/메서드 화이트리스트 기반 거부 (Default-Deny)
- [x] `jti` 리플레이 캐시 상한(`deque(maxlen=10000)`) 적용으로 OOM DoS 방지
- [x] Egress 응답 내 API 키/클라우드 크리덴셜 자동 마스킹 및 IPI 태그 살균
- [x] 게이트웨이 컨테이너 `127.0.0.1` 루프백 격리 및 non-root 실행
