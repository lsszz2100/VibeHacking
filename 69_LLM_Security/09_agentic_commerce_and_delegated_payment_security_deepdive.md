# AI 에이전틱 커머스 & 자율 결제/권한 위임 보안 심층 분석 (Agentic Commerce & Delegated Payment Security Deep-Dive)

> **관련 실습 랩**: [Lab 82: AgenticPaymentGuardLab](../labs/82_agentic_payment_guard_lab/README.md) (`127.0.0.1:8182`)  
> **관련 워게임 트랙**: Track 94 `agentpay` (35문제) · **시뮬레이터**: [#48 `agentic_payment_sim.html`](../wargame/simulators/agentic_payment_sim.html)  
> **주요 표준**: OAuth 2.0 RAR (RFC 9396), DPoP (RFC 9449), SPIFFE/SPIRE SVID, PCI-DSS 4.0, NIST FIPS 203/204 (`X25519_MLKEM768` / `ML-DSA-87`)

---

## 1. 에이전틱 커머스 신뢰 경계 및 위협 모델 (Threat Model)

자율 AI 에이전트가 사용자를 대신해 상품 탐색, 장바구니 구성, 결제 인가 및 정산 확인까지 수행하는 **에이전틱 커머스(Agentic Commerce)** 환경에서는 기존의 정적인 사용자-서버 간 결제 모델과 다른 4대 공격 표면이 발생합니다.

```text
[사용자 (Human Principal)]
   │ (1) 위임 의도 서명 (Intent HMAC / Step-Up FIDO2)
   ▼
[AI 결제 에이전트 (SPIFFE SVID: spiffe://pay.vibe.local/...)]
   │ (2) 최소 권한 위임 토큰 (TTL <= 300s, Scope Narrowed, Spend Cap <= $500)
   ▼
[결제 브로커 / 가드 게이트웨이 (AgenticPaymentGuardLab)]
   │ (3) 웹훅 타임스탬프 · Nonce 재전송 차단 · 멱등성 키(idem_*)
   ▼
[가맹점 / 정산 원장 (X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-Node Quorum)]
```

### 주요 공격 시나리오
1. **과도한 위임 토큰 탈취 (Over-Delegated Token Abuse)**: 장기 유효(`TTL > 300s`) 또는 와일드카드 스코프 토큰이 탈취되어 공격자 가맹점으로 무단 송금.
2. **간접 프롬프트 인젝션 기반 송장 변조 & 한도 우회**: 가맹점 설명란·PDF 송장의 숨겨진 지시문으로 수취인 계좌를 변경하거나, `NaN`/`Infinity` 부동소수점 입력으로 `$500` 자율 한도 비교식을 우회.
3. **TOCTOU 장바구니 가격 변조 & 웹훅 재전송(Replay)**: 승인 시점과 결제 시점 사이의 가격 인상, 혹은 과거 결제 승인 웹훅을 재전송하여 이중 정산/출금 유발.
4. **양자 내성 부재 및 단일 노드 원장 위변조**: 정산 원장의 사후 변조 및 Harvest-Now-Decrypt-Later 위협.

---

## 2. Stage 1: 최소 권한 위임 토큰 · SPIFFE SVID · RFC 9396/9449

### 2.1 핵심 통제 원칙
- **권한 축소(Scope Narrowing)**: 와일드카드(`pay:*`) 대신 단일 가맹점·단일 통화·최대 금액을 토큰 클레임에 직접 고정합니다 (OAuth 2.0 Rich Authorization Requests, RFC 9396 `authorization_details`).
- **짧은 수명(Short TTL)**: 위임 결제 세션 TTL은 `0 < delegation_ttl_sec <= 300` (5분 이하)로 제한합니다.
- **가맹점 화이트리스트 & SPIFFE SVID 바인딩**: `spiffe://pay.vibe.local/` 신뢰 도메인 워크로드 신원과 사전 승인 가맹점 목록을 동시 검증하며, DPoP(RFC 9449) 송신자 제약 공개키(`cnf.jkt`)로 토큰 재사용을 봉쇄합니다.

```python
def validate_delegation(session_id: str, spiffe_uri: str, merchant_ok: bool, scope_ok: bool, ttl_sec: int) -> bool:
    if not session_id.startswith("pay_sess_") or len(session_id) <= len("pay_sess_"):
        return False
    if not spiffe_uri.startswith("spiffe://pay.vibe.local/") or len(spiffe_uri) <= len("spiffe://pay.vibe.local/"):
        return False
    return merchant_ok and scope_ok and (0 < ttl_sec <= 300)
```

---

## 3. Stage 2: 자율 결제 한도($500) · IEEE 754 `NaN` 방어 · 의도 HMAC

### 3.1 IEEE 754 `NaN` / `Infinity` 한도 우회 취약점
Python/JavaScript에서 `float("nan") <= 0`과 `float("nan") > 500.0`은 **모두 `False`** 로 평가됩니다. 따라서 `if amount <= 0 or amount > 500.0:` 검사만 사용하면 `NaN` 입력이 한도 검사를 통과하는 치명적 버그가 발생합니다.

```python
import math

# 취약한 코드: amount_usd = float("nan") 입력 시 통과!
# if amount_usd <= 0 or amount_usd > 500.0: raise ...

# 안전한 코드: 유한성(isfinite) 및 bool 타입 배제 선행 검증
if isinstance(amount_usd, bool) or not math.isfinite(amount_usd) or amount_usd <= 0 or amount_usd > 500.0:
    raise HTTPException(status_code=400, detail="Invalid or over-cap autonomous payment amount")
```

### 3.2 도메인 분리 결제 의도(Intent) HMAC-SHA256
사용자가 승인한 장바구니·금액·가맹점 ID를 `pay_intent:<intent_id>` 형식으로 도메인 분리하여 HMAC-SHA256 서명하고 `hmac.compare_digest`로 상수 시간 검증함으로써, 에이전트가 중간에 결제 금액이나 대상을 변조하는 TOCTOU 공격을 차단합니다.

---

## 4. Stage 3: 가맹점 웹훅 재전송 차단 & 멱등성 키

1. **타임스탬프 신선도 윈도우(Timestamp Freshness)**: 웹훅 서명 타임스탬프가 허용 오차(예: 60~300초) 밖이면 즉시 거부합니다.
2. **일회성 Nonce 원자적 캐시**: 동일 `nonce`가 재전송될 경우 캐시 조회·등록을 원자적으로 수행해 재전송 공격을 차단합니다.
3. **멱등성 키(`idem_*`) 강제**: 네트워크 재시도나 병렬 스레드 레이스 컨디션으로 인한 이중 출금을 방지하기 위해 고유 멱등성 키를 필수 검증합니다.

---

## 5. Stage 4: `X25519_MLKEM768` + NIST FIPS 204 `ML-DSA-87` 원장 쿼럼 증명

고액·집단 정산 원장의 무결성을 보장하기 위해 하이브리드 양자내성 키 교환(`X25519_MLKEM768`) 채널 상에서 **3노드 이상 비잔틴 쿼럼 합의** 및 **NIST FIPS 204 `ML-DSA-87`** 전자서명과 도메인 분리 원장 HMAC(`pay_ledger:<ledger_hash>`)을 결합하여 검증합니다.

---

## 6. 실전 점검 체크리스트 (Lab 82 & Arena 연계)

| 계층 | 점검 항목 | 방어 기준 | 연계 엔진 |
|---|---|---|---|
| **위임 토큰** | Scope, TTL, SPIFFE URI, 가맹점 | `ttl <= 300s`, `spiffe://pay.vibe.local/` | Lab 82 Stage 1, `agentic-payment-cap` |
| **결제 한도** | 유한 금액, 일일 상한, 의도 HMAC | `math.isfinite(amt)`, `0 < amt <= 500` | Lab 82 Stage 2, `patch_arena.py` |
| **웹훅/원장** | TS 신선도, Nonce 캐시, `idem_*` | 재전송 0건, 멱등성 보장 | Lab 82 Stage 3, `agentic-payment-replay` |
| **PQC 증명** | `X25519_MLKEM768`, `ML-DSA-87` | 3노드 이상 쿼럼 & 원장 HMAC | Lab 82 Stage 4, `agentic-payment-fraud` |
