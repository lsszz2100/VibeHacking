# Lab 82: AgenticPaymentGuardLab

AI 에이전틱 커머스 & 자율 결제/권한 위임 보안 실습 랩 (포트 `8182`, `127.0.0.1` 루프백 격리).

## 4단계 방어 시나리오
1. **Stage 1 (`POST /api/stage1/eval`)**: 위임 결제 토큰 최소 권한(Scope Narrowing)·짧은 TTL(<=300s)·신뢰 가맹점 화이트리스트 & SPIFFE SVID 검증
2. **Stage 2 (`POST /api/stage2/eval`)**: 에이전트 결제 한도($500 이하)·일일 상한 통제 & 결제 의도(Intent) HMAC-SHA256 무결성 검증
3. **Stage 3 (`POST /api/stage3/eval`)**: 가맹점 웹훅 타임스탬프 신선도·재전송(Replay) Nonce 차단·멱등성 키(Idempotency Key) 검증
4. **Stage 4 (`POST /api/stage4/eval`)**: `X25519_MLKEM768` + NIST FIPS 204 ML-DSA-87 3노드 쿼럼 결제 원장 원격 증명
