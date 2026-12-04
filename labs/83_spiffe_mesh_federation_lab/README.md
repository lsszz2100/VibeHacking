# Lab 83: SpiffeMeshFederationLab

멀티클라우드 AI 에이전트 SPIFFE/SPIRE 제로트러스트 메시 & 연합 신원 보안 실습 랩 (포트 `8183`, `127.0.0.1` 루프백 격리).

## 4단계 방어 시나리오
1. **Stage 1 (`POST /api/stage1/eval`)**: 크로스-클라우드 SPIFFE Trust Bundle 서명·트러스트 도메인(`spiffe://mesh.vibe.local/`) 및 연합 허용목록 검증
2. **Stage 2 (`POST /api/stage2/eval`)**: 워크로드 어테스테이션(K8s/TPM)·짧은 수명 X.509-SVID 자동 회전(`ttl_sec <= 600`) 및 SVID HMAC-SHA256 무결성 검증
3. **Stage 3 (`POST /api/stage3/eval`)**: Envoy/OPA mTLS SPIFFE ID 인가 정책 & JWT-SVID `aud` 클레임 바인딩 검증
4. **Stage 4 (`POST /api/stage4/eval`)**: `X25519_MLKEM768` + NIST FIPS 204 ML-DSA-87 3노드 쿼럼 SPIFFE 연합 원장 원격 증명
