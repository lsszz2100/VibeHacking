# 69-19. AI 에이전트 하드웨어 TEE 엔클레이브 & 기밀 추론 격리 심층 분석 (Lab 98)

> **연계 실습 랩**: `labs/98_agent_hardware_tee_enclave_lab/` (포트 `8198`, `127.0.0.1` 루프백 격리)  
> **연계 워게임 트랙**: `agenttee` (Track 110, 35개 챌린지) · **시뮬레이터**: `wargame/simulators/agent_hardware_tee_sim.html` (#64)

---

## 1. 위협 모델: 기밀 AI 에이전트 호스트 탈취 & 부채널 공격

멀티테넌트 클라우드나 비신뢰 호스트 OS 위에서 AI 에이전트를 실행할 때, 하이퍼바이저 또는 호스트 루트 권한을 장악한 공격자는 다음 4가지 경로로 에이전트 가중치, KV-Cache, 시스템 프롬프트를 탈취할 수 있습니다.

1. **디버그 엔클레이브 / 변조된 MRENCLAVE Quote 위조**: `debug_mode=True`이거나 `tcb_status != "UpToDate"`인 엔클레이브, 혹은 인가되지 않은 `mr_enclave` 해시를 정상 TEE로 위장해 기밀 키를 발급받는 공격.
2. **봉인 KV-Cache 롤백(Anti-Rollback 위반)**: 구버전 `epoch_seq`로 봉인된 과거 KV-Cache 스냅샷을 재주입해 이미 폐기된 세션 컨텍스트나 취약한 가드레일 상태를 복원하는 공격.
3. **캐시 타이밍 & 페이지 폴트 부채널**: 비상수시간(Non-constant-time) NTT 연산이나 페이지 폴트 패턴 추적을 통해 추론 토큰과 암호키 비트를 역산하는 공격.
4. **단일 노드 서명 탈취**: 고전 암호(RSA-2048/ECDSA) 또는 단일 노드 서명만으로 TEE 원격 증명을 통과하려는 양자·단일점 장애 위협.

---

## 2. 4단계 심층 방어 아키텍처 (Defense-in-Depth)

### Stage 1: Intel TDX / AMD SEV-SNP 하드웨어 Quote 검증
- `debug_mode == False` 필수 강제
- `tcb_status == "UpToDate"` 최신 마이크로코드/펌웨어 TCB 상태 검증
- `hmac.compare_digest(mr_enclave.lower(), TRUSTED_MR_ENCLAVE)` 상수 시간 측정값 대조

### Stage 2: 기밀 KV-Cache HMAC 봉인 & 에포크 Anti-Rollback
- `epoch_seq >= _MIN_TEE_EPOCH` 단조 증가 에포크 하한선 강제
- `HMAC-SHA256(session_id:epoch_seq:kv_digest)` 상수 시간 검증으로 변조 및 재전송 차단

### Stage 3: 부채널 하드닝 (Constant-Time & AES-256-XTS)
- `constant_time_ntt = True`: 타이밍 부채널 제거
- `page_fault_obfuscation = True`: 메모리 접근 패턴 은닉
- `memory_encryption == "AES-256-XTS"`: 하드웨어 메모리 버스 암호화 강제

### Stage 4: PQC 4노드 TEE 쿼럼 봉인
- 최소 4개 이상의 독립 검증 노드(`len(unique_nodes) >= 4`) 쿼럼 합의
- NIST FIPS 203 `X25519_MLKEM768` 하이브리드 KEM + FIPS 204 `ML-DSA-87` 전자서명으로 Quote 다이제스트 봉인

---

## 3. 실전 점검 체크리스트
- [ ] TEE 엔클레이브 Quote에서 `debug_mode=False`와 `TCB UpToDate`를 검증하는가?
- [ ] 봉인된 KV-Cache 로드 시 `epoch_seq` 롤백을 차단하는가?
- [ ] 상수시간 연산 및 `AES-256-XTS` 메모리 암호화가 활성화되어 있는가?
- [ ] 원격 증명 봉인이 4노드 이상 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 쿼럼으로 보호되는가?
