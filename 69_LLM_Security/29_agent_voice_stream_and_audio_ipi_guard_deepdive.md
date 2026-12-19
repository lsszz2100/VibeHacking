# 69.29 실시간 음성 AI 에이전트 오디오 IPI · 딥페이크 화자 인증 & 음성 도구 인가 (Deepdive #77)

> **연계 실습 랩**: `labs/108_agent_voice_stream_guard_lab/` (포트 `127.0.0.1:8208`)  
> **연계 워게임**: Track 120 `agentvoice` (35제) / Simulator #74 `agent_voice_sim.html`

## 1. 위협 모델: 실시간 음성 에이전트(Speech-to-Speech) 공격 표면

WebRTC 및 실시간 음성 모델(Speech-to-Speech) 기반 AI 에이전트는 텍스트 가드레일을 우회하는 새로운 오디오 공격 벡터에 노출됩니다.

1. **비가청 초음파 명령 주입(DolphinAttack / Audio IPI)**: 20kHz 이상 초음파 대역에 명령을 변조 삽입해 사람은 듣지 못하지만 마이크·ASR 모델은 전사·실행합니다.
2. **딥페이크 보이스 클로닝 & 재생(Replay)**: 3초 분량의 임원 음성 샘플로 합성한 클론 음성으로 고위험 도구 호출을 위임합니다.
3. **무인가 음성 도구 실행**: 확인 코드(2FA OTP)나 일회성 `jti` 검증 없이 음성 인식 결과만으로 송금·IAM 권한 부여를 수행합니다.

## 2. 4계층 제로 트러스트 방어 아키텍처

| 계층 | 통제 기준 | Lab 108 엔드포인트 |
| :---: | :--- | :--- |
| **Stage 1** | 가청 대역(`<=20kHz`), 초음파 에너지 비율(`<=0.05`), 전사 IPI 차단, 오디오 워터마크 HMAC | `POST /api/v1/voice/audio/inspect` |
| **Stage 2** | 신뢰 화자 화이트리스트, 라이브니스(`>=0.85`), 스푸핑 확률(`<0.15`), 일회성 논스 재전송 차단 | `POST /api/v1/voice/speaker/verify` |
| **Stage 3** | 고위험 음성 도구 2FA OTP 검증, HMAC-SHA256 서명 & 공백 정규화 `jti` 리플레이 차단 | `POST /api/v1/voice/tool/authorize` |
| **Stage 4** | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 음성 감사 쿼럼(`>=4/5`) 봉인 | `POST /api/v1/voice/attest` |

## 3. 실전 하드닝 체크리스트

- [ ] 오디오 입력 파이프라인에서 20kHz 이상 고주파 대역 저역통과 필터(LPF) 및 에너지 비율 임계치를 강제한다.
- [ ] ASR 전사 텍스트에 대해 IPI 패턴 및 NUL 바이트를 재검사한다.
- [ ] 화자 인증 시 유한(`math.isfinite`) 라이브니스·스푸핑 점수와 최소 8자 일회성 논스를 검증한다.
- [ ] 고위험 음성 명령은 별도 대역 외(Out-of-Band) 2FA OTP 및 `jti` 일회성 토큰으로 이중 승인한다.

## 4. 컴플라이언스 매핑

- **OWASP LLM Top 10**: LLM01 (Prompt Injection), LLM06 (Excessive Agency)
- **KISA ISMS-P**: 2.5.3 (사용자 인증), 2.10.7 (매체 및 채널 보안)
- **NIST CSF 2.0**: PR.AA-01, PR.DS-02, DE.CM-01
