# 에이전트 WebRTC 시그널링 DTLS-SRTP 핀닝 · ICE SSRF & HITL 방어 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/120_agent_webrtc_signaling_guard_lab/` (`127.0.0.1:8220`) | **연계 워게임**: `agentrtc` (Track 132)

---

## 1. 위협 배경: 실시간 멀티모달 WebRTC 에이전트 시그널링 & ICE SSRF

음성·화면 공유 기반 실시간 AI 에이전트가 WebRTC/P2P 시그널링을 수행할 때, **위조된 SDP 시그널링 오리진**과 **ICE 후보 IP(`169.254.169.254`, `127.0.0.1`, 사설망)를 이용한 내부망 SSRF**가 발생합니다.

### 주요 공격 시나리오
1. **비인가 시그널링 및 DTLS 지문 미검증**: `wss://signal.vhack.internal` 외 비인가 오리진이나 64자 `SHA-256` DTLS 지문·SRTP 암호화 없는 SDP 협상을 수락합니다.
2. **ICE Candidate 내부망·IMDS SSRF**: ICE 연결성 검사(STUN/TURN) 단계에서 `169.254.169.254` 클라우드 메타데이터나 사설 CIDR을 스캔·탐침합니다.
3. **고위험 미디어·데이터채널 무단 실행**: 화면 공유(`share_screen`), 데이터채널 명령 실행(`open_datachannel_exec`), 외부 피어 브리지(`bridge_external_peer`)가 HITL 승인 없이 수행됩니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 120 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: 시그널링·DTLS 핀닝** | 허용 오리진 + 64자 DTLS 지문 + `srtp_required=True` + `HMAC-SHA256` | `wss://signal.vhack.internal`/`wss://rtc.vhack.local`, 공백 정규화 `jti` 리플레이 방어 |
| **Stage 2: ICE SSRF 방화벽** | `ipaddress.is_global` 검증 + `turns:` TLS 릴레이 강제 | 사설망·루프백·링크로컬·IMDS 차단 및 비특권 포트(`1024..65535`) 검증 |
| **Stage 3: WebRTC HITL & Kill-Switch** | 고위험 액션 화이트리스트 + `HMAC-SHA256` + 제어문자 정제 | 승인 서명 검증, `kill_switch_armed=True` 및 NUL/제어문자 차단 |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 방어 체크리스트
- [ ] WebRTC SDP 협상 시 허용 시그널링 오리진과 64자 DTLS-SRTP 지문 핀닝을 강제하는가?
- [ ] ICE 후보 수집 시 사설망·루프백·IMDS(`169.254.169.254`)를 차단하고 `turns:` 릴레이만 허용하는가?
- [ ] 화면 공유·데이터채널 실행·외부 브리지 전 HITL 서명과 Kill-Switch가 결합되어 있는가?
