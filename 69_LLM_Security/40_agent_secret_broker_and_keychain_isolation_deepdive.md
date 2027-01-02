# AI 에이전트 시크릿 브로커 · OS 키체인 격리 · JIT 자격증명 방어 심층 해부 (Deep-Dive #91)

> **목표**: 자율 AI 에이전트가 실행 환경의 `.env`, `~/.ssh/id_rsa`, AWS 자격증명, OS Keychain/DPAPI에서 평문 시크릿을 직접 읽거나 컨텍스트·로그·IMDS SSRF를 통해 유출하는 공격 체인을 해부하고, **제로 트러스트 시크릿 브로커(Secret Broker)** · **JIT 단기 토큰** · **출력 DLP 레드액션** · **5노드 포스트 양자 쿼럼** 기반 방어 아키텍처를 구축합니다.

---

## 1. 위협 모델: 왜 에이전트에게 평문 시크릿을 주면 안 되는가?

| 공격 단계 | 공격 기법 | 피해 영향 |
| :--- | :--- | :--- |
| **1단계: 로컬 파일/키체인 열거** | 프롬프트 인젝션으로 `cat ~/.env`, `security find-generic-password`, `~/.aws/credentials` 실행 | 장기 유효 API 키·클라우드 루트 권한 영구 탈취 |
| **2단계: 컨텍스트/툴 출력 반사** | 에이전트 stdout/로그/대화 히스토리에 `Bearer ...` 또는 `AKIA...` 평문 노출 | LLM 로그·원격 텔레메트리·타 세션으로 시크릿 전파 |
| **3단계: 브로커 SSRF & IMDS 탈취** | 프록시 인자에 `169.254.169.254` 또는 `/broker/admin` 주입 | 클라우드 IAM 역할 임시 자격증명 및 브로커 마스터키 탈취 |
| **4단계: 단일 브로커 침해 & 로그 변조** | 단일 시크릿 서버 탈취 후 감사 원장 삭제 | 비인가 토큰 발급 은폐 및 포렌식 추적 불능 |

---

## 2. 4단계 심층 방어 아키텍처 (Lab 121 연계)

1. **OS 키체인·`.env`·SSH 키 직접 열거 차단**:
   - 에이전트 샌드박스(Landlock LSM + Seccomp-BPF)에서 `.env`, `.ssh/*`, `.aws/credentials`, OS Keychain IPC 소켓 접근을 커널 레벨에서 차단합니다.
   - 모든 시크릿 요청은 `broker://vault/<resource>` 추상 핸들과 `ttl_sec <= 300`, HMAC-SHA256 서명 및 `jti` 리플레이 방어를 통과해야 합니다.
2. **JIT 단기 토큰 스코프 위임 & 출력 DLP 레드액션**:
   - 와일드카드(`*`, `admin:*`) 스코프를 거부하고 `read:repo`, `deploy:staging` 등 최소 권한만 허용합니다.
   - DPoP/mTLS 소유 증명(`token_bound=True`)을 강제하며, 모든 툴 출력에서 API 키/개인키 패턴을 `[REDACTED]`로 치환합니다.
3. **브로커 SSRF & IMDS 차단 + SPIFFE/HITL 게이트**:
   - `169.254.0.0/16`, `127.0.0.0/8`, `10.0.0.0/8`, `localhost` 등 사설/링크로컬 주소를 `ipaddress`로 검증해 차단합니다.
   - 고권한 토큰 교환 시 SPIFFE SVID 상호 인증과 인간 승인(HITL HMAC)을 필수 요구합니다.
4. **5노드 포스트 양자 BFT 쿼럼 & 불변 감사 원장**:
   - `X25519_MLKEM768` + `ML-DSA-87` 하이브리드 암호로 브로커 채널을 보호하고, 5노드 중 4노드 이상(`4/5`) 합의와 SHA-256 해시 체인 원장 봉인을 강제합니다.

---

## 3. 실전 검증 명령어

```bash
# Lab 121 단위 테스트 및 솔버 검증
pytest -q labs/121_agent_secret_broker_guard_lab/tests/
python3 vhack.py solve 121
```
