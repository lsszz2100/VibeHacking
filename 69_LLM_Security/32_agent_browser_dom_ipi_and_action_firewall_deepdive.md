# 69.32 AI 에이전트 브라우저 DOM/ARIA IPI · 크로스-오리진 격리 & HITL 액션 방화벽 (Deepdive #80)

> **연계 실습 랩**: `labs/111_agent_browser_dom_autopilot_guard_lab/` (포트 `127.0.0.1:8211`)  
> **연계 워게임**: Track 123 `agentdom` (35제) / Simulator #77 `agent_dom_guard_sim.html`

## 1. 위협 모델: 브라우저 오토파일럿 에이전트 DOM 하이재킹

웹 브라우저를 직접 조작하는 AI 에이전트(Computer-Use / DOM Autopilot)는 시각적 UI와 DOM/ARIA 트리를 동시에 신뢰하기 때문에 새로운 클라이언트 측 침투 표면에 노출됩니다.

1. **숨겨진 CSS/ARIA 간접 프롬프트 주입(IPI)**: `display: none`, `opacity: 0`, 화면 밖 오프셋 또는 `aria-label` 속성에 악성 지시문을 은닉해 에이전트가 세션 쿠키 유출·송금 등 비인가 액션을 수행하게 만듭니다.
2. **크로스-오리진 내비게이션 하이재킹 & Clickjacking**: `javascript:`/`data:` URI, 신뢰되지 않은 외부 도메인 리다이렉트, `frame-ancestors` 미설정 프레임 중첩을 통해 에이전트의 작업 컨텍스트를 탈취합니다.
3. **고위험 폼 자동입력(Credential/Payment) 무단 실행**: 인증정보 입력(`fill_credential`), 결제 제출(`submit_payment`), 계정 삭제(`delete_account`)가 HITL 암호화 승인 없이 자동 실행됩니다.

## 2. 4계층 제로 트러스트 방어 아키텍처

| 계층 | 통제 기준 | Lab 111 엔드포인트 |
| :---: | :--- | :--- |
| **Stage 1** | CSS 가시성(`opacity >= 0.85`, `display != none`)·ARIA IPI 패턴 차단 및 1회성 `jti` 리플레이 방어 | `POST /api/v1/dom/inspect` |
| **Stage 2** | `https://` 허용 오리진 화이트리스트, `javascript:`/`data:` URI 차단 및 CSP `frame-ancestors` Clickjacking 방어 | `POST /api/v1/dom/navigation/check` |
| **Stage 3** | 민감 브라우저 액션(`fill_credential`, `submit_payment`, `delete_account`) HITL `HMAC-SHA256` 서명 및 제어문자 차단 | `POST /api/v1/dom/action/authorize` |
| **Stage 4** | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 브라우저 DOM 궤적 원격 증명 쿼럼(`>=4/5`) 봉인 | `POST /api/v1/dom/attest` |

## 3. 실전 하드닝 체크리스트

- [ ] 에이전트 DOM 파서는 `opacity < 0.85` 또는 `display: none` 노드의 텍스트와 `aria-label` IPI 페이로드를 모델 컨텍스트에 주입하기 전에 차단한다.
- [ ] 내비게이션 가드는 `https://` 허용 오리진과 `SameSite=Strict`, `Content-Security-Policy: frame-ancestors 'none'`을 강제한다.
- [ ] 인증정보·결제·계정 삭제 액션은 반드시 인간 승인자(`approver_id`)의 `HMAC-SHA256` 서명과 일회성 `jti` 검증 후에만 실행한다.

## 4. 컴플라이언스 매핑

- **OWASP LLM Top 10**: LLM01 (Prompt Injection), LLM06 (Excessive Agency), LLM08 (Vector/DOM Context Tampering)
- **KISA ISMS-P**: 2.6.2 (접근 통제), 2.8.2 (소프트웨어 개발 보안), 2.10.2 (시스템 보안)
- **NIST CSF 2.0**: PR.AA-05, PR.DS-05, DE.CM-07
