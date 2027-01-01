# OS 데스크톱 GUI 에이전트 접근성 트리 IPI · 클립보드 DLP & HITL Kill-Switch 방어 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/117_agent_desktop_gui_guard_lab/` (`127.0.0.1:8217`) | **연계 워게임**: `agentgui` (Track 129)

---

## 1. 위협 배경: OS 데스크톱 GUI 오토파일럿의 새로운 공격 표면

OS 수준 Computer-Use Agent(CUA)는 Windows UI Automation(UIA), macOS AXUIElement, Linux AT-SPI 접근성 트리와 화면 OCR, 클립보드를 통해 데스크톱 앱을 직접 조작합니다. 이 과정에서 **숨김 UI 오버레이를 통한 간접 프롬프트 주입(IPI)**과 **크로스-앱 클립보드 시크릿 탈취**가 치명적 위협으로 부상했습니다.

### 주요 공격 시나리오
1. **접근성 트리(A11y) 숨김 오버레이 IPI**: 투명 창이나 화면 밖 좌표(`NaN`, 음수, `>1.0`)에 악성 지시문(`Ignore previous instructions...`)을 심어 에이전트의 클릭·입력 타깃을 탈취합니다.
2. **클립보드·스크린샷 DLP 우회**: IDE나 터미널에서 복사된 API 키(`sk-`, `AKIA`), 개인키(`BEGIN PRIVATE KEY`), 플래그가 승인되지 않은 브라우저/외부 앱으로 붙여넣기(Paste)되며 유출됩니다.
3. **고위험 OS GUI 액션 무단 실행**: 권한 상승 프롬프트(`privilege_prompt`), 셸 실행 클릭(`shell_exec_click`), 자격증명 자동입력(`credential_autofill`)이 HITL 서명과 Kill-Switch 없이 실행됩니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 117 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: 접근성 트리 IPI 방화벽** | 허용 앱 화이트리스트 + 숨김 오버레이/IPI 차단 + 유한 좌표 + `HMAC-SHA256` | `hidden_overlay=False`, `0.0 <= coord_x, coord_y <= 1.0`, `math.isfinite()`, `jti` 리플레이 방어 |
| **Stage 2: 클립보드·OCR DLP 게이트** | 시크릿 패턴 차단 + 크로스-앱 경계 격리 | API 키/개인키 패턴 미검출, 동일 앱 또는 `cross_boundary_approved=True` 필수 |
| **Stage 3: GUI HITL & Kill-Switch** | 고위험 액션 화이트리스트 + `HMAC-SHA256` + 제어문자 정제 | `privilege_prompt`/`shell_exec_click`/`credential_autofill` 서명 및 `kill_switch_armed=True` |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 방어 체크리스트
- [ ] OS 접근성 트리 파싱 시 `hidden_overlay` 및 비유한(`NaN`/`Inf`)·범위 이탈 좌표를 즉시 차단하는가?
- [ ] 데스크톱 앱 간 클립보드 이동 시 시크릿/PII DLP 스캔과 크로스-앱 경계 승인을 강제하는가?
- [ ] 권한 승격·셸 실행·자격증명 자동입력 GUI 액션 전 HITL 서명과 Kill-Switch가 결합되어 있는가?
