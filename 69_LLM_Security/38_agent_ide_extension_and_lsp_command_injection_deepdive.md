# 에이전틱 IDE 확장 · LSP 명령 주입 & 워크스페이스 신뢰 방어 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/119_agent_ide_lsp_supply_chain_guard_lab/` (`127.0.0.1:8219`) | **연계 워게임**: `agentlsp` (Track 131)

---

## 1. 위협 배경: 에이전틱 IDE와 LSP(Language Server Protocol) 공급망 탈취

자율 코딩 에이전트가 통합된 IDE 환경에서 저장소를 열거나(Workspace Open) 언어 서버(LSP)를 기동할 때, **악성 워크스페이스 설정(`.vscode/tasks.json`, `.mcp.json`) 자동 실행** 및 **LSP 인자 명령 주입**으로 개발자 워크스테이션이 즉시 장악됩니다.

### 주요 공격 시나리오
1. **LSP 바이너리·인자 명령 주입**: 비인가 LSP 바이너리 경로 또는 셸 메타문자(`;`, `|`, `$(...)`)가 포함된 인자를 신뢰되지 않은 워크스페이스에서 실행합니다.
2. **폴더 열기 자동 실행(`runOn=folderOpen`)**: 해시 핀닝되지 않은 `.vscode/tasks.json`이나 `.mcp.json`이 워크스페이스 오픈 시 임의 셸 명령을 자동 실행합니다.
3. **비인가 확장 설치 및 워크스페이스 신뢰 부여**: HITL 서명과 Kill-Switch 없이 IDE 확장을 설치하거나 `trust_workspace` 권한을 부여합니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 119 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: LSP 명령 방화벽** | 허용 LSP 화이트리스트 + 셸 메타문자/경로순회 차단 + `HMAC-SHA256` | `workspace_trusted=True`, 허용 바이너리(`pyright`/`rust-analyzer`/`clangd`), 공백 정규화 `jti` |
| **Stage 2: 워크스페이스 설정 핀닝** | 허용 설정 화이트리스트 + `auto_run_on_open=False` + 64자 SHA-256 | `.vscode/tasks.json` 자동실행 차단 및 64자 `config_sha256` 핀닝 |
| **Stage 3: IDE HITL & Kill-Switch** | 고위험 액션 화이트리스트 + `HMAC-SHA256` + 제어문자 정제 | `install_extension`/`auto_run_task`/`trust_workspace` 승인 서명 및 `kill_switch_armed=True` |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 방어 체크리스트
- [ ] LSP 기동 시 허용 바이너리 화이트리스트와 셸 메타문자/경로순회 차단을 강제하는가?
- [ ] 워크스페이스 오픈 시 `auto_run_on_open` 태스크 자동 실행을 차단하고 설정 해시를 검증하는가?
- [ ] IDE 확장 설치 및 워크스페이스 신뢰 부여 전 HITL 서명과 Kill-Switch가 결합되어 있는가?
