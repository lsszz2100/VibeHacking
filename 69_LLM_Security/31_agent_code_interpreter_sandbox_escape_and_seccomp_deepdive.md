# 69.31 AI 에이전트 코드 인터프리터 탈출 · Seccomp-BPF/Landlock & Cgroup v2 격리 (Deepdive #79)

> **연계 실습 랩**: `labs/110_agent_code_interpreter_sandbox_escape_lab/` (포트 `127.0.0.1:8210`)  
> **연계 워게임**: Track 122 `agentcodesbx` (35제) / Simulator #76 `agent_code_sandbox_sim.html`

## 1. 위협 모델: 에이전트 코드 인터프리터 런타임 탈출

AI 에이전트가 Python/Shell 코드를 동적으로 생성·실행하는 코드 인터프리터 환경에서는 단일 탈출 체인이 곧바로 호스트 장악으로 이어집니다.

1. **AST / MRO 리플렉션 탈출**: `().__class__.__bases__[0].__subclasses__()` 또는 `ctypes`/`subprocess`/`__import__` 호출을 통해 제한된 샌드박스 네임스페이스를 돌파합니다.
2. **특권 시스템콜 및 커널 악용**: `ptrace`, `bpf`, `mount`, `unshare`, `kexec_load` 등 위험 시스템콜과 `CAP_SYS_ADMIN`·UID 0 권한을 악용해 컨테이너 경계를 탈출합니다.
3. **리소스 고갈(Fork Bomb) 및 측면 이그레스**: 무제한 PID/메모리 할당이나 호스트 네트워크 공유(`network_mode=host`/`bridge`)를 통해 내부 메타데이터(IMDS) 및 인접 서비스로 피벗합니다.

## 2. 4계층 제로 트러스트 방어 아키텍처

| 계층 | 통제 기준 | Lab 110 엔드포인트 |
| :---: | :--- | :--- |
| **Stage 1** | AST 위험 모듈/호출(`ctypes`, `eval`, `exec`) 및 MRO 리플렉션 차단, HMAC + 공백 정규화 `jti` 검증 | `POST /api/v1/sandbox/ast/inspect` |
| **Stage 2** | Seccomp-BPF 위험 시스템콜 차단, `cap_drop=ALL`, `no_new_privs=True`, 비특권 UID(`>=10000`) & Landlock ABI v4 강제 | `POST /api/v1/sandbox/syscall/seccomp` |
| **Stage 3** | Cgroup v2 메모리(`16~512MB`)·PIDs(`<=32`)·유한 CPU(`1.0~50.0%`) 상한 및 `network_mode=none` 격리 | `POST /api/v1/sandbox/cgroup/limits` |
| **Stage 4** | 5노드 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 샌드박스 정책 원격 증명 쿼럼(`>=4/5`) 봉인 | `POST /api/v1/sandbox/pqc/quorum` |

## 3. 실전 하드닝 체크리스트

- [ ] 사용자/에이전트 코드는 실행 전 Python `ast.parse()`로 위험 임포트·함수 호출·MRO 속성을 정적 차단하고 일회성 `jti.strip()`으로 재실행을 막는다.
- [ ] 컨테이너 런타임은 `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, 비특권 UID 및 Landlock ABI v4/Seccomp-BPF 프로필을 기본 강제한다.
- [ ] Cgroup v2 `memory.max`, `pids.max`, 유한(`math.isfinite`) `cpu.max`와 `network_mode=none`으로 Fork Bomb 및 SSRF를 원천 봉쇄한다.

## 4. 컴플라이언스 매핑

- **OWASP LLM Top 10**: LLM01 (Prompt Injection), LLM05 (Improper Output Handling), LLM06 (Excessive Agency)
- **KISA ISMS-P**: 2.6.2 (접근 통제), 2.8.2 (소프트웨어 개발 보안), 2.10.2 (시스템 보안)
- **NIST CSF 2.0**: PR.AA-05, PR.PS-02, DE.CM-07
