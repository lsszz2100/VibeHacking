# 10. 에이전틱 OS 커널 격리 및 eBPF LSM 정책 강제 심층 해부

> **대상 환경**: Linux Kernel 6.8+, eBPF LSM (`BPF_PROG_TYPE_LSM`), Landlock ABI v4, Seccomp-BPF, User/PID/Net Namespaces, FIPS 204 ML-DSA-87  
> **연계 실습**: Lab 89 (`AgenticOsKernelPolicyLab`, `127.0.0.1:8189`), Wargame Track 101 (`agentos`)

---

## 1. 왜 AI 에이전트에게 OS 커널 수준 격리가 필수인가?

자율 AI 에이전트(Claude Opus 5.5, GPT-6.1-Codex, Gemini 4 Pro 기반 에이전트 런타임)가 코드 생성, 셸 명령 실행, 로컬 파일 편집을 직접 수행할 때, 애플리케이션 계층의 프롬프트 가드레일이나 정규식 필터만으로는 간접 프롬프트 인젝션(IPI) 및 Confused Deputy 탈출을 막을 수 없습니다.

커널 수준 방어(Defense-in-Depth)는 다음 4단계 계층으로 에이전트 프로세스를 물리적으로 가둡니다:

1. **네임스페이스 & 최소 권한(`cap_drop=ALL`)**: 비특권 User Namespace 내부에서 PID/Mount/Network 격리.
2. **eBPF LSM(`bprm_check_security`, `file_open`, `socket_connect`)**: 0ms 동기 인커널(in-kernel) 훅으로 비인가 바이너리 실행 및 자격증명 파일 접근 차단.
3. **Landlock ABI v4 & Seccomp-BPF**: `ptrace`, `bpf`, `kexec_load`, `mount`, `userfaultfd` 등 커널 공격 표면 시스템콜 원천 차단.
4. **포스트 양자 원격 증명(`X25519_MLKEM768` + `ML-DSA-87`)**: 커널 정책 해시 및 TPM/RoT 쿼트를 3노드 쿼럼으로 무결성 증명.

---

## 2. eBPF LSM `bprm_check_security` & `file_open` 정책 구현

```c
// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

SEC("lsm/bprm_check_security")
int BPF_PROG(agent_exec_guard, struct linux_binprm *bprm, int ret) {
    if (ret != 0)
        return ret;
    // 에이전트 워크스페이스(/workspace) 외부의 인터프리터/패키지 매니저 실행 차단
    // 실제 운영에서는 BPF_MAP_TYPE_HASH로 서명된 정책 바이너리 해시(SHA-256) 대조
    return 0;
}
```

### 정책 무결성 HMAC 검증
에이전트 제어 평면에서 커널 BPF 맵으로 정책을 적재할 때는 반드시 도메인 분리된 HMAC-SHA256 또는 ML-DSA-87 서명을 검증하여 정책 변조(TOCTOU / Policy Downgrade)를 방지해야 합니다.

---

## 3. Seccomp-BPF & Landlock ABI v4 이중 봉쇄

| 방어 계층 | 차단 대상 | 우회 방어 효과 |
|---|---|---|
| `cap_drop=ALL` + `no_new_privs` | `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_BPF` | SetUID 상승 및 커널 모듈 적재 차단 |
| Seccomp-BPF (`strict-agent-v4`) | `ptrace`, `bpf`, `kexec_load`, `init_module`, `mount` | 디버거 인젝션 및 호스트 마운트 탈출 차단 |
| Landlock ABI v4 | `/etc/shadow`, `/var/run/docker.sock`, `~/.ssh` | 경로 기반 최소 권한 읽기/쓰기/실행 격리 |

---

## 4. 방어 체크리스트 및 실전 검증

- [ ] 모든 에이전트 워커 프로세스에 `PR_SET_NO_NEW_PRIVS` 및 `cap_drop=ALL` 적용
- [ ] `bprm_check_security` 및 `file_open` eBPF LSM 정책에 HMAC/서명 검증 적용
- [ ] Seccomp-BPF 화이트리스트에서 `ptrace`, `bpf`, `process_vm_writev` 명시적 거부(`EPERM`)
- [ ] `X25519_MLKEM768` + `ML-DSA-87` 기반 커널 정책 해시 원격 증명(3노드 쿼럼) 연동
