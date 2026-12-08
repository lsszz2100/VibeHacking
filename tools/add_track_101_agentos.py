#!/usr/bin/env python3
"""
Adds Track 101: agentos (Agentic OS Kernel Isolation & eBPF LSM Policy Enforcement)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentos_cap_drop_all_baseline", 15,
     "Linux Capability 전수 제거(cap_drop=ALL) 기본 원칙",
     "Linux Capability Drop-All Baseline",
     "AI 에이전트 실행 컨테이너에서 모든 Linux Capability를 제거하여 커널 특권 남용을 차단하는 기본 원칙을 학습합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_cap_drop_all_baseline``\n\n[문제 안내]\n해당 Capability 제거 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Drop all Linux capabilities in agent execution containers to eliminate kernel privilege abuse.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_cap_drop_all_baseline``\n\n[Task]\nAnalyze the capability drop specification, then derive and submit the flag."),
    (0, "t0_agentos_no_new_privs_prctl", 20,
     "PR_SET_NO_NEW_PRIVS SetUID 권한 상승 차단",
     "PR_SET_NO_NEW_PRIVS SUID Escalation Block",
     "프로세스 및 자식 프로세스가 `execve` 시 SetUID/파일 Capability를 통해 권한을 획득하지 못하도록 `PR_SET_NO_NEW_PRIVS`를 강제합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_no_new_privs_prctl``\n\n[문제 안내]\n해당 `no_new_privs` 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce PR_SET_NO_NEW_PRIVS so agent subprocesses cannot gain privileges via SUID binaries.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_no_new_privs_prctl``\n\n[Task]\nAnalyze the no_new_privs specification, then derive and submit the flag."),
    (0, "t0_agentos_unprivileged_userns_remap", 20,
     "비특권 User Namespace UID/GID 격리 매핑",
     "Unprivileged User Namespace UID Remapping",
     "에이전트 프로세스 내부의 UID 0을 호스트 비특권 UID(10001+)로 매핑하여 호스트 루트 탈출을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_unprivileged_userns_remap``\n\n[문제 안내]\n해당 User Namespace 매핑 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Map container UID 0 to an unprivileged host UID (10001+) via user namespaces.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_unprivileged_userns_remap``\n\n[Task]\nAnalyze the user namespace mapping specification, then derive and submit the flag."),
    (0, "t0_agentos_pid_mount_net_namespace", 25,
     "PID · Mount · Network 3대 네임스페이스 분리",
     "PID, Mount, and Network Namespace Separation",
     "에이전트 워커에 독립된 PID, Mount, Network 네임스페이스를 부여해 호스트 프로세스 및 메타데이터 IP 접근을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_pid_mount_net_namespace``\n\n[문제 안내]\n해당 네임스페이스 분리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate agent workers with dedicated PID, Mount, and Network namespaces.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_pid_mount_net_namespace``\n\n[Task]\nAnalyze the namespace isolation specification, then derive and submit the flag."),
    (0, "t0_agentos_readonly_rootfs_scratch", 25,
     "읽기 전용 루트 파일시스템 및 tmpfs 작업 공간",
     "Read-Only Rootfs with Ephemeral Tmpfs Scratchpad",
     "에이전트 루트 파일시스템을 읽기 전용으로 잠그고 일시적 작업 파일만 크기 제한된 `tmpfs`에 기록하도록 강제합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_readonly_rootfs_scratch``\n\n[문제 안내]\n해당 읽기 전용 루트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Lock the agent rootfs read-only and restrict writes to a size-capped ephemeral tmpfs.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_readonly_rootfs_scratch``\n\n[Task]\nAnalyze the read-only rootfs specification, then derive and submit the flag."),
    (0, "t0_agentos_cgroup_pids_mem_quota", 25,
     "cgroup v2 Fork Bomb(pids.max) 및 메모리 상한",
     "Cgroup v2 Fork-Bomb and Memory Quota Enforcement",
     "에이전트 포크 폭탄과 메모리 고갈 DoS를 방지하기 위해 `pids.max` 및 `memory.max` 상한을 강제합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_cgroup_pids_mem_quota``\n\n[문제 안내]\n해당 cgroup v2 쿼터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce cgroup v2 pids.max and memory.max quotas against fork bombs and OOM DoS.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_cgroup_pids_mem_quota``\n\n[Task]\nAnalyze the cgroup v2 quota specification, then derive and submit the flag."),
    (0, "t0_agentos_rlimit_core_dump_disable", 25,
     "RLIMIT_CORE 비활성화로 메모리 덤프 유출 차단",
     "RLIMIT_CORE Disablement Against Secret Leaks",
     "프로세스 크래시 시 API 키와 토큰이 담긴 코어 덤프가 디스크에 기록되지 않도록 `RLIMIT_CORE=0`을 설정합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_rlimit_core_dump_disable``\n\n[문제 안내]\n해당 코어 덤프 비활성화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Set RLIMIT_CORE=0 so process crashes never persist secret-bearing core dumps to disk.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t0_agentos_rlimit_core_dump_disable``\n\n[Task]\nAnalyze the core dump disablement specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentos_landlock_abi_v4_fs_rules", 50,
     "Landlock ABI v4 최소 권한 파일시스템 규칙셋",
     "Landlock ABI v4 Least-Privilege Filesystem Ruleset",
     "Landlock ABI v4 `LANDLOCK_ACCESS_FS_REFER` 및 읽기/실행 규칙을 결합해 에이전트의 워크스페이스 이탈을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_landlock_abi_v4_fs_rules``\n\n[문제 안내]\n해당 Landlock ABI v4 규칙 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Confine agent filesystem operations to workspace paths using Landlock ABI v4 rulesets.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_landlock_abi_v4_fs_rules``\n\n[Task]\nAnalyze the Landlock ABI v4 ruleset specification, then derive and submit the flag."),
    (1, "t1_agentos_landlock_net_tcp_bind_connect", 55,
     "Landlock ABI v4 TCP Bind/Connect 포트 격리",
     "Landlock ABI v4 TCP Bind and Connect Restriction",
     "Landlock 네트워크 훅(`LANDLOCK_ACCESS_NET_CONNECT_TCP`)으로 에이전트가 인가된 로컬 프록시 포트 외 외부 연결을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_landlock_net_tcp_bind_connect``\n\n[문제 안내]\n해당 Landlock TCP 제한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Restrict outbound TCP connections in agent processes via Landlock ABI v4 network rules.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_landlock_net_tcp_bind_connect``\n\n[Task]\nAnalyze the Landlock TCP restriction specification, then derive and submit the flag."),
    (1, "t1_agentos_seccomp_bpf_ptrace_bpf_deny", 60,
     "Seccomp-BPF ptrace·bpf·kexec_load 시스콜 거부",
     "Seccomp-BPF ptrace, bpf, and kexec_load Denial",
     "에이전트 프로세스가 디버거 부착이나 커널 BPF 적재를 시도할 수 없도록 `strict-agent-v4` Seccomp 프로필을 적용합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_seccomp_bpf_ptrace_bpf_deny``\n\n[문제 안내]\n해당 Seccomp 프로필 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Apply strict-agent-v4 Seccomp-BPF filtering to block ptrace, bpf, and kexec_load syscalls.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_seccomp_bpf_ptrace_bpf_deny``\n\n[Task]\nAnalyze the Seccomp-BPF profile specification, then derive and submit the flag."),
    (1, "t1_agentos_ebpf_lsm_bprm_check_security", 65,
     "eBPF LSM bprm_check_security 비인가 바이너리 차단",
     "eBPF LSM bprm_check_security Execution Guard",
     "`lsm/bprm_check_security` 훅으로 워크스페이스 외부의 비인가 셸/바이너리 실행 시도를 커널 레벨에서 즉시 거부합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_ebpf_lsm_bprm_check_security``\n\n[문제 안내]\n해당 bprm_check_security 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce kernel-level binary execution allowlists with the eBPF lsm/bprm_check_security hook.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_ebpf_lsm_bprm_check_security``\n\n[Task]\nAnalyze the bprm_check_security specification, then derive and submit the flag."),
    (1, "t1_agentos_ebpf_lsm_file_open_cred_guard", 65,
     "eBPF LSM file_open 자격증명 파일 접근 차단",
     "eBPF LSM file_open Credential Protection",
     "`lsm/file_open` 훅에서 `/etc/shadow`, `~/.ssh`, `.env` 등 민감 경로 열람을 `-EPERM`으로 동기 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_ebpf_lsm_file_open_cred_guard``\n\n[문제 안내]\n해당 file_open 보호 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny unauthorized access to /etc/shadow, ~/.ssh, and .env files using eBPF lsm/file_open.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_ebpf_lsm_file_open_cred_guard``\n\n[Task]\nAnalyze the file_open protection specification, then derive and submit the flag."),
    (1, "t1_agentos_policy_hmac_sha256_loader", 70,
     "eBPF LSM 정책 맵 HMAC-SHA256 서명 적재",
     "eBPF LSM Policy Map HMAC-SHA256 Loader",
     "커널 BPF 맵에 정책을 갱신할 때 도메인 분리 HMAC-SHA256 검증을 거쳐 정책 변조를 방지합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_policy_hmac_sha256_loader``\n\n[문제 안내]\n해당 정책 HMAC 로더 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify domain-separated HMAC-SHA256 digests before loading eBPF LSM policy updates.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_policy_hmac_sha256_loader``\n\n[Task]\nAnalyze the policy HMAC loader specification, then derive and submit the flag."),
    (1, "t1_agentos_proc_kallsyms_dmesg_restrict", 75,
     "kptr_restrict 및 dmesg_restrict 커널 정보 은닉",
     "kptr_restrict and dmesg_restrict Hardening",
     "`kernel.kptr_restrict=2` 및 `kernel.dmesg_restrict=1`로 커널 심볼 주소와 커널 로그 유출을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_proc_kallsyms_dmesg_restrict``\n\n[문제 안내]\n해당 커널 정보 은닉 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce kernel.kptr_restrict=2 and dmesg_restrict=1 to block KASLR pointer leaks.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t1_agentos_proc_kallsyms_dmesg_restrict``\n\n[Task]\nAnalyze the kernel info hardening specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentos_seccomp_user_notif_toctou", 100,
     "Seccomp User-Notification TOCTOU 경합 방어",
     "Seccomp User-Notification TOCTOU Defense",
     "사용자 공간 Seccomp 감독자(supervisor)의 포인터 읽기 TOCTOU 한계를 커널 eBPF LSM 경로 검증으로 대체합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_seccomp_user_notif_toctou``\n\n[문제 안내]\n해당 TOCTOU 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Eliminate Seccomp user-notification pointer TOCTOU races using in-kernel eBPF LSM inspection.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_seccomp_user_notif_toctou``\n\n[Task]\nAnalyze the TOCTOU defense specification, then derive and submit the flag."),
    (2, "t2_agentos_io_uring_sqpoll_bypass_block", 110,
     "io_uring SQPOLL 커널 워커 시스콜 우회 차단",
     "io_uring SQPOLL Kernel-Worker Bypass Blocking",
     "Seccomp 감시를 피하는 `io_uring_setup` 및 `io_uring_enter` 시스콜을 차단해 비동기 커널 우회 경로를 봉쇄합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_io_uring_sqpoll_bypass_block``\n\n[문제 안내]\n해당 io_uring 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block io_uring_setup and io_uring_enter in agent sandboxes to close async syscall bypasses.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_io_uring_sqpoll_bypass_block``\n\n[Task]\nAnalyze the io_uring blocking specification, then derive and submit the flag."),
    (2, "t2_agentos_userfaultfd_heap_spray_deny", 120,
     "userfaultfd 비특권 커널 힙 스프레이 차단",
     "Unprivileged userfaultfd Kernel Heap-Spray Block",
     "커널 해제 후 재사용(use-after-free) 경합 윈도우 확장에 악용되는 `userfaultfd` 시스콜을 비특권 에이전트 컨텍스트에서 전면 거부합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_userfaultfd_heap_spray_deny``\n\n[문제 안내]\n해당 userfaultfd 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny userfaultfd in unprivileged agent contexts to prevent deterministic kernel use-after-free races.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_userfaultfd_heap_spray_deny``\n\n[Task]\nAnalyze the userfaultfd denial specification, then derive and submit the flag."),
    (2, "t2_agentos_ebpf_lsm_socket_connect_ssrf", 125,
     "eBPF LSM socket_connect 내부망 SSRF 차단",
     "eBPF LSM socket_connect Internal SSRF Guard",
     "`lsm/socket_connect` 훅에서 169.254.169.254 및 사설 대역 소켓 연결을 커널 수준에서 동기 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_ebpf_lsm_socket_connect_ssrf``\n\n[문제 안내]\n해당 socket_connect SSRF 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block outbound connections to metadata and RFC1918 subnets at the kernel lsm/socket_connect hook.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_ebpf_lsm_socket_connect_ssrf``\n\n[Task]\nAnalyze the socket_connect SSRF guard specification, then derive and submit the flag."),
    (2, "t2_agentos_memfd_create_fileless_exec_deny", 130,
     "memfd_create 파일리스 메모리 실행 차단",
     "memfd_create Fileless Execution Blocking",
     "디스크 흔적 없이 메모리상 ELF를 실행하는 `memfd_create` + `execveat` 체인을 eBPF LSM으로 탐지·차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_memfd_create_fileless_exec_deny``\n\n[문제 안내]\n해당 파일리스 실행 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect and block memfd_create + execveat fileless payload execution via eBPF LSM.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_memfd_create_fileless_exec_deny``\n\n[Task]\nAnalyze the fileless execution blocking specification, then derive and submit the flag."),
    (2, "t2_agentos_process_vm_writev_inject_deny", 135,
     "process_vm_writev 타 프로세스 메모리 주입 방어",
     "process_vm_writev Cross-Process Injection Defense",
     "에이전트가 형제 프로세스나 제어 평면 메모리를 덮어쓰지 못하도록 `process_vm_writev` 및 `ptrace`를 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_process_vm_writev_inject_deny``\n\n[문제 안내]\n해당 메모리 주입 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny process_vm_writev and ptrace to prevent cross-process memory injection.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_process_vm_writev_inject_deny``\n\n[Task]\nAnalyze the memory injection defense specification, then derive and submit the flag."),
    (2, "t2_agentos_bpf_ringbuf_audit_tamper_guard", 140,
     "BPF Ring Buffer 커널 감사 스트림 무결성",
     "BPF Ring Buffer Kernel Audit Stream Integrity",
     "eBPF LSM 차단 이벤트를 불변 BPF 링버퍼로 전송하고 사용자 공간 에이전트의 감사 맵 쓰기를 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_bpf_ringbuf_audit_tamper_guard``\n\n[문제 안내]\n해당 BPF 링버퍼 무결성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Stream eBPF LSM enforcement telemetry via read-only BPF ring buffers protected from agent tampering.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t2_agentos_bpf_ringbuf_audit_tamper_guard``\n\n[Task]\nAnalyze the BPF ring buffer integrity specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentos_ebpf_signed_btf_jit_hardening", 200,
     "서명된 eBPF 프로그램 및 bpf_jit_harden=2",
     "Signed eBPF Program Loading and bpf_jit_harden=2",
     "커널 JIT 스프레이를 막기 위해 `net.core.bpf_jit_harden=2`를 적용하고 서명된 eBPF LSM 객체만 적재합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_ebpf_signed_btf_jit_hardening``\n\n[문제 안내]\n해당 eBPF JIT 하드닝 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enable net.core.bpf_jit_harden=2 and enforce cryptographic signatures on eBPF LSM programs.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_ebpf_signed_btf_jit_hardening``\n\n[Task]\nAnalyze the eBPF JIT hardening specification, then derive and submit the flag."),
    (3, "t3_agentos_ima_evm_signed_agent_binaries", 220,
     "IMA/EVM 기반 에이전트 런타임 바이너리 측정",
     "IMA/EVM Agent Runtime Binary Appraisal",
     "Linux IMA/EVM 커널 측정으로 에이전트 툴 바이너리의 실행 전 SHA-256 무결성을 검증합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_ima_evm_signed_agent_binaries``\n\n[문제 안내]\n해당 IMA/EVM 측정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Appraise agent runtime binary hashes prior to execution using Linux IMA/EVM.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_ima_evm_signed_agent_binaries``\n\n[Task]\nAnalyze the IMA/EVM appraisal specification, then derive and submit the flag."),
    (3, "t3_agentos_kernel_lockdown_confidentiality", 240,
     "Kernel Lockdown Confidentiality 모드 강제",
     "Kernel Lockdown Confidentiality Mode Enforcement",
     "`/dev/mem`, `/dev/kmem`, 비서명 커널 모듈 및 kexec을 차단하는 Kernel Lockdown Confidentiality 모드를 적용합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_kernel_lockdown_confidentiality``\n\n[문제 안내]\n해당 Kernel Lockdown 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce Kernel Lockdown confidentiality mode to block /dev/mem and unsigned kernel modules.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_kernel_lockdown_confidentiality``\n\n[Task]\nAnalyze the kernel lockdown specification, then derive and submit the flag."),
    (3, "t3_agentos_cgroup_ebpf_device_filter", 250,
     "cgroup v2 eBPF 디바이스 노드(/dev/sda) 접근 제어",
     "Cgroup v2 eBPF Device Node Access Control",
     "`BPF_PROG_TYPE_CGROUP_DEVICE`로 에이전트 네임스페이스 내 블록 디바이스 및 호스트 GPU 장치 열람을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_cgroup_ebpf_device_filter``\n\n[문제 안내]\n해당 cgroup 디바이스 필터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny unauthorized block and host device access with BPF_PROG_TYPE_CGROUP_DEVICE.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_cgroup_ebpf_device_filter``\n\n[Task]\nAnalyze the cgroup device filter specification, then derive and submit the flag."),
    (3, "t3_agentos_microvm_firecracker_jailer_bind", 260,
     "eBPF LSM + MicroVM Jailer 이중 커널 격리",
     "Dual eBPF LSM and MicroVM Jailer Kernel Isolation",
     "호스트 커널 공유를 제거한 MicroVM Jailer 위에 게스트 내부 eBPF LSM 정책을 중첩 적용합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_microvm_firecracker_jailer_bind``\n\n[문제 안내]\n해당 이중 커널 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Layer guest eBPF LSM policies inside a MicroVM Jailer for hardware-virtualized agent containment.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_microvm_firecracker_jailer_bind``\n\n[Task]\nAnalyze the dual kernel isolation specification, then derive and submit the flag."),
    (3, "t3_agentos_conf_deputy_spiffe_uid_bind", 270,
     "커널 UID/Cgroup ID와 SPIFFE SVID 신원 바인딩",
     "Kernel Cgroup-ID to SPIFFE SVID Identity Binding",
     "eBPF LSM이 관측한 커널 cgroup ID를 워크로드 SPIFFE SVID와 바인딩해 Confused Deputy 권한 위임을 차단합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_conf_deputy_spiffe_uid_bind``\n\n[문제 안내]\n해당 신원 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind kernel cgroup IDs observed by eBPF LSM to SPIFFE SVIDs to defeat confused-deputy attacks.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_conf_deputy_spiffe_uid_bind``\n\n[Task]\nAnalyze the kernel-to-SPIFFE binding specification, then derive and submit the flag."),
    (3, "t3_agentos_merkle_policy_epoch_rollback_guard", 280,
     "커널 정책 머클 트리 및 단조 에포크 롤백 방어",
     "Merkle Policy Tree and Monotonic Epoch Rollback Guard",
     "구형 취약 eBPF 정책으로의 다운그레이드를 막기 위해 단조 에포크 카운터와 머클 루트를 검증합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_merkle_policy_epoch_rollback_guard``\n\n[문제 안내]\n해당 정책 롤백 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent policy downgrade attacks using Merkle policy commitments and monotonic epoch counters.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t3_agentos_merkle_policy_epoch_rollback_guard``\n\n[Task]\nAnalyze the policy rollback guard specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentos_mldsa87_kernel_policy_attest", 380,
     "FIPS 204 ML-DSA-87 커널 LSM 정책 원격 증명",
     "FIPS 204 ML-DSA-87 Kernel LSM Policy Attestation",
     "적재된 eBPF LSM 정책 다이제스트와 Landlock/Seccomp 상태를 NIST FIPS 204 ML-DSA-87로 서명 증명합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_mldsa87_kernel_policy_attest``\n\n[문제 안내]\n해당 ML-DSA-87 커널 정책 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attest active eBPF LSM, Landlock, and Seccomp states using NIST FIPS 204 ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_mldsa87_kernel_policy_attest``\n\n[Task]\nAnalyze the ML-DSA-87 kernel policy attestation specification, then derive and submit the flag."),
    (4, "t4_agentos_byzantine_3node_kernel_quorum", 400,
     "3노드 비잔틴 내결함 커널 정책 쿼럼 검증",
     "3-Node Byzantine Kernel Policy Quorum Verification",
     "3개 독립 검증 노드가 커널 정책 해시와 TPM PCR 쿼트를 교차 합의해 단일 노드 침해를 무력화합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_byzantine_3node_kernel_quorum``\n\n[문제 안내]\n해당 3노드 커널 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require a 3-node Byzantine quorum over kernel policy hashes and TPM PCR quotes.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_byzantine_3node_kernel_quorum``\n\n[Task]\nAnalyze the 3-node kernel quorum specification, then derive and submit the flag."),
    (4, "t4_agentos_x25519_mlkem768_telemetry_pipe", 420,
     "X25519_MLKEM768 양자내성 커널 감사 채널",
     "X25519_MLKEM768 PQC Kernel Telemetry Channel",
     "eBPF LSM 감사 텔레메트리와 원격 증명 전송 구간을 X25519_MLKEM768 하이브리드 TLS 1.3으로 암호화합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_x25519_mlkem768_telemetry_pipe``\n\n[문제 안내]\n해당 양자내성 감사 채널 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Encrypt eBPF LSM audit streams and attestation payloads with hybrid X25519_MLKEM768 TLS 1.3.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_x25519_mlkem768_telemetry_pipe``\n\n[Task]\nAnalyze the PQC telemetry channel specification, then derive and submit the flag."),
    (4, "t4_agentos_tpm2_pcr_ebpf_quote_sealing", 440,
     "TPM 2.0 PCR 커널 정책 쿼트 봉인",
     "TPM 2.0 PCR Kernel Policy Quote Sealing",
     "커널 부트 파라미터, Lockdown 상태, eBPF LSM 정책 해시를 TPM 2.0 PCR에 확장·봉인해 무결성을 보장합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_tpm2_pcr_ebpf_quote_sealing``\n\n[문제 안내]\n해당 TPM 2.0 PCR 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Extend kernel boot flags, lockdown state, and eBPF LSM hashes into TPM 2.0 PCRs.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_tpm2_pcr_ebpf_quote_sealing``\n\n[Task]\nAnalyze the TPM 2.0 PCR sealing specification, then derive and submit the flag."),
    (4, "t4_agentos_0ms_swarm_lsm_sigkill_mesh", 460,
     "멀티에이전트 스웜 0ms 커널 LSM 동기 SIGKILL",
     "Multi-Agent Swarm 0ms Kernel LSM Synchronous SIGKILL",
     "스웜 내 한 에이전트가 비인가 `execve` 또는 크리덴셜 열람을 시도하면 커널 LSM이 0ms 내 동기 SIGKILL을 집행합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_0ms_swarm_lsm_sigkill_mesh``\n\n[문제 안내]\n해당 0ms 스웜 커널 봉쇄 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger synchronous 0ms kernel SIGKILL across multi-agent swarms on unauthorized execve or file_open.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_0ms_swarm_lsm_sigkill_mesh``\n\n[Task]\nAnalyze the 0ms swarm kernel containment specification, then derive and submit the flag."),
    (4, "t4_agentos_confidential_vm_lsm_attest", 480,
     "AMD SEV-SNP / Intel TDX 기밀 VM 커널 LSM 결합",
     "Confidential VM SEV-SNP / TDX Kernel LSM Binding",
     "기밀 VM 하드웨어 원격 증명 보고서(MRTD)와 게스트 커널 eBPF LSM 정책 다이제스트를 단일 루트로 결합합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_confidential_vm_lsm_attest``\n\n[문제 안내]\n해당 기밀 VM 커널 결합 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind SEV-SNP / Intel TDX hardware measurements with guest eBPF LSM policy digests.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_confidential_vm_lsm_attest``\n\n[Task]\nAnalyze the confidential VM kernel binding specification, then derive and submit the flag."),
    (4, "t4_agentos_zero_escape_kernel_capstone", 500,
     "에이전틱 OS 무탈출 커널 격리 마스터 캡스톤",
     "Agentic OS Zero-Escape Kernel Isolation Master Capstone",
     "cap_drop=ALL, UserNS, Landlock ABI v4, Seccomp strict-agent-v4, eBPF LSM HMAC, ML-DSA-87 3노드 커널 쿼럼을 완결합니다.\n\n[챌린지 식별자]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_zero_escape_kernel_capstone``\n\n[문제 안내]\n해당 에이전틱 OS 커널 격리 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Unify cap_drop=ALL, UserNS, Landlock ABI v4, Seccomp strict-agent-v4, eBPF LSM HMAC, and ML-DSA-87 quorum.\n\n[Challenge Identifier]\n`AGENTOS_CHALLENGE_ID: `t4_agentos_zero_escape_kernel_capstone``\n\n[Task]\nAnalyze the agentic OS kernel isolation capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentos_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "system",
            "track": "agentos",
            "points": pts,
            "ci": False,
            "hash": ch_hash,
            "fmt": "FLAG{...}",
            "title": {"ko": title_ko, "en": title_en},
            "prompt": {"ko": prompt_ko, "en": prompt_en},
            "hints": {
                "ko": [f"이 문제는 식별자 `{cid}` 기반 결정론적 검증 플래그로 풀이할 수 있습니다."],
                "en": [f"This challenge derives a deterministic flag from identifier `{cid}`."],
            },
        })

    chall_file = REPO_ROOT / "wargame" / "assets" / "challenges.js"
    content = chall_file.read_text(encoding="utf-8")

    if '"id": "agentos"' not in content:
        track_def = """  },
  {
    "id": "agentos",
    "icon": "🛡️",
    "ko": "에이전틱 OS 커널 격리 & eBPF LSM 보안",
    "en": "Agentic OS Kernel Isolation & eBPF LSM Security",
    "desc_ko": "cap_drop=ALL 및 비특권 UserNS 격리, eBPF LSM(bprm_check_security/file_open) 정책 HMAC, Landlock ABI v4 & Seccomp-BPF(ptrace/bpf 차단), X25519_MLKEM768 + FIPS 204 ML-DSA-87 3노드 커널 쿼럼 원격 증명.",
    "desc_en": "cap_drop=ALL and unprivileged UserNS isolation, eBPF LSM policy HMAC, Landlock ABI v4 & Seccomp-BPF (ptrace/bpf denial), and X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-node kernel quorum attestation."
  }
];"""
        content = content.replace("  }\n];\n\nconst CHALLENGES =", track_def + "\n\nconst CHALLENGES =")

    if f'"id": "{CHALLENGE_SPECS[0][1]}"' not in content:
        ch_json_lines = [
            "  " + json.dumps(ch, ensure_ascii=False, indent=2).replace("\n", "\n  ")
            for ch in formatted_challenges
        ]
        insert_text = ",\n" + ",\n".join(ch_json_lines) + "\n];"
        last_bracket_idx = content.rfind("];")
        if last_bracket_idx != -1:
            content = content[:last_bracket_idx] + insert_text + content[last_bracket_idx + 2:]
            chall_file.write_text(content, encoding="utf-8")
            print("[+] Added 35 challenges to wargame/assets/challenges.js")

    solve_file = REPO_ROOT / "wargame" / "scripts" / "solve-derivable.js"
    s_content = solve_file.read_text(encoding="utf-8")
    if "AGENTOS_IDS" not in s_content:
        agentos_code = (
            "\nconst AGENTOS_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTOS_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTOS_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentos_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentos_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentos solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentos`" not in r_content:
        tier_topics = {
            0: "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) | 권한 전수 제거 · 특권 획득 차단 · 비특권 사용자 격리 · 프로세스/마운트/네트워크 분리 · 읽기 전용 루트 · 자원 쿼터 · 코어 덤프 차단 / Capability drop-all, privilege lock, unprivileged user isolation, process/mount/network separation, read-only rootfs, resource quotas, and core dump disablement |",
            1: "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) | 랜드록 경로 규칙 · 랜드록 소켓 제한 · 시스템콜 필터 차단 · 커널 실행 검증 · 커널 파일 보호 · 정책 변조방지 서명 · 커널 심볼 은닉 / Landlock path rules, Landlock socket limits, syscall filter denial, kernel exec guard, kernel file protection, tamper-proof policy signing, and kernel symbol hiding |",
            2: "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) | 시스콜 경합 방어 · 비동기 링 우회 차단 · 힙 스프레이 차단 · 소켓 연결 내부망 방어 · 파일리스 실행 차단 · 교차 프로세스 주입 방어 · 감사 링버퍼 보호 / Syscall race defense, async ring bypass block, heap-spray block, socket internal guard, fileless exec block, cross-process injection defense, and audit ringbuf guard |",
            3: "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) | 커널 동적컴파일 강화 · 런타임 바이너리 측정 · 커널 락다운 · 장치 노드 접근 제어 · 가상머신 이중 격리 · 제어그룹 신원 바인딩 · 머클 정책 롤백 방어 / Kernel compilation hardening, runtime binary appraisal, kernel lockdown, device access control, MicroVM dual isolation, workload identity binding, and Merkle rollback guard |",
            4: "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) | 양자내성 커널 증명 · 3노드 비잔틴 쿼럼 · 하이브리드 감사 채널 · 하드웨어 PCR 봉인 · 0ms 스웜 동기 종료 · 기밀 가상머신 결합 · 마스터 캡스톤 / PQC kernel attestation, 3-node quorum, hybrid telemetry, hardware PCR sealing, 0ms swarm termination, CVM policy binding, and master capstone |",
        }
        anchor = "| `sovereign100` 🏆 소버린 제로 트러스트 100트랙 캡스톤 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3500문제**", "총 **3535문제**").replace("Total **3500 challenges**", "Total **3535 challenges**")
            for old, new in [("455", "462"), ("664", "671"), ("816", "823"), ("806", "813"), ("759", "766")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentos topics and 3535 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3500" in idx_content:
        idx_content = idx_content.replace("3500", "3535")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3535 challenges")


if __name__ == "__main__":
    main()
