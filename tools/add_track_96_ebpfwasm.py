#!/usr/bin/env python3
"""
Adds Track 96: ebpfwasm (AI Agent Code Execution Sandbox & eBPF/Wasm Isolation)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_ebpfwasm_wasi_capability_minimization", 15,
     "Wasmtime 시스템 인터페이스 Capability 최소 권한 부여",
     "Wasmtime System-Interface Capability Minimization",
     "AI 에이전트가 생성한 코드를 실행할 때 파일·소켓 프리오픈(preopen) 권한을 최소한으로 제한하는 샌드박스 권한 모델을 학습합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_wasi_capability_minimization``\n\n[문제 안내]\n해당 샌드박스 Capability 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Learn how Wasmtime capability-based preopens restrict filesystem and socket access for AI-generated code.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_wasi_capability_minimization``\n\n[Task]\nAnalyze the capability specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_landlock_lsm_path_isolation", 20,
     "Landlock LSM 비특권 프로세스 경로 격리",
     "Landlock LSM Unprivileged Path Isolation",
     "루트 권한 없이도 프로세스 스스로 허용 디렉토리만 접근하도록 커널 Landlock 규칙셋을 적용합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_landlock_lsm_path_isolation``\n\n[문제 안내]\n해당 Landlock LSM 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Apply unprivileged Linux Landlock LSM rulesets to confine AI sandbox processes to explicit directories.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_landlock_lsm_path_isolation``\n\n[Task]\nAnalyze the Landlock LSM isolation specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_no_host_network_namespace", 20,
     "호스트 네트워크 네임스페이스(CLONE_NEWNET) 차단",
     "Host Network Namespace Isolation",
     "샌드박스 실행 환경에서 CLONE_NEWNET으로 외부·IMDS(169.254.169.254) 네트워크 접근을 원천 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_no_host_network_namespace``\n\n[문제 안내]\n해당 네트워크 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce CLONE_NEWNET network isolation so sandboxed agent code cannot reach external or metadata endpoints.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_no_host_network_namespace``\n\n[Task]\nAnalyze the network namespace isolation specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_memory_cap_512mb_cgroup", 25,
     "cgroup v2 메모리 상한(<=512MB) 강제",
     "Cgroup v2 Memory Cap (<=512MB) Enforcement",
     "에이전트 코드의 메모리 폭탄(OOM DoS)을 막기 위해 cgroup v2 `memory.max`를 512MB 이하로 제한합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_memory_cap_512mb_cgroup``\n\n[문제 안내]\n해당 메모리 상한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce a <=512MB cgroup v2 memory.max cap to prevent OOM denial-of-service from untrusted agent payloads.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_memory_cap_512mb_cgroup``\n\n[Task]\nAnalyze the cgroup memory cap specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_seccomp_ptrace_bpf_deny", 25,
     "Seccomp-BPF 위험 시스콜(ptrace/bpf) 차단",
     "Seccomp-BPF Dangerous Syscall Blocking",
     "컨테이너 탈출에 악용되는 `ptrace`, `bpf`, `kexec_load` 시스콜을 Seccomp-BPF 필터로 즉시 거부합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_seccomp_ptrace_bpf_deny``\n\n[문제 안내]\n해당 Seccomp 시스콜 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block high-risk syscalls such as ptrace, bpf, and kexec_load using strict Seccomp-BPF filters.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_seccomp_ptrace_bpf_deny``\n\n[Task]\nAnalyze the Seccomp-BPF syscall block specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_wasm_fuel_metering_dos_guard", 25,
     "Wasmtime Fuel 미터링 기반 무한 루프 차단",
     "Wasmtime Fuel Metering Execution Guard",
     "명령어 단위 Fuel 카운터가 소진되면 즉시 트랩을 발생시켜 CPU 고갈 무한 루프를 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_wasm_fuel_metering_dos_guard``\n\n[문제 안내]\n해당 Wasm Fuel 미터링 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce Wasmtime instruction fuel metering to trap runaway infinite loops before CPU exhaustion.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_wasm_fuel_metering_dos_guard``\n\n[Task]\nAnalyze the Wasm fuel metering specification, then derive and submit the flag."),
    (0, "t0_ebpfwasm_readonly_rootfs_overlay", 25,
     "읽기 전용 루트 파일시스템 및 tmpfs 격리",
     "Read-Only Rootfs and Ephemeral Tmpfs Isolation",
     "에이전트 실행 후 영속 백도어가 남지 않도록 루트 파일시스템을 읽기 전용으로 마운트하고 작업 공간만 휘발성 tmpfs로 제공합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_readonly_rootfs_overlay``\n\n[문제 안내]\n해당 읽기 전용 루트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Mount the sandbox rootfs read-only with an ephemeral tmpfs scratchpad to eliminate persistence.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t0_ebpfwasm_readonly_rootfs_overlay``\n\n[Task]\nAnalyze the read-only rootfs specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_ebpfwasm_wasm_linear_memory_bounds", 50,
     "Wasm 선형 메모리 가드 페이지 경계 검증",
     "Wasm Linear Memory Guard-Page Range Guard",
     "WebAssembly 선형 메모리 앞뒤 4GB 가상 가드 페이지를 배치해 OOB 포인터 역참조를 하드웨어 트랩으로 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasm_linear_memory_bounds``\n\n[문제 안내]\n해당 선형 메모리 경계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trap out-of-bounds Wasm linear memory accesses deterministically via virtual guard pages.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasm_linear_memory_bounds``\n\n[Task]\nAnalyze the linear memory range-guard specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_ebpf_policy_hmac_integrity", 55,
     "eBPF LSM 정책 파일 HMAC-SHA256 무결성 검증",
     "eBPF LSM Policy HMAC-SHA256 Integrity",
     "커널에 로드되는 eBPF LSM 정책 바이트코드와 설정에 도메인 분리 HMAC-SHA256 서명을 검증합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_ebpf_policy_hmac_integrity``\n\n[문제 안내]\n해당 eBPF 정책 HMAC 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify domain-separated HMAC-SHA256 digests on eBPF LSM policy payloads before kernel attachment.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_ebpf_policy_hmac_integrity``\n\n[Task]\nAnalyze the eBPF policy HMAC specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_user_namespace_uid_mapping", 60,
     "비특권 User Namespace UID 0 매핑 차단",
     "Unprivileged User Namespace UID Mapping Guard",
     "호스트 UID 0과 매핑되지 않는 비특권 사용자 네임스페이스와 `no_new_privs` 플래그를 강제합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_user_namespace_uid_mapping``\n\n[문제 안내]\n해당 사용자 네임스페이스 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce unprivileged user namespace remapping and PR_SET_NO_NEW_PRIVS to block SUID escalation.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_user_namespace_uid_mapping``\n\n[Task]\nAnalyze the user namespace mapping specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_wasi_symlink_escape_guard", 65,
     "openat2 RESOLVE_BENEATH 심볼릭 링크 탈출 방어",
     "Hostcall openat2 RESOLVE_BENEATH Symlink Escape Guard",
     "샌드박스 작업 디렉토리 내부 심볼릭 링크가 호스트 `/etc/shadow`를 가리키는 TOCTOU 경로 탈출을 `RESOLVE_BENEATH`로 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasi_symlink_escape_guard``\n\n[문제 안내]\n해당 심볼릭 링크 탈출 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Use openat2 RESOLVE_BENEATH in sandbox hostcalls to block symlink traversal escapes out of preopened dirs.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasi_symlink_escape_guard``\n\n[Task]\nAnalyze the symlink escape guard specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_wasm_epoch_interruption_timeout", 65,
     "Wasmtime Epoch 인터럽트 기반 500ms 실행 타임아웃",
     "Wasmtime Epoch Interruption Execution Timeout",
     "호스트 런타임이 10ms마다 Epoch 카운터를 증가시켜 장시간 블로킹 호스트콜이나 연산 지연을 500ms 내에 강제 중단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasm_epoch_interruption_timeout``\n\n[문제 안내]\n해당 Epoch 인터럽트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Preempt long-running Wasm sandbox invocations within 500ms using Wasmtime epoch-based interruption.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_wasm_epoch_interruption_timeout``\n\n[Task]\nAnalyze the epoch interruption specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_stack_canary_and_shadow_stack", 70,
     "스택 카나리 및 제어 흐름 무결성 방어",
     "Stack Canary and Control-Flow Guard",
     "샌드박스 런타임 바인딩과 네이티브 FFI 브리지에 스택 카나리 토큰 및 간접 분기 테이블 검증을 적용합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_stack_canary_and_shadow_stack``\n\n[문제 안내]\n해당 스택 카나리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Protect native FFI hostcall bridges with stack canary tokens and indirect-branch table checks.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_stack_canary_and_shadow_stack``\n\n[Task]\nAnalyze the stack canary and control-flow guard specification, then derive and submit the flag."),
    (1, "t1_ebpfwasm_procfs_sysfs_masking", 75,
     "/proc 및 /sys 커널 정보 노출 마스킹",
     "Procfs and Sysfs Kernel Telemetry Masking",
     "호스트 커널 주소·모듈 목록·타 프로세스 환경변수가 유출되지 않도록 `/proc/kcore`, `/proc/kallsyms`, `/sys/kernel`을 마스킹합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_procfs_sysfs_masking``\n\n[문제 안내]\n해당 procfs/sysfs 마스킹 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Mask /proc/kallsyms, /proc/kcore, and /sys/kernel paths inside sandboxes to stop kernel info leaks.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t1_ebpfwasm_procfs_sysfs_masking``\n\n[Task]\nAnalyze the procfs/sysfs masking specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_ebpfwasm_ebpf_verifier_bounds_audit", 100,
     "eBPF Verifier ALU32/64 범위 추적 우회 감사",
     "eBPF Verifier ALU Bounds-Tracking Bypass Audit",
     "악성 eBPF 프로그램이 32비트/64비트 레지스터 범위 불일치(tnum)로 Verifier를 속여 커널 OOB 읽기를 수행하는 패턴을 탐지합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_ebpf_verifier_bounds_audit``\n\n[문제 안내]\n해당 eBPF Verifier 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit eBPF bytecode for ALU32/64 tnum bounds-tracking mismatches aimed at kernel OOB memory access.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_ebpf_verifier_bounds_audit``\n\n[Task]\nAnalyze the eBPF verifier bounds audit specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_seccomp_toctou_pointer_trap", 110,
     "Seccomp-BPF 포인터 역참조 TOCTOU 방어",
     "Seccomp-BPF Pointer Dereference TOCTOU Defense",
     "Seccomp-BPF가 시스콜 인자 포인터의 메모리 내용을 읽지 못하는 한계를 eBPF LSM `lsm/bprm_check_security` 훅으로 보완합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_seccomp_toctou_pointer_trap``\n\n[문제 안내]\n해당 Seccomp TOCTOU 보완 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complement Seccomp-BPF with eBPF LSM kernel hooks to inspect resolved path strings without TOCTOU races.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_seccomp_toctou_pointer_trap``\n\n[Task]\nAnalyze the Seccomp TOCTOU defense specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_tetragon_lsm_execve_sigkill", 120,
     "Tetragon eBPF LSM 비인가 execve 0ms SIGKILL",
     "Tetragon eBPF LSM Unauthorized Execve SIGKILL",
     "Wasm 샌드박스 워커가 허용 바이너리 외 셸(`/bin/sh`) 실행을 시도할 때 커널 LSM 단계에서 동기적으로 SIGKILL을 집행합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_tetragon_lsm_execve_sigkill``\n\n[문제 안내]\n해당 Tetragon SIGKILL 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce synchronous kernel SIGKILL via Tetragon eBPF LSM when sandboxed workers attempt /bin/sh execve.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_tetragon_lsm_execve_sigkill``\n\n[Task]\nAnalyze the Tetragon execve SIGKILL specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_wasm_spectre_mitigation_lfence", 125,
     "Wasmtime Spectre 투기적 실행 완화(Bounds Mask)",
     "Wasmtime Spectre Speculative Bounds Masking",
     "공유 호스트에서 악성 Wasm 모듈이 분기 예측기 훈련으로 타 에이전트 메모리를 훔치지 못하도록 인덱스 마스킹을 적용합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_wasm_spectre_mitigation_lfence``\n\n[문제 안내]\n해당 Spectre 완화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Apply branchless index masking in Wasmtime JIT codegen to mitigate Spectre cross-tenant side channels.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_wasm_spectre_mitigation_lfence``\n\n[Task]\nAnalyze the Wasm Spectre mitigation specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_io_uring_syscall_restriction", 130,
     "io_uring 비동기 링버퍼 커널 우회 차단",
     "io_uring Asynchronous Syscall Bypass Restriction",
     "Seccomp 필터를 우회해 커널 I/O를 비동기 제출하는 `io_uring_setup` 시스콜을 비특권 샌드박스에서 전면 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_io_uring_syscall_restriction``\n\n[문제 안내]\n해당 io_uring 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny io_uring_setup in unprivileged agent sandboxes to close asynchronous kernel bypass vectors.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_io_uring_syscall_restriction``\n\n[Task]\nAnalyze the io_uring restriction specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_wasm_component_model_wit_guard", 135,
     "Wasm 컴포넌트 아키텍처 WIT 인터페이스 타입 격리",
     "Wasm Component Architecture WIT Interface Isolation",
     "공유 메모리 대신 WIT(WebAssembly Interface Types) 정규 ABI로만 에이전트 컴포넌트 간 데이터를 교환해 메모리 오염을 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_wasm_component_model_wit_guard``\n\n[문제 안내]\n해당 WIT 인터페이스 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate agent components with canonical WIT ABI value passing instead of shared linear memory.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_wasm_component_model_wit_guard``\n\n[Task]\nAnalyze the WIT component isolation specification, then derive and submit the flag."),
    (2, "t2_ebpfwasm_bpf_ringbuf_telemetry_tamper", 140,
     "eBPF 링버퍼 보안 텔레메트리 드롭·변조 탐지",
     "eBPF Ringbuf Security Telemetry Tamper Guard",
     "샌드박스 감사 이벤트를 전달하는 BPF Ring Buffer의 시퀀스 번호 연속성을 검증해 로그 누락이나 홍수 공격을 탐지합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_bpf_ringbuf_telemetry_tamper``\n\n[문제 안내]\n해당 BPF 링버퍼 텔레메트리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify monotonic sequence numbers on BPF ring-buffer audit streams to detect event drops or flooding.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t2_ebpfwasm_bpf_ringbuf_telemetry_tamper``\n\n[Task]\nAnalyze the BPF ringbuf telemetry specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_ebpfwasm_cranelift_jit_wx_page_guard", 200,
     "Cranelift JIT W^X 페이지 보호 및 상수 블라인딩",
     "Cranelift JIT W^X Page Guard and Constant Blinding",
     "Wasm JIT 컴파일 코드 페이지에 동시 쓰기·실행(W^X)을 금지하고 즉시값 스프레이(JIT Spray) 방어를 위해 상수를 블라인딩합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_cranelift_jit_wx_page_guard``\n\n[문제 안내]\n해당 JIT W^X 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce strict W^X page permissions and constant blinding in Cranelift JIT to defeat JIT-spray gadgets.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_cranelift_jit_wx_page_guard``\n\n[Task]\nAnalyze the Cranelift JIT W^X specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_signed_ebpf_btf_module_load", 210,
     "커널 서명된 eBPF 프로그램 및 BTF 무결성 검증",
     "Signed eBPF Program and BTF Kernel Verification",
     "CO-RE BTF 재배치 메타데이터와 eBPF 오브젝트를 커널 신뢰 키로 서명 검증한 뒤에만 `bpf()` 로드를 허용합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_signed_ebpf_btf_module_load``\n\n[문제 안내]\n해당 서명된 eBPF 로드 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify cryptographic signatures on eBPF ELF objects and BTF metadata prior to kernel bpf() loading.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_signed_ebpf_btf_module_load``\n\n[Task]\nAnalyze the signed eBPF load specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_cross_tenant_l1d_cache_flush", 220,
     "멀티테넌트 Wasm 컨텍스트 전환 L1D/RSB 캐시 플러시",
     "Multi-Tenant Wasm Context-Switch L1D/RSB Flush",
     "서로 다른 AI 에이전트 테넌트가 동일 코어에서 Wasm 태스크를 전환할 때 L1D 캐시와 RSB를 플러시해 부채널 유출을 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_cross_tenant_l1d_cache_flush``\n\n[문제 안내]\n해당 캐시 플러시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Flush L1D cache and Return Stack Buffer across multi-tenant Wasm sandbox switches to block side channels.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_cross_tenant_l1d_cache_flush``\n\n[Task]\nAnalyze the cross-tenant cache flush specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_ebpf_socket_filter_egress_dlp", 230,
     "eBPF 소켓 필터 기반 에이전트 이그레스 DLP 차단",
     "eBPF Socket Filter Agent Egress DLP Enforcement",
     "유출 방지 정책을 위반해 외부 DNS/HTTP로 시크릿 패턴을 전송하려는 에이전트 패킷을 `BPF_PROG_TYPE_CGROUP_SKB` 단계에서 드롭합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_ebpf_socket_filter_egress_dlp``\n\n[문제 안내]\n해당 eBPF 이그레스 DLP 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Drop unauthorized outbound secret exfiltration packets at cgroup_skb eBPF hooks.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_ebpf_socket_filter_egress_dlp``\n\n[Task]\nAnalyze the eBPF egress DLP specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_gvisor_kata_microvm_defense_in_depth", 240,
     "Wasm + Seccomp + MicroVM 다층 심층 방어",
     "Wasm + Seccomp + MicroVM Defense-in-Depth",
     "고위험 바이너리 분석 에이전트 작업 시 Wasmtime 내부 샌드박스를 MicroVM(Firecracker/Kata) 커널 경계로 이중 격리합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_gvisor_kata_microvm_defense_in_depth``\n\n[문제 안내]\n해당 다층 심층 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Layer hardware-virtualized MicroVM boundaries beneath Wasmtime and Seccomp for high-risk agent workloads.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_gvisor_kata_microvm_defense_in_depth``\n\n[Task]\nAnalyze the defense-in-depth MicroVM specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_wasm_deterministic_snapshot_restore", 245,
     "결정론적 Wasm 스냅샷 복원 및 RNG 시드 격리",
     "Deterministic Wasm Snapshot Restore and RNG Isolation",
     "콜드 부팅 후 스냅샷에서 복원된 Wasm 인스턴스가 이전 실행 상태나 예측 가능한 PRNG 시드를 공유하지 않도록 재시드 격리합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_wasm_deterministic_snapshot_restore``\n\n[문제 안내]\n해당 Wasm 스냅샷 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reseed CSPRNG state and scrub transient heap slots when restoring Wasm instances from pre-warmed snapshots.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_wasm_deterministic_snapshot_restore``\n\n[Task]\nAnalyze the Wasm snapshot isolation specification, then derive and submit the flag."),
    (3, "t3_ebpfwasm_immutable_sandbox_audit_merkle", 250,
     "샌드박스 실행 이력 머클 트리 불변 감사",
     "Immutable Merkle-Tree Sandbox Execution Audit",
     "모든 Wasm 모듈 SHA-256 해시, Fuel 소비량, 차단된 시스콜 로그를 불변 머클 원장에 기록해 사후 부인 방지 증적을 확보합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_immutable_sandbox_audit_merkle``\n\n[문제 안내]\n해당 불변 샌드박스 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Anchor Wasm module digests, fuel usage, and blocked syscall events into an immutable Merkle audit log.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t3_ebpfwasm_immutable_sandbox_audit_merkle``\n\n[Task]\nAnalyze the immutable Merkle audit specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_ebpfwasm_fips204_mldsa87_sandbox_attest", 350,
     "NIST FIPS 204 ML-DSA-87 샌드박스 실행 원격 증명",
     "NIST FIPS 204 ML-DSA-87 Sandbox Attestation",
     "샌드박스 실행 결과 다이제스트에 NIST FIPS 204 ML-DSA-87 양자내성 서명을 적용해 위변조를 원천 차단합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_fips204_mldsa87_sandbox_attest``\n\n[문제 안내]\n해당 ML-DSA-87 샌드박스 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Sign sandbox execution digests with NIST FIPS 204 ML-DSA-87 post-quantum attestation signatures.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_fips204_mldsa87_sandbox_attest``\n\n[Task]\nAnalyze the ML-DSA-87 sandbox attestation specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_byzantine_3node_quorum_sandbox", 375,
     "비잔틴 3노드 이상 쿼럼 샌드박스 결과 합의",
     "Byzantine >=3-Node Quorum Sandbox Consensus",
     "단일 워커 노드가 커널 익스플로잇으로 침해되어도 허위 실행 결과를 반환하지 못하도록 3노드 이상 쿼럼 합의를 강제합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_byzantine_3node_quorum_sandbox``\n\n[문제 안내]\n해당 3노드 쿼럼 샌드박스 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require >=3-node Byzantine quorum agreement on sandboxed agent outputs to defeat compromised workers.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_byzantine_3node_quorum_sandbox``\n\n[Task]\nAnalyze the Byzantine quorum sandbox specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_confidential_tee_wasmtime_enclave", 400,
     "기밀 TEE 엔클레이브 내부 Wasmtime 런타임 격리",
     "Confidential TEE Wasmtime Enclave Isolation",
     "Intel TDX/AMD SEV-SNP 기밀 컴퓨팅 내부에서 Wasmtime을 실행해 호스트 하이퍼바이저조차 에이전트 페이로드를 열람하지 못하게 합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_confidential_tee_wasmtime_enclave``\n\n[문제 안내]\n해당 기밀 TEE Wasmtime 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Execute Wasmtime inside TDX/SEV-SNP confidential enclaves so even host hypervisors cannot inspect payloads.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_confidential_tee_wasmtime_enclave``\n\n[Task]\nAnalyze the confidential TEE Wasmtime specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_formal_verified_cranelift_isle", 425,
     "ISLE/Coq 형식 검증 기반 Wasm 샌드박스 컴파일러",
     "Formally Verified Wasm Sandbox Compilation",
     "형식 검증된 명령어 선택 규칙과 SFI(Software Fault Isolation) 불변식으로 JIT 샌드박스 탈출 버그를 수학적으로 배제합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_formal_verified_cranelift_isle``\n\n[문제 안내]\n해당 형식 검증 SFI 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Eliminate JIT sandbox-escape miscompilations using formally verified SFI instruction-selection invariants.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_formal_verified_cranelift_isle``\n\n[Task]\nAnalyze the formal SFI verification specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_zero_ms_ebpf_swarm_containment", 450,
     "자율 에이전트 스웜 이상 시스콜 0ms 커널 봉쇄",
     "Autonomous Swarm Syscall 0ms Kernel Containment",
     "비정상 시스콜 체인이 감지되는 순간 eBPF LSM이 0ms 내에 cgroup 전체 프로세스를 동결하고 네트워크 소켓을 회수합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_zero_ms_ebpf_swarm_containment``\n\n[문제 안내]\n해당 0ms 커널 봉쇄 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Freeze entire agent cgroups and sever sockets in 0ms via eBPF LSM upon anomalous syscall chain detection.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_zero_ms_ebpf_swarm_containment``\n\n[Task]\nAnalyze the 0ms kernel containment specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_x25519_mlkem768_attestation_channel", 475,
     "X25519_MLKEM768 양자내성 샌드박스 원격 증명 채널",
     "X25519_MLKEM768 PQC Sandbox Attestation Channel",
     "워커 노드와 제어 평면 간 샌드박스 원격 증명 텔레메트리 채널을 X25519_MLKEM768 하이브리드 TLS 1.3으로 보호합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_x25519_mlkem768_attestation_channel``\n\n[문제 안내]\n해당 양자내성 증명 채널 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Protect sandbox attestation telemetry channels with hybrid post-quantum X25519_MLKEM768 TLS 1.3.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_x25519_mlkem768_attestation_channel``\n\n[Task]\nAnalyze the PQC attestation channel specification, then derive and submit the flag."),
    (4, "t4_ebpfwasm_zero_escape_sandbox_capstone", 500,
     "AI 에이전트 무탈출(Zero-Escape) 샌드박스 캡스톤",
     "AI Agent Zero-Escape Sandbox Capstone",
     "최소 권한 프리오픈, Landlock LSM, Seccomp-BPF(ptrace/bpf 차단), Fuel 미터링, 스택 카나리, ML-DSA-87 3노드 증명을 통합 완결합니다.\n\n[챌린지 식별자]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_zero_escape_sandbox_capstone``\n\n[문제 안내]\n해당 무탈출 샌드박스 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Unify minimal preopens, Landlock LSM, Seccomp-BPF, fuel metering, stack canaries, and ML-DSA-87 quorum attestation.\n\n[Challenge Identifier]\n`EBPFWASM_CHALLENGE_ID: `t4_ebpfwasm_zero_escape_sandbox_capstone``\n\n[Task]\nAnalyze the zero-escape sandbox capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_ebpfwasm_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "ebpfwasm",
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

    if '"id": "ebpfwasm"' not in content:
        track_def = """  },
  {
    "id": "ebpfwasm",
    "icon": "🧱",
    "ko": "AI 에이전트 eBPF/Wasm 샌드박스 보안",
    "en": "AI Agent eBPF/Wasm Sandbox Security",
    "desc_ko": "Wasmtime WASI 최소 권한 및 Landlock LSM 격리, Seccomp-BPF(ptrace/bpf 차단) 및 eBPF 정책 HMAC 무결성, Fuel 미터링·메모리 경계 보호, X25519_MLKEM768 + FIPS 204 ML-DSA-87 3노드 샌드박스 원격 증명.",
    "desc_en": "Wasmtime WASI least-privilege and Landlock LSM isolation, Seccomp-BPF (ptrace/bpf block) and eBPF policy HMAC integrity, Fuel metering & memory bounds, and X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-node sandbox attestation."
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
    if "EBPFWASM_IDS" not in s_content:
        ebpfwasm_code = (
            "\nconst EBPFWASM_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of EBPFWASM_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/EBPFWASM_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_ebpfwasm_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + ebpfwasm_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added ebpfwasm solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`ebpfwasm`" not in r_content:
        tier_topics = {
            0: "| `ebpfwasm` 🧱 AI 에이전트 eBPF/Wasm 샌드박스 보안 (7) | WASI 최소 권한 · Landlock LSM 격리 · 호스트 네트워크 차단 · 512MB 메모리 캡 · Seccomp 시스콜 차단 · Fuel 미터링 · 읽기 전용 루트 / WASI least-privilege, Landlock LSM, network isolation, 512MB memory cap, Seccomp syscall block, fuel metering, and read-only rootfs |",
            1: "| `ebpfwasm` 🧱 AI 에이전트 eBPF/Wasm 샌드박스 보안 (7) | 선형 메모리 가드 페이지 · eBPF 정책 HMAC · User Namespace 격리 · WASI 심볼릭 링크 방어 · Epoch 500ms 타임아웃 · 스택 카나리 · procfs 마스킹 / Linear memory guard pages, eBPF policy HMAC, userns isolation, WASI symlink guard, epoch timeout, stack canary, and procfs masking |",
            2: "| `ebpfwasm` 🧱 AI 에이전트 eBPF/Wasm 샌드박스 보안 (7) | eBPF Verifier 범위 감사 · Seccomp TOCTOU 보완 · Tetragon 0ms SIGKILL · Spectre 인덱스 마스킹 · io_uring 차단 · WIT 컴포넌트 격리 · BPF 링버퍼 감사 / eBPF verifier audit, Seccomp TOCTOU defense, Tetragon SIGKILL, Spectre masking, io_uring block, WIT isolation, and BPF ringbuf audit |",
            3: "| `ebpfwasm` 🧱 AI 에이전트 eBPF/Wasm 샌드박스 보안 (7) | JIT W^X 페이지 보호 · 서명된 eBPF BTF 로드 · 멀티테넌트 L1D 플러시 · eBPF 이그레스 DLP · MicroVM 심층 방어 · Wasm 스냅샷 재시드 · 머클 불변 감사 / JIT W^X guard, signed eBPF BTF load, L1D flush, eBPF egress DLP, MicroVM defense, snapshot reseed, and Merkle audit |",
            4: "| `ebpfwasm` 🧱 AI 에이전트 eBPF/Wasm 샌드박스 보안 (7) | FIPS 204 ML-DSA-87 샌드박스 증명 · 비잔틴 3노드 쿼럼 · 기밀 TEE Wasmtime · 형식 검증 SFI · 0ms 스웜 커널 봉쇄 · ML-KEM-768 증명 채널 · 무탈출 캡스톤 / ML-DSA-87 attestation, Byzantine quorum, TEE Wasmtime, formal SFI, 0ms swarm containment, PQC channel, and zero-escape capstone |",
        }
        anchor = "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3325문제**", "총 **3360문제**").replace("Total **3325 challenges**", "Total **3360 challenges**")
            for old, new in [("420", "427"), ("629", "636"), ("781", "788"), ("771", "778"), ("724", "731")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with ebpfwasm topics and 3360 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3325" in idx_content:
        idx_content = idx_content.replace("3325", "3360")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3360 challenges")


if __name__ == "__main__":
    main()
