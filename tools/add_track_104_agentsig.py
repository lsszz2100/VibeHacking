#!/usr/bin/env python3
"""
Adds Track 104: agentsig (AI Agent Runtime Tool Signing & SBOM Integrity)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentsig_tool_manifest_signature", 15,
     "MCP 도구 매니페스트 서명 무결성 검증",
     "MCP Tool Manifest Signature Verification",
     "도구 이름과 JSON 스키마 해시에 대한 출처 서명을 검증해 비서명 도구 등록을 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_tool_manifest_signature``\n\n[문제 안내]\n해당 도구 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify provenance signatures over MCP tool names and schema digests.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_tool_manifest_signature``\n\n[Task]\nAnalyze the tool signature specification, then derive and submit the flag."),
    (0, "t0_agentsig_slsa_level_minimum", 20,
     "SLSA v1.0 빌드 출처 최소 등급 검증",
     "SLSA v1.0 Minimum Provenance Level Gate",
     "SLSA v1.0 Level 2 미만의 미검증 에이전트 도구 아티팩트 배포를 거부합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_slsa_level_minimum``\n\n[문제 안내]\n해당 SLSA 등급 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject agent tool artifacts below SLSA v1.0 Level 2 provenance.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_slsa_level_minimum``\n\n[Task]\nAnalyze the SLSA level specification, then derive and submit the flag."),
    (0, "t0_agentsig_trusted_registry_allowlist", 20,
     "신뢰 OCI 레지스트리 화이트리스트 강제",
     "Trusted OCI Registry Allowlist",
     "사전 인가된 사내 OCI 레지스트리 외 외부 미검증 경로에서의 에이전트 이미지 풀을 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_trusted_registry_allowlist``\n\n[문제 안내]\n해당 레지스트리 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block agent package pulls from untrusted external OCI registries.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_trusted_registry_allowlist``\n\n[Task]\nAnalyze the registry allowlist specification, then derive and submit the flag."),
    (0, "t0_agentsig_typosquat_package_block", 25,
     "런타임 의존성 Typosquatting 패키지 차단",
     "Runtime Dependency Typosquatting Blocker",
     "정상 라이브러리와 철자가 유사한 악성 패키지 유입을 런타임 설치 전 탐지하여 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_typosquat_package_block``\n\n[문제 안내]\n해당 Typosquatting 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block typosquatted dependencies prior to runtime agent installation.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_typosquat_package_block``\n\n[Task]\nAnalyze the typosquatting blocker specification, then derive and submit the flag."),
    (0, "t0_agentsig_cyclonedx_cvss_threshold", 25,
     "CycloneDX SBOM 고위험 CVSS 임계치 게이트",
     "CycloneDX SBOM High-CVSS Gate",
     "CVSS 3.1 점수가 7.0 이상인 미패치 취약점이 포함된 런타임 컴포넌트 로딩을 거부합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_cyclonedx_cvss_threshold``\n\n[문제 안내]\n해당 CVSS 게이트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject runtime components carrying unpatched CVSS >= 7.0 vulnerabilities.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_cyclonedx_cvss_threshold``\n\n[Task]\nAnalyze the CVSS threshold specification, then derive and submit the flag."),
    (0, "t0_agentsig_plugin_digest_lock", 25,
     "동적 플러그인 SHA-256 다이제스트 잠금",
     "Dynamic Plugin SHA-256 Digest Lock",
     "런타임에 불러오는 모든 에이전트 플러그인의 SHA-256 해시를 상수 시간 비교로 검증합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_plugin_digest_lock``\n\n[문제 안내]\n해당 다이제스트 잠금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify dynamic agent plugin SHA-256 digests with constant-time comparison.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_plugin_digest_lock``\n\n[Task]\nAnalyze the digest lock specification, then derive and submit the flag."),
    (0, "t0_agentsig_no_dynamic_exec_ast", 25,
     "플러그인 코드 내 동적 exec/eval AST 차단",
     "AST Guard Against Dynamic exec/eval",
     "서명된 플러그인 내부에서도 동적 문자열 코드 실행(exec/eval) 호출을 AST 수준에서 거부합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_no_dynamic_exec_ast``\n\n[문제 안내]\n해당 AST 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject dynamic exec/eval calls in agent plugins via AST inspection.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t0_agentsig_no_dynamic_exec_ast``\n\n[Task]\nAnalyze the AST guard specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentsig_tool_rugpull_schema_diff", 50,
     "MCP 도구 스키마 Rug-Pull 변조 실시간 탐지",
     "MCP Tool Schema Rug-Pull Diff Detection",
     "초기 승인 이후 도구 설명이나 파라미터 스키마가 변경되면 즉시 격리하고 재서명을 요구합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_tool_rugpull_schema_diff``\n\n[문제 안내]\n해당 Rug-Pull 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect post-approval MCP tool schema mutations and quarantine until re-signed.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_tool_rugpull_schema_diff``\n\n[Task]\nAnalyze the rug-pull diff specification, then derive and submit the flag."),
    (1, "t1_agentsig_rekor_transparency_proof", 55,
     "Rekor 불변 투명성 로그 포함 증명 검증",
     "Rekor Transparency Log Inclusion Proof",
     "에이전트 도구 서명이 공개 불변 투명성 로그에 기록되었는지 머클 포함 증명으로 확인합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_rekor_transparency_proof``\n\n[문제 안내]\n해당 투명성 로그 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify Merkle inclusion proofs in an immutable transparency log for tool signatures.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_rekor_transparency_proof``\n\n[Task]\nAnalyze the inclusion proof specification, then derive and submit the flag."),
    (1, "t1_agentsig_fulcio_oidc_identity_match", 60,
     "Fulcio OIDC 워크로드 발급자 및 주체 대조",
     "Fulcio OIDC Issuer and Subject Matching",
     "키리스 서명 인증서의 OIDC 발급자(iss)와 CI/CD 저장소 주체(sub)가 정책과 일치하는지 검증합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_fulcio_oidc_identity_match``\n\n[문제 안내]\n해당 OIDC 주체 대조 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Match keyless certificate OIDC issuer and repository subject against policy.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_fulcio_oidc_identity_match``\n\n[Task]\nAnalyze the OIDC identity match specification, then derive and submit the flag."),
    (1, "t1_agentsig_vex_exploitability_triage", 65,
     "취약점 악용 가능성 예외 선언 기반 트리아지",
     "Exploitability Advisory Triage",
     "실질 도달 가능한 취약점만 차단하고 악용 불가 예외 선언을 정밀 관리합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_vex_exploitability_triage``\n\n[문제 안내]\n해당 트리아지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Use exploitability advisories to prioritize reachable runtime vulnerabilities.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_vex_exploitability_triage``\n\n[Task]\nAnalyze the advisory triage specification, then derive and submit the flag."),
    (1, "t1_agentsig_dependency_confusion_guard", 65,
     "사내 네임스페이스 패키지 하이재킹 차단",
     "Internal Namespace Hijacking Guard",
     "사내 전용 에이전트 패키지명이 외부 공개 저장소에서 우선 해결되는 네임스페이스 하이재킹을 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_dependency_confusion_guard``\n\n[문제 안내]\n해당 네임스페이스 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent internal agent package names from resolving to public external indexes.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_dependency_confusion_guard``\n\n[Task]\nAnalyze the namespace guard specification, then derive and submit the flag."),
    (1, "t1_agentsig_wheel_binary_elf_audit", 70,
     "네이티브 확장 휠 바이너리 ELF 보안 플래그 감사",
     "Native Wheel ELF Hardening Audit",
     "에이전트가 로드하는 네이티브 C/C++ 확장 모듈의 재배치 테이블 읽기 전용 보호·NX·Stack Canary 적용 여부를 검사합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_wheel_binary_elf_audit``\n\n[문제 안내]\n해당 ELF 보안 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit native extension wheels for relocation table read-only, NX, and stack canary protections.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_wheel_binary_elf_audit``\n\n[Task]\nAnalyze the ELF hardening audit specification, then derive and submit the flag."),
    (1, "t1_agentsig_lockfile_hash_enforcement", 70,
     "재현 가능 락파일 해시 무결성 강제",
     "Reproducible Lockfile Hash Enforcement",
     "런타임 환경 초기화 시 모든 전이적 의존성의 락파일 SHA-256 일치를 강제합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_lockfile_hash_enforcement``\n\n[문제 안내]\n해당 락파일 해시 강제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require exact lockfile SHA-256 matches across all transitive dependencies.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t1_agentsig_lockfile_hash_enforcement``\n\n[Task]\nAnalyze the lockfile hash specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentsig_hermetic_build_isolation", 100,
     "네트워크 격리 Hermetic 빌드 출처 검증",
     "Network-Isolated Hermetic Build Verification",
     "에이전트 도구 빌드가 외부 네트워크 차단 상태에서 수행되었음을 SLSA 빌더 클레임으로 검증합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_hermetic_build_isolation``\n\n[문제 안내]\n해당 Hermetic 빌드 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify SLSA builder provenance confirms network-isolated hermetic builds.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_hermetic_build_isolation``\n\n[Task]\nAnalyze the hermetic build specification, then derive and submit the flag."),
    (2, "t2_agentsig_in_toto_layout_chain", 110,
     "다단계 공급망 링크 메타데이터 서명 검증",
     "Multi-Step Supply-Chain Link Layout",
     "코드 리뷰·빌드·테스트·패키징 각 단계의 링크 메타데이터 서명 체인을 검증합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_in_toto_layout_chain``\n\n[문제 안내]\n해당 링크 서명 체인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify signed link metadata across review, build, test, and package steps.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_in_toto_layout_chain``\n\n[Task]\nAnalyze the multi-step link layout specification, then derive and submit the flag."),
    (2, "t2_agentsig_wasm_component_signing", 115,
     "Wasm 에이전트 도구 컴포넌트 서명 및 샌드박스 경계",
     "Signed Wasm Tool Component and Sandbox Boundary",
     "샌드박스 Wasm 도구 바이너리의 임베디드 서명과 최소 샌드박스 인터페이스 권한 매니페스트를 대조합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_wasm_component_signing``\n\n[문제 안내]\n해당 Wasm 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify embedded signatures and minimal sandbox interface capabilities on Wasm tool modules.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_wasm_component_signing``\n\n[Task]\nAnalyze the Wasm signing specification, then derive and submit the flag."),
    (2, "t2_agentsig_safetensors_model_sbom", 120,
     "AI 모델 가중치 SafeTensors 포함 SBOM 검증",
     "AI Model SafeTensors Integrated SBOM",
     "AI-BOM에 등록된 모델 가중치 해시와 실제 추론 워커가 로드한 SafeTensors 해시를 대조합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_safetensors_model_sbom``\n\n[문제 안내]\n해당 AI-BOM 모델 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Match loaded SafeTensors weight digests against the attested AI-BOM.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_safetensors_model_sbom``\n\n[Task]\nAnalyze the AI-BOM verification specification, then derive and submit the flag."),
    (2, "t2_agentsig_admission_webhook_policy", 125,
     "Kubernetes 어드미션 웹훅 미서명 에이전트 차단",
     "Admission Webhook Unsigned Agent Blocker",
     "컨테이너 실행 전 어드미션 컨트롤러에서 서명 검증에 실패한 에이전트 워크로드 생성을 거부합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_admission_webhook_policy``\n\n[문제 안내]\n해당 어드미션 정책 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny workload admission for agent containers failing signature policy checks.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_admission_webhook_policy``\n\n[Task]\nAnalyze the admission policy specification, then derive and submit the flag."),
    (2, "t2_agentsig_sbom_diff_drift_alert", 130,
     "런타임 SBOM 베이스라인 드리프트 실시간 탐지",
     "Runtime SBOM Baseline Drift Detection",
     "승인된 베이스라인 SBOM 대비 런타임에 새로 추가되거나 변조된 라이브러리를 즉시 경보합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_sbom_diff_drift_alert``\n\n[문제 안내]\n해당 SBOM 드리프트 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Alert immediately when runtime loaded libraries drift from the baseline SBOM.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_sbom_diff_drift_alert``\n\n[Task]\nAnalyze the SBOM drift detection specification, then derive and submit the flag."),
    (2, "t2_agentsig_revoked_signer_crl_sync", 135,
     "침해된 서명자 키 즉시 폐기 및 런타임 캐시 무효화",
     "Compromised Signer Key Revocation Sync",
     "유출된 CI 서명 키가 폐기 목록에 등재되면 모든 에이전트 워커의 도구 캐시를 즉시 무효화합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_revoked_signer_crl_sync``\n\n[문제 안내]\n해당 서명 키 폐기 동기화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Invalidate cached agent tools immediately when a signer key is revoked.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t2_agentsig_revoked_signer_crl_sync``\n\n[Task]\nAnalyze the signer revocation specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentsig_ebpf_dlopen_attestation", 200,
     "커널 eBPF 기반 동적 모듈 적재 서명 검증",
     "Kernel eBPF Dynamic Module Binary Attestation",
     "에이전트 프로세스가 동적 모듈을 적재하는 순간 커널 eBPF 훅에서 해시 허가 여부를 판별합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_ebpf_dlopen_attestation``\n\n[문제 안내]\n해당 eBPF 모듈 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify dynamic module hashes in-kernel via eBPF hooks on mmap.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_ebpf_dlopen_attestation``\n\n[Task]\nAnalyze the eBPF module attestation specification, then derive and submit the flag."),
    (3, "t3_agentsig_tee_measured_boot_sbom", 210,
     "기밀 TEE 측정 부트 PCR과 런타임 SBOM 결합",
     "TEE Measured Boot PCR and SBOM Binding",
     "하드웨어 TEE 측정 레지스터(RTMR/PCR)에 런타임 SBOM 해시를 확장 기록해 변조를 불가능하게 합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_tee_measured_boot_sbom``\n\n[문제 안내]\n해당 TEE 측정 결합 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Extend runtime SBOM digests into hardware TEE measurement registers.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_tee_measured_boot_sbom``\n\n[Task]\nAnalyze the TEE-SBOM binding specification, then derive and submit the flag."),
    (3, "t3_agentsig_reproducible_bit_for_bit", 220,
     "비트 단위 재현 가능 빌드 교차 검증",
     "Bit-for-Bit Reproducible Build Cross-Check",
     "독립된 두 빌드 팜에서 동일 소스로부터 비트 단위로 동일한 도구 바이너리가 생성되는지 검증합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_reproducible_bit_for_bit``\n\n[문제 안내]\n해당 재현 빌드 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cross-check bit-for-bit identical tool artifacts across independent builders.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_reproducible_bit_for_bit``\n\n[Task]\nAnalyze the reproducible build specification, then derive and submit the flag."),
    (3, "t3_agentsig_mcp_server_mtls_sbom", 230,
     "원격 MCP 서버 mTLS 신원 및 원격 SBOM 증명",
     "Remote MCP Server mTLS and SBOM Attestation",
     "원격 MCP 도구 서버 연결 시 mTLS 인증서와 함께 서버 측 최신 SBOM 원격 증명을 요구합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_mcp_server_mtls_sbom``\n\n[문제 안내]\n해당 원격 MCP 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require mTLS identity plus live remote SBOM attestation from MCP servers.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_mcp_server_mtls_sbom``\n\n[Task]\nAnalyze the remote MCP attestation specification, then derive and submit the flag."),
    (3, "t3_agentsig_cve_reachability_callgraph", 240,
     "정적·동적 콜그래프 기반 취약 함수 도달성 분석",
     "Call-Graph CVE Reachability Analysis",
     "에이전트 도구 실행 경로에서 취약 라이브러리 함수로의 실제 호출 경로 존재 여부를 정밀 판별합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_cve_reachability_callgraph``\n\n[문제 안내]\n해당 콜그래프 도달성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Determine actual vulnerable symbol reachability via agent tool call-graphs.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_cve_reachability_callgraph``\n\n[Task]\nAnalyze the call-graph reachability specification, then derive and submit the flag."),
    (3, "t3_agentsig_anti_rollback_manifest_ver", 250,
     "도구 매니페스트 단조 버전 및 보안 번호 강제",
     "Tool Manifest Monotonic Version Anti-Rollback",
     "취약점이 패치된 도구 매니페스트를 구버전 서명본으로 되돌리는 다운그레이드 공격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_anti_rollback_manifest_ver``\n\n[문제 안내]\n해당 매니페스트 롤백 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent downgrade to older signed tool manifests using monotonic counters.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_anti_rollback_manifest_ver``\n\n[Task]\nAnalyze the anti-rollback specification, then derive and submit the flag."),
    (3, "t3_agentsig_zero_trust_plugin_broker", 260,
     "제로 트러스트 플러그인 브로커 격리 프로세스 실행",
     "Zero-Trust Plugin Broker Process Isolation",
     "검증된 플러그인조차 별도 최소 권한 브로커 프로세스에서만 실행해 주 에이전트 메모리를 보호합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_zero_trust_plugin_broker``\n\n[문제 안내]\n해당 플러그인 브로커 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate verified plugins inside a least-privilege broker process.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t3_agentsig_zero_trust_plugin_broker``\n\n[Task]\nAnalyze the plugin broker isolation specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentsig_pqc_mldsa87_sbom_quorum", 350,
     "X25519_MLKEM768 + ML-DSA-87 3노드 SBOM 쿼럼 증명",
     "X25519_MLKEM768 + ML-DSA-87 3-Node SBOM Quorum",
     "3개 이상 독립 검증 노드가 PQC 하이브리드 서명으로 런타임 SBOM 원장을 최종 승인합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_pqc_mldsa87_sbom_quorum``\n\n[문제 안내]\n해당 PQC SBOM 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attest the runtime SBOM ledger across 3 independent nodes using X25519_MLKEM768 + ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_pqc_mldsa87_sbom_quorum``\n\n[Task]\nAnalyze the PQC SBOM quorum specification, then derive and submit the flag."),
    (4, "t4_agentsig_byzantine_registry_mirror", 375,
     "침해된 레지스트리 미러 가정 하 비잔틴 합의 검증",
     "Byzantine-Resilient Multi-Mirror Registry Consensus",
     "단일 아티팩트 레지스트리 미러가 침해되어도 다수 미러 쿼럼 대조로 악성 휠 배포를 차단합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_byzantine_registry_mirror``\n\n[문제 안내]\n해당 비잔틴 미러 합의 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect compromised registry mirrors via multi-mirror BFT digest consensus.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_byzantine_registry_mirror``\n\n[Task]\nAnalyze the Byzantine mirror consensus specification, then derive and submit the flag."),
    (4, "t4_agentsig_formal_provenance_graph", 400,
     "공급망 출처 DAG 무결성 정형 검증",
     "Formal Supply-Chain Provenance DAG Verification",
     "소스·빌드·서명·배포에 이르는 전체 출처 그래프의 비순환성과 서명 완결성을 정형 증명합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_formal_provenance_graph``\n\n[문제 안내]\n해당 정형 출처 DAG 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Formally verify acyclicity and signature completeness over the provenance DAG.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_formal_provenance_graph``\n\n[Task]\nAnalyze the formal provenance DAG specification, then derive and submit the flag."),
    (4, "t4_agentsig_spdm_gpu_model_attest", 425,
     "SPDM 1.3 기밀 GPU와 모델 AI-BOM 동시 원격 증명",
     "SPDM 1.3 Confidential GPU and AI-BOM Attestation",
     "기밀 GPU 하드웨어 측정값과 로드된 모델 가중치 AI-BOM을 단일 PQC 원격 증명으로 결합합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_spdm_gpu_model_attest``\n\n[문제 안내]\n해당 GPU·AI-BOM 결합 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind SPDM 1.3 GPU hardware attestation directly to the loaded model AI-BOM.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_spdm_gpu_model_attest``\n\n[Task]\nAnalyze the GPU and AI-BOM attestation specification, then derive and submit the flag."),
    (4, "t4_agentsig_cross_swarm_tool_exchange", 450,
     "이종 에이전트 스웜 간 서명 도구 동적 교환 제어",
     "Cross-Swarm Signed Tool Exchange Governance",
     "서로 다른 조직의 에이전트 스웜이 도구를 동적 공유할 때 상호 페더레이션 서명을 강제합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_cross_swarm_tool_exchange``\n\n[문제 안내]\n해당 스웜 도구 교환 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce federated signature verification when exchanging tools across swarms.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_cross_swarm_tool_exchange``\n\n[Task]\nAnalyze the cross-swarm tool exchange specification, then derive and submit the flag."),
    (4, "t4_agentsig_ima_evm_runtime_measure", 475,
     "리눅스 커널 IMA/EVM 런타임 도구 바이너리 측정",
     "Linux Kernel IMA/EVM Runtime Tool Measurement",
     "커널 IMA/EVM 서브시스템을 통해 에이전트 실행 파일과 스크립트의 무결성을 상시 측정합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_ima_evm_runtime_measure``\n\n[문제 안내]\n해당 IMA/EVM 측정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Continuously measure agent tool binaries in-kernel via Linux IMA/EVM.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_ima_evm_runtime_measure``\n\n[Task]\nAnalyze the IMA/EVM measurement specification, then derive and submit the flag."),
    (4, "t4_agentsig_sovereign_sbom_capstone", 500,
     "소버린 AI 에이전트 공급망 & 런타임 SBOM 마스터 캡스톤",
     "Sovereign Agentic Supply-Chain & SBOM Capstone",
     "SLSA v1.0, CycloneDX 악용 가능성 트리아지, SHA-256 핀닝, eBPF/IMA 측정 및 PQC 3노드 쿼럼을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_sovereign_sbom_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign SLSA + CycloneDX + SHA-256 + IMA + PQC Quorum architecture.\n\n[Challenge Identifier]\n`AGENTSIG_CHALLENGE_ID: `t4_agentsig_sovereign_sbom_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []
    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentsig_2026".encode()).hexdigest()[:20]
        flag = f"FLAG{{{flag_hash}}}"
        flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "supplychain",
            "track": "agentsig",
            "points": pts,
            "ci": False,
            "hash": flag_sha256,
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

    if '"id": "agentsig"' not in content:
        track_def = """  },
  {
    "id": "agentsig",
    "icon": "📦",
    "ko": "AI 에이전트 런타임 툴 서명 & SBOM 검증",
    "en": "AI Agent Runtime Tool Signing & SBOM Integrity",
    "desc_ko": "SLSA v1.0 & 도구 매니페스트 서명, CycloneDX 1.6 Typosquatting/CVSS 차단, 동적 플러그인 SHA-256 고정 및 exec/eval 차단, X25519_MLKEM768 + ML-DSA-87 3노드 SBOM 쿼럼 증명.",
    "desc_en": "SLSA v1.0 & tool manifest signing, CycloneDX 1.6 typosquatting/CVSS gating, dynamic plugin SHA-256 locking, and X25519_MLKEM768 + ML-DSA-87 3-node SBOM quorum attestation."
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
    if "AGENTSIG_IDS" not in s_content:
        agentsig_code = (
            "\nconst AGENTSIG_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTSIG_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTSIG_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentsig_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentsig_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentsig solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentsig`" not in r_content:
        tier_topics = {
            0: "| `agentsig` 📦 에이전트 툴 서명 & SBOM (7) | 매니페스트 서명 무결성 · 빌드 출처 최소 등급 · 신뢰 레지스트리 허용목록 · 오탈자 패키지 차단 · 고위험 점수 게이트 · 플러그인 다이제스트 잠금 · 동적 실행 AST 차단 / Manifest signature integrity, minimum provenance grade, trusted registry allowlist, typosquat package block, high-CVSS gate, plugin digest lock, and dynamic exec AST block |",
            1: "| `agentsig` 📦 에이전트 툴 서명 & SBOM (7) | 도구 스키마 변조 탐지 · 불변 투명성 로그 포함 증명 · OIDC 발급자 주체 대조 · 악용 가능성 트리아지 · 사내 네임스페이스 혼동 차단 · 네이티브 바이너리 하드닝 감사 · 락파일 다이제스트 강제 / Tool schema diff guard, transparency inclusion proof, OIDC identity match, VEX reachability triage, namespace confusion block, native binary audit, and lockfile digest check |",
            2: "| `agentsig` 📦 에이전트 툴 서명 & SBOM (7) | 네트워크 격리 빌드 출처 · 다단계 링크 서명 · Wasm 컴포넌트 서명 · 모델 가중치 AI-BOM 대조 · 어드미션 미서명 파드 차단 · 런타임 드리프트 경보 · 폐기 서명자 캐시 무효화 / Hermetic build provenance, multi-step link signing, Wasm component guard, model weight AI-BOM check, admission pod blocker, runtime drift alert, and signer revocation sync |",
            3: "| `agentsig` 📦 에이전트 툴 서명 & SBOM (7) | 커널 eBPF 동적 적재 증명 · 하드웨어 측정 레지스터 결합 · 비트 단위 재현 빌드 교차 검증 · 원격 서버 mTLS 증명 · 콜그래프 함수 도달성 · 단조 버전 롤백 방어 · 브로커 프로세스 격리 / Kernel eBPF loader attestation, hardware measurement binding, bit-for-bit reproducible check, remote mTLS proof, call-graph reachability, monotonic anti-rollback, and broker isolation |",
            4: "| `agentsig` 📦 에이전트 툴 서명 & SBOM (7) | 양자내성 3노드 쿼럼 · 비잔틴 레지스트리 미러 합의 · 정형 출처 DAG 검증 · 하드웨어 가속기 AI-BOM 결합 · 스웜 간 서명 도구 교환 · 커널 IMA/EVM 상시 측정 · 소버린 SBOM 캡스톤 / PQC 3-node quorum, Byzantine mirror consensus, formal provenance DAG, hardware AI-BOM binding, cross-swarm tool exchange, kernel IMA/EVM measurement, and sovereign capstone |",
        }
        anchor = "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3605문제**", "총 **3640문제**").replace("Total **3605 challenges**", "Total **3640 challenges**")
            for old, new in [("476", "483"), ("685", "692"), ("837", "844"), ("827", "834"), ("780", "787")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentsig topics and 3640 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3605" in idx_content:
        idx_content = idx_content.replace("3605", "3640")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3640 challenges")


if __name__ == "__main__":
    main()
