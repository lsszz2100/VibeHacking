#!/usr/bin/env python3
"""
Adds Track 95: spiffemesh (Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_spiffemesh_workload_identity_fundamentals", 15,
     "클라우드 네이티브 워크로드 신원(SPIFFE) 기초",
     "Cloud-Native Workload Identity Fundamentals",
     "정적 IP와 장기 API 키 대신 암호학적 워크로드 신원(URI)으로 에이전트를 식별하는 제로트러스트 원리를 학습합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_workload_identity_fundamentals``\n\n[문제 안내]\n해당 워크로드 신원 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Learn how cryptographic workload identities replace static IPs and long-lived keys in zero-trust meshes.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_workload_identity_fundamentals``\n\n[Task]\nAnalyze the workload identity specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_trust_domain_boundary", 20,
     "트러스트 도메인(Trust Domain) 격리 경계",
     "Trust Domain Isolation Boundary",
     "spiffe://mesh.vibe.local/ 과 외부 도메인 간의 신뢰 경계를 구분하고 비인가 도메인 사칭을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_trust_domain_boundary``\n\n[문제 안내]\n해당 트러스트 도메인 경계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Separate trust domain boundaries around spiffe://mesh.vibe.local/ to block unauthorized domain spoofing.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_trust_domain_boundary``\n\n[Task]\nAnalyze the trust domain boundary specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_trust_bundle_signature_check", 20,
     "연합 트러스트 번들(Trust Bundle) 서명 검증",
     "Federated Trust Bundle Signature Verification",
     "크로스-클라우드 연합 시 수신하는 공개키 번들의 서명 무결성을 검증해 위변조된 루트 인증서 주입을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_trust_bundle_signature_check``\n\n[문제 안내]\n해당 트러스트 번들 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify signatures on federated public-key bundles to block rogue root certificate injection across clouds.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_trust_bundle_signature_check``\n\n[Task]\nAnalyze the trust bundle verification specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_short_lived_x509_svid_ttl", 25,
     "짧은 수명(<=600s) X.509 신원 인증서 회전",
     "Short-Lived (<=600s) X.509 Credential Rotation",
     "인증서 탈취 피해 창을 최소화하기 위해 워크로드 X.509 신원 인증서의 유효 수명을 600초 이하로 유지합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_short_lived_x509_svid_ttl``\n\n[문제 안내]\n해당 X.509 회전 수명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce <=600s TTLs on workload X.509 certificates to minimize exposure windows after credential theft.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_short_lived_x509_svid_ttl``\n\n[Task]\nAnalyze the short-lived X.509 rotation specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_workload_api_unix_socket", 25,
     "유닉스 도메인 소켓 기반 워크로드 API 격리",
     "Unix Domain Socket Workload API Isolation",
     "컨테이너가 네트워크 호출 없이 로컬 유닉스 소켓(/run/spire/sockets/agent.sock)으로만 신원을 발급받도록 격리합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_workload_api_unix_socket``\n\n[문제 안내]\n해당 워크로드 API 소켓 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Restrict credential issuance to local Unix domain sockets without exposing unauthenticated network ports.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_workload_api_unix_socket``\n\n[Task]\nAnalyze the Unix socket workload API specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_federation_peer_allowlist", 25,
     "크로스-클라우드 연합 피어 화이트리스트 통제",
     "Cross-Cloud Federation Peer Allowlist",
     "사전 승인된 파트너 클라우드 트러스트 도메인만 연합 허용목록에 등록해 임의 외부 메시 연결을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_federation_peer_allowlist``\n\n[문제 안내]\n해당 연합 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Restrict cross-cloud mesh federation to explicitly allowlisted partner trust domains.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_federation_peer_allowlist``\n\n[Task]\nAnalyze the federation allowlist specification, then derive and submit the flag."),
    (0, "t0_spiffemesh_mtls_strict_peer_mode", 25,
     "메시 전 구간 상호 TLS(STRICT) 강제",
     "Mesh-Wide Strict Mutual TLS Enforcement",
     "PERMISSIVE 평문 폴백을 비활성화하고 모든 서비스 간 통신에 상호 TLS(STRICT) 인증을 강제합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_mtls_strict_peer_mode``\n\n[문제 안내]\n해당 상호 TLS 강제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Disable PERMISSIVE plaintext fallback and enforce STRICT mutual TLS across all mesh workloads.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t0_spiffemesh_mtls_strict_peer_mode``\n\n[Task]\nAnalyze the strict mutual TLS specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_spiffemesh_k8s_psat_node_attestation", 50,
     "Kubernetes PSAT 기반 노드 어테스테이션",
     "Kubernetes PSAT Node Attestation",
     "투영된 서비스 어카운트 토큰(PSAT)과 클러스터 감사로 워커 노드의 진위를 검증해 가짜 에이전트 등록을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_k8s_psat_node_attestation``\n\n[문제 안내]\n해당 노드 어테스테이션 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify worker node authenticity via Kubernetes Projected Service Account Tokens before issuing agent identities.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_k8s_psat_node_attestation``\n\n[Task]\nAnalyze the K8s PSAT node attestation specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_unix_pid_cgroup_workload_attest", 55,
     "커널 PID·cgroup 워크로드 셀렉터 검증",
     "Kernel PID and Cgroup Workload Attestation",
     "커널 SO_PEERCRED와 cgroup v2 경로를 대조해 동일 호스트 내 다른 컨테이너가 타 파드의 신원을 탈취하지 못하게 합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_unix_pid_cgroup_workload_attest``\n\n[문제 안내]\n해당 워크로드 셀렉터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Match kernel SO_PEERCRED and cgroup v2 paths so co-located containers cannot spoof sibling workload identities.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_unix_pid_cgroup_workload_attest``\n\n[Task]\nAnalyze the cgroup workload attestation specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_svid_serial_hmac_integrity", 60,
     "X.509 신원 시리얼 HMAC-SHA256 무결성 검증",
     "X.509 Credential Serial HMAC Integrity",
     "발급된 X.509 인증서 시리얼에 도메인 분리 HMAC-SHA256 태그를 검증해 위조·재주입 시도를 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_svid_serial_hmac_integrity``\n\n[문제 안내]\n해당 시리얼 HMAC 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate domain-separated HMAC-SHA256 digests on issued X.509 serials to reject forged credentials.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_svid_serial_hmac_integrity``\n\n[Task]\nAnalyze the serial HMAC integrity specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_jwt_audience_claim_pinning", 65,
     "JWT-SVID 수신자(aud) 클레임 엄격 고정",
     "JWT-SVID Audience Claim Pinning",
     "전달된 JWT 토큰이 다른 백엔드 서비스로 재전송(Confused Deputy)되지 않도록 수신자(aud) 클레임을 정확히 일치시킵니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_jwt_audience_claim_pinning``\n\n[문제 안내]\n해당 JWT 수신자 고정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin JWT audience claims to exact target service URIs to prevent cross-service token replay.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_jwt_audience_claim_pinning``\n\n[Task]\nAnalyze the JWT audience pinning specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_san_uri_path_traversal_guard", 65,
     "SAN URI 경로 정규화 및 트래버설 차단",
     "SAN URI Path Normalization and Traversal Guard",
     "워크로드 SAN URI 내 `..`이나 인코딩된 구분자로 네임스페이스 경계를 우회하려는 파서 불일치 취약점을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_san_uri_path_traversal_guard``\n\n[문제 안내]\n해당 SAN URI 정규화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject dot-dot segments and encoded delimiters inside SAN URIs attempting namespace boundary escapes.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_san_uri_path_traversal_guard``\n\n[Task]\nAnalyze the SAN URI traversal guard specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_sds_secret_discovery_rotation", 70,
     "사이드카 SDS 무중단 인증서 자동 교체",
     "Sidecar SDS Zero-Downtime Certificate Rotation",
     "프록시 재시작 없이 Secret Discovery Service(SDS) 스트림으로 만료 전 키·인증서를 원자적으로 교체합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_sds_secret_discovery_rotation``\n\n[문제 안내]\n해당 SDS 무중단 교체 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Rotate workload keys and certificates atomically via Secret Discovery Service streams with zero downtime.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_sds_secret_discovery_rotation``\n\n[Task]\nAnalyze the SDS rotation specification, then derive and submit the flag."),
    (1, "t1_spiffemesh_bundle_endpoint_spiffe_auth", 75,
     "연합 번들 엔드포인트 상호 인증 동기화",
     "Federated Bundle Endpoint Authenticated Sync",
     "번들 엔드포인트 폴링 시 단순 HTTPS WebPKI 대신 상호 SPIFFE 인증 또는 서명된 번들 엔드포인트 검증을 적용합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_bundle_endpoint_spiffe_auth``\n\n[문제 안내]\n해당 번들 엔드포인트 인증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Authenticate federated bundle endpoints with mutual workload identity or signed bundle assertions.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t1_spiffemesh_bundle_endpoint_spiffe_auth``\n\n[Task]\nAnalyze the bundle endpoint authentication specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_spiffemesh_opa_rego_fine_grained_authz", 100,
     "사이드카 정책 엔진(Policy-Engine) 세분화 SPIFFE 인가 정책",
     "Sidecar Policy-Engine Fine-Grained Authorization",
     "수신 측 프록시에서 호출자의 SPIFFE ID·HTTP 메서드·경로를 선언적 인가 규칙으로 평가해 최소 권한을 강제합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_opa_rego_fine_grained_authz``\n\n[문제 안내]\n해당 선언적 인가 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Evaluate caller workload URIs, methods, and paths in sidecar policy rules to enforce least privilege.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_opa_rego_fine_grained_authz``\n\n[Task]\nAnalyze the declarative policy authorization specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_tpm_devid_hardware_attestation", 110,
     "하드웨어 TPM 2.0 DevID 기반 엣지 노드 증명",
     "Hardware TPM 2.0 DevID Edge Node Attestation",
     "온프레미스·엣지 노드의 TPM 2.0 EK/AK 서명을 검증해 복제된 VM 이미지의 불법 노드 등록을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_tpm_devid_hardware_attestation``\n\n[문제 안내]\n해당 하드웨어 TPM 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify hardware TPM 2.0 EK/AK signatures on edge nodes to prevent cloned VM images from joining the mesh.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_tpm_devid_hardware_attestation``\n\n[Task]\nAnalyze the TPM DevID attestation specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_aws_iid_gcp_iam_multi_cloud_join", 120,
     "멀티클라우드(AWS IID / GCP IAM) 이기종 노드 증명",
     "Multi-Cloud AWS IID and GCP IAM Node Attestation",
     "AWS 인스턴스 신원 문서(PKCS#7)와 GCP 서비스 어카운트 토큰을 단일 제어 평면에서 교차 검증합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_aws_iid_gcp_iam_multi_cloud_join``\n\n[문제 안내]\n해당 멀티클라우드 노드 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cross-verify AWS Instance Identity Documents and GCP identity tokens in a unified mesh control plane.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_aws_iid_gcp_iam_multi_cloud_join``\n\n[Task]\nAnalyze the multi-cloud node attestation specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_nested_spire_downstream_ca_limit", 125,
     "중첩(Nested) 제어 평면 하위 CA 권한 범위 제한",
     "Nested Control-Plane Downstream CA Scoping",
     "상위 루트 서버가 하위 클러스터 서버에 특정 네임스페이스 접두사만 위임하고 루트 자체 위조를 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_nested_spire_downstream_ca_limit``\n\n[문제 안내]\n해당 중첩 하위 CA 범위 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Scope downstream nested servers to delegated namespace prefixes so a compromised cluster cannot mint root IDs.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_nested_spire_downstream_ca_limit``\n\n[Task]\nAnalyze the nested downstream CA scoping specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_crl_and_force_rotation_revocation", 130,
     "침해 워크로드 즉시 폐기 및 강제 키 회전",
     "Compromised Workload Revocation and Forced Rotation",
     "에이전트 침해 탐지 시 등록 엔트리를 즉시 삭제하고 CRL/단기 만료로 잔존 세션을 무효화합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_crl_and_force_rotation_revocation``\n\n[문제 안내]\n해당 즉시 폐기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Delete compromised registration entries and trigger immediate key rotation and CRL propagation across peers.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_crl_and_force_rotation_revocation``\n\n[Task]\nAnalyze the workload revocation specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_agent_socket_mount_ebpf_lsm_guard", 135,
     "eBPF LSM 기반 워크로드 API 소켓 접근 통제",
     "eBPF LSM Guard on Workload API Socket Mounts",
     "비인가 호스트 프로세스나 특권 탈출 컨테이너가 agent.sock에 connect()하지 못하도록 eBPF LSM 훅으로 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_agent_socket_mount_ebpf_lsm_guard``\n\n[문제 안내]\n해당 소켓 eBPF LSM 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block unauthorized host or escaped container processes from connecting to agent.sock using eBPF LSM hooks.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_agent_socket_mount_ebpf_lsm_guard``\n\n[Task]\nAnalyze the eBPF LSM socket guard specification, then derive and submit the flag."),
    (2, "t2_spiffemesh_oidc_discovery_jwks_cache_poison", 140,
     "OIDC Discovery JWKS 캐시 오염 및 다운그레이드 방어",
     "OIDC Discovery JWKS Cache Poisoning Defense",
     "외부 클라우드 서비스가 검증하는 OIDC JWKS 엔드포인트의 캐시 헤더·서명 알고리즘 고정으로 키 교체 공격을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_oidc_discovery_jwks_cache_poison``\n\n[문제 안내]\n해당 OIDC JWKS 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Protect OIDC discovery JWKS endpoints against cache poisoning and algorithm-confusion downgrades.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t2_spiffemesh_oidc_discovery_jwks_cache_poison``\n\n[Task]\nAnalyze the OIDC JWKS defense specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_spiffemesh_x25519_mlkem768_mtls_handshake", 200,
     "X25519_MLKEM768 하이브리드 양자내성 메시 mTLS",
     "X25519_MLKEM768 Hybrid Post-Quantum Mesh mTLS",
     "크로스-클라우드 서비스 메시 구간에 하이브리드 양자내성 키 교환(X25519_MLKEM768)을 적용해 HNDL 도청을 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_x25519_mlkem768_mtls_handshake``\n\n[문제 안내]\n해당 양자내성 메시 mTLS 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deploy hybrid post-quantum X25519_MLKEM768 key exchange on cross-cloud mTLS links to defeat HNDL.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_x25519_mlkem768_mtls_handshake``\n\n[Task]\nAnalyze the PQC mesh mTLS specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_cross_cloud_egress_gateway_pin", 210,
     "이그레스 게이트웨이 SPIFFE 연합 라우팅 고정",
     "Egress Gateway Federated Routing Pinning",
     "내부 AI 에이전트가 외부 클라우드 API 호출 시 이그레스 게이트웨이에서 대상 트러스트 도메인과 SAN을 강제 검증합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_cross_cloud_egress_gateway_pin``\n\n[문제 안내]\n해당 이그레스 게이트웨이 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce target trust domain and SAN verification at egress gateways for all cross-cloud agent calls.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_cross_cloud_egress_gateway_pin``\n\n[Task]\nAnalyze the egress gateway pinning specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_delegated_agent_identity_chaining", 220,
     "다중 에이전트 위임 호출 체인 신원 전파",
     "Multi-Agent Delegated Call-Chain Identity Chaining",
     "오케스트레이터에서 하위 워커 에이전트로 이어지는 다중 홉 호출 시 원 호출자와 위임자 신원을 함께 감사·인가합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_delegated_agent_identity_chaining``\n\n[문제 안내]\n해당 신원 체이닝 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Propagate and authorize both original principal and intermediate agent identities across multi-hop calls.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_delegated_agent_identity_chaining``\n\n[Task]\nAnalyze the identity chaining specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_spiffe_helper_key_zeroization", 230,
     "메모리 내 개인키 잠금(mlock) 및 종료 시 제로화",
     "In-Memory Private Key Locking and Zeroization",
     "에이전트 프로세스 메모리 덤프나 스왑 유출을 막기 위해 개인키 페이지를 mlock으로 잠그고 회전 후 즉시 제로화합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_spiffe_helper_key_zeroization``\n\n[문제 안내]\n해당 개인키 메모리 제로화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Lock private key memory pages with mlock and zeroize superseded key material immediately after rotation.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_spiffe_helper_key_zeroization``\n\n[Task]\nAnalyze the key zeroization specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_cilium_tetragon_pod_spoof_block", 240,
     "Cilium Tetragon 커널 레벨 파드 신원 스푸핑 차단",
     "Cilium Tetragon Kernel-Level Container Spoof Block",
     "커널 네트워크 네임스페이스 소켓 메타데이터와 트러스트 도메인 레이블 불일치 시 0ms 내에 SIGKILL 격리를 수행합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_cilium_tetragon_pod_spoof_block``\n\n[문제 안내]\n해당 Tetragon 스푸핑 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce 0ms kernel SIGKILL isolation when socket cgroup labels mismatch claimed workload identities.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_cilium_tetragon_pod_spoof_block``\n\n[Task]\nAnalyze the Tetragon spoof blocking specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_immutable_bundle_audit_merkle_log", 245,
     "머클 트리 기반 트러스트 번들 변경 불변 감사 로그",
     "Merkle-Tree Immutable Trust Bundle Audit Log",
     "연합 트러스트 번들의 모든 추가·폐기 이력을 SHA-256 머클 트리와 번들 HMAC으로 기록해 은닉 백도어 키 주입을 탐지합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_immutable_bundle_audit_merkle_log``\n\n[문제 안내]\n해당 불변 번들 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record all trust bundle updates in a SHA-256 Merkle log with HMACs to detect stealth backdoor root keys.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_immutable_bundle_audit_merkle_log``\n\n[Task]\nAnalyze the Merkle bundle audit specification, then derive and submit the flag."),
    (3, "t3_spiffemesh_multi_region_ha_ca_split_brain_guard", 250,
     "멀티리전 HA 제어 평면 스플릿 브레인 방어",
     "Multi-Region HA Control-Plane Split-Brain Guard",
     "리전 간 네트워크 분단 시 비인가 CA 시리얼 충돌이나 오래된 폐기 목록이 전파되지 않도록 펜싱 토큰을 강제합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_multi_region_ha_ca_split_brain_guard``\n\n[문제 안내]\n해당 스플릿 브레인 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent split-brain CA serial collisions and stale revocations across regions using quorum fencing tokens.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t3_spiffemesh_multi_region_ha_ca_split_brain_guard``\n\n[Task]\nAnalyze the split-brain guard specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_spiffemesh_fips204_mldsa87_bundle_attestation", 350,
     "NIST FIPS 204 ML-DSA-87 트러스트 번들 원격 증명",
     "NIST FIPS 204 ML-DSA-87 Trust Bundle Attestation",
     "연합 트러스트 번들 다이제스트에 NIST FIPS 204 ML-DSA-87 양자내성 전자서명을 적용해 위변조를 원천 차단합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_fips204_mldsa87_bundle_attestation``\n\n[문제 안내]\n해당 ML-DSA-87 번들 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Sign federated trust bundle digests with NIST FIPS 204 ML-DSA-87 post-quantum signatures.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_fips204_mldsa87_bundle_attestation``\n\n[Task]\nAnalyze the ML-DSA-87 bundle attestation specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_byzantine_3node_quorum_federation", 375,
     "비잔틴 3노드 이상 쿼럼 연합 번들 합의",
     "Byzantine >=3-Node Quorum Federation Consensus",
     "단일 클라우드 제어 평면이 침해되어도 악성 루트 키가 전파되지 않도록 3노드 이상 비잔틴 쿼럼 합의를 강제합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_byzantine_3node_quorum_federation``\n\n[문제 안내]\n해당 3노드 쿼럼 연합 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require >=3-node Byzantine quorum consensus before accepting cross-cloud trust bundle updates.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_byzantine_3node_quorum_federation``\n\n[Task]\nAnalyze the Byzantine quorum federation specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_confidential_tee_spire_server", 400,
     "기밀 TEE 엔클레이브 기반 루트 서명 서버 격리",
     "Confidential TEE Root Signing Server Isolation",
     "루트 CA 개인키와 워크로드 어테스테이션 엔진을 하드웨어 기밀 컴퓨팅(TEE) 내부에 격리해 호스트 루트 침해도 방어합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_confidential_tee_spire_server``\n\n[문제 안내]\n해당 기밀 TEE 서명 서버 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate root CA signing keys and attestation engines inside hardware-attested confidential TEE enclaves.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_confidential_tee_spire_server``\n\n[Task]\nAnalyze the confidential TEE signing server specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_zero_knowledge_workload_attribute", 425,
     "영지식(ZK) 워크로드 속성 증명 기반 최소 노출 인가",
     "Zero-Knowledge Workload Attribute Proof",
     "타 클라우드 피어에 내부 클러스터 토폴로지를 노출하지 않고도 승인된 보안 등급임을 영지식 증명으로 입증합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_zero_knowledge_workload_attribute``\n\n[문제 안내]\n해당 영지식 속성 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove workload security tier compliance across clouds without leaking internal topology using ZK proofs.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_zero_knowledge_workload_attribute``\n\n[Task]\nAnalyze the ZK workload attribute proof specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_autonomous_swarm_mesh_quarantine", 450,
     "자율 에이전트 스웜 메시 이상 행위 1ms 격리",
     "Autonomous Swarm Mesh 1ms Anomaly Quarantine",
     "연합 메시 내 비정상 스웜 트래픽이나 비인가 횡적 이동 탐지 시 1ms 내에 해당 워크로드의 신원 인증서를 전사 폐기합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_autonomous_swarm_mesh_quarantine``\n\n[문제 안내]\n해당 스웜 1ms 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Quarantine anomalous agent swarms within 1ms by revoking workload identities across all federated peers.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_autonomous_swarm_mesh_quarantine``\n\n[Task]\nAnalyze the swarm 1ms quarantine specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_sovereign_cross_cloud_kms_binding", 475,
     "주권형 멀티클라우드 HSM/KMS 루트 키 바인딩",
     "Sovereign Multi-Cloud HSM/KMS Root Key Binding",
     "트러스트 도메인 루트 키가 클라우드 외부로 반출되지 않도록 FIPS 140-3 Level 3 HSM에 바인딩하고 원격 증명합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_sovereign_cross_cloud_kms_binding``\n\n[문제 안내]\n해당 주권 HSM 키 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind trust domain root keys to non-exportable FIPS 140-3 Level 3 HSMs with remote key-attestation.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_sovereign_cross_cloud_kms_binding``\n\n[Task]\nAnalyze the sovereign HSM binding specification, then derive and submit the flag."),
    (4, "t4_spiffemesh_zero_trust_federation_capstone", 500,
     "멀티클라우드 제로트러스트 에이전트 메시 캡스톤",
     "Multi-Cloud Zero-Trust Agent Mesh Capstone",
     "서명된 트러스트 번들, K8s/TPM 어테스테이션, 600s X.509 회전, 상호 TLS/정책 인가, ML-DSA-87 3노드 원장 증명을 통합 완결합니다.\n\n[챌린지 식별자]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_zero_trust_federation_capstone``\n\n[문제 안내]\n해당 제로트러스트 메시 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Unify signed trust bundles, workload attestation, 600s rotation, policy enforcement, and ML-DSA-87 quorum attestation.\n\n[Challenge Identifier]\n`SPIFFEMESH_CHALLENGE_ID: `t4_spiffemesh_zero_trust_federation_capstone``\n\n[Task]\nAnalyze the zero-trust mesh capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_spiffemesh_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "spiffemesh",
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

    if '"id": "spiffemesh"' not in content:
        track_def = """  },
  {
    "id": "spiffemesh",
    "icon": "🕸️",
    "ko": "멀티클라우드 SPIFFE 메시 보안",
    "en": "Multi-Cloud SPIFFE Mesh Security",
    "desc_ko": "크로스-클라우드 SPIFFE Trust Bundle 연합, 워크로드 어테스테이션 및 600초 X.509-SVID 회전, Envoy/OPA mTLS 인가, X25519_MLKEM768 + FIPS 204 ML-DSA-87 3노드 원장 원격 증명.",
    "desc_en": "Cross-cloud SPIFFE Trust Bundle federation, workload attestation and <=600s X.509-SVID rotation, Envoy/OPA mTLS authorization, and X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-node ledger attestation."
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
    if "SPIFFEMESH_IDS" not in s_content:
        spiffe_code = (
            "\nconst SPIFFEMESH_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of SPIFFEMESH_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/SPIFFEMESH_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_spiffemesh_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + spiffe_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added spiffemesh solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`spiffemesh`" not in r_content:
        tier_topics = {
            0: "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) | 워크로드 신원 기초 · 트러스트 도메인 경계 · 번들 서명 검증 · 600초 인증서 회전 · 유닉스 소켓 격리 · 연합 허용목록 · 상호 TLS 강제 / Workload identity basics, trust domain boundary, bundle signature check, 600s cert rotation, Unix socket isolation, federation allowlist, and strict mutual TLS |",
            1: "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) | PSAT 노드 어테스테이션 · 커널 cgroup 검증 · 시리얼 MAC 무결성 · 토큰 수신자 고정 · SAN 경로 정규화 · SDS 무중단 교체 · 번들 엔드포인트 인증 / PSAT node attestation, cgroup check, serial MAC integrity, token audience pinning, SAN normalization, SDS rotation, and bundle endpoint auth |",
            2: "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) | 사이드카 Rego 인가 정책 · 하드웨어 Root-of-Trust 증명 · 멀티클라우드 노드 조인 · 중첩 하위 CA 범위 · 즉시 폐기 회전 · 소켓 eBPF LSM 가드 · JWKS 캐시 방어 / Sidecar Rego policy, hardware RoT attestation, multi-cloud join, nested CA scoping, instant revocation, socket eBPF LSM guard, and JWKS defense |",
            3: "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) | X25519_MLKEM768 메시 터널 · 이그레스 게이트웨이 고정 · 다중 에이전트 신원 체인 · 개인키 메모리 제로화 · 커널 스푸핑 차단 · 머클 번들 감사 · 스플릿 브레인 방어 / ML-KEM-768 mesh tunnel, egress pinning, call-chain identity, key zeroization, kernel spoof block, Merkle audit, and split-brain guard |",
            4: "| `spiffemesh` 🕸️ 멀티클라우드 SPIFFE 메시 보안 (7) | FIPS 204 ML-DSA-87 번들 증명 · 비잔틴 3노드 쿼럼 연합 · 기밀 TEE 루트 서버 · ZK 속성 증명 · 1ms 스웜 격리 · 주권 HSM 키 바인딩 · 제로트러스트 메시 캡스톤 / ML-DSA-87 bundle attestation, Byzantine quorum, TEE root server, ZK attribute proof, 1ms swarm quarantine, HSM binding, and mesh capstone |",
        }
        anchor = "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3290문제**", "총 **3325문제**").replace("Total **3290 challenges**", "Total **3325 challenges**")
            for old, new in [("413", "420"), ("622", "629"), ("774", "781"), ("764", "771"), ("717", "724")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with spiffemesh topics and 3325 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3290" in idx_content:
        idx_content = idx_content.replace("3290", "3325")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3325 challenges")


if __name__ == "__main__":
    main()
