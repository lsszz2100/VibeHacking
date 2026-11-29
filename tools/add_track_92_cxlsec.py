#!/usr/bin/env python3
"""
Adds Track 92: cxlsec (CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric Security)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_cxlsec_cxl_3_1_disaggregated_memory_architecture", 15,
     "CXL 3.1 분산 메모리 풀링 아키텍처 기초",
     "CXL 3.1 Disaggregated Memory Pooling Architecture",
     "PCIe 6.0 기반 CXL.io, CXL.cache, CXL.mem 3대 프로토콜의 신뢰 경계와 Type-3 메모리 확장 장치의 공격 표면을 분석합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_cxl_3_1_disaggregated_memory_architecture``\n\n[문제 안내]\n해당 CXL 3.1 아키텍처 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Analyze the trust boundaries of CXL.io, CXL.cache, and CXL.mem over PCIe 6.0 and the attack surface of Type-3 memory expanders.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_cxl_3_1_disaggregated_memory_architecture``\n\n[Task]\nAnalyze the CXL 3.1 architecture specification, then derive and submit the flag."),
    (0, "t0_cxlsec_type3_hdm_decoder_address_mapping", 20,
     "Type-3 HDM 디코더 주소 매핑 구조",
     "Type-3 HDM Decoder Address Mapping",
     "호스트 물리 주소(HPA)를 CXL 장치 물리 주소(DPA)로 변환하는 HDM(Host-managed Device Memory) 디코더 레지스터 변조 위험을 파악합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_type3_hdm_decoder_address_mapping``\n\n[문제 안내]\n해당 HDM 디코더 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Examine tampering risks in HDM decoder registers translating Host Physical Addresses to CXL Device Physical Addresses.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_type3_hdm_decoder_address_mapping``\n\n[Task]\nAnalyze the HDM decoder specification, then derive and submit the flag."),
    (0, "t0_cxlsec_pcie_6_0_ide_link_encryption_basics", 20,
     "PCIe 6.0 / CXL IDE 링크 암호화 기초",
     "PCIe 6.0 / CXL IDE Link Encryption Basics",
     "물리 인터포저 도청을 방어하기 위해 PCIe 6.0 및 CXL 링크 계층에 적용되는 IDE(Integrity and Data Encryption) AES-GCM-256 구조를 학습합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_pcie_6_0_ide_link_encryption_basics``\n\n[문제 안내]\n해당 CXL IDE 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Study PCIe 6.0 and CXL IDE AES-GCM-256 link encryption protecting against physical interposer eavesdropping.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_pcie_6_0_ide_link_encryption_basics``\n\n[Task]\nAnalyze the CXL IDE specification, then derive and submit the flag."),
    (0, "t0_cxlsec_multi_host_shared_memory_isolation", 25,
     "다중 호스트 공유 메모리(GFAM) 격리 기초",
     "Multi-Host Shared Memory (GFAM) Isolation",
     "여러 서버가 CXL 3.1 스위치 패브릭을 통해 메모리 풀을 공유할 때 발생하는 교차 호스트 메모리 누출 위협을 진단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_multi_host_shared_memory_isolation``\n\n[문제 안내]\n해당 GFAM 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Diagnose cross-host memory leakage threats when multiple servers share CXL 3.1 switch fabric memory pools.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_multi_host_shared_memory_isolation``\n\n[Task]\nAnalyze the GFAM isolation specification, then derive and submit the flag."),
    (0, "t0_cxlsec_cxl_cache_snoop_filter_threats", 25,
     "CXL.cache 스누프 필터 부채널 위협",
     "CXL.cache Snoop Filter Side-Channel Threats",
     "일관성 프로토콜 CXL.cache의 스누프 필터 응답 지연 차이를 악용해 타 테넌트 캐시 접근 패턴을 추론하는 부채널을 분석합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_cxl_cache_snoop_filter_threats``\n\n[문제 안내]\n해당 스누프 필터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Analyze side-channel attacks exploiting CXL.cache snoop filter timing differences to infer cross-tenant cache access.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_cxl_cache_snoop_filter_threats``\n\n[Task]\nAnalyze the snoop filter specification, then derive and submit the flag."),
    (0, "t0_cxlsec_rowhammer_and_cold_boot_on_cxl_dimm", 25,
     "CXL 메모리 풀 Rowhammer 및 콜드부트 위협",
     "Rowhammer and Cold-Boot Threats on CXL DIMMs",
     "원격 CXL 메모리 박스의 DRAM 모듈에 대한 Rowhammer 비트 플립 및 물리 추출 콜드부트 공격 벡터를 식별합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_rowhammer_and_cold_boot_on_cxl_dimm``\n\n[문제 안내]\n해당 물리 메모리 위협 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Identify Rowhammer bit-flip and physical cold-boot extraction vectors targeting remote CXL memory pool DRAM modules.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_rowhammer_and_cold_boot_on_cxl_dimm``\n\n[Task]\nAnalyze the physical memory threat specification, then derive and submit the flag."),
    (0, "t0_cxlsec_tdisp_tee_device_interface_overview", 25,
     "CXL 3.1 TDISP 기밀 디바이스 인터페이스 개요",
     "CXL 3.1 TDISP Confidential Interface Overview",
     "기밀 컴퓨팅(TDX/SEV-SNP) VM이 외부 CXL 메모리 장치를 안전하게 바인딩하기 위한 TDISP(TEE Device Interface Security Protocol) 상태를 학습합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_tdisp_tee_device_interface_overview``\n\n[문제 안내]\n해당 TDISP 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Study TDISP states enabling confidential VMs (TDX/SEV-SNP) to securely bind external CXL memory devices.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t0_cxlsec_tdisp_tee_device_interface_overview``\n\n[Task]\nAnalyze the TDISP specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_cxlsec_spiffe_svid_fabric_node_identity", 50,
     "CXL 패브릭 노드 SPIFFE SVID 신원 검증",
     "CXL Fabric Node SPIFFE SVID Identity Verification",
     "CXL 스위치 패브릭 매니저(FM)에 연결되는 Type-3 메모리 풀 노드에 워크로드 신원 증명를 바인딩해 위조 장치 연결을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_spiffe_svid_fabric_node_identity``\n\n[문제 안내]\n해당 패브릭 신원 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind 워크로드 신원 증명 workload identities to Type-3 memory pool nodes to block rogue device attachment on the CXL fabric.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_spiffe_svid_fabric_node_identity``\n\n[Task]\nAnalyze the fabric identity specification, then derive and submit the flag."),
    (1, "t1_cxlsec_hdm_decoder_register_lock_bit", 55,
     "HDM 디코더 Lock 비트 및 범위 무결성 강제",
     "HDM Decoder Lock Bit and Range Integrity",
     "부팅 및 메모리 핫플러그 직후 HDM 디코더 Lock 비트를 설정해 런타임 주소 재매핑 하이재킹을 방지합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_hdm_decoder_register_lock_bit``\n\n[문제 안내]\n해당 HDM 잠금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce HDM decoder Lock bits immediately after enumeration to prevent runtime address remapping hijacks.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_hdm_decoder_register_lock_bit``\n\n[Task]\nAnalyze the HDM lock specification, then derive and submit the flag."),
    (1, "t1_cxlsec_ide_aes_gcm_256_key_rotation", 60,
     "CXL IDE AES-GCM-256 세션 키 회전 및 재전송 방어",
     "CXL IDE AES-GCM-256 Key Rotation and Replay Defense",
     "PCIe 6.0 Flit 단위 IDE 암호화 스트림에서 키 회전 주기와 단조 증가 IV를 검증해 프레임 재전송 공격을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_ide_aes_gcm_256_key_rotation``\n\n[문제 안내]\n해당 IDE 키 회전 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify key rotation intervals and monotonic IVs in PCIe 6.0 Flit IDE streams to prevent frame replay attacks.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_ide_aes_gcm_256_key_rotation``\n\n[Task]\nAnalyze the IDE key rotation specification, then derive and submit the flag."),
    (1, "t1_cxlsec_iommu_pasid_dma_isolation", 65,
     "IOMMU PASID 기반 CXL DMA 주소 공간 격리",
     "IOMMU PASID-Based CXL DMA Address Isolation",
     "프로세스 주소 공간 ID(PASID)와 IOMMU 페이지 테이블 격리를 통해 비인가 CXL.io DMA 메모리 읽기를 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_iommu_pasid_dma_isolation``\n\n[문제 안내]\n해당 PASID DMA 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce PASID and IOMMU page-table isolation to block unauthorized CXL.io DMA memory reads.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_iommu_pasid_dma_isolation``\n\n[Task]\nAnalyze the PASID DMA isolation specification, then derive and submit the flag."),
    (1, "t1_cxlsec_trr_rowhammer_refresh_drift_guard", 65,
     "TRR Rowhammer 리프레시 드리프트 10ns 통제",
     "TRR Rowhammer Refresh Drift 10ns Guard",
     "CXL 메모리 컨트롤러의 Target Row Refresh(TRR) 타이밍 드리프트를 10ns 이내로 감시해 비정상 해머링 패턴을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_trr_rowhammer_refresh_drift_guard``\n\n[문제 안내]\n해당 TRR 드리프트 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Monitor Target Row Refresh timing drift within 10ns on CXL memory controllers to mitigate Rowhammer bit flips.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_trr_rowhammer_refresh_drift_guard``\n\n[Task]\nAnalyze the TRR drift guard specification, then derive and submit the flag."),
    (1, "t1_cxlsec_memory_zeroization_on_pool_dealloc", 70,
     "메모리 풀 해제 시 즉각 제로화(Zeroization) 강제",
     "Immediate Memory Zeroization on Pool Deallocation",
     "테넌트가 반환한 CXL 동적 용량(DCD) 익스텐트를 다른 호스트에 재할당하기 전 하드웨어 제로화를 강제합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_memory_zeroization_on_pool_dealloc``\n\n[문제 안내]\n해당 메모리 제로화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce hardware zeroization of released CXL Dynamic Capacity Device extents before reassignment to another host.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_memory_zeroization_on_pool_dealloc``\n\n[Task]\nAnalyze the memory zeroization specification, then derive and submit the flag."),
    (1, "t1_cxlsec_spdm_1_3_device_measurement_audit", 75,
     "SPDM 1.3 CXL 장치 펌웨어 측정값 감사",
     "SPDM 1.3 CXL Device Firmware Measurement Audit",
     "CMA-SPDM 1.3 프로토콜을 통해 CXL 스위치와 Type-3 컨트롤러 펌웨어 해시 무결성을 사전 검증합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_spdm_1_3_device_measurement_audit``\n\n[문제 안내]\n해당 SPDM 1.3 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit firmware hash measurements of CXL switches and Type-3 controllers via CMA-SPDM 1.3 prior to binding.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t1_cxlsec_spdm_1_3_device_measurement_audit``\n\n[Task]\nAnalyze the SPDM 1.3 audit specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_cxlsec_fabric_manager_rbac_command_signing", 100,
     "패브릭 매니저(FM) API 서명 인가 검증",
     "Fabric Manager (FM) Signed Authorization Verification",
     "MCTP/PCIe VDM 기반 CXL 패브릭 매니저 제어 명령에 JWS 서명과 최소 권한 정책을 적용해 비인가 포트 바인딩을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_fabric_manager_rbac_command_signing``\n\n[문제 안내]\n해당 FM 서명 인가 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce JWS command signing and least-privilege authorization on CXL Fabric Manager MCTP/VDM APIs.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_fabric_manager_rbac_command_signing``\n\n[Task]\nAnalyze the FM signed authorization specification, then derive and submit the flag."),
    (2, "t2_cxlsec_dcd_dynamic_capacity_extent_hijack", 110,
     "DCD 동적 용량 익스텐트 하이재킹 방어",
     "DCD Dynamic Capacity Extent Hijacking Defense",
     "CXL 3.1 DCD Add/Release Capacity 트랜잭션에서 태그 불일치 및 중첩 물리 범위 할당 공격을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_dcd_dynamic_capacity_extent_hijack``\n\n[문제 안내]\n해당 DCD 익스텐트 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block overlapping physical range allocation and tag mismatch attacks in CXL 3.1 DCD capacity transactions.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_dcd_dynamic_capacity_extent_hijack``\n\n[Task]\nAnalyze the DCD extent defense specification, then derive and submit the flag."),
    (2, "t2_cxlsec_snoop_filter_partitioning_constant_time", 120,
     "스누프 필터 파티셔닝 및 상수 시간 응답",
     "Snoop Filter Partitioning and Constant-Time Response",
     "테넌트별 CXL.cache 스누프 필터 웨이(Way)를 물리 분할하고 상수 시간 미스 응답을 강제해 캐시 추론을 봉쇄합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_snoop_filter_partitioning_constant_time``\n\n[문제 안내]\n해당 스누프 필터 분할 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Partition CXL.cache snoop filter ways per tenant with constant-time miss responses to eliminate timing inference.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_snoop_filter_partitioning_constant_time``\n\n[Task]\nAnalyze the snoop filter partitioning specification, then derive and submit the flag."),
    (2, "t2_cxlsec_pcie_6_0_pam4_flit_crc_injection", 125,
     "PCIe 6.0 PAM4 Flit FEC/CRC 오류 주입 탐지",
     "PCIe 6.0 PAM4 Flit FEC/CRC Fault Injection Detection",
     "64GT/s PAM4 물리 계층 Flit 모드에서 의도적 FEC/CRC 오류 주입을 통한 IDE 링크 다운그레이드 시도를 탐지합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_pcie_6_0_pam4_flit_crc_injection``\n\n[문제 안내]\n해당 PAM4 Flit 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect intentional FEC/CRC fault injection attempts trying to downgrade IDE protection in PCIe 6.0 PAM4 Flit mode.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_pcie_6_0_pam4_flit_crc_injection``\n\n[Task]\nAnalyze the PAM4 Flit fault detection specification, then derive and submit the flag."),
    (2, "t2_cxlsec_ecc_scrubbing_and_poison_bit_isolation", 130,
     "ECC 스크러빙 99.5%+ 및 포이즌 비트 격리",
     "ECC Scrubbing 99.5%+ and Poison Bit Isolation",
     "비정상 비트 플립이 발생한 CXL 메모리 페이지에 Poison 비트를 마킹하고 즉시 오프라인 격리합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_ecc_scrubbing_and_poison_bit_isolation``\n\n[문제 안내]\n해당 ECC 스크러빙 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce >=99.5% ECC scrubbing coverage and immediate poison-bit page quarantine upon anomalous bit flips.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_ecc_scrubbing_and_poison_bit_isolation``\n\n[Task]\nAnalyze the ECC scrubbing specification, then derive and submit the flag."),
    (2, "t2_cxlsec_cxl_switch_vcs_virtual_hierarchy_segregation", 135,
     "CXL 스위치 VCS 가상 계층(vPPB) 분리",
     "CXL Switch VCS Virtual Hierarchy Segregation",
     "단일 물리 스위치 내 복수의 가상 CXL 스위치(VCS)와 vPPB 포트 바인딩을 엄격 분리해 크로스-VCS 패킷 누출을 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_cxl_switch_vcs_virtual_hierarchy_segregation``\n\n[문제 안내]\n해당 VCS 분리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Segregate Virtual CXL Switches (VCS) and vPPB bindings inside multi-tenant switches to prevent cross-VCS leakage.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_cxl_switch_vcs_virtual_hierarchy_segregation``\n\n[Task]\nAnalyze the VCS segregation specification, then derive and submit the flag."),
    (2, "t2_cxlsec_tdisp_lock_interface_request_fsm", 140,
     "TDISP LOCK_INTERFACE 상태 머신 무결성",
     "TDISP LOCK_INTERFACE FSM Integrity",
     "TDISP CONFIG_UNLOCKED에서 CONFIG_LOCKED 및 RUN 상태 전이 시 MMIO/MSI-X 구성 공간 불변성을 검증합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_tdisp_lock_interface_request_fsm``\n\n[문제 안내]\n해당 TDISP 상태 머신 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify MMIO and MSI-X configuration immutability across TDISP CONFIG_UNLOCKED -> CONFIG_LOCKED -> RUN transitions.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t2_cxlsec_tdisp_lock_interface_request_fsm``\n\n[Task]\nAnalyze the TDISP FSM specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_cxlsec_x25519_mlkem768_ide_key_exchange", 200,
     "CXL IDE 하이브리드 X25519_MLKEM768 키 교환",
     "CXL IDE Hybrid X25519_MLKEM768 Key Exchange",
     "장기 기밀 데이터를 취급하는 CXL 패브릭 링크에 양자 내성 하이브리드 X25519_MLKEM768 키 합의를 적용합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_x25519_mlkem768_ide_key_exchange``\n\n[문제 안내]\n해당 PQC IDE 키 교환 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deploy post-quantum hybrid X25519_MLKEM768 key exchange across CXL fabric IDE links carrying long-lived secrets.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_x25519_mlkem768_ide_key_exchange``\n\n[Task]\nAnalyze the PQC IDE key exchange specification, then derive and submit the flag."),
    (3, "t3_cxlsec_ebpf_cxl_aer_anomaly_telemetry", 210,
     "eBPF 기반 CXL AER/RAS 오류 텔레메트리 헌팅",
     "eBPF-Based CXL AER/RAS Anomaly Telemetry Hunting",
     "커널 eBPF 트레이스포인트로 CXL.io/CXL.mem AER(Advanced Error Reporting) 급증 패턴을 실시간 수집해 물리 침투를 탐지합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_ebpf_cxl_aer_anomaly_telemetry``\n\n[문제 안내]\n해당 eBPF CXL 텔레메트리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Capture CXL AER/RAS error spikes via kernel eBPF tracepoints to detect physical interposer tampering in real time.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_ebpf_cxl_aer_anomaly_telemetry``\n\n[Task]\nAnalyze the eBPF CXL telemetry specification, then derive and submit the flag."),
    (3, "t3_cxlsec_intel_tdx_connect_cxl_type3_binding", 220,
     "Intel TDX Connect 기반 CXL Type-3 기밀 바인딩",
     "Intel TDX Connect CXL Type-3 Confidential Binding",
     "TDX Connect 아키텍처에서 Trust Domain(TD)이 VMM을 신뢰하지 않고 원격 CXL Type-3 메모리를 직접 검증·마운트합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_intel_tdx_connect_cxl_type3_binding``\n\n[문제 안내]\n해당 TDX Connect 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind remote CXL Type-3 memory directly to an Intel TDX Trust Domain without trusting the host VMM.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_intel_tdx_connect_cxl_type3_binding``\n\n[Task]\nAnalyze the TDX Connect binding specification, then derive and submit the flag."),
    (3, "t3_cxlsec_amd_sev_snp_rmp_cxl_page_ownership", 230,
     "AMD SEV-SNP RMP CXL 페이지 소유권 검증",
     "AMD SEV-SNP RMP CXL Page Ownership Verification",
     "RMP(Reverse Map Table) 검증을 확장해 하이퍼바이저가 CXL 풀링 메모리의 게스트 물리 페이지를 이중 매핑하지 못하게 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_amd_sev_snp_rmp_cxl_page_ownership``\n\n[문제 안내]\n해당 RMP 소유권 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Extend AMD SEV-SNP RMP checks to prevent hypervisor double-mapping of guest physical pages in CXL pooled memory.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_amd_sev_snp_rmp_cxl_page_ownership``\n\n[Task]\nAnalyze the RMP ownership specification, then derive and submit the flag."),
    (3, "t3_cxlsec_gfam_shared_ai_kv_cache_poison_guard", 240,
     "GFAM 공유 AI KV-Cache 메모리 중독 방어",
     "GFAM Shared AI KV-Cache Memory Poisoning Guard",
     "다중 GPU/AI 노드가 CXL 3.1 GFAM을 통해 거대 언어 모델 KV-Cache를 공유할 때 발생하는 비인가 가중치/텐서 변조를 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_gfam_shared_ai_kv_cache_poison_guard``\n\n[문제 안내]\n해당 KV-Cache 보호 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block unauthorized tensor tampering when multiple AI nodes share LLM KV-Cache over CXL 3.1 GFAM.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_gfam_shared_ai_kv_cache_poison_guard``\n\n[Task]\nAnalyze the KV-Cache protection specification, then derive and submit the flag."),
    (3, "t3_cxlsec_cxl_switch_firmware_sigstore_cosign", 245,
     "CXL 스위치 펌웨어 Sigstore Cosign 공급망 서명",
     "CXL Switch Firmware Sigstore Cosign Supply-Chain",
     "CXL 3.1 스위치 SoC 펌웨어 업데이트 번들에 키리스 공급망 서명 키리스 서명과 Rekor 투명성 로그 검증을 강제합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_cxl_switch_firmware_sigstore_cosign``\n\n[문제 안내]\n해당 펌웨어 공급망 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce 키리스 공급망 서명 keyless signatures and Rekor transparency log checks on CXL 3.1 switch firmware updates.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_cxl_switch_firmware_sigstore_cosign``\n\n[Task]\nAnalyze the firmware supply-chain specification, then derive and submit the flag."),
    (3, "t3_cxlsec_zero_trust_dpa_bandwidth_qos_throttling", 250,
     "제로 트러스트 CXL 패브릭 대역폭 기아 방어",
     "Zero-Trust CXL Fabric Bandwidth Starvation Guard",
     "악성 호스트가 CXL.mem 읽기/쓰기 플러딩으로 스위치 크레딧을 고갈시키는 노이지 네이버 DoS를 QoS 쓰로틀링으로 격리합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_zero_trust_dpa_bandwidth_qos_throttling``\n\n[문제 안내]\n해당 QoS 쓰로틀링 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate noisy-neighbor CXL.mem credit exhaustion DoS attacks using per-host switch QoS throttling.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t3_cxlsec_zero_trust_dpa_bandwidth_qos_throttling``\n\n[Task]\nAnalyze the QoS throttling specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_cxlsec_nist_fips204_mldsa87_tdisp_attestation", 300,
     "NIST FIPS 204 ML-DSA-87 TDISP 원격 증명",
     "NIST FIPS 204 ML-DSA-87 TDISP Attestation",
     "CXL 3.1 TDISP 기밀 디바이스 리포트에 FIPS 204 ML-DSA-87 양자 내성 전자서명을 결합해 하드웨어 신뢰점을 증명합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_nist_fips204_mldsa87_tdisp_attestation``\n\n[문제 안내]\n해당 FIPS 204 TDISP 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind FIPS 204 ML-DSA-87 post-quantum signatures to CXL 3.1 TDISP device reports for hardware RoT attestation.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_nist_fips204_mldsa87_tdisp_attestation``\n\n[Task]\nAnalyze the FIPS 204 TDISP attestation specification, then derive and submit the flag."),
    (4, "t4_cxlsec_multi_switch_byzantine_fabric_quorum", 320,
     "다중 CXL 스위치 비잔틴 패브릭 증명 쿼럼",
     "Multi-Switch Byzantine Fabric Attestation Quorum",
     "3노드 이상의 독립 CXL 패브릭 매니저 쿼럼 합의로 단일 스위치 침해 시에도 잘못된 HDM/DCD 바인딩을 거부합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_multi_switch_byzantine_fabric_quorum``\n\n[문제 안내]\n해당 비잔틴 패브릭 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require a >=3-node Byzantine Fabric Manager quorum to reject malicious HDM/DCD bindings even if one switch is compromised.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_multi_switch_byzantine_fabric_quorum``\n\n[Task]\nAnalyze the Byzantine fabric quorum specification, then derive and submit the flag."),
    (4, "t4_cxlsec_autonomous_soar_tdisp_revoke_quarantine", 340,
     "자율 SOAR TDISP 세션 즉시 폐기 및 격리",
     "Autonomous SOAR TDISP Session Revocation",
     "IDE 무결성 오류 또는 Rowhammer 이상 징후 탐지 시 1ms 이내에 TDISP STOP_INTERFACE를 발동해 기밀 메모리를 자동 잠금합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_autonomous_soar_tdisp_revoke_quarantine``\n\n[문제 안내]\n해당 자율 TDISP 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger autonomous TDISP STOP_INTERFACE within 1ms upon IDE integrity or Rowhammer alerts to lock confidential memory.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_autonomous_soar_tdisp_revoke_quarantine``\n\n[Task]\nAnalyze the autonomous TDISP revocation specification, then derive and submit the flag."),
    (4, "t4_cxlsec_tpm2_pcr_cxl_fabric_measured_boot", 360,
     "TPM 2.0 PCR 연동 CXL 패브릭 측정 부팅",
     "TPM 2.0 PCR CXL Fabric Measured Boot",
     "호스트 BMC TPM 2.0 PCR과 CXL 스위치 SPDM 측정값을 단일 원격 증명 체인으로 결합해 부팅 시점 변조를 차단합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_tpm2_pcr_cxl_fabric_measured_boot``\n\n[문제 안내]\n해당 측정 부팅 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Unify host BMC TPM 2.0 PCRs and CXL switch SPDM measurements into a single measured-boot attestation chain.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_tpm2_pcr_cxl_fabric_measured_boot``\n\n[Task]\nAnalyze the measured-boot specification, then derive and submit the flag."),
    (4, "t4_cxlsec_cross_rack_cxl_over_photonic_qkd", 380,
     "랙 간 광학 CXL 패브릭 + QKD 키 주입 통합",
     "Cross-Rack Optical CXL Fabric + QKD Key Injection",
     "데이터센터 랙 간 광학 CXL 인터커넥트에 실리콘 포토닉스 QKD 키를 동적 주입해 물리 도청을 정보이론적으로 봉쇄합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_cross_rack_cxl_over_photonic_qkd``\n\n[문제 안내]\n해당 광학 CXL QKD 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Inject silicon photonics QKD keys into cross-rack optical CXL interconnects for information-theoretic link security.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_cross_rack_cxl_over_photonic_qkd``\n\n[Task]\nAnalyze the optical CXL QKD specification, then derive and submit the flag."),
    (4, "t4_cxlsec_confidential_ai_cluster_cxl_zero_leak", 400,
     "기밀 AI 클러스터 CXL 공유 메모리 무결성 감사",
     "Confidential AI Cluster CXL Memory Integrity Audit",
     "멀티노드 기밀 AI 추론 클러스터의 CXL.mem 텐서 파이프라인 전체에 대한 종단간 HMAC 및 제로화 무결성을 감사·증명합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_confidential_ai_cluster_cxl_zero_leak``\n\n[문제 안내]\n해당 기밀 AI 클러스터 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit end-to-end HMAC and zeroization invariants across CXL.mem tensor pipelines in confidential AI inference clusters.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_confidential_ai_cluster_cxl_zero_leak``\n\n[Task]\nAnalyze the confidential AI cluster audit specification, then derive and submit the flag."),
    (4, "t4_cxlsec_sovereign_cxl_3_1_zero_trust_capstone", 500,
     "주권형 CXL 3.1 제로 트러스트 메모리 패브릭 캡스톤",
     "Sovereign CXL 3.1 Zero-Trust Memory Fabric Capstone",
     "HDM 잠금, IDE AES-GCM-256, PASID DMA 격리, CXL.cache 스누프 분할, TDISP ML-DSA-87 원격 증명을 통합한 최종 캡스톤을 완결합니다.\n\n[챌린지 식별자]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_sovereign_cxl_3_1_zero_trust_capstone``\n\n[문제 안내]\n해당 종합 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign CXL 3.1 capstone unifying HDM lock, IDE AES-GCM-256, PASID isolation, snoop partitioning, and TDISP ML-DSA-87 attestation.\n\n[Challenge Identifier]\n`CXLSEC_CHALLENGE_ID: `t4_cxlsec_sovereign_cxl_3_1_zero_trust_capstone``\n\n[Task]\nAnalyze the sovereign CXL 3.1 capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_cxlsec_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "hardware",
            "track": "cxlsec",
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

    if '"id": "cxlsec"' not in content:
        track_def = """  },
  {
    "id": "cxlsec",
    "icon": "🧠",
    "ko": "CXL 3.1 분산 메모리 패브릭 보안",
    "en": "CXL 3.1 Memory Fabric Security",
    "desc_ko": "CXL.io/CXL.mem HDM 디코더 잠금 및 SPIFFE 신원 검증, PCIe 6.0 IDE AES-GCM-256 및 PASID DMA·Rowhammer 방어, CXL.cache 스누프 필터 격리 및 메모리 제로화, CXL 3.1 TDISP + NIST FIPS 204 ML-DSA-87 원격 증명.",
    "desc_en": "CXL.io/CXL.mem HDM decoder lock and SPIFFE identity, PCIe 6.0 IDE AES-GCM-256 and PASID DMA/Rowhammer defense, CXL.cache snoop filter isolation and zeroization, and CXL 3.1 TDISP + NIST FIPS 204 ML-DSA-87 attestation."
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
    if "CXLSEC_IDS" not in s_content:
        cxlsec_code = (
            "\nconst CXLSEC_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of CXLSEC_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/CXLSEC_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_cxlsec_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + cxlsec_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added cxlsec solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`cxlsec`" not in r_content:
        tier_topics = {
            0: "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) | CXL 3.1 분산 메모리 풀링 · Type-3 HDM 디코더 매핑 · PCIe 6.0 IDE 링크 암호화 · 다중 호스트 GFAM 격리 · CXL.cache 스누프 필터 위협 · Rowhammer/콜드부트 · TDISP 개요 / CXL 3.1 memory pooling, Type-3 HDM mapping, PCIe 6.0 IDE basics, multi-host GFAM isolation, CXL.cache snoop threats, Rowhammer/cold-boot, and TDISP overview |",
            1: "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) | 패브릭 워크로드 신원 증명 신원 · HDM 디코더 Lock 비트 · IDE AES-GCM-256 키 회전 · IOMMU PASID DMA 격리 · TRR 10ns 드리프트 통제 · 풀 해제 시 제로화 · SPDM 1.3 펌웨어 감사 / Fabric 워크로드 신원 증명, HDM Lock bit, IDE key rotation, PASID DMA isolation, TRR 10ns guard, pool zeroization, and SPDM 1.3 audit |",
            2: "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) | 패브릭 매니저 서명 인가 · DCD 익스텐트 하이재킹 방어 · 스누프 필터 상수 시간 분할 · PAM4 Flit 오류 주입 탐지 · ECC 스크러빙 99.5%+ · 스위치 VCS 계층 분리 · TDISP LOCK_INTERFACE FSM / FM signed authorization, DCD extent defense, constant-time snoop split, PAM4 Flit fault detection, ECC 99.5%+, VCS segregation, and TDISP FSM |",
            3: "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) | IDE X25519_MLKEM768 키 교환 · eBPF CXL AER 텔레메트리 · Intel TDX Connect 바인딩 · AMD SEV-SNP RMP 소유권 검증 · GFAM AI KV-Cache 중독 방어 · 스위치 키리스 공급망 서명 · 제로 트러스트 QoS 쓰로틀링 / IDE ML-KEM-768, eBPF AER telemetry, TDX Connect, SEV-SNP RMP, GFAM KV-Cache guard, 키리스 서명 firmware, and QoS throttling |",
            4: "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) | FIPS 204 ML-DSA-87 TDISP 증명 · 다중 스위치 비잔틴 쿼럼 · 자율 대응 TDISP 1ms 격리 · TPM 2.0 PCR 측정 부팅 · 광학 CXL + QKD 키 주입 · 기밀 AI 클러스터 무결성 감사 · 주권 CXL 3.1 캡스톤 / FIPS 204 ML-DSA-87 TDISP, Byzantine quorum, autonomous response TDISP, TPM 2.0 measured boot, optical CXL QKD, AI cluster audit, and sovereign CXL 3.1 capstone |",
        }
        anchor = "| `oransec` 📡 6G NTN & O-RAN 통신망 보안 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3185문제**", "총 **3220문제**").replace("Total **3185 challenges**", "Total **3220 challenges**")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with cxlsec topics and 3220 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3185" in idx_content:
        idx_content = idx_content.replace("3185", "3220")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3220 challenges")


if __name__ == "__main__":
    main()
