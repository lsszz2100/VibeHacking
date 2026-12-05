# 08. 포스트 양자 펌웨어 서명 & 하드웨어 Root-of-Trust 심층 해부 (Post-Quantum Firmware & Hardware RoT Deep-Dive)

> **연계 실습 랩**: `Lab 85 (PqcFirmwareRotLab)` — 포트 `8185` (`vhack lab start 85`)  
> **연계 워게임**: Track 97 `pqcfirmware` (35문제, Tier 0~4) & Simulator #51 (`pqc_firmware_rot_sim.html`)

---

## 1. 양자 컴퓨팅 시대의 펌웨어 신뢰 사슬 위기

임베디드 서버, AI 가속기, 클라우드 베어메탈 장비의 부트 체인은 수명 주기가 **10~15년 이상**으로 길기 때문에, 오늘 출하된 장비의 RSA-2048/3072 또는 ECDSA P-256 부트로더 서명은 미래의 CRQC(Cryptographically Relevant Quantum Computer)에 의해 위조될 위험(HNDL/Q-Day 위협)에 노출됩니다.

```
[Immutable Mask ROM] ──(DICE UDI + ML-DSA-87)──▶ [UEFI / Bootloader]
         │                                               │
  (SPI Write Protect)                          (Monotonic Counter SVN)
         ▼                                               ▼
[TPM 2.0 PCR[0..7] HMAC Seal] ◀──(SPIFFE mTLS)──▶ [BMC Redfish / JTAG Lock]
```

---

## 2. 4대 핵심 방어 아키텍처

### 2-1. DICE UDI & NIST FIPS 204 ML-DSA-87 부트 검증
- **DICE (Device Identifier Composition Engine)**: 실리콘 제조 시 주입된 고유 비밀(UDS)과 초기 펌웨어 측정값을 결합해 단계별 Compound Device Identifier(CDI)와 Unique Device Identifier(UDI)를 파생합니다.
- **FIPS 204 ML-DSA-87**: 격자 기반 전자서명(Dilithium-5)을 부트 ROM에 내장해 양자 내성 부트로더 무결성을 검증합니다.
- **SPI Flash 쓰기 보호**: OS 인계 전 `BIOS_CNTL` 및 `PRx` 보호 범위 레지스터를 잠가 런타임 SPI 플래시 변조를 원천 차단합니다.

### 2-2. 단조 카운터 안티 롤백 & TPM 2.0 PCR HMAC 봉인
- **Hardware Anti-Rollback**: OTP eFuse 또는 NV 단조 카운터에 최소 허용 보안 버전 번호(SVN)를 기록하여 취약한 구버전 펌웨어로의 다운그레이드를 차단합니다.
- **Post-Commit Fuse Burn**: 신규 펌웨어 부팅 및 헬스체크가 확정된 이후에만 OTP 퓨즈를 소각하여 업데이트 중단 시 벽돌화(DoS)를 방지합니다.
- **TPM 2.0 PCR Quote HMAC**: `PCR[0..7]` 측정값과 도메인 분리된 `HMAC-SHA256` 태그를 결합해 LPC/SPI 버스 인터포저 위조를 방어합니다.

### 2-3. BMC JTAG/UART 물리 잠금 & Redfish SPIFFE mTLS
- 출하(Production) 펌웨어에서는 JTAG/SWD/UART 디버그 인터페이스를 eFuse로 영구 잠금합니다.
- 서버 관리 컨트롤러(BMC)의 Redfish/IPMI 관리 평면은 `spiffe://` 워크로드 신원 기반 상호 TLS(mTLS)로만 인가하여 관리망 횡적 이동을 차단합니다.

### 2-4. 3노드 비잔틴 RoT 쿼럼 원격 증명
- 원격 OTA 전달 및 텔레메트리 채널은 **`X25519_MLKEM768`** 하이브리드 TLS 1.3으로 보호하고, 단일 검증기 침해를 가정해 **3개 이상의 독립 검증 노드**가 `ML-DSA-87` RoT 증명에 합의하는 쿼럼을 구성합니다.

---

## 3. 실전 검증 체크리스트 (`Lab 85` 기준)

1. `POST /api/stage1/eval`: `rot_boot_*` 세션, `dice_udi_verified: true`, `sig_fw_mldsa87_*`, `spi_flash_write_protected: true`
2. `POST /api/stage2/eval`: `monotonic_counter >= min_required_svn` 및 도메인 분리 `pcr_quote` HMAC-SHA256 검증
3. `POST /api/stage3/eval`: `jtag_locked: true`, `redfish_mtls_enforced: true`, `spiffe://...`, `jtag`/`uart_debug` 차단
4. `POST /api/stage4/eval`: `X25519_MLKEM768`, `sig_rot_mldsa87_*`, `quorum_nodes >= 3`, 64바이트 다이제스트 HMAC 검증
