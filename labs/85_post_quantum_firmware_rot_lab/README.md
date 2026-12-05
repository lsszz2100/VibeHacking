# Lab 85: PqcFirmwareRotLab (Post-Quantum Firmware & Hardware Root-of-Trust Lab)

- **Port**: `127.0.0.1:8185`
- **Stages**: 4
  1. DICE UDI & FIPS 204 ML-DSA-87 Boot Firmware Verification (`spi_flash_write_protected`)
  2. Hardware Anti-Rollback Monotonic Counter & TPM 2.0 PCR Quote HMAC Sealing
  3. BMC JTAG/UART Debug Lock & Redfish SPIFFE mTLS Governance
  4. Multi-Node `X25519_MLKEM768` + `ML-DSA-87` RoT Quorum Attestation
