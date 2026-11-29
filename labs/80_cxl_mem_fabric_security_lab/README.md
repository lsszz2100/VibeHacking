# Lab 80: CxlMemFabricSecurityLab (CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric Security)

- **Port**: `8180` (`127.0.0.1` loopback isolated)
- **Stages**:
  1. CXL.io / CXL.mem Type-3 HDM Decoder Lock & Fabric SPIFFE Identity Verification
  2. PCIe 6.0 / CXL IDE (`AES-GCM-256`) Stream Integrity & PASID DMA / Rowhammer TRR Defense
  3. Multi-Tenant CXL.cache Snoop Filter Isolation & Memory Zeroization Enforcement
  4. CXL 3.1 Confidential Computing TDISP & NIST FIPS 204 ML-DSA-87 Hardware Attestation
