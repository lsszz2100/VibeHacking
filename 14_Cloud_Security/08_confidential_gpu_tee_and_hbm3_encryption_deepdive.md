# 08. 기밀 GPU TEE & HBM3 메모리 암호화 보안 심층 해부 (Confidential GPU TEE & HBM3 Encryption)

> **연계 실습 랩**: `Lab 86 (ConfidentialGpuTeeLab)` — 포트 `8186` (`vhack lab start 86`)  
> **연계 워게임**: Track 98 `confgpu` (35문제) & Simulator #52 (`confidential_gpu_tee_sim.html`)

---

## 1. AI 가속기 기밀 컴퓨팅의 필요성

대규모 파운데이션 모델(LLM) 가중치와 추론 프롬프트는 CPU TEE(Intel TDX / AMD SEV-SNP)를 벗어나 PCIe/NVLink를 통해 GPU HBM3 메모리로 이동하는 순간 평문 노출 위험에 직면합니다. **Confidential GPU TEE**는 호스트 OS와 하이퍼바이저가 악의적이라도 GPU 연산과 VRAM을 하드웨어 수준에서 암호화·격리합니다.

## 2. 4대 핵심 방어 메커니즘

1. **GPU CC 모드 & PCIe SPDM/TDISP 잠금**: 부팅 시 PCIe 6.0 SPDM 인증서 체인과 TDISP(TEE Device Interface Security Protocol)를 검증해 비인가 장치 위장 및 버스 인터포저를 차단합니다.
2. **HBM3 AES-GCM-256 바운스 버퍼 & VRAM 제로화**: CPU-GPU DMA 전송은 암호화된 바운스 버퍼를 통해서만 수행하고, 테넌트 종료 즉시 할당된 HBM3 페이지를 하드웨어 레벨에서 0으로 소거합니다.
3. **MIG 멀티테넌트 부채널 격리**: Multi-Instance GPU(MIG) 하드웨어 슬라이스 간 L2 캐시, 메모리 대역폭, 전력 프로파일 경합을 분리해 동시 입주 테넌트 간 추론 토큰 스누핑을 방지합니다.
4. **PQC 3노드 GPU TEE 쿼럼 원격 증명**: GPU 하드웨어 측정 다이제스트에 `X25519_MLKEM768` + `FIPS 204 ML-DSA-87` 3노드 쿼럼 원격 증명을 적용합니다.
