# 61. 펌웨어 해킹 (Firmware_Hacking)

> 💾 **VibeHacking 교재 섹션 61**
> - **CLI 학습**: `python3 vhack.py study 61`
> - **연계 실습 랩**: [Lab 06: 펌웨어 해킹 랩](../labs/)

## 📚 목차

| 파일 | 제목 / 핵심 내용 |
|:-----|:-----------------|
| [01_firmware_fundamentals.md](./01_firmware_fundamentals.md) | **펌웨어 해킹 기초** — 소프트웨어 계층 구조: |
| [02_firmware_extraction.md](./02_firmware_extraction.md) | **펌웨어 추출 기법** — 왜 추출이 필요한가: |
| [03_firmware_analysis.md](./03_firmware_analysis.md) | **펌웨어 정적 분석** — 동적 분석 vs 정적 분석: |
| [04_firmware_emulation.md](./04_firmware_emulation.md) | **펌웨어 에뮬레이션** — 실제 실행:          에뮬레이션: |
| [05_firmware_exploitation.md](./05_firmware_exploitation.md) | **펌웨어 익스플로잇** — 일반 데스크탑/서버: |
| [06_firmware_ctf_lab.md](./06_firmware_ctf_lab.md) | **펌웨어 CTF 실습 랩** — 펌웨어 보안 취약점을 CTF 형식으로 학습한다. 펌웨어 이미지 분석, 숨겨진 자격증명 추출, 파일시스템 언패킹, 업데이트 서명 우회 등 실제 임베디드 기기 공격 기법을 실습한다. |
| [07_qemu_firmware_emulation_and_nvram_deepdive.md](./07_qemu_firmware_emulation_and_nvram_deepdive.md) | **제61장 펌웨어 해킹 심층: QEMU 임베디드 펌웨어 에뮬레이션 & NVRAM 가상화 분석 (Deep-dive)** — 공유기, IP 카메라, 스마트 허브 등 대다수 임베디드 IoT 디바이스는 MIPS 또는 ARM 아키텍처 기반의 리눅스 커널과 경량 웹 데몬(uHTTPd, BOA, GoAhead)을 탑... |
| [08_post_quantum_firmware_rot_deepdive.md](./08_post_quantum_firmware_rot_deepdive.md) | **포스트 양자 펌웨어 서명 & 하드웨어 Root-of-Trust 심층 해부 (Post-Quantum Firmware & Hardware RoT Deep-Dive)** — 임베디드 서버, AI 가속기, 클라우드 베어메탈 장비의 부트 체인은 수명 주기가 10~15년 이상으로 길기 때문에, 오늘 출하된 장비의 RSA-2048/3072 또는... |

## 🎯 학습 목표

- 펌웨어 해킹 기초 원리 및 실전 공격/방어 기법 습득
- 펌웨어 추출 기법 원리 및 실전 공격/방어 기법 습득
- 펌웨어 정적 분석 원리 및 실전 공격/방어 기법 습득
- 펌웨어 에뮬레이션 원리 및 실전 공격/방어 기법 습득
- 실무 시나리오 기반 실습 및 자동화 스크립트 작성 역량 강화

## 💡 실습 및 연계 학습

- 터미널에서 전체 내용 읽기: `python3 vhack.py study 61 1`
- 웹 워게임 도전: 브라우저 워게임 콘솔(`wargame/`)에서 관련 트랙 풀이
