# 57. 양자 암호학 (Quantum_Cryptography)

> ⚛️ **VibeHacking 교재 섹션 57**
> - **CLI 학습**: `python3 vhack.py study 57`

## 📚 목차

| 파일 | 제목 / 핵심 내용 |
|:-----|:-----------------|
| [01_quantum_computing_basics.md](./01_quantum_computing_basics.md) | **1. 양자 컴퓨팅 기초와 암호학에 대한 영향** — 양자 컴퓨팅은 양자역학의 원리(중첩·얽힘·간섭)를 이용해 기존 컴퓨터로는 수천 년이 걸릴 계산을 단시간에 처리할 수 있는 차세대 컴퓨팅 패러다임이다. 보안 관점에서 가장 중요한 이유는... |
| [02_quantum_key_distribution.md](./02_quantum_key_distribution.md) | **2. 양자 키 분배(QKD): 원리, 프로토콜, 실제 구현** — 양자 키 분배는 양자역학의 법칙을 이용해 두 사람이 비밀 키를 안전하게 공유하는 방법이다. 핵심은 누군가 중간에서 도청하면 양자 상태가 물리적으로 변해 반드시 탐지된다는 점이다. 기존... |
| [03_post_quantum_algorithms.md](./03_post_quantum_algorithms.md) | **3. 포스트 양자 알고리즘(PQC): 분류, 원리, 성능 분석** — 포스트 양자 암호는 양자 컴퓨터가 와도 해독하기 어려운 새로운 수학 문제에 기반한 암호 알고리즘이다. 기존 RSA·ECC 암호가 소인수분해·이산로그 문제의 어려움에 의존하는 반면, P... |
| [04_nist_pqc_standards.md](./04_nist_pqc_standards.md) | **4. NIST PQC 표준화: 라운드별 현황, 최종 선정, FIPS 표준** — NIST(미국 국립표준기술연구소)가 양자 컴퓨터 위협에 대비하여 2016년부터 8년간 전 세계 암호학자들과 함께 진행한 차세대 암호 표준화 프로젝트이다. 2024년 8월에 최종 3개 ... |
| [05_pqc_migration_strategy.md](./05_pqc_migration_strategy.md) | **5. PQC 마이그레이션 전략: 암호화 자산 인벤토리부터 전환까지** — PQC 마이그레이션은 기업이나 조직의 기존 암호 시스템(RSA, ECC 등)을 양자 컴퓨터에 안전한 새 표준(ML-KEM, ML-DSA 등)으로 전환하는 프로세스이다. 단순히 알고리즘... |
| [06_quantum_crypto_ctf_lab.md](./06_quantum_crypto_ctf_lab.md) | **양자 암호학 CTF 실습 랩** — 양자 컴퓨팅 시대의 암호학적 취약점을 CTF 형식으로 학습한다. 쇼어 알고리즘, 그로버 알고리즘, 후양자 암호의 약점을 실습한다. |
| [07_post_quantum_cryptography_and_lattice_migration_deepdive.md](./07_post_quantum_cryptography_and_lattice_migration_deepdive.md) | **7. 양자 내성 암호(PQC) 심층 분석: LWE, ML-KEM/ML-DSA, 하이브리드 키 교환 & 마이그레이션** — 쇼어 알고리즘 위협과 HNDL 수집 공격 대비, NIST FIPS 203/204 표준, Module-LWE 격자 수학, TLS 1.3 하이브리드 KEM 및 부채널 공격 방어 실무. |
| [08_pqc_hybrid_mesh_and_cxl_tdisp_deepdive.md](./08_pqc_hybrid_mesh_and_cxl_tdisp_deepdive.md) | **CXL 3.1 메모리 패브릭 TDISP & 멀티클라우드 PQC SPIFFE 메시 보안** — 여러 서버가 CXL Type-3 메모리 풀을 공유할 때 HDM 디코더 재매핑, CXL.cache 스누프 누출, Rowhammer/콜드부트 위협이 발생합니다. |

## 🎯 학습 목표

- 1. 양자 컴퓨팅 기초와 암호학에 대한 영향 원리 및 실전 공격/방어 기법 습득
- 2. 양자 키 분배(QKD): 원리, 프로토콜, 실제 구현 원리 및 실전 공격/방어 기법 습득
- 3. 포스트 양자 알고리즘(PQC): 분류, 원리, 성능 분석 원리 및 실전 공격/방어 기법 습득
- 4. NIST PQC 표준화: 라운드별 현황, 최종 선정, FIPS 표준 원리 및 실전 공격/방어 기법 습득
- 실무 시나리오 기반 실습 및 자동화 스크립트 작성 역량 강화

## 💡 실습 및 연계 학습

- 터미널에서 전체 내용 읽기: `python3 vhack.py study 57 1`
- 웹 워게임 도전: 브라우저 워게임 콘솔(`wargame/`)에서 관련 트랙 풀이
