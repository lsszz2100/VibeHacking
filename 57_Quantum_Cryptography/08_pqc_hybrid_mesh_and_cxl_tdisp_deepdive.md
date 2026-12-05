# 08. CXL 3.1 메모리 패브릭 TDISP & 멀티클라우드 PQC SPIFFE 메시 보안

> **연계 실습 랩**: `Lab 80 (CxlMemFabricSecurityLab)` (`8180`) & `Lab 83 (SpiffeMeshFederationLab)` (`8183`)  
> **연계 워게임**: Track 92 `cxlsec`, Track 95 `spiffemesh`

---

## 1. CXL 3.1 분산 메모리 풀링 보안

여러 서버가 CXL Type-3 메모리 풀을 공유할 때 HDM 디코더 재매핑, `CXL.cache` 스누프 누출, Rowhammer/콜드부트 위협이 발생합니다.
- **PCIe 6.0 IDE AES-GCM-256 & TDISP**: 링크 암호화와 장치 인터페이스 보안 프로토콜로 다중 호스트 GFAM 영역을 하드웨어 격리하고 테넌트 해제 시 즉시 제로화합니다.

## 2. 멀티클라우드 SPIFFE/SPIRE 연합 & PQC

이기종 클라우드 워크로드 간에는 **SPIFFE Trust Bundle 연합**, **600초 이하 단기 X.509-SVID 회전**, **Envoy/OPA 상호 TLS(mTLS)** 인가를 강제하고, `X25519_MLKEM768` + `FIPS 204 ML-DSA-87` 3노드 원장 증명으로 연합 번들 위조를 원천 차단합니다.
