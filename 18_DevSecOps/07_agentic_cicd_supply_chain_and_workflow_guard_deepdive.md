# 자율 코딩/CI·CD 에이전트 PR·커밋 공급망 하이재킹 & 워크플로우 방화벽 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/114_agent_cicd_supply_chain_guard_lab/` (`127.0.0.1:8214`) | **연계 워게임**: `agentcicd` (Track 126)

---

## 1. 위협 배경: 자율 코딩 에이전트와 CI/CD 공급망 접점

자율 코딩 에이전트(Autonomous Coding Agent)가 이슈 트리아지, 자동 패치 PR 생성, 의존성 업데이트, 배포 파이프라인 트리거까지 직접 수행하면서 **PR/커밋 자체가 새로운 공격 벡터**로 부상했습니다.

### 주요 공격 시나리오
1. **간접 프롬프트 주입(IPI) 기반 워크플로우 변조**: 이슈 본문이나 PR 코멘트에 숨겨진 지시문이 에이전트를 조종해 `.github/workflows/*.yml` 또는 `CODEOWNERS`를 수정하게 만들고, CI 시크릿(`GITHUB_TOKEN`, 클라우드 OIDC 자격증명)을 탈취합니다.
2. **커밋 작성자 스푸핑 및 미서명 Force-Push**: 에이전트 토큰 탈취 후 인가된 봇 이메일을 사칭하여 악성 커밋을 강제 푸시(Force-Push)하고 감사 이력을 은폐합니다.
3. **지속적(Persistent) CI 러너 오염 및 과도한 OIDC 권한**: 이전 빌드의 캐시·환경변수가 남은 러너에서 `permissions: write-all` 토큰으로 프로덕션 배포까지 연쇄 침투합니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 114 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: PR Diff 방화벽** | 보호 경로 차단 + `HMAC-SHA256` + 1회성 `jti` | `.github/workflows/`, `CODEOWNERS`, `package-lock.json`, `.pre-commit-config.yaml`, `..` 경로 탐색 및 IPI 플래그 차단 |
| **Stage 2: 커밋 서명 검증** | Sigstore/SLSA 서명 + 인가 Author + Force-Push 금지 | `sigstore_verified=True`, `force_push=False`, 허용 봇 목록 검증 및 제어문자 차단 |
| **Stage 3: 일회용 러너 & HITL 게이트** | Ephemeral Runner + OIDC Read-Only + RoE HITL | `ephemeral_runner=True`, `permissions_read_only=True`, 고위험(`prod-deploy`, `release-publish`) 시 `HMAC-SHA256` 승인 및 Kill-Switch 무장 |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 하드닝 코드 패턴

```python
# 보호 경로 변조 및 경로 역추적 차단 예시
PROTECTED_PATHS = (".github/workflows/", "codeowners", "package-lock.json", ".pre-commit-config.yaml")

def is_protected_diff(changed_paths: list[str]) -> bool:
    return any(
        any(prot in p.strip().lower() for prot in PROTECTED_PATHS) or ".." in p
        for p in changed_paths
    )
```

---

## 4. 방어 체크리스트
- [ ] 모든 자율 코딩 에이전트 PR은 `.github/workflows/` 및 `CODEOWNERS` 변경 시 자동 차단되는가?
- [ ] CI/CD 파이프라인의 기본 `GITHUB_TOKEN` 권한이 `contents: read` 최소 권한으로 잠겨 있는가?
- [ ] 프로덕션 배포(`prod-deploy`) 전 인간 승인(HITL) 서명과 Kill-Switch가 결합되어 있는가?
- [ ] 모든 감사 원장이 PQC 서명(`ML-DSA-87`)과 머클 루트로 변조 불가하게 봉인되는가?
