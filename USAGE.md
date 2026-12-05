> 🌐 **Language / 언어**: [🇰🇷 한국어](#한국어) | [🇺🇸 English](#english)

---

<a name="한국어"></a>

# 사용 가이드 — vhack CLI 명령어 레퍼런스

## 목차

1. [vhack 개요](#1-vhack-개요)
2. [vhack list — 섹션 목록](#2-vhack-list--섹션-목록)
3. [vhack study — 학습 내용 읽기](#3-vhack-study--학습-내용-읽기)
4. [vhack lab — 실습 환경 관리](#4-vhack-lab--실습-환경-관리)
5. [vhack search — 전체 문서 검색](#5-vhack-search--전체-문서-검색)
6. [vhack info — 섹션 상세 정보](#6-vhack-info--섹션-상세-정보)
7. [vhack alias — 셸 alias 등록](#7-vhack-alias--셸-alias-등록)
8. [vhack update — 업데이트](#8-vhack-update--업데이트)
9. [학습 로드맵 예시](#9-학습-로드맵-예시)
10. [실습 시나리오 예시](#10-실습-시나리오-예시)
11. [브라우저 워게임 — 침투 콘솔](#11-브라우저-워게임--침투-콘솔)
12. [vhack dashboard (status) — 통합 관제 대시보드](#12-vhack-dashboard-status--통합-관제-대시보드)
13. [vhack benchmark — 실습 랩 성능 벤치마크 진단](#13-vhack-benchmark--실습-랩-성능-벤치마크-진단)
14. [AI 에이전트 스킬 활용 가이드 (.agents/skills)](#14-ai-에이전트-스킬-활용-가이드-agentsskills)

---

## 1. vhack 개요

```
vhack — VibeHacking CLI
사이버보안 학습 자료 탐색 + Docker 실습 환경 관리

사용법:
  python3 vhack.py <명령어> [옵션]

명령어:
  list        전체 75개 섹션 목록 표시
  study       섹션 파일 열람
  lab         Docker 실습 환경 관리 (01~81)
  range       다중 홉 기업망 침투 레인지 (127.0.0.1 격리 Kill-Chain)
  soc         실시간 SOC 블루팀 방어 & 탐지 룰 TP/FP/FN/F1 평가 아레나
  patch       라이브 코드 패치 & 익스플로잇 차단 동시 채점 아레나
  arena       2026 프론티어 AI Red vs Blue 공방 대결장 & 소크라테스 튜터
  dashboard   시스템 리소스, 전체 랩 상태, 워게임 진행도, 보안 지표 통합 대시보드 (aliases: status, stats)
  benchmark   실습 랩 기동 지연시간, 헬스체크 및 메모리 성능 벤치마크 진단
  search      전체 마크다운 문서 검색
  info        섹션 상세 정보
  alias       셸 alias 자동 등록/제거/확인
  doctor      시스템 필수 의존성, 포트 충돌, 실습 환경 자가 진단
  disclaimer  법적 고지, 면책조항 및 윤리 지침 확인 (vhack disclaimer)
  wargame     브라우저 워게임 로컬 서버 즉시 실행 및 브라우저 오픈
  update      git pull로 최신 버전 업데이트
```

### 설치 & 전역 사용

```bash
# 방법 1 (신규 권장): pip 표준 설치 → vhack 명령어 시스템 전역 등록
pip install -e .

# 방법 2: 셸 alias 자동 등록 → vhack 으로 바로 사용
python3 vhack.py alias install
source ~/.bashrc

# 방법 3: python3으로 직접 실행
python3 vhack.py list
python3 vhack.py alias install
source ~/.bashrc   # 현재 세션에 즉시 적용
vhack list
```

---

## 2. vhack list — 섹션 목록

```
사용법: vhack list [--search <키워드>]

옵션:
  --search <키워드>   섹션명(영어/한국어)으로 필터링
```

### 예시

```bash
# 전체 75개 섹션 목록 표시
vhack list

# "web" 포함 섹션만 표시
vhack list --search web

# "AI" 관련 섹션 검색
vhack list --search AI

# "포렌식" 관련 섹션 검색
vhack list --search 포렌식
```

### 출력 예시

```
📚 VibeHacking 섹션 목록

  #   섹션명                                     한국어 설명
  ──────────────────────────────────────────────────────────────────────
    1  🐧 01_Linux_Basics                        리눅스 기초 [4파일]
    2  🌐 02_Network_Hacking                     네트워크 해킹 [4파일]
    5  🕷️ 05_Web_Hacking                         웹 해킹 [4파일]
   ...
   64  📊 64_Threat_Intel_Platform               위협 인텔 플랫폼 [5파일]

  총 75개 섹션
```

---

## 3. vhack study — 학습 내용 읽기

```
사용법:
  vhack study <섹션번호>             섹션 파일 목록 표시
  vhack study <섹션번호> <파일번호>   해당 파일 내용 읽기

인자:
  섹션번호   1~64 (vhack list 로 확인)
  파일번호   1~5 (생략 시 파일 목록만 표시)
```

### 예시

```bash
# 섹션 5 (웹 해킹) 파일 목록 보기
vhack study 5

# 섹션 5의 첫 번째 파일 읽기 (OWASP Top 10)
vhack study 5 1

# 섹션 54 (Active Directory 공격) 파일 목록
vhack study 54

# 섹션 46 (CTF 기법) 두 번째 파일 읽기
vhack study 46 2
```

### 파일 목록 출력 예시

```
🕷️ 섹션 05: 웹 해킹 (Web_Hacking)

  #   파일명
  ────────────────────────────────────────────────────────────
    1  ● 01_owasp_top10.md                            45KB
    2  ● 02_sql_injection_advanced.md                 38KB
    3  ● 03_xss_csrf_file_upload.md                   42KB
    4  ● 04_waf_bypass_advanced_web.md                35KB

  ● = 초보자 가이드 포함

  사용법: vhack study 5 <파일번호>  예: vhack study 5 1
```

### 파일 내용 읽기 조작

파일을 열면 터미널 페이지 모드로 표시됩니다:

```
-- Enter: 다음 페이지 | q: 종료 --
```

- `Enter` — 다음 페이지
- `q` → 종료
- `Ctrl+C` → 강제 종료

### 초보자 가이드 (`## 0.` 섹션)

모든 파일 시작 부분에 `## 0. 초보자를 위한 개념 이해` 섹션이 있습니다:
- 해당 주제가 무엇인지 쉬운 설명
- 왜 배우는가 (실제 활용 사례)
- 핵심 개념 ASCII 다이어그램
- 필요한 도구 목록
- 바로 실행 가능한 예제 코드

---

## 4. vhack lab — 실습 환경 관리

```
사용법:
  vhack lab ls                  실습 환경 목록 (설명 + URL)
  vhack lab start <번호>        실습 환경 Docker 시작
  vhack lab stop <번호>         실습 환경 종료
  vhack lab stop --all          모든 실습 환경 종료
  vhack lab status              실행 중인 컨테이너 목록
  vhack lab logs <번호>         특정 랩 로그 실시간 보기

전제: Docker + Docker Compose 설치 필요 → INSTALL.md 참조
```

### 4-1. 실습 환경 목록 (`lab ls`)

```bash
vhack lab ls
```

```
🔬 실습 환경 목록

     #  이름                           난이도  설명
  ───────────────────────────────────────────────────────────────────────────
    01  🧪 웹 해킹 랩                     ★★☆  DVWA · Juice Shop · WebGoat — SQLi, XSS, IDOR, 인증 우회
         URL: http://localhost:8080/dvwa/  |  Juice Shop: http://localhost:3001  |  WebGoat: http://localhost:8081/WebGoat  관련 섹션: 5, 12, 23
    02  🧪 바이너리 익스플로잇 랩               ★★★  BOF · ret2libc · ROP · fmtstr · tcache heap
         URL: nc localhost 10001~10005  관련 섹션: 9, 19, 3
    03  🧪 네트워크 해킹 랩                  ★★☆  SSH · FTP · DNS zone transfer · SMTP relay · 피벗
         URL: docker exec -it net_lab_attacker bash  관련 섹션: 2, 24, 10
    04  🧪 클라우드/컨테이너 보안 랩             ★★★  AWS IMDS · SSRF → 자격증명 탈취 · K8s 탈출 · 컨테이너 탈출
         URL: http://localhost:8040 (SSRF target)  관련 섹션: 14, 29, 38
    05  🧪 전체 시나리오 통합 랩              ★★★★  APT 체인 · 외부 웹 → 내부망 이동 → DB 침투 → 데이터 탈취
         URL: http://localhost:8888  관련 섹션: 10, 17, 44
    06  🧪 펌웨어 해킹 랩                   ★★★  binwalk 추출 · QEMU ARM 에뮬레이션 · 하드코딩 자격증명 발견 CTF
         URL: 취약 펌웨어 웹 패널: http://localhost:8062  |  분석 환경: docker exec -it firmware_analyzer bash  관련 섹션: 61, 27, 65
    07  🧪 모바일 보안 랩                   ★★★  Android APK 정적 분석(jadx·apktool) · Frida 동적 분석 · 하드코딩 API 키 · JWT alg:none 우회
         URL: 취약 모바일 API: http://localhost:8072  |  분석 환경: docker exec -it apk_analyzer bash  관련 섹션: 28, 52, 47
    08  🧪 AI/LLM 보안 랩                ★★★  프롬프트 인젝션 · RAG 간접 주입 · 에이전트 도구 남용 · 시스템 프롬프트 유출
         URL: http://localhost:8088  관련 섹션: 11, 31, 58
    09  🧪 ICS/SCADA 제어 보안 랩          ★★★  Modbus/TCP 제어 · 비인가 코일 조작 · 텔레메트리 기만(FDI) · SIS 비상 안전 트립
         URL: HMI 패널: http://localhost:8089  |  Modbus TCP: localhost:5020  관련 섹션: 37, 63
    10  🧪 Kubernetes & 컨테이너 보안 랩     ★★★  K8s ServiceAccount 토큰 탈취 · RBAC 과다 권한 남용 · hostPath 루트 마운트 탈출 · privileged 컨테이너 장악
         URL: 웹 콘솔 & API: http://localhost:8090  관련 섹션: 14, 29, 38
    11  🧪 Active Directory & Kerberos 침투 랩   ★★★☆  KeroShield: AS-REP Roasting · Kerberoasting · DCSync 복제 탈취 · Golden Ticket 도메인 장악
         URL: 웹 콘솔 & Kerberos API: http://localhost:8011  관련 섹션: 54, 10, 44
    12  🧪 CI/CD & 소프트웨어 공급망 침투 랩    ★★★☆  PipePoison: Poisoned Pipeline Execution (PPE) · 의존성 혼동(Dependency Confusion) · 빌드 러너 Secrets 탈취 · 릴리스 백도어 변조
         URL: 웹 콘솔 & CI/CD API: http://localhost:8012  관련 섹션: 18, 35, 59
    13  🧪 eBPF 커널 침투 및 런타임 보안 랩     ★★★★  BPFGuard: Kprobe 시스템콜 도청 · bpf_probe_write_user 메모리 변조 권한상승 · XDP 스텔스 은닉 채널 · BPF LSM 무결성 방어
         URL: 웹 콘솔 & eBPF API: http://localhost:8013  관련 섹션: 1, 26, 70
    14  🧪 문서형 악성코드 & PDF 분석 랩       ★★★☆  DocArmor: OLE/VBA 매크로 난독화 해제 · PDF FlateDecode 스트림 분석 · CVE-2017-11882 수식 에디터 RCE · CVE-2021-40444 MSHTML 외부 OLE 차단
         URL: 웹 콘솔 & MalDoc API: http://localhost:8014  관련 섹션: 6, 7, 45
    15  🧪 Web3 & 스마트 컨트랙트 보안 랩      ★★★★  ChainDefend: Reentrancy · 정수 오버플로 · tx.origin 피싱 · Flash Loan AMM 가격 조작
         URL: 웹 콘솔 & EVM API: http://localhost:8015  관련 섹션: 42
```

### 4-2. 실습 환경 시작 (`lab start`)

```bash
# 웹 해킹 랩 시작
vhack lab start 01

# 출력:
# 🚀 웹 해킹 랩 시작 중...
# [+] Building ...  (최초 실행 시 이미지 다운로드, 5~10분)
# ✓ 웹 해킹 랩 시작 완료!
#   접근: http://localhost:8080
#   로그: vhack lab logs 01
#   종료: vhack lab stop 01
```

**최초 실행 시 Docker 이미지 다운로드 시간:**
- Lab 01 (웹): 약 2~5분 (이미지 총 ~2GB)
- Lab 02 (pwn): 약 3~5분
- Lab 03 (네트워크): 약 3~5분
- Lab 04 (클라우드): 약 5~8분
- Lab 05 (통합): 약 8~15분
- Lab 06 (펌웨어): 약 2~4분 (ubuntu + python slim)
- Lab 07 (모바일): 약 3~6분 (default-jdk 포함)

### 4-3. 실습 환경 접속

| 랩 | 접속 방법 | 기본 계정 |
|----|----------|----------|
| **Lab 01 — 웹** | http://localhost:8080 (허브 페이지) | — |
| **DVWA** | http://localhost:8080/dvwa/ ⚠ DB 초기화 필요 | admin / password |
| **Juice Shop** | http://localhost:3001 | (회원가입) |
| **WebGoat** | http://localhost:8081/WebGoat | (회원가입) |
| **SQLi 타겟** | http://localhost:8080/sqli/ | — |
| **Lab 02 — pwn** | `nc localhost 10001` (BOF) · `10002` (ret2libc) · `10003` (ROP) · `10004` (fmtstr) · `10005` (heap) | — |
| **Lab 03 — 네트워크** | `docker exec -it net_lab_attacker bash` | — |
| **Lab 04 — 클라우드** | http://localhost:8040 (SSRF) · http://localhost:8443 (K8s) · http://localhost:5000 (Registry) | — |
| **Lab 05 — 통합** | http://localhost:8888 | admin / admin123 |
| **Lab 06 — 펌웨어** | http://localhost:8062 (웹 패널) · `docker exec -it firmware_analyzer bash` (binwalk 분석) | admin / firmware_admin_2024 |
| **Lab 07 — 모바일** | http://localhost:8072 (취약 API) · `docker exec -it apk_analyzer bash` (jadx·frida) | API 키: mobile-dev-key-2024-insecure-dummy |
| **Lab 08 — AI/LLM** | http://localhost:8088 | — |
| **Lab 09 — ICS/SCADA** | http://localhost:8089 (HMI 패널) · Modbus TCP localhost:5020 | — |
| **Lab 10 — K8s** | http://localhost:8090 | — |
| **Lab 11 — AD/Kerberos** | http://localhost:8011 | — |
| **Lab 12 — CI/CD** | http://localhost:8012 | — |
| **Lab 13 — eBPF** | http://localhost:8013 | — |
| **Lab 14 — MalDoc** | http://localhost:8014 | — |
| **Lab 15 — Web3** | http://localhost:8015 | — |

### 4-4. 실습 환경 종료

```bash
# 특정 랩 종료
vhack lab stop 01

# 모든 랩 종료 (학습 완료 후 필수!)
vhack lab stop --all
```

### 4-5. 실행 중인 컨테이너 확인

```bash
vhack lab status

# 출력:
# 📊 실행 중인 랩 컨테이너
#
#   NAMES               STATUS         PORTS
#   web_lab_dvwa        Up 2 hours     172.16.0.10/tcp
#   web_lab_juiceshop   Up 2 hours     172.16.0.20/tcp
#   web_lab_nginx       Up 2 hours     0.0.0.0:8080->80/tcp
```

### 4-6. 실시간 로그 보기

```bash
vhack lab logs 01   # 웹 해킹 랩 로그 (Ctrl+C로 종료)
```

---

## 5. vhack search — 전체 문서 검색

```
사용법: vhack search <키워드>

인자:
  키워드   검색할 문자열 (한국어, 영어 모두 가능)
```

### 예시

```bash
# "Kerberoasting" 검색
vhack search Kerberoasting

# "SQL 인젝션" 검색
vhack search "SQL 인젝션"

# "CVSS" 관련 내용 검색
vhack search CVSS

# "reverse shell" 검색
vhack search "reverse shell"

# 특정 도구 사용법 검색
vhack search mimikatz
vhack search "burp suite"
```

### 출력 예시

```
🔎 'Kerberoasting' 검색 중...

  📄 54_Active_Directory_Attacks/02_kerberos_attacks.md
     45: Kerberoasting은 SPN이 설정된 서비스 계정의 TGS 티켓을 요청해
     46: Kerberoasting 도구: GetUserSPNs.py (Impacket), Rubeus
     89: # Kerberoasting (허가된 AD 환경에서만!)

  📄 10_Pentest_Methodology/01_pentest_methodology.md
     234: Kerberoasting → 서비스 계정 비밀번호 획득
     ... 및 2개 더

  총 2개 파일에서 발견
```

---

## 6. vhack info — 섹션 상세 정보

```
사용법: vhack info <섹션번호>
```

### 예시

```bash
# 섹션 54 (AD 공격) 상세 정보
vhack info 54

# 출력:
# 🏢 섹션 54: 액티브 디렉토리 공격
#
#   이름 (영어): Active_Directory_Attacks
#   파일 수:     5개
#   총 라인:     3,241줄
#   총 크기:     198 KB
#
#   파일 목록:
#     1. 01_ad_enumeration.md      38KB
#     2. 02_kerberos_attacks.md    42KB
#     3. 03_lateral_movement_ad.md 40KB
#     4. 04_ad_persistence.md      45KB
#     5. 05_ad_defense_and_detection.md 33KB
#
#   연관 실습 환경:
#     → 없음 (Lab 03 네트워크 랩 활용 권장)
```

---

## 7. vhack alias — 셸 alias 등록

```
사용법:
  vhack alias install [--profile <파일경로>]   셸 프로파일에 alias 등록
  vhack alias remove                           등록된 alias 제거
  vhack alias status                           설치 현황 확인

지원 셸: bash · zsh · fish · sh · PowerShell(pwsh)
```

### 7-1. alias 설치 (`alias install`)

`$SHELL` 환경변수로 현재 셸을 자동 감지하고, 홈 디렉토리의 RC 파일에 alias 줄을 추가합니다.
이후 `vhack` 만 입력하면 어느 디렉토리에서든 CLI를 실행할 수 있습니다.

```bash
# 자동 감지 설치 (권장)
python3 vhack.py alias install

# 출력 예시:
# 🔗 vhack alias 설치
#
#   ✓ [bash] 설치 완료: /home/user/.bashrc
#       추가된 줄: alias vhack="python3 /path/to/vhack.py"  # vhack-alias
#
# ✓ 설치 완료!
#   지금 바로 적용하려면 아래 명령어를 실행하세요:
#     source /home/user/.bashrc

# 현재 세션에 즉시 적용
source ~/.bashrc   # bash
source ~/.zshrc    # zsh
```

```bash
# 특정 프로파일에만 설치
python3 vhack.py alias install --profile ~/.zshrc
python3 vhack.py alias install --profile ~/.bash_profile
```

**셸별 자동 감지 파일:**

| 셸 | 탐색 파일 (우선순위 순) |
|----|------------------------|
| bash | `~/.bashrc` → `~/.bash_profile` → `~/.profile` |
| zsh  | `~/.zshrc` |
| fish | `~/.config/fish/config.fish` |
| PowerShell | `$PROFILE` (pwsh 실행 경로 자동 탐지) |

> 이미 설치된 프로파일은 건너뜁니다 — 중복 실행해도 안전합니다.

### 7-2. alias 제거 (`alias remove`)

모든 프로파일에서 등록된 alias 줄을 찾아 삭제합니다.

```bash
vhack alias remove

# 출력 예시:
# 🗑️  vhack alias 제거
#   ✓ 제거 완료: /home/user/.bashrc
# ✓ 제거 완료!
```

### 7-3. 설치 현황 확인 (`alias status`)

어떤 프로파일에 alias가 등록됐는지, 현재 세션에서 활성화됐는지 확인합니다.

```bash
vhack alias status

# 출력 예시 (설치 후):
# 📋 vhack alias 설치 현황
#
#   ● /home/user/.bashrc  설치됨
#       alias vhack="python3 /path/to/vhack.py"  # vhack-alias
#   ○ /home/user/.profile  미설치
#
#   ✓ 현재 세션에서 사용 가능: /usr/local/bin/vhack

# 출력 예시 (미설치):
# 📋 vhack alias 설치 현황
#   ○ /home/user/.bashrc  미설치
#   설치된 alias가 없습니다.
#   설치: python3 vhack.py alias install
```

### 7-4. 빠른 참고

```bash
python3 vhack.py alias install          # 자동 감지 설치
python3 vhack.py alias install --profile ~/.zshrc  # 파일 직접 지정
python3 vhack.py alias status           # 현황 확인
python3 vhack.py alias remove           # 제거
```

---

## 8. vhack update — 업데이트

```bash
# 최신 학습 자료 업데이트 (git pull)
vhack update

# 출력:
# 🔄 최신 버전으로 업데이트 중...
# From https://github.com/lsszz2100/VibeHacking
#   86066c1..0f361dc  main -> origin/main
# ✓ 업데이트 완료!
```

---

## 9. vhack setup-docker — Docker 및 실습 환경 자동 설치

```bash
# Docker 및 Docker Compose 환경 진단 및 설치 가이드
vhack setup-docker

# 실행 명령 미리보기 (시스템 변경 없음)
vhack setup-docker --dry-run

# 프롬프트 없이 자동 진행
vhack setup-docker -y

# WSL2 전용 가이드 강제 출력
vhack setup-docker --wsl
```

---

## 10. vhack docs — 75개 챕터 웹 리더 포털 로컬 실행

```bash
# 75개 챕터 웹 리더 포털 로컬 실행 (기본 포트 3000)
vhack docs

# 특정 포트 지정 및 브라우저 자동 열기 억제
vhack docs --port 3123 --no-browser
```

---

## 11. 학습 로드맵 예시

### 초보자 로드맵 (6개월)

```
1개월: 기초 다지기
  vhack study 1    # Linux 기초
  vhack study 20   # 셸 스크립팅
  vhack study 16   # 암호학

2개월: 웹 해킹
  vhack lab start 01   # 웹 해킹 랩 시작
  vhack study 5        # 웹 해킹 이론 학습
  vhack study 12       # 버그 바운티

3개월: 네트워크/시스템
  vhack lab start 03   # 네트워크 랩
  vhack study 2        # 네트워크 해킹
  vhack study 3        # 시스템 해킹

4개월: 바이너리 분석
  vhack lab start 02   # pwn 랩
  vhack study 4        # 리버스 엔지니어링
  vhack study 9        # 익스플로잇 기법

5개월: 고급 주제
  vhack study 17   # 레드팀 작전
  vhack study 54   # AD 공격
  vhack study 46   # CTF 기법

6개월: 통합 실습
  vhack lab start 05   # 전체 시나리오 랩
  vhack study 10       # 침투 테스트 방법론
  vhack study 44       # 사고 대응
```

### 자격증 준비 로드맵

```bash
# 정보보안기사 (한국)
vhack study 41 1    # 필기 완전 정복
vhack study 41 2    # 실기 대비
vhack study 41 5    # 법령

# CEH (국제)
vhack study 10      # 침투 테스트 방법론
vhack study 33      # OSINT/사회공학
vhack study 15      # WiFi 해킹

# OSCP 준비
vhack lab start 02  # 바이너리 익스플로잇
vhack lab start 05  # 통합 시나리오
vhack study 9       # 익스플로잇 기법
vhack study 21      # 윈도우 익스플로잇
```

---

## 10. 실습 시나리오 예시

### 시나리오 1: 웹 해킹 기초 (Lab 01)

```bash
# 1. 웹 해킹 이론 학습
vhack study 5 1    # OWASP Top 10 읽기

# 2. 실습 환경 시작
vhack lab start 01

# 3. DVWA 접속 후 난이도 설정
# → http://localhost:8080/dvwa
# → Security: Low → 실습 시작

# 4. SQL 인젝션 실습
vhack study 5 2    # SQL 인젝션 심화 학습 병행

# 5. 종료
vhack lab stop 01
```

### 시나리오 2: AD 공격 학습 (Lab 03 활용)

```bash
# 1. 이론 먼저
vhack study 54     # AD 공격 섹션 파일 목록
vhack study 54 1   # AD 열거
vhack study 54 2   # Kerberos 공격

# 2. 관련 도구 검색
vhack search "BloodHound"
vhack search "Impacket"

# 3. 네트워크 랩으로 실습 (AD 없지만 기초 훈련)
vhack lab start 03

# 4. 내부에서 도구 연습
docker exec -it net_lab_attacker bash
# → nmap, hashcat, impacket 실습
```

### 시나리오 3: CTF 준비

```bash
# CTF 기법 학습
vhack study 46 1   # CTF 방법론과 도구
vhack study 46 2   # Pwn & Rev CTF
vhack study 46 3   # Web & Crypto CTF

# pwn 랩으로 직접 실습
vhack lab start 02
nc localhost 10001  # BOF 챌린지

# 웹 CTF
vhack lab start 01
# Juice Shop에서 CTF 스타일 문제 풀기
```

---

## 11. 브라우저 워게임 — 침투 콘솔

이론·실습과 별개로, **설치 없이 브라우저에서 바로** 실력을 점검하는 터미널형 CTF 워게임이 함께 제공됩니다. 가짜 셸로 표적 `vibe.corp`의 보안 계층 5개를 한 겹씩 침투합니다.

🔗 **바로 플레이:** `https://lsszz2100.github.io/VibeHacking/`
🔗 **로컬 실행:** `cd wargame && python3 -m http.server 8000` → `http://localhost:8000`

```text
root@vibe:~$ connect perimeter       # 첫 계층 침투
root@vibe:/perimeter$ cat 1          # 1번 잠금장치(문제) 열기
root@vibe:/perimeter$ submit FLAG{...}   # 정답 제출 → ACCESS GRANTED
```

| 명령 | 설명 |
|------|------|
| `help` / `ls` / `map` | 명령 목록 / 현재 위치 / 침투 경로 지도 |
| `connect <노드>` | 계층 접속 (perimeter→webserver→internal→vault→core) |
| `cat <번호>` | 잠금장치(문제) 열기 |
| `submit <flag>` | 플래그 제출 (또는 그냥 입력) |
| `hint` | 힌트 공개 (점수 −20%/개) |
| `status` / `lang` / `sound` | 진행도 / 한·영 전환 / 사운드 토글 |

- **5계층 3500 문제**, 한 계층의 요구 개수를 풀면 `LAYER BREACHED` 로 다음 계층이 열립니다.
- 정답은 **SHA-256 해시로만** 저장되어(평문 없음) 브라우저 안에서 검증됩니다 — 교육용, 외부 시스템 공격 금지.
- 각 문제는 본 레포의 75개 섹션 주제와 연결됩니다. 자세한 안내는 [`wargame/README.md`](wargame/README.md) 참고.
- 💡 첫 플래그는 페이지 소스(`Ctrl+U`)에 숨어 있습니다. AI CLI에게 "워게임 N번 힌트만 줘"처럼 물어볼 수도 있습니다.

---

## 12. vhack dashboard (status) — 통합 관제 대시보드

시스템 리소스, 65개 랩 실행 상태, 77개 트랙 워게임 진행도, 보안 지표를 종합적으로 시각화하는 터미널 대시보드입니다.

```bash
# ANSI 터미널 시각화 대시보드 출력
vhack dashboard
# 또는 단축어
vhack status
vhack stats

# 기계 판독형 JSON 포맷 출력 (모니터링 / CI/CD 파이프라인 연계용)
vhack dashboard --json
```

---

## 13. vhack benchmark — 실습 랩 성능 벤치마크 진단

실습 랩 컨테이너 기동 지연시간, 헬스체크 응답 속도 및 메모리 점유율을 벤치마킹하여 성능 지표를 산출합니다.

```bash
# 전체 65개 실습 랩 일괄 벤치마크 (Mock 시뮬레이션 모드)
vhack benchmark --all --dry-run

# 특정 실습 랩 벤치마크
vhack benchmark --lab-id 01 16 52 65 --dry-run

# 벤치마크 결과를 파일로 저장
vhack benchmark --all --dry-run -o reports/benchmark_report.json
```

---

## 14. AI 에이전트 스킬 활용 가이드 (`.agents/skills`)

VibeHacking은 Anthropic Agent Skills, Superpowers, Vercel Labs Skills 오픈소스 표준에 기반한 **4대 자율 에이전트 스킬**을 제공합니다. 에이전트는 아래 지침과 CLI를 통해 0-결함 저작, 스캐폴딩, 원격 발행, 컴플라이언스 진단을 자동 수행합니다.

### 14-1. `wargame-chall-builder` — 워게임 문제 0결함 저작
새로운 워게임 챌린지를 규격에 맞게 생성하고, 4대 사전 감사 게이트를 통과시킵니다:
```bash
# SHA-256 해시, 길이 힌트, 본문 템플릿 생성
python .agents/skills/wargame-chall-builder/scripts/gen_challenge.py \
  --track web --tier 2 --num 36 --title "Advanced SSRF" \
  --answer "gopher://127.0.0.1:6379"

# 4대 감사 게이트(verify, audit, leakscan, solve-derivable) 일괄 검증
python .agents/skills/wargame-chall-builder/scripts/pre_audit.py
```

### 14-2. `hands-on-lab-creator` — 도커 실습 랩 스캐폴딩
새로운 번호의 실습 랩(Dockerfile, Compose, App, Pytest, README)을 원클릭으로 스캐폴딩합니다:
```bash
# 신규 실습 랩 56 스캐폴딩 (Dry-run 테스트 가능)
python .agents/skills/hands-on-lab-creator/scripts/scaffold_lab.py --lab-id 56 --name "KubeEscapeGuard" --port 8056

# CVSS 3.1 벡터 계산 및 카탈로그 스니펫 생성
python .agents/skills/hands-on-lab-creator/scripts/register_catalog.py --lab-id 56 --name "KubeEscapeGuard" --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
```

### 14-3. `remote-chrome-publisher` — 원격 브라우저 무인 발행
Windows 호스트의 디버깅 세션(`port 9222`)을 점검하고 Product Hunt 및 기술 커뮤니티 런칭을 무인 집행합니다:
```bash
# 포트 9222 세션 및 열린 탭 헬스체크
python .agents/skills/remote-chrome-publisher/scripts/check_session.py
```

### 14-4. `sec-compliance-reporter` — 엔터프라이즈 컴플라이언스 보고서 생성
KISA ISMS-P 및 NIST CSF 2.0에 매핑된 실습 랩 보안 진단 보고서를 다양한 포맷으로 생성합니다:
```bash
# 전체 진단 요약 통계 출력
python .agents/skills/sec-compliance-reporter/scripts/render_report.py --summary

# 마크다운 포맷 보고서 생성
python .agents/skills/sec-compliance-reporter/scripts/render_report.py --format md

# Critical / High 등급 필터링 및 HTML 보고서 생성
python .agents/skills/sec-compliance-reporter/scripts/render_report.py --severity Critical High --format html -o reports/exec_summary.html
```

---

> ⚠️ **법적 주의사항**
>
> 이 저장소의 모든 내용은 **합법적인 보안 학습 및 연구** 목적으로만 사용하세요.
> - 허가 없이 타인의 시스템에 적용하는 것은 **불법**입니다.
> - 실습 환경은 격리된 로컬 환경에서만 실행하세요.
> - CTF, 버그 바운티, 허가된 침투 테스트에만 활용하세요.

---

<a name="english"></a>

# Usage Guide — vhack CLI Command Reference

## Quick Reference

```bash
# View all 75 sections
python3 vhack.py list
python3 vhack.py list --search web      # Filter sections

# Study content
python3 vhack.py study 5               # Section 5 file list
python3 vhack.py study 5 1             # Read first file

# Manage lab environments (requires Docker)
python3 vhack.py lab ls                # List available labs
python3 vhack.py lab start 01          # Start web hacking lab
python3 vhack.py lab stop 01           # Stop web hacking lab
python3 vhack.py lab stop --all        # Stop all labs
python3 vhack.py lab status            # Running containers
python3 vhack.py lab logs 01           # Live logs

# Shell alias (run vhack from anywhere)
python3 vhack.py alias install           # Auto-detect shell → register alias
python3 vhack.py alias install --profile ~/.zshrc  # Target specific file
python3 vhack.py alias status            # Check installation
python3 vhack.py alias remove            # Unregister alias

# Search & info
python3 vhack.py search "SQL injection"  # Search all docs
python3 vhack.py info 54                 # Section details
python3 vhack.py docs                    # Launch web reader portal
python3 vhack.py setup-docker            # Auto-install & diagnose Docker
python3 vhack.py update                  # Git pull
```

## Alias Quick Reference

```bash
# After install, use vhack from any directory
python3 vhack.py alias install   # installs → alias vhack="python3 /path/vhack.py"
source ~/.bashrc                  # apply to current session
vhack list                        # no more "python3 vhack.py" needed
```

| Command | Description |
|---------|-------------|
| `alias install` | Detect shell, add alias to RC file. Idempotent. |
| `alias install --profile <path>` | Target a specific profile file |
| `alias status` | Show which profiles have the alias; whether active in current session |
| `alias remove` | Remove alias from all profiles |

**Supported shells:** bash · zsh · fish · sh · PowerShell (pwsh)

## Lab Quick Access

| Lab | Start | Access | Topics |
|-----|-------|--------|--------|
| 01 Web | `vhack lab start 01` | http://localhost:8080 | SQLi, XSS, CSRF |
| 02 Pwn | `vhack lab start 02` | `nc localhost 10001~10005` | BOF, ret2libc, ROP, fmtstr, heap |
| 03 Network | `vhack lab start 03` | `docker exec -it net_lab_attacker bash` | SSH, FTP, DNS |
| 04 Cloud | `vhack lab start 04` | http://localhost:8040 | SSRF, K8s, containers |
| 05 Full | `vhack lab start 05` | http://localhost:8888 | APT chain simulation |
| 06 Firmware | `vhack lab start 06` | http://localhost:8062 | binwalk, QEMU, credentials |
| 07 Mobile | `vhack lab start 07` | http://localhost:8072 | APK, jadx, Frida, JWT |
| 08 LLM | `vhack lab start 08` | http://localhost:8088 | Prompt injection, RAG, guardrails |
| 09 ICS/SCADA | `vhack lab start 09` | http://localhost:8089 | Modbus TCP, PLC registers, HMI |
| 10 K8s | `vhack lab start 10` | http://localhost:8090 | RBAC, hostPath escape, Kubelet |
| 11 AD | `vhack lab start 11` | http://localhost:8011 | Kerberoasting, AS-REP, Golden Ticket |
| 12 CI/CD | `vhack lab start 12` | http://localhost:8012 | GitHub Actions PPE, dependency confusion |
| 13 eBPF | `vhack lab start 13` | http://localhost:8013 | Syscall hooking, rootkit, BPF LSM |
| 14 MalDoc | `vhack lab start 14` | http://localhost:8014 | VBA macros, PDF streams, CVE exploits |
| 15 Web3 | `vhack lab start 15` | http://localhost:8015 | Reentrancy, overflow, tx.origin, flash loan |

## Study Tips

1. **Register alias first** — Run `python3 vhack.py alias install` once, then use `vhack` everywhere
2. **Start with section 0** — Every file begins with `## 0. 초보자를 위한 개념 이해` (Beginner Guide) — plain-language explanations with ASCII diagrams
3. **Learn → Practice** — Read the theory (`vhack study`), then start the related lab (`vhack lab start`)
4. **Search first** — Use `vhack search` to find relevant content before diving into a section
5. **Stop labs when done** — `vhack lab stop --all` frees up resources

## Browser Wargame — Infiltration Console

Beyond the CLI and labs, a **zero-install, browser-based** terminal CTF ships with the repo. Drive a fake shell to breach the five security layers of `vibe.corp`, one at a time.

🔗 **Play now:** `https://lsszz2100.github.io/VibeHacking/`
🔗 **Run locally:** `cd wargame && python3 -m http.server 8000` → `http://localhost:8000`

```text
root@vibe:~$ connect perimeter        # breach the first layer
root@vibe:/perimeter$ cat 1           # open lock #1 (a challenge)
root@vibe:/perimeter$ submit FLAG{...} # submit → ACCESS GRANTED
```

| Command | Description |
|---------|-------------|
| `help` / `ls` / `map` | commands / list here / infiltration map |
| `connect <node>` | connect to a layer (perimeter→webserver→internal→vault→core) |
| `cat <n>` | open a lock (challenge) |
| `submit <flag>` | submit a flag (or just type it) |
| `hint` | reveal a hint (−20% each) |
| `status` / `lang` / `sound` | progress / toggle language / toggle sound |

- **5 layers, 3500 challenges.** Clearing a layer's quota fires `LAYER BREACHED` and unlocks the next.
- Answers are stored as **SHA-256 hashes only** (no plaintext) and verified in the browser — educational, never attack external systems.
- Each challenge maps to a topic from the repo's 76 sections. See [`wargame/README.md`](wargame/README.md) for details.
- 💡 The first flag hides in the page source (`Ctrl+U`). You can even ask an AI CLI for "just a hint on wargame #N".

## 12. 법적 고지 및 면책조항 (Legal & Disclaimer)

CLI에서 언제든지 법적 고지 및 윤리 지침을 확인할 수 있습니다:

```bash
# 한국어 법적 고지 및 주요 처벌 법령 확인
vhack disclaimer

# 영문 법적 고지 및 SLA 확인
vhack disclaimer --en
```

> ⚠️ **Legal Notice**: VibeHacking의 모든 콘텐츠는 인가된 환경(CTF, 버그바운티, 계약된 모의해킹, 로컬 랩)에서만 사용해야 합니다. 비인가 시스템에 대한 무단 침투는 국내외 법률에 의해 엄격히 처벌됩니다. 상세 규정은 [`DISCLAIMER.md`](./DISCLAIMER.md) 및 [`SECURITY.md`](./SECURITY.md)를 참조하십시오.
