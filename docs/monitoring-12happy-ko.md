# 12happy로 오픈소스 프로젝트 모니터링하기 — 한국어 실전 가이드

> VibeHacking([lsszz2100](https://github.com/lsszz2100), MIT) 관리자 이상선이 직접 설정해 보고 정리한 한국어 가이드입니다.
> 12happy 오픈소스 프로그램으로 VibeHacking의 Pro 플랜을 12개월 무료로 제공받았습니다. 그 사실과 아쉬운 점을 아래에 모두 적었습니다.
> 기준일: 2026-12-27 (가격·정책은 바뀔 수 있으니 결제 전 [가격 페이지](https://www.12hpy.com/pricing)에서 확인하세요).

---

## 1. 12happy는 무엇인가

12happy는 웹사이트와 API의 가동 상태(uptime)를 외부에서 주기적으로 확인하고, 장애가 나면 알려 주는 모니터링 서비스입니다. 별도 프로그램을 설치하지 않아도 방문자와 같은 방식으로 요청을 보내 확인합니다.

- **체크 위치 3곳**: 뉴욕(New York), 암스테르담(Amsterdam), 텔아비브(Tel Aviv)
- **기본 동작**: 가장 가까운 위치에서 확인하고, 실패하면 **다른 위치에서 한 번 더 확인**한 뒤에야 알림을 보냅니다. 네트워크가 잠깐 끊긴 것과 실제 장애를 구분하려는 설계입니다.
- **데이터 저장 위치**: 계정과 모니터링 데이터는 암스테르담(EU)에 저장됩니다. 사이트에 표시되는 시각은 UTC입니다.
- **계정 없이 한 번 확인**: [12hpy.com 첫 화면](https://www.12hpy.com/)에서 주소를 넣으면 3곳에서 바로 확인해 줍니다. 터미널에서는 `npx 12happy check https://example.com`으로 같은 확인을 할 수 있습니다.
- **API·MCP·CLI**: REST API, MCP 서버(`12happy-mcp`), CLI(`npx 12happy`)를 제공합니다. MCP와 CLI는 MIT 라이선스 오픈소스이고, Free 플랜에도 API 키 1개가 포함됩니다.

## 2. 오픈소스 프로그램: Pro를 12개월 무료로

공개 저장소를 운영하는 프로젝트는 신청해서 Pro 플랜을 무료로 받을 수 있습니다. 공식 안내([12hpy.com/open-source](https://www.12hpy.com/open-source), 2026-12-25 갱신) 기준 내용은 이렇습니다.

**받는 것**

- Pro 플랜 12개월 무료 (프로젝트가 계속 활동 중이면 매년 갱신)
- 모니터 **20개**, 최대 **60초** 주기
- 체크 위치 3곳 중 선택 가능
- 상태 페이지 **3개** (각각 자체 도메인 연결 가능)
- **365일** 이력
- **웹훅·PagerDuty** 알림 포함 (SMS 알림과 비주얼 모니터는 제외)

**자격 조건**

- 공개 저장소이고 OSI 승인 또는 FSF 자유 라이선스를 쓴다
- 최근 90일 안에 커밋이 있다
- 모니터링 대상이 프로젝트 자체 서비스(사이트, 문서, 패키지 레지스트리, 데모, API)다
- 자체 유료 플랜이나 유료 호스팅 플랜을 팔지 않는다
- 1인당 최대 3개 프로젝트

**조건은 없음**

공식 페이지에는 반대 급부로 요구하는 것이 없다고 적혀 있습니다. README에 배지나 상태 페이지 링크를 넣으면 환영하지만, 조건은 아니라고 못 박아 두었습니다.

**신청 방법**

1. 먼저 12happy 무료 계정을 만듭니다. 심사에 쓸 이메일과 같은 주소로 만드세요.
2. `support@12hpy.com`으로 아래 네 가지를 보냅니다.
   - 저장소 링크
   - 12happy 계정 이메일
   - 모니터링할 대상 (사이트·문서·레지스트리·API 주소)
   - 프로젝트 한 줄 소개
3. 영업일 기준 2일 안에 회신이 옵니다.

**VibeHacking의 실제 결과**

- 신청 메일 한 통으로 시작해, 심사 중 저장소에 남아 있던 유료 에디션 관련 문구를 두 차례 정리한 뒤 사흘 만에 승인받았습니다(2026-12-24 현지 기준).
- 승인 후 콘솔에 표시된 이 워크스페이스의 상태(2026-12-27 기준): 플랜 Pro, 모니터 1/20, 팀 1/3, 상태 페이지 1/3, 상태 페이지 이메일 구독자 0/1000, 최소 체크 주기 1분, 이력 12개월, 체크 위치 3곳 중 선택, 에스컬레이션 1단계, API 분당 120회.

**갱신과 종료**

- 최근 90일 커밋이 있고 계정이 실제로 쓰이고 있으면 매년 갱신됩니다.
- 90일 동안 로그인도 체크도 없거나, 프로젝트가 아닌 호스트를 감시하면 Free로 내려갑니다. 데이터는 삭제되지 않습니다.
- 그만두려면 `support@12hpy.com`으로 메일 한 통을 보내면 됩니다.

## 3. Free vs Pro 한눈에 비교

| 항목 | Free ($0) | Pro (유료) | 오픈소스 Pro (무료) |
| --- | --- | --- | --- |
| 모니터 수 | 50개 | 100개 | 20개 |
| 최소 체크 주기 | 5분 | 30초 | 60초 |
| 체크 위치 | 가장 가까운 곳에서 확인, 실패 시 다른 곳에서 재확인 | 3곳 중 선택 (3곳 모두 가능) | 3곳 중 선택 |
| 체크 유형 | HTTP, 키워드, 핑, TCP | 위 + 하트비트(크론), DNS, 비주얼(10개·30분) | HTTP, 키워드, 핑, TCP, 하트비트(크론), DNS (비주얼 제외) |
| 알림 채널 | 이메일, Slack, Microsoft Teams, Discord, Telegram, 앱 푸시 | 위 + SMS, 웹훅, 단계별 에스컬레이션 | 이메일, Slack, Microsoft Teams, Discord, Telegram, 앱 푸시, 웹훅, PagerDuty (SMS 제외) |
| 상태 페이지 | 1개 (`app.12hpy.com/status/이름`, 12happy 브랜드 표시) | 3개, 자체 도메인 | 3개, 자체 도메인 |
| 상태 페이지 이메일 구독자 | 100명 | 1,000명 | 1,000명 |
| 이력 보관 | 3개월 | 12개월 | 12개월 (365일) |
| 팀 사용자 | 1명 | 3명 | 3명 |
| API·MCP | API 키 1개, MCP 서버 | API 키 무제한 | API 키 무제한, 분당 120회 |
| 상업적 사용 | 허용 | 허용 | 허용 |
| 가격 | $0, 카드 불필요 | $15/월 또는 연간 $12/월 ($144/년), 14일 무료 체험(카드 필요) | $0, 승인 시 12개월 단위 갱신 |

꼭 짚고 넘어갈 세 가지:

1. **Free 플랜은 모니터 50개, 5분 주기, 상업적 사용 허용**입니다. 카드도 필요 없고 기간 제한도 없습니다.
2. **이메일·Telegram·Slack·Discord(그 밖에 Microsoft Teams, 앱 푸시) 알림은 모든 플랜**에서 됩니다. **웹훅은 Pro 플랜**(오픈소스 Pro에도 포함)입니다.
3. **이중 위치 확인이 기본값**입니다. 한 곳에서 실패해도 다른 위치에서 한 번 더 확인해서 그것마저 실패할 때만 알림을 보냅니다. 콘솔의 Standard 감도는 첫 실패 후 약 25초 뒤에 재확인하고, Sensitive로 바꾸면 첫 실패에 바로 알립니다.

SSL 인증서 전용 모니터 유형은 Agency 플랜에만 있습니다. 유료 Pro와 오픈소스 Pro 모두 이 전용 유형은 없고, HTTP 모니터가 인증서 만료를 함께 추적합니다(만료 14·7·1일 전 알림).

참고로 Agency 플랜은 모니터 500개, 15초 주기, 24개월 이력, SSL 인증서 전용 모니터, $39/월(연간 청구)입니다. 이 가이드에서는 다루지 않습니다. 결제는 Paddle이 처리하고 세금은 별도입니다.

## 4. VibeHacking에 적용한 내용

VibeHacking은 한국어 AI 보안 커리큘럼과 브라우저 워게임을 담은 MIT 라이선스 저장소이고, GitHub Pages로 문서·워게임 포털 `https://lsszz2100.github.io/VibeHacking/`을 서비스합니다.

**모니터**

- 대상: `https://lsszz2100.github.io/VibeHacking/`
- 유형: HTTP, 주기 60초, 위치 Default(가장 가까운 프로브에서 확인, 실패 시 다른 위치에서 재확인)
- 감도: Standard, 느림 기준 10,000ms
- 현재 20개 중 1개 사용

**상태 페이지**

- 주소: `https://app.12hpy.com/status/vibehacking` (이름: VibeHacking Status, 공개)
- 위 모니터 1개가 연결돼 있고, 3개 중 1개를 사용 중입니다.

**README 배지**

`README.md`와 `README.ko.md` 헤더 배지 줄에 아래 코드를 넣었습니다.

```markdown
[![Status](https://www.12hpy.com/badge/vibehacking.svg)](https://app.12hpy.com/status/vibehacking?utm_source=badge)
```

**콘솔에서 확인한 값 (2026-12-27 기준)**

- 최근 24시간 가동률 100%, 평균 응답 121ms, P95 193ms
- HTTPS 인증서 만료 2027-02-26, 만료 14·7·1일 전에 알림 예약
- 응답 시간은 뉴욕·암스테르담·텔아비브에서 잰 값이므로 한국 사용자의 체감 속도와는 다릅니다. 참고값으로만 보세요.

## 5. 5분 설정 가이드

### 0단계. 가입 (30초)

[app.12hpy.com/signup](https://app.12hpy.com/signup)에서 이메일 주소나 Google 계정으로 가입합니다. Free 플랜은 카드를 요구하지 않고, 2단계 인증을 켤 수 있습니다.

### 1단계. 모니터 추가 (1분)

왼쪽 메뉴에서 **Monitors → Add monitor**를 엽니다.

- **What should we watch?**: 감시할 주소를 넣습니다. 예: `https://yoursite.com`
- **Check type**: 처음에는 **HTTP**로 시작하세요. 페이지에 꼭 있어야 하는 문구까지 확인하려면 **Keyword**, 서버 응답만 보려면 **Ping**, 포트가 열려 있는지 보려면 **TCP**, 이름 해석을 보려면 **DNS**, 정해진 시각에 돌아야 하는 작업이면 **Heartbeat**(크론)를 고릅니다.
- **Name**: 새벽에 오는 알림에서도 알아볼 이름을 붙입니다. 주소만 적는 것보다 "Shop: checkout"처럼 서비스 이름을 붙이는 편이 좋습니다.
- **How often**: Free는 **Every 5 minutes**입니다. Pro와 오픈소스 Pro는 **Every minute**부터 고를 수 있습니다(30초·15초는 상위 플랜).
- **Where checks run from**: 기본값 **Default (recommended)**을 쓰세요. 가장 가까운 프로브에서 확인하고 실패하면 다른 프로브에서 다시 확인합니다. 매번 다른 곳에서 확인하려면 Random, 지정한 모든 곳에서 매번 확인하려면 Custom입니다.
- **Sensitivity**: **Standard**는 실패 후 약 25초 뒤에 재확인해서 또 실패해야 알리고, 느림은 3회 연속일 때 알립니다. **Sensitive**는 첫 실패에 바로 알립니다.
- **Slow threshold**: 기본 10,000ms입니다. 이보다 느리면 down이 아니라 degraded로 기록합니다.
- **Tell these channels**: 알림을 받을 채널을 체크합니다. 아직 채널이 없다면 2단계를 먼저 하고 돌아오세요.

### 2단계. 알림 채널 만들기 (1분)

**Alert channels → Add channel**에서 채널을 추가합니다. 고를 수 있는 유형은 Email, Slack, Microsoft Teams, Discord, PagerDuty, Telegram, Webhook, SMS, Push입니다.

- **Telegram**: 먼저 봇 `@twelevehappybot`을 그룹에 추가하고, 그룹의 chat id를 입력합니다.
- **Webhook** (Pro·오픈소스 Pro): 지정한 URL로 JSON을 HTTP POST로 보냅니다. `incident.opened`, `incident.closed`, `monitor.recovered`, `monitor.degraded`, `monitor.flapping`, `ssl.expiring`, `domain.expiring`, `dns.changed` 같은 이벤트가 옵니다. 서명 시크릿을 넣으면 `X-Signature`(HMAC-SHA256)로 검증할 수 있고, 헤더 이름과 값을 직접 지정할 수도 있습니다. 페이로드 형식은 [웹훅 문서](https://www.12hpy.com/docs/webhooks)에 있습니다.
- **Email**: 두 번째 채널로는 좋지만, 이것 하나만 쓰면 놓치기 쉽습니다.

채널을 만든 뒤 **Send a test**로 테스트 알림이 실제로 도착하는지 확인하세요. 그리고 모니터 상세 화면의 **Who hears about this**에서 해당 채널이 체크돼 있는지도 봐야 합니다. 알림 채널을 두 개(예: 이메일 + Telegram 또는 앱 푸시) 쓰는 편이 안전합니다.

### 3단계. 상태 페이지 만들기 (1분)

**Status pages → New page**를 엽니다.

- 페이지 이름의 마지막 부분이 주소가 됩니다: `app.12hpy.com/status/<이름>`
- 페이지에 보여 줄 모니터를 고르고, 각 모니터의 **공개 이름**을 정합니다. 방문자에게는 공개 이름·상태·업타임만 보이고, 내부 모니터 이름·URL·오류 원인은 보이지 않습니다.
- 공개, 비밀번호 보호, 오프라인 중에 고를 수 있습니다.
- Free는 1개에 12happy 주소·브랜드 표시가 붙습니다. Pro(오픈소스 포함)는 3개까지 자체 도메인을 쓸 수 있고, DNS에 CNAME 레코드 하나를 추가하면 HTTPS까지 자동으로 붙습니다.
- 방문자는 이메일로 업데이트를 구독할 수 있습니다(Free 100명, Pro 1,000명).
- 장애 중에는 페이지에 **Announcement**를 남겨 "지금 파악 중인 내용"과 "다음 업데이트 시각"을 알리세요. "저만 안 되는 건가요?"라는 문의를 줄이는 데 이만한 게 없습니다.

### 4단계. 배지 달기 (1분)

[상태 배지 생성기](https://www.12hpy.com/tools/status-badge)에 상태 페이지 주소를 붙여넣으면 Markdown·HTML·이미지 주소를 만들어 줍니다. 직접 쓸 때의 형식은 이렇습니다.

```text
https://www.12hpy.com/badge/<페이지-이름>.svg
```

뒤에 `?`와 `&`로 옵션을 붙일 수 있습니다.

| 옵션 | 값 | 설명 |
| --- | --- | --- |
| `type` | `uptime` | 상태 대신 업타임 표시 |
| `period` | `7d`, `30d`, `90d` | 업타임 기간 (기본 30일) |
| `component` | 컴포넌트 이름 | 상태 페이지에 보이는 특정 컴포넌트만 |
| `label` | 원하는 문구 | 배지 왼쪽 글자 |
| `style` | `flat-square` | 각진 스타일 |

예를 들어 최근 30일 업타임 배지는 이렇게 씁니다.

```markdown
[![Uptime](https://www.12hpy.com/badge/vibehacking.svg?type=uptime&period=30d)](https://app.12hpy.com/status/vibehacking?utm_source=badge)
```

배지는 공개 상태 페이지에 이미 보이는 정보만 노출합니다. 비밀번호가 걸린 페이지는 `private`로만 표시됩니다. 배지는 1분 안에 갱신되지만 GitHub가 README 이미지를 캐시하므로 반영까지 몇 분 더 걸릴 수 있습니다.

### 5단계(선택). 터미널·API·MCP로 쓰기

**CLI — 계정도 API 키도 필요 없음**

```bash
npx 12happy check https://example.com        # 3곳에서 한 번 확인
npx 12happy check https://example.com --json # 스크립트용 JSON
```

종료 코드는 0이면 모든 위치에서 정상, 1이면 한 곳이라도 실패, 2이면 검사 자체를 못 한 경우입니다. 배포 후 확인이나 CI 단계에 넣기 좋습니다. 자세한 내용은 [CLI 페이지](https://www.12hpy.com/cli)에 있습니다.

**API — 모든 플랜에 포함**

콘솔의 **API keys → Create key**에서 키를 만들고 스코프를 고릅니다(읽기 전용 키도 만들 수 있음). 키 전체 값은 만들 때 한 번만 보여 줍니다.

```bash
curl -H "Authorization: Bearer mon_live_..." https://be.12hpy.com/v1/organizations/me/monitors
```

이 계정의 콘솔에 표시된 API 한도는 분당 120회입니다.

**MCP 서버 — Claude·Cursor·VS Code에서**

```bash
claude mcp add 12happy -e TWELVEHAPPY_API_KEY=mon_live_... -- npx -y 12happy-mcp
```

Node.js 20 이상이 필요합니다. 모니터 목록·상태·업타임 조회, 모니터 생성·수정·일시정지, 점검 창(Maintenance) 시작 같은 도구를 쓸 수 있습니다. 자세한 내용은 [MCP 페이지](https://www.12hpy.com/mcp)에 있습니다.

### 6단계. 알림이 실제로 오는지 확인하기

테스트 알림은 채널이 살아 있는지만 증명합니다. 모니터가 장애를 잡아내는지까지 확인하려면, 사이트에 없는 주소(예: `https://yoursite.com/monitoring-test-404`)로 HTTP 모니터를 하나 만들었다가 지우면 됩니다. 404가 나면 다른 위치에서 재확인하고, 확인되면 알림이 옵니다. Free의 5분 주기라면 몇 분 안에 옵니다.

## 6. 써 보고 느낀 점

### 좋은 점

1. **오탐이 적습니다.** 이중 위치 확인이 기본값이고, Standard 감도는 실패 후 25초 뒤에 한 번 더 확인합니다. 새벽에 잠깐 끊긴 네트워크 때문에 깨는 일이 줄어듭니다.
2. **알림 채널이 넓습니다.** 이메일, Slack, Microsoft Teams, Discord, Telegram, PagerDuty, 앱 푸시, 웹훅을 지원합니다. 웹훅은 HMAC-SHA256 서명과 커스텀 헤더를 지원해서 사내 자동화에 붙이기 좋습니다.
3. **상태 페이지가 모니터와 자동으로 연동됩니다.** 장애가 확인되면 페이지에 표시되고, 복구되면 자동으로 닫힙니다. 사람이 직접 쓰는 건 장애 중 공지뿐입니다.
4. **무료 플랜의 조건이 현실적입니다.** 모니터 50개, 5분 주기, 상업적 사용 허용, 카드 불필요. API 키 1개와 MCP 서버도 Free부터 들어 있습니다.
5. **CLI가 가볍습니다.** `npx 12happy check`는 계정도 API 키도 없이 3곳에서 확인하고 종료 코드를 돌려줘서 CI나 배포 후 점검에 쓰기 편합니다.
6. **오픈소스 프로그램 절차가 깔끔합니다.** 반대 급부가 없다고 공식 페이지에 명시돼 있고, 실제로 신청에서 승인까지 메일 몇 통이면 끝났습니다.

### 아쉬운 점

1. **한국어 UI가 없습니다.** 웹사이트와 콘솔 모두 영어입니다. 사이트에서 고를 수 있는 언어도 독일어·포르투갈어뿐입니다. 영어가 낯설면 알림 채널이나 상태 페이지를 처음 설정할 때 한 번 막힐 수 있습니다.
2. **체크 위치가 뉴욕·암스테르담·텔아비브 3곳뿐입니다.** 텔아비브는 서아시아에 있어 동아시아 리전은 없습니다. 한국 사용자가 체감하는 응답 시간과 차이가 나니 응답 시간 추세를 보는 참고값으로 쓰고, SLA 계산에 그대로 넣지는 않는 게 좋습니다.
3. **시각이 UTC입니다.** 콘솔, 알림, 상태 페이지 모두 UTC 기준이라 장애 시각을 보려면 +9시간을 해야 합니다.
4. **오픈소스 Pro는 유료 Pro와 똑같지 않습니다.** 모니터 20개·60초(유료 Pro는 100개·30초)이고, 비주얼 모니터와 SMS가 빠집니다. SSL 인증서 전용 모니터 유형은 유료 Pro에도 없고 Agency 플랜에만 있습니다(이 콘솔에서도 "Not on your plan"으로 막혀 있었습니다). 유료 Pro와 오픈소스 Pro 모두 HTTP 모니터가 인증서 만료를 함께 추적해서 만료 14·7·1일 전 알림은 정상적으로 예약돼 있었습니다.
5. **Free는 체크가 5분이라 그보다 짧은 장애는 놓칠 수 있습니다.** 공식 블로그도 인정하는 부분입니다. 유료 Pro도 30초, Agency가 15초입니다.
6. **콘솔 표시가 가끔 엇갈립니다.** 모니터 목록의 위치 열에는 AMS로, 상세 배너에는 "Default · New York"으로 표시돼 실제로 어느 프로브가 확인했는지 헷갈렸습니다. 12happy 팀에서 실제 체크는 뉴욕에서 하고 목록의 위치 표시가 잘못 나오는 버그이며 수정 목록에 올려 두었다고 확인해 주었습니다. 기능에는 영향이 없었습니다.
7. **상태 페이지의 12happy 브랜딩은 Agency 플랜에서만 뗄 수 있습니다.** Pro(오픈소스 포함)는 자체 도메인을 써도 페이지 아래에 "Status page by 12happy"가 남습니다.

## 7. 누구에게 맞나

- **개인 블로그, 사이드 프로젝트, 문서·데모 사이트**: Free로 충분합니다. 5분 주기, 모니터 50개, 상태 페이지 1개, 상업적 사용 가능.
- **5분 안에 끝나는 장애까지 잡아야 하거나, 자체 도메인 상태 페이지·웹훅·SMS·에스컬레이션이 필요한 팀**: Pro(연간 $12/월).
- **공개 저장소에서 최근 90일 안에 커밋이 있고 유료 에디션이 없는 프로젝트**: 먼저 오픈소스 프로그램을 신청해 보는 게 합리적입니다.

## 8. 신청 메일 예시

계정을 먼저 만든 뒤, 같은 이메일로 `support@12hpy.com`에 보냅니다.

```text
To: support@12hpy.com
Subject: Open source plan application — <project> (<stars>★, <license>)

Hi 12happy team,

I'd like to apply for the 12happy open source plan.

- Repository: https://github.com/<owner>/<repo> (MIT, <N> stars)
- 12happy account email: <email you signed up with>
- What I want to watch: https://<project site>/ (HTTP checks every 60 seconds), and <docs / registry / API endpoints>
- One line on the project: <what it is and who uses it>

Thanks,
<name>
```

저장소에 유료 에디션이나 유료 호스팅을 암시하는 문구가 남아 있으면 심사에서 먼저 지적받습니다. VibeHacking도 오래된 유료 에디션 문서와 런치 자료의 관련 문구를 정리한 뒤 승인받았습니다. 유료 에디션이 없다면 README에 그 사실을 분명히 적어 두면 심사가 빨라집니다.

## 9. 링크 모음

- 12happy 홈 (계정 없이 상태 확인): [www.12hpy.com](https://www.12hpy.com/)
- 가입: [app.12hpy.com/signup](https://app.12hpy.com/signup)
- 가격: [www.12hpy.com/pricing](https://www.12hpy.com/pricing)
- 오픈소스 프로그램: [www.12hpy.com/open-source](https://www.12hpy.com/open-source)
- 무료 상태 페이지 안내: [www.12hpy.com/free-status-page](https://www.12hpy.com/free-status-page)
- 상태 배지 생성기: [www.12hpy.com/tools/status-badge](https://www.12hpy.com/tools/status-badge)
- 웹훅 문서: [www.12hpy.com/docs/webhooks](https://www.12hpy.com/docs/webhooks)
- MCP 서버: [www.12hpy.com/mcp](https://www.12hpy.com/mcp)
- CLI: [www.12hpy.com/cli](https://www.12hpy.com/cli)
- 단계별 설정 글 (영문): [www.12hpy.com/blog/how-to-monitor-website-uptime](https://www.12hpy.com/blog/how-to-monitor-website-uptime)
- VibeHacking 상태 페이지: [app.12hpy.com/status/vibehacking](https://app.12hpy.com/status/vibehacking)
- VibeHacking 저장소: [github.com/lsszz2100/VibeHacking](https://github.com/lsszz2100/VibeHacking)

---

**공개 고지**: 이 글을 쓴 이상선([github.com/lsszz2100](https://github.com/lsszz2100))은 12happy 오픈소스 프로그램으로 VibeHacking 프로젝트의 Pro 플랜을 12개월간 무료로 제공받았습니다. 12happy는 이 글의 내용에 조건을 걸지 않았고, 아쉬운 점도 위에 그대로 적었습니다.
