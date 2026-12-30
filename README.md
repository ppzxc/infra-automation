# Infra Automation (Ansible Infrastructure Operations & Provisioning)

**Infra Automation**은 Overseer 중앙 컨트롤 플레인(`../overseer`, Semaphore UI)에 의해 실행되며, 온프레미스 대상 호스트(IDC 타겟 호스트, 로드밸런서)의 베이스라인 프로비저닝, 보안 하드닝, Zero-Trust 접근 제어, 지속적 유지보수 및 OpenTelemetry 관제 파이프라인 연동을 자동화하는 통합 Ansible 툴체인입니다.

---

## 1. 인벤토리 구조 (`servers` & `loadbalancers`)

| 인벤토리 그룹 | 정의 경로 | 대상 호스트 역할 | 적용 Playbook |
|---|---|---|---|
| **`servers`** | `inventory/group_vars/servers.yml` | 온프레미스 IDC 일반 연산 호스트 (타겟 호스트) | `playbooks/site.yml` |
| **`loadbalancers`**| `inventory/group_vars/loadbalancers.yml` | HAProxy, Keepalived, VIP 로드밸런서 호스트 (L4 포워딩 & ARP Flux 방지) | `playbooks/site.yml` |
| **`cisco_switches`**| Semaphore 인벤토리 그룹(저장소 `group_vars` 파일 없음. 접속 조정값은 `roles/cisco_backup` 기본값, 접속 정보는 OpenBao) | Cisco IOS 네트워크 스위치 장비군 (L2/L3 스위치) | `playbooks/backup_cisco.yml` |

---

## 2. 역할(Roles) 카탈로그

1. **`common`**:
   - 타임존(`Asia/Seoul`), Chrony NTP Standard UTC 동기화, 기본 패키지, 커널 튜닝, 관리자 계정 생성 (`COMMON-001 ~ COMMON-017`)
2. **`security`**:
   - SSH 보안 하드닝, 방화벽(UFW/Firewalld/iptables), SELinux(permissive), Auditd, Fail2ban (`SEC-001 ~ SEC-015`)
   - **Docker 방화벽 체인 관리기 배포 (`SEC-016 ~ SEC-018`)**: Docker의 `PREROUTING` NAT 우회를 방어하기 위한 `firewalld-docker` CLI (`/usr/local/bin/firewalld-docker`) 배포 및 `DOCKER-USER` Direct Rule/IPSet 연동 지원
3. **`access_security`**:
   - OpenBao SSH CA 공개키 배포 및 단기 SSH 인증서 신뢰 설정 (`ACC-001 ~ ACC-007`)
   - HashiCorp Boundary Zero-Trust 타겟 호스트 메타데이터 등록 (`ACC-008 ~ ACC-009`)
4. **`docker_engine`**:
   - Podman 및 레거시 패키지 충돌 완벽 정리 (`DOC-001 ~ DOC-002`)
   - 공식 Docker CE 최신판 & Docker Compose 플러그인 설치 (`DOC-003 ~ DOC-009`)
   - 운영 하드닝 `daemon.json` 배포 (`DOC-010 ~ DOC-013`: `json-file` log rotation, `live-restore: true`, `metrics-addr: 127.0.0.1:9323`)
5. **`monitoring`**:
   - OpenTelemetry Collector Contrib(`otelcol-contrib`) 바이너리/서비스 배포 및 원격 OTEL 백엔드로 OTLP 아웃바운드 푸시 (`MON-001 ~ MON-006`)
   - `playbooks/host_agents.yml` 전용 진입점: OS 프로브·프로비저닝 assert·OpenBao 입력 검증 (`MON-020 ~ MON-035`); `site.yml`에서는 제외
   - `hostmetrics` receiver를 통한 호스트 CPU, Memory, Disk, Network 등 저수준 시스템 메트릭 직접 수집
   - 레거시 `node_exporter` 데몬/바이너리/유저 자동 정리 (`MON-011 ~ MON-015`)
6. **`cisco_backup`**:
   - Cisco IOS 네트워크 스위치 `show running-config` 백업 자동 수집 및 무결성 검증 (`CISCO-001 ~ CISCO-005`)
   - 백업 파일 최소 권한(`0600`) 저장, 타임스탬프 네이밍 및 보관 주기(`cisco_backup_retention_days`) 자동 정리
   - Semaphore UI 기반 Cron Schedule(매일 03:00) 및 결과 알림(Webhook) 중앙 집중식 연동

---

## 3. 플레이북 실행 가이드

### 0. 인벤토리 준비 (Git 격리 및 템플릿 복사)
```bash
# 템플릿 파일로부터 실제 hosts.yml 생성 (hosts.yml은 .gitignore 처리됨)
cp inventory/hosts.yml.example inventory/hosts.yml
```

### 1. 플레이북 실행
#### Option A: Semaphore Web UI를 통한 실행 (권장)
- Overseer 컨트롤 플레인 브라우저 접속: `http://<컨트롤플레인IP>:3000` (초기 계정: `admin` / `semaphoreadmin`)
- UI에서 **Key Store** (OpenBao 연동) 와 계열별 **Environment**(`VAULT_ADDR`, AppRole `VAULT_ROLE_ID`/`VAULT_SECRET_ID`)를 통해 OpenBao 값이 실행 때 읽힙니다. 평문 토큰은 쓰지 않습니다.
- 상세 연동 가이드: [OpenBao 구조와 읽기 지점](docs/openbao_integration.md)
- UI에서 **Playbook Template** 선택 후 원클릭 실행 및 실시간 모니터링

#### Option B: CLI 스크립트 직접 실행 (개발 및 일회성 검증)
OpenBao를 읽는 플레이북은 호출하는 셸에 `VAULT_ADDR`와 계열 AppRole(`VAULT_ROLE_ID`·`VAULT_SECRET_ID`)이 있어야 합니다(사설 CA는 `VAULT_CACERT`).
`docker-run.sh`·`make provision`·`make provision-hosts`·`make check`는 이 값만 컨테이너로 넘기며 평문 토큰 경로는 없습니다.
```bash
export VAULT_ADDR=...                       # 값은 운영자 비공개 노트에 있다
read -rs VAULT_ROLE_ID && export VAULT_ROLE_ID
read -rs VAULT_SECRET_ID && export VAULT_SECRET_ID   # 프롬프트로 입력(인자·이력에 남기지 않는다)
# 1. 전체 타겟 호스트 일괄 프로비저닝 (마스터 플레이북)
./docker-run.sh playbooks/site.yml

# 2. Dry-Run (Check & Diff) 시뮬레이션
./docker-run.sh playbooks/site.yml --check --diff

# 3. 특정 타겟 호스트만 선택 실행
./docker-run.sh playbooks/provision_hosts.yml --limit ns0266.nanoit.kr

# 5. 정기 유지보수 및 보안 패치는 Host Provisioning 재실행으로 한다 (`maintenance.yml`은 #437에서 폐기)
./docker-run.sh playbooks/provision_hosts.yml --limit <관리번호>
```

---

## 4. Docker Firewalld 체인 관리 도구 (`firewalld-docker`)

Docker 컨테이너에 포트를 바인딩(`-p 80:80`, `-p 514:514` 등)할 경우 Docker가 호스트의 `iptables PREROUTING` NAT 체인을 먼저 타게 되어 일반적인 `firewalld` 규칙이 우회됩니다.  
이를 방어하고 안전하게 제어하기 위해 **`DOCKER-USER` Direct 체인 및 IPSet 기반 화이트리스트 관리 CLI (`firewalld-docker`)**가 제공됩니다.

### 4.1 CLI 주요 명령어
```bash
# 방화벽 초기화 (대화형 마법사: 인터페이스 선택, 80/443 개방 여부 설정)
firewalld-docker init

# 또는 비대화형 플래그로 초기화
firewalld-docker init -i bond0 --open-80 --open-443 -y

# IPSet에 화이트리스트 IP/CIDR 등록
firewalld-docker add office_ips 192.168.10.50
firewalld-docker add office_ips 10.20.0.0/24

# 특정 IPSet에 대해 허용할 포트 규칙 연결
firewalld-docker allow-port office_ips 8080 tcp
firewalld-docker allow-port syslog_sources 514 udp

# 포트 허용 규칙 제거
firewalld-docker deny-port syslog_sources 514 udp

# 화이트리스트 IP 삭제 및 목록 조회
firewalld-docker del office_ips 192.168.10.50
firewalld-docker list
firewalld-docker list office_ips

# DOCKER-USER 실시간 패킷 카운터 및 룰 상태 점검
firewalld-docker status

# 비상 초기화 (DOCKER-USER 체인 Direct Rule 제거)
firewalld-docker reset -f
```

### 4.2 스크립트 TDD 자동 검증 및 테스트 실행
```bash
./scripts/test_firewalld_docker.sh
```

---

## 5. 기능별 저장소 분리 계획

이 저장소의 플레이북은 기능별 저장소로 하나씩 옮길 예정입니다. 옮기는 동안 이 저장소의 동작은 바꾸지 않습니다. 기능은 새 저장소에서 병행 실행과 결과 대조를 통과한 뒤에만 이 저장소에서 지웁니다. 결정 근거는 [ADR-0018](docs/adr/0018-split-playbooks-into-feature-repositories.md)(기능별 저장소 분리)에 둡니다.

### 5.1 원칙

- **새 저장소 양식**: `ansible-creator init playbook` 양식을 쓰고, 롤과 플러그인은 인접 컬렉션 `ppzxc.<이름>`에 둡니다.
- **설정은 로컬 우선**: 로컬 설정 파일(인벤토리 변수)과 로컬 저장이 기본입니다. 설정 블록이 있을 때만 OpenBao, RustFS S3, 메일, webhook을 씁니다. 인증 값은 환경 변수로만 받습니다.
- **테스트를 먼저 옮깁니다**: 기능을 옮기기 전에 이 저장소의 해당 테스트와 특성화(golden) 테스트를 새 저장소에 먼저 둡니다.
- **옮기는 동안 동결**: 새 저장소에 첫 커밋을 하면 이 저장소의 해당 기능은 동결합니다. 수정은 새 저장소에서만 합니다.
- **공개 저장소 규칙**: 새 저장소도 공개라서 IP, 호스트 목록, 주소, 점검 결과는 넣지 않습니다.

### 5.2 저장소별 공통 체크리스트

저장소마다 아래 순서로 진행합니다.

1. 스펙 이슈를 등록합니다. 새 저장소에 둡니다.
2. 테스트를 먼저 작성합니다. 옮긴 테스트와 특성화 테스트이고, 처음에는 실패하는 상태로 둡니다.
3. 기능을 옮깁니다. 테스트가 모두 통과해야 합니다.
4. Semaphore에 새 템플릿을 만들고 기존 템플릿과 병행 실행합니다. 같은 날 수동으로 돌립니다.
5. 두 실행의 결과를 대조해 통과를 확인합니다.
6. 정기 실행 템플릿을 새 저장소로 옮기고, 전용 OpenBao AppRole을 만듭니다.
7. 이 저장소에서 해당 롤, 플레이북, 테스트, 문서를 지웁니다.
8. 문서를 정리합니다: ADR, `CONTEXT.md`, `docs/INDEX.md`.

### 5.3 진행 현황

| 순서 | 새 저장소 | 옮길 대상 | 상태 |
|---|---|---|---|
| 1 | [`ppzxc/vulnerability`](https://github.com/ppzxc/vulnerability) | `host_audit`의 취약점 점검: 설정(KISA)·패키지·스위치 취약점, 조치 가이드, Remediation Plan, 보고서·보관·메일, 직전 정기 보고서 대비 비교와 악화 알림 | 스펙 등록 ([#1](https://github.com/ppzxc/vulnerability/issues/1)) |
| 2 | `configuration-backup` | `playbooks/backup_cisco.yml`, `playbooks/backup_fortigate.yml` (`cisco_backup`, `fortigate_backup`) | 예정 |
| 3 | `host-agents` | `playbooks/host_agents.yml`, `playbooks/host_agents_maintenance.yml` (`monitoring`, `backup`) | 예정 |
| 4 | `provisioning` | `playbooks/site.yml`, `playbooks/provision_hosts.yml` (`common`, `security`, `access_security`, `docker_engine`, `funa_env`) | 예정 |
| 5 | [`ppzxc/ansible-openobserve-config`](https://github.com/ppzxc/ansible-openobserve-config) | OpenObserve 설정 as code: VRL, 파이프라인, 통지 대상, 알림 규칙 (`openobserve_config`) | 완료 (이 저장소에서 삭제) |
| 6 | `host-audit` (남는 부분) | Asset Inventory, Configuration Drift, Security Regression, Audit Baseline, Log Review Report, 메일·재발송 (`playbooks/host_audit.yml`, `playbooks/host_audit_resend.yml`, `playbooks/host_audit_log_review_sign.yml`) | 예정 |

저장소 이름과 묶음은 vulnerability를 옮긴 뒤 다시 확인합니다. Configuration Drift는 `provisioning`과 `host-agents`의 플레이북을 check 모드로 돌리므로 마지막에 정리합니다.

### 5.4 공통 기반 추출

- [ ] OpenBao 읽기(`openbao_doc`)와 접속 해석(`playbooks/common/resolve_connection.yml`, `playbooks/common/cleanup_connection.yml`)을 공통 컬렉션(`ppzxc.infra_common`)으로 뽑습니다. 두 번째 저장소(`configuration-backup`)를 나눌 때 합니다. 그 전까지는 vulnerability가 읽기 전용 축소판을 복사해 둡니다.

### 5.5 저장소별 체크리스트

#### `vulnerability`
- [x] 스펙 이슈 등록 ([ppzxc/vulnerability#1](https://github.com/ppzxc/vulnerability/issues/1))
- [ ] 이 저장소의 `host_audit` 취약점 부분 동결 (KISA 스크립트·판정, 패키지 점검, 스위치 점검, 조치 가이드, Remediation Plan)
- [ ] 테스트 선행 작성과 기능 이전. 기능 8개를 순서대로 옮깁니다:
  1. 뼈대
  2. KISA
  3. 패키지
  4. 스위치
  5. 조치 가이드·Remediation Plan
  6. 보관
  7. 메일
  8. 비교·악화 알림
- [ ] Semaphore 병행 실행과 결과 대조 (호스트별 KISA 판정, 패키지 취약점 건수, 스위치 판정 일치)
- [ ] 정기 실행 전환과 전용 OpenBao AppRole 생성. 기존 Audit Baseline은 변환하지 않으므로, 새 저장소의 첫 정기 실행 달에는 비교와 악화 알림이 없습니다.
- [ ] 이 저장소에서 `host_audit`의 취약점 부분과 `cisco_backup`의 audit 경로 삭제
- [ ] 문서 정리 (ADR-0009, `docs/host_audit.md`, `docs/host_audit_switch.md`, `CONTEXT.md`)

#### `configuration-backup`
- [ ] 스펙 이슈 등록
- [ ] 공통 기반 추출(5.4)
- [ ] 테스트 선행 작성과 기능 이전
- [ ] Semaphore 병행 실행과 결과 대조
- [ ] 정기 실행 전환과 전용 OpenBao AppRole 생성
- [ ] 이 저장소에서 삭제
- [ ] 문서 정리

#### `host-agents`
- [ ] 스펙 이슈 등록
- [ ] 테스트 선행 작성과 기능 이전
- [ ] Semaphore 병행 실행과 결과 대조
- [ ] 정기 실행 전환과 전용 OpenBao AppRole 생성
- [ ] 이 저장소에서 삭제
- [ ] 문서 정리

#### `provisioning`
- [ ] 스펙 이슈 등록
- [ ] 테스트 선행 작성과 기능 이전
- [ ] Semaphore 병행 실행과 결과 대조
- [ ] 정기 실행 전환과 전용 OpenBao AppRole 생성
- [ ] 이 저장소에서 삭제
- [ ] 문서 정리

#### `ansible-openobserve-config`
- [x] 스펙 이슈 등록 ([ppzxc/ansible-openobserve-config#1](https://github.com/ppzxc/ansible-openobserve-config/issues/1))
- [x] 테스트 선행 작성과 기능 이전
- [x] Semaphore 병행 실행과 결과 대조
- [x] 실행 템플릿 전환. OpenBao AppRole은 기존 `openobserve_config`를 그대로 씁니다.
- [x] 이 저장소에서 삭제
- [x] 문서 정리. OpenBao 정책·스키마와 `docs/runbooks/alerts.md`는 이 저장소에 남깁니다.

#### `host-audit` (남는 부분)
- [ ] 스펙 이슈 등록. Drift가 `provisioning`·`host-agents` 저장소를 어떻게 참조할지 정합니다.
- [ ] 테스트 선행 작성과 기능 이전
- [ ] Semaphore 병행 실행과 결과 대조
- [ ] 정기 실행 전환과 전용 OpenBao AppRole 생성
- [ ] 이 저장소에서 삭제
- [ ] 문서 정리
