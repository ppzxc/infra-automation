# OpenObserve Config

OpenObserve 설정 as code(VRL ingest function, 파이프라인, 통지 대상, 알림 규칙)는 [`ppzxc/ansible-openobserve-config`](https://github.com/ppzxc/ansible-openobserve-config) 저장소로 옮겼다([ADR-0018](adr/0018-split-playbooks-into-feature-repositories.md)). 이 저장소에는 롤과 플레이북이 없다.

- 명세(알림 목록과 근거, `o2c_*` 변수, `O2C-NNN` 태스크): [docs/spec/openobserve_config.md](https://github.com/ppzxc/ansible-openobserve-config/blob/main/docs/spec/openobserve_config.md)
- 실행 절차(Semaphore 템플릿, 계획 전용 실행): [docs/semaphore-setup.md](https://github.com/ppzxc/ansible-openobserve-config/blob/main/docs/semaphore-setup.md)
- 옮기기 전 원본: 커밋 [`d0a9088`](https://github.com/ppzxc/infra-automation/tree/d0a9088/roles/openobserve_config)

이 저장소에 남은 것은 OpenBao AppRole `openobserve_config`의 정책과 문서 스키마(`openbao/`, `schemas/openbao/`), 통지 링크가 가리키는 [알림 런북](runbooks/alerts.md), OpenObserve 생존 감시([monitoring.md](monitoring.md))다.
