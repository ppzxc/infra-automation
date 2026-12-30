"""수집·유지보수 로스터 필터: 인벤토리 그룹에서 제외 그룹을 뺀 호스트 목록(Host Audit의 수집 공백 대상)."""
import re

_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')


def _group(groups, name):
    return set((groups or {}).get(name) or [])


def o2c_roster(groups, kind):
    """Inventory hostnames of a roster. ``collect``: servers - Exclusion - Backup Only. ``maintenance``: servers - Exclusion."""
    if kind not in ('collect', 'maintenance'):
        raise ValueError('알 수 없는 로스터 종류: %s' % kind)
    hosts = _group(groups, 'servers') - _group(groups, 'host_agents_excluded')
    if kind == 'collect':
        hosts -= _group(groups, 'host_agents_backup_only')
    bad = sorted(h for h in hosts if not _HOST_RE.match(str(h)))
    if bad:
        raise ValueError('SQL에 넣을 수 없는 인벤토리 호스트 이름: %s' % ', '.join(bad))
    return sorted(hosts)


class FilterModule(object):
    def filters(self):
        return {'o2c_roster': o2c_roster}
