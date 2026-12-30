"""수집·유지보수 로스터 필터 `o2c_roster`: Host Audit이 수집 공백을 볼 호스트 목록을 만든다."""
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "filter_plugins"))
from o2c_roster import FilterModule  # noqa: E402

roster = FilterModule().filters()["o2c_roster"]
GROUPS = {"servers": ["ns0331", "ns0001", "ns0002", "ns0003", "ns0266"], "host_agents_excluded": ["ns0002", "ns0999"],
          "host_agents_backup_only": ["ns0003"], "loadbalancers": ["ns0500"]}


def test_collect_leaves_out_excluded_and_backup_only_hosts_and_maintenance_keeps_backup_only():
    assert roster(GROUPS, "collect") == ["ns0001", "ns0266", "ns0331"]
    assert roster(GROUPS, "maintenance") == ["ns0001", "ns0003", "ns0266", "ns0331"]


def test_missing_groups_count_as_empty():
    assert roster({"servers": ["ns0001"]}, "collect") == ["ns0001"]
    assert roster({}, "collect") == [] and roster(None, "maintenance") == []


def test_an_unknown_kind_and_a_host_name_unsafe_for_sql_are_refused():
    with pytest.raises(ValueError, match="로스터 종류"):
        roster(GROUPS, "silent")
    with pytest.raises(ValueError, match="ns0001' OR '1'='1"):
        roster({"servers": ["ns0001' OR '1'='1", "ns0002"]}, "collect")
