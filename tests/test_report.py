"""Check the numbers computed in report.py, and that failed downloads are not saved."""

import duckdb
import pandas as pd
import pytest

from vuln_gap import download, report


@pytest.fixture
def at_kev():
    # KEV entry recorded on Friday 5 June 2026; CISA's catalog date is Thursday 4 June for "b".
    return pd.DataFrame(
        {
            "cve": ["a", "b", "c", "d"],
            "group": "kev_after",
            "kev_added": pd.to_datetime(["2026-06-05", "2026-06-04", "2026-06-05", "2026-06-05"]),
            "kev_time": pd.Timestamp("2026-06-05T12:00"),
            "had_products": [0, 0, 0, 1],
            "had_affected": [1, 1, 0, 1],
            # 2 hours; Monday (1 business day, 72 h); Tuesday (2 business days, 96 h).
            "nist_products_hours": [2.0, 72.0, 96.0, -5.0],
        }
    )


@pytest.fixture
def published():
    return pd.DataFrame(
        {
            "cve": ["a", "b", "c", "d"],
            "published": pd.to_datetime(
                ["2026-06-05T01:00", "2026-06-01T12:00", "2026-05-26T12:00", "2026-06-01T00:00"]
            ),
        }
    )


def test_kev_to_products(at_kev):
    r = report.kev_to_products(at_kev).iloc[0]
    assert r["n"] == 3
    assert r["median_hours"] == 72
    assert r["max_hours"] == 96
    assert r["over_24h"] == 2
    assert r["over_1_business_day"] == 1
    assert r["over_1_business_day_from_cisa_date"] == 2


def test_blind_window_and_publication_split(at_kev, published):
    w = report.blind_window(at_kev, published).set_index("cve")["days_published_to_kev"]
    assert w["c"] == 10
    assert "d" not in w
    s = report.cpe_by_publication(at_kev, published).set_index("published_before_kev_date")
    assert s.loc[False, ["n", "without_cpe", "only_affected_list"]].tolist() == [1, 1, 1]
    assert s.loc[True, ["n", "without_cpe", "only_affected_list"]].tolist() == [3, 2, 1]


def test_epss_before_kev():
    con = duckdb.connect()
    con.execute(
        """CREATE TABLE epss_before_kev AS SELECT * FROM (VALUES
           ('kev_after', 0.1, 0.9), ('kev_after', 0.02, 0.5), ('kev_after', 0.3, 0.95),
           ('kev_after', NULL, NULL)) t("group", epss, percentile)"""
    )
    r = report.epss_before_kev(con).iloc[0]
    assert (r["n"], r["with_score"], r["median_epss"]) == (4, 3, 0.1)
    assert r["share_epss_ge_0.1"] == pytest.approx(2 / 3)


def test_period_table_cuts_follow_up_at_the_policy_date():
    published = pd.DataFrame(
        {"cve": ["x", "y"], "published": pd.to_datetime(["2026-04-01", "2026-04-01"])}
    )
    times = pd.DataFrame(
        {
            "cve": ["x", "y"],
            "group": "never_kev_pre",
            "field": "products",
            "days": [2.0, 20.0],
            "observed": [1, 1],
        }
    )
    published = pd.concat(
        [
            published,
            pd.DataFrame(
                {
                    "cve": ["p", "q", "r"],
                    "published": pd.to_datetime(["2026-04-20", "2026-07-01", "2026-09-01"]),
                }
            ),
        ]
    )
    times = pd.concat(
        [
            times,
            pd.DataFrame(
                {
                    "cve": ["p", "q", "r"],
                    "group": "never_kev_post",
                    "field": "products",
                    "days": [3.0, 3.0, 3.0],
                    "observed": 1,
                }
            ),
        ]
    )
    r = report.never_kev_by_period(times, published).set_index("published")
    # "y" was enriched on day 20, after the policy date: it counts as still waiting on day 14.
    assert r.loc["before, cut at 15 April", "day30"] == 0.5
    assert r.loc["from 2026-03-15, before 2026-04-15", "day30"] == 0


class FakeResponse:
    status_code = 404

    def json(self):
        return {}


def test_nvd_404_is_an_error_and_is_not_saved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    pd.DataFrame({"cve": ["CVE-2026-1"]}).to_csv("data/study_cves.csv", index=False)
    monkeypatch.setattr(download.SESSION, "get", lambda *a, **k: FakeResponse())
    monkeypatch.setattr(download.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="404"):
        download.history()
    assert not list(tmp_path.rglob("CVE-2026-1.json"))
