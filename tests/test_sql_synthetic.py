"""Run sql/analysis.sql on a small made-up dataset with known answers.

Unlike test_sql.py this needs no download, so it also runs in CI.
"""

import json
from pathlib import Path

import duckdb
import pandas as pd
import pytest

from vuln_gap import reference as ref

SQL = Path(__file__).parents[1] / "sql" / "analysis.sql"
FETCHED = "2026-12-16T00:00:00+00:00"
CPE, CVSS, AFFECTED = "CPE Configuration", "CVSS V3.1", "Affected"

# cve: (group, KEV date, published, [(time, event, source, record cveId or None, types)])
CASES = {
    # CNA list at publication, KEV on day 4, CPE from NIST six hours later.
    "CVE-2026-1": ("kev_after", "2026-07-05", "2026-07-01", [
        ("2026-07-01T00:00:00", "New CVE Received", "cna@x", None, [CVSS, AFFECTED]),
        ("2026-07-05T12:00:00", ref.KEV_EVENT, ref.CISA_CNA, None, ["Date Added"]),
        ("2026-07-05T18:00:00", "Initial Analysis", ref.NIST, None, [CPE]),
    ]),
    # Published and in KEV before the "affected" field existed; KEV event filed under
    # another CVE's ID; the bulk update adds the field later.
    "CVE-2026-2": ("kev_after", "2026-05-03", "2026-05-01", [
        ("2026-05-01T00:00:00", "New CVE Received", ref.CISA_CNA, None, [CVSS]),
        ("2026-05-03T00:00:00", ref.KEV_EVENT, ref.CISA_CNA, "CVE-2026-9", ["Date Added"]),
        ("2026-05-04T00:00:00", "Initial Analysis", ref.NIST, None, [CPE]),
        ("2026-06-16T23:00:00", "CVE Modified", "cna@x", None, [AFFECTED]),
    ]),
    # CPE already there at KEV entry.
    "CVE-2026-3": ("kev_after", "2026-08-10", "2026-08-01", [
        ("2026-08-01T00:00:00", "New CVE Received", "cna@x", None, [CVSS, AFFECTED]),
        ("2026-08-03T00:00:00", "Initial Analysis", ref.NIST, None, [CPE]),
        ("2026-08-10T00:00:00", ref.KEV_EVENT, ref.CISA_CNA, None, ["Date Added"]),
    ]),
    # Never enriched, with a GitHub advisory.
    "CVE-2026-4": ("never_kev", None, "2026-09-01", [
        ("2026-09-01T00:00:00", "New CVE Received", "cna@y", None, ["Description"]),
    ]),
    # Enriched by NIST before the GitHub review.
    "CVE-2026-5": ("never_kev", None, "2026-02-01", [
        ("2026-02-01T00:00:00", "New CVE Received", "cna@y", None, [CVSS]),
        ("2026-02-02T00:00:00", "Initial Analysis", ref.NIST, None, [CPE]),
    ]),
}  # fmt: skip
GHSA = {
    "CVE-2026-1": "2026-07-02T00:00:00Z",
    "CVE-2026-4": "2026-09-03T00:00:00Z",
    "CVE-2026-5": "2026-02-05T00:00:00Z",
}


@pytest.fixture
def con(tmp_path, monkeypatch):
    raw = tmp_path / "data" / "raw"
    for folder in ["nvd_history", "nvd_cves", "epss"]:
        (raw / folder).mkdir(parents=True)
    for cve, (_, _, _, changes) in CASES.items():
        items = [
            {
                "change": {
                    "cveId": record or cve,
                    "eventName": event,
                    "sourceIdentifier": source,
                    "created": time,
                    "details": [{"action": "Added", "type": t} for t in types],
                }
            }
            for time, event, source, record, types in changes
        ]
        (raw / "nvd_history" / f"{cve}.json").write_text(
            json.dumps({"cveChanges": items, "fetched_at": FETCHED})
        )
    page = [{"cve": {"id": c, "published": f"{v[2]}T00:00:00.000"}} for c, v in CASES.items()]
    (raw / "nvd_cves" / "p.json").write_text(json.dumps({"vulnerabilities": page}))
    kev = [{"cveID": c, "dateAdded": v[1]} for c, v in CASES.items() if v[1]]
    (raw / "kev.json").write_text(json.dumps({"vulnerabilities": kev}))
    pd.DataFrame({"cve": list(GHSA), "reviewed_at": list(GHSA.values())}).to_parquet(
        raw / "ghsa.parquet"
    )
    day = pd.Timestamp("2026-07-04").date()
    pd.DataFrame(
        {"cve": ["CVE-2026-1"], "epss": [0.02], "percentile": [0.5], "day": [day]}
    ).to_parquet(raw / "epss" / "2026-07-04.parquet")
    pd.DataFrame(
        [(c, v[0], v[1], "post" if v[2] >= "2026-04-15" else "pre") for c, v in CASES.items()],
        columns=["cve", "group", "kev_added", "period"],
    ).to_csv(tmp_path / "data" / "study_cves.csv", index=False)
    monkeypatch.chdir(tmp_path)
    c = duckdb.connect()
    c.execute(SQL.read_text()).fetchall()
    return c


def table(con, query, key="cve"):
    return con.sql(query).df().set_index(key)


def test_at_kev(con):
    k = table(con, "SELECT * FROM at_kev")
    assert k["had_products"].to_dict() == {"CVE-2026-1": 0, "CVE-2026-2": 0, "CVE-2026-3": 1}
    assert (k["had_severity"] == 1).all()
    assert k.loc["CVE-2026-1", "nist_products_hours"] == 6
    # KEV event filed under another ID, and CISA's CNA record not read as KEV.
    assert k.loc["CVE-2026-2", "kev_time"] == pd.Timestamp("2026-05-03")


def test_times_and_censoring(con):
    t = table(con, "SELECT * FROM times WHERE field = 'products'")
    assert t.loc["CVE-2026-1", "days"] == 4.75
    assert t.loc["CVE-2026-4", "observed"] == 0
    assert t.loc["CVE-2026-4", "days"] == 106


def test_product_data_at_kev(con):
    s = table(con, "SELECT * FROM at_kev_sources")
    assert s["had_affected"].to_dict() == {"CVE-2026-1": 1, "CVE-2026-2": 0, "CVE-2026-3": 1}
    assert s["had_ghsa"].to_dict() == {"CVE-2026-1": 1, "CVE-2026-2": 0, "CVE-2026-3": 0}
    assert not s.loc["CVE-2026-2", "published_with_field"]


def test_ghsa_against_first_cpe(con):
    g = table(con, "SELECT * FROM ghsa_vs_products")
    assert g["ghsa_first"].to_dict() == {"CVE-2026-4": True, "CVE-2026-5": False}


def test_epss_day_before_kev(con):
    e = table(con, "SELECT * FROM epss_before_kev")
    assert e.loc["CVE-2026-1", "epss"] == 0.02
    assert pd.isna(e.loc["CVE-2026-3", "epss"])


def test_sql_matches_reference(con):
    study = pd.read_csv("data/study_cves.csv")
    published = con.sql("SELECT * FROM published").df()
    ev = ref.events(Path("data/raw/nvd_history"))
    at_kev = ref.at_kev(study, ev)
    ghsa = pd.read_parquet("data/raw/ghsa.parquet")
    a = con.sql("SELECT * FROM at_kev_sources ORDER BY cve").df()
    b = ref.at_kev_sources(at_kev, ev, published, ghsa).sort_values("cve").reset_index(drop=True)
    pd.testing.assert_frame_equal(a, b, check_dtype=False)
