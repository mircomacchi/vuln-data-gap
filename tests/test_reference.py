import json

import pandas as pd
import pytest

from vuln_gap import reference as ref


def change(cve, created, event, source, details):
    return {
        "change": {
            "cveId": cve,
            "eventName": event,
            "sourceIdentifier": source,
            "created": created,
            "details": [{"action": a, "type": t} for a, t in details],
        }
    }


@pytest.fixture
def history(tmp_path):
    files = {
        # Severity from the CNA at publication, products from NIST after KEV.
        "CVE-2026-1": [
            change("CVE-2026-1", "2026-06-01T00:00:00", "New CVE Received", "cna@x", [("Added", "CVSS V3.1"), ("Added", "CWE")]),
            change("CVE-2026-1", "2026-06-05T12:00:00", "CVE CISA KEV Update", ref.CISA_CNA, [("Added", "Date Added")]),
            change("CVE-2026-1", "2026-06-05T18:00:00", "Initial Analysis", ref.NIST, [("Added", "CPE Configuration")]),
        ],
        # Nothing ever added: both fields censored.
        "CVE-2026-2": [
            change("CVE-2026-2", "2026-07-01T00:00:00", "New CVE Received", "cna@y", [("Added", "Description")]),
        ],
        # CISA-ADP adds severity on day 2, KEV on day 3, no products.
        "CVE-2026-3": [
            change("CVE-2026-3", "2026-08-01T00:00:00", "New CVE Received", "cna@z", [("Added", "Description")]),
            change("CVE-2026-3", "2026-08-03T00:00:00", "CVE Modified", ref.CISA_ADP, [("Added", "CVSS V3.1")]),
            change("CVE-2026-3", "2026-08-04T00:00:00", "CVE CISA KEV Update", ref.CISA_CNA, [("Added", "Date Added")]),
        ],
        # The KEV event of a batch is filed under another CVE's cveId (seen in real NVD data).
        "CVE-2026-5": [
            change("CVE-2026-5", "2026-09-01T00:00:00", "New CVE Received", "cna@x", [("Added", "CVSS V4.0")]),
            change("CVE-2026-9", "2026-09-02T00:00:00", "CVE CISA KEV Update", ref.CISA_CNA, [("Added", "Date Added")]),
            change("CVE-2026-5", "2026-09-02T06:00:00", "Initial Analysis", ref.NIST, [("Added", "CPE Configuration")]),
        ],
        # CISA publishes as a CNA with the same source ID it uses for KEV updates;
        # NIST adds products at exactly the KEV time (a tie does not count as "before").
        "CVE-2026-6": [
            change("CVE-2026-6", "2026-10-01T00:00:00", "New CVE Received", ref.CISA_CNA, [("Added", "CVSS V3.1")]),
            change("CVE-2026-6", "2026-10-11T00:00:00", "CVE CISA KEV Update", ref.CISA_CNA, [("Added", "Date Added")]),
            change("CVE-2026-6", "2026-10-11T00:00:00", "Initial Analysis", ref.NIST, [("Added", "CPE Configuration")]),
        ],
    }  # fmt: skip
    for cve, changes in files.items():
        data = {"cveChanges": changes, "fetched_at": "2026-12-16T00:00:00+00:00"}
        (tmp_path / f"{cve}.json").write_text(json.dumps(data))
    return tmp_path


@pytest.fixture
def study():
    return pd.DataFrame(
        {
            "cve": ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-5", "CVE-2026-6"],
            "group": ["kev_after", "never_kev", "kev_after", "kev_after", "kev_after"],
        }
    )


@pytest.fixture
def published():
    return pd.DataFrame(
        {
            "cve": ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-5", "CVE-2026-6"],
            "published": pd.to_datetime(
                ["2026-06-01", "2026-07-01", "2026-08-01", "2026-09-01", "2026-10-01"]
            ),
        }
    )


def test_source_kinds(history):
    ev = ref.events(history)
    kinds = ev.set_index(["cve", "created"])["source_kind"]
    assert kinds.loc[("CVE-2026-1", pd.Timestamp("2026-06-05T18:00"))].iloc[0] == "NIST"
    assert kinds.loc[("CVE-2026-3", pd.Timestamp("2026-08-03"))].iloc[0] == "CISA-ADP"
    assert (ev.loc[ev["cve"] == "CVE-2026-2", "source_kind"] == "CNA").all()
    # CISA acting as a CNA is a CNA, not a KEV entry.
    assert kinds.loc[("CVE-2026-6", pd.Timestamp("2026-10-01"))].iloc[0] == "CNA"


def test_events_keyed_by_file_name(history):
    ev = ref.events(history)
    assert "CVE-2026-9" not in set(ev["cve"])
    kev = ref.kev_times(ev).set_index("cve")["kev_time"]
    assert kev["CVE-2026-5"] == pd.Timestamp("2026-09-02")
    # The KEV time comes from the KEV event, not from CISA's CNA record.
    assert kev["CVE-2026-6"] == pd.Timestamp("2026-10-11")


def test_times_and_censoring(history, study, published):
    t = ref.times(study, published, ref.events(history), ref.fetched_times(history)).set_index(
        ["cve", "field"]
    )
    assert t.loc[("CVE-2026-1", "severity"), "days"] == 0
    assert t.loc[("CVE-2026-1", "products"), "days"] == pytest.approx(4.75)
    # Never added: censored at download time (2026-12-16), 168 days after 2026-07-01.
    assert t.loc[("CVE-2026-2", "severity"), "observed"] == 0
    assert t.loc[("CVE-2026-2", "severity"), "days"] == pytest.approx(168)
    assert t.loc[("CVE-2026-3", "severity"), "days"] == 2
    assert (t["days"] >= 0).all()


def test_state_at_kev(history, study):
    ak = ref.at_kev(study, ref.events(history)).set_index("cve")
    assert ak.loc["CVE-2026-1", "had_severity"] == 1
    assert ak.loc["CVE-2026-1", "had_products"] == 0
    assert ak.loc["CVE-2026-1", "nist_products_hours"] == pytest.approx(6)
    assert ak.loc["CVE-2026-3", "had_severity"] == 1
    assert ak.loc["CVE-2026-3", "had_products"] == 0
    assert ak.loc["CVE-2026-5", "had_severity"] == 1
    assert ak.loc["CVE-2026-5", "nist_products_hours"] == pytest.approx(6)
    assert ak.loc["CVE-2026-6", "had_severity"] == 1
    assert ak.loc["CVE-2026-6", "had_products"] == 0
    assert ak.loc["CVE-2026-6", "nist_products_hours"] == 0
    summary = ref.kev_summary(ak.reset_index()).set_index("group")
    assert summary.loc["kev_after", "n"] == 4
    assert summary.loc["kev_after", "neither"] == 0


def test_missing_kev_event_is_missing_not_zero(history, study):
    ev = ref.events(history)
    ev = ev[~((ev["cve"] == "CVE-2026-1") & (ev["event_name"] == ref.KEV_EVENT))]
    ak = ref.at_kev(study, ev).set_index("cve")
    assert pd.isna(ak.loc["CVE-2026-1", "had_severity"])
    assert pd.isna(ak.loc["CVE-2026-1", "had_products"])


def test_wilson_contains_estimate():
    lo, hi = ref.wilson(26, 100)
    assert lo < 0.26 < hi
    assert ref.wilson(37, 37)[1] == 1.0


def test_survival_on_synthetic(history, study, published, tmp_path):
    from vuln_gap import survival

    t = ref.times(study, published, ref.events(history), ref.fetched_times(history))
    table = survival.share_without(t, "severity", "kev_after")
    # Three of four kev_after CVEs had a severity score at publication; all by day 2.
    assert table.loc[table["day"] == 0, "without"].iloc[0] == pytest.approx(0.25)
    assert table.loc[table["day"] == 7, "without"].iloc[0] == 0
    survival.figure(t, str(tmp_path / "fig.png"))
    assert (tmp_path / "fig.png").exists()


def test_file_without_events_is_censored(history, study, published):
    (history / "CVE-2026-4.json").write_text(
        json.dumps({"cveChanges": [], "fetched_at": "2026-12-16T00:00:00+00:00"})
    )
    study = pd.concat([study, pd.DataFrame({"cve": ["CVE-2026-4"], "group": ["never_kev"]})])
    published = pd.concat(
        [
            published,
            pd.DataFrame({"cve": ["CVE-2026-4"], "published": [pd.Timestamp("2026-12-06")]}),
        ]
    )
    t = ref.times(study, published, ref.events(history), ref.fetched_times(history))
    row = t[(t["cve"] == "CVE-2026-4") & (t["field"] == "severity")].iloc[0]
    assert row["observed"] == 0
    assert row["days"] == pytest.approx(10)
