"""Check the SQL (sql/analysis.sql) against the Python reference on the real data.

Skipped when the data have not been downloaded (for example in CI).
"""

from pathlib import Path

import duckdb
import numpy as np
import pandas as pd
import pytest

from vuln_gap import reference as ref
from vuln_gap.download import cve_list

pytestmark = pytest.mark.skipif(
    not Path("data/raw/nvd_history").exists(), reason="data not downloaded"
)


@pytest.fixture(scope="module")
def con():
    c = duckdb.connect()
    c.execute(Path("sql/analysis.sql").read_text()).fetchall()
    return c


@pytest.fixture(scope="module")
def py(con):
    study = pd.read_csv("data/study_cves.csv")
    ev = ref.events()
    fetched = ref.fetched_times()
    published = cve_list()[["cve", "published"]]
    published["published"] = pd.to_datetime(published["published"])
    at_kev = ref.at_kev(study[study["cve"].isin(fetched["cve"])], ev)
    ghsa = pd.read_parquet("data/raw/ghsa.parquet")
    return {
        "times": ref.times(study, published, ev, fetched),
        "at_kev": at_kev,
        "sources": ref.at_kev_sources(at_kev, ev, published, ghsa),
    }


def test_times(con, py):
    sql = con.sql('SELECT cve, "group", field, days, observed FROM times').df()
    a = sql.sort_values(["cve", "field"]).reset_index(drop=True)
    b = py["times"].sort_values(["cve", "field"]).reset_index(drop=True)
    assert len(a) == len(b)
    assert (a["cve"] == b["cve"]).all()
    assert (a["observed"].to_numpy() == b["observed"].to_numpy()).all()
    assert (a["days"] - b["days"]).abs().max() < 1e-9


def test_at_kev(con, py):
    sql = con.sql("SELECT * FROM at_kev").df()
    sql = sql[sql["cve"].isin(py["at_kev"]["cve"])]
    a = sql.sort_values("cve").reset_index(drop=True)
    b = py["at_kev"].sort_values("cve").reset_index(drop=True)
    assert len(a) == len(b)
    assert (a["cve"] == b["cve"]).all()
    assert (a["kev_time"] == b["kev_time"]).all()
    for col in ["had_severity", "had_products"]:
        assert (a[col].astype(float).to_numpy() == b[col].astype(float).to_numpy()).all()
    x = a["nist_products_hours"].to_numpy(dtype=float)
    y = b["nist_products_hours"].to_numpy(dtype=float)
    assert np.allclose(x, y, atol=1e-9, equal_nan=True)


def test_at_kev_sources(con, py):
    a = con.sql("SELECT * FROM at_kev_sources").df().sort_values("cve").reset_index(drop=True)
    b = py["sources"].sort_values("cve").reset_index(drop=True)
    pd.testing.assert_frame_equal(a, b, check_dtype=False)


def test_every_kev_cve_has_a_kev_event_near_catalog_date(con):
    """Data check: NVD's KEV event exists and falls within a week of CISA's dateAdded."""
    df = con.sql(
        "SELECT a.cve, a.kev_time, s.kev_added FROM at_kev a JOIN study s USING (cve)"
    ).df()
    assert df["kev_time"].notna().all()
    lag = (pd.to_datetime(df["kev_time"]).dt.normalize() - pd.to_datetime(df["kev_added"])).dt.days
    assert lag.between(0, 7).all(), df[~lag.between(0, 7)]
