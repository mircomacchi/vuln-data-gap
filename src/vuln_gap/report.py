"""Run the SQL in sql/analysis.sql and write tables and figures to results/."""

import json
from pathlib import Path

import duckdb
import numpy as np
import pandas as pd

from vuln_gap import survival
from vuln_gap.download import cve_list
from vuln_gap.reference import wilson

OUT = Path("results")
RAW = Path("data/raw")


def at_kev_shares(at_kev: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for group, d in at_kev.groupby("group"):
        d = d[d["kev_time"].notna()]
        for col in ["had_severity", "had_products", "had_severity_v3"]:
            k, n = int(d[col].sum()), len(d)
            lo, hi = wilson(k, n)
            rows.append(
                {"group": group, "field": col, "k": k, "n": n, "share": k / n, "lo": lo, "hi": hi}
            )
    return pd.DataFrame(rows)


def kev_to_products(at_kev: pd.DataFrame) -> pd.DataFrame:
    """For KEV CVEs with no NVD CPE configuration at KEV entry: how long NIST took."""
    d = at_kev[(at_kev["had_products"] == 0) & at_kev["nist_products_hours"].notna()].copy()
    kev_day = d["kev_time"].dt.normalize()
    cpe_day = (d["kev_time"] + pd.to_timedelta(d["nist_products_hours"], unit="h")).dt.normalize()
    # Business days between the two dates, Monday to Friday, no holidays.
    d["business_days"] = np.busday_count(
        kev_day.to_numpy().astype("datetime64[D]"), cpe_day.to_numpy().astype("datetime64[D]")
    )
    rows = []
    for group, g in d.groupby("group"):
        h = g["nist_products_hours"]
        rows.append(
            {
                "group": group,
                "n": len(g),
                "median_hours": h.median(),
                "p90_hours": h.quantile(0.9),
                "max_hours": h.max(),
                "over_24h": int((h > 24).sum()),
                "over_1_business_day": int((g["business_days"] > 1).sum()),
            }
        )
    return pd.DataFrame(rows)


def blind_window(at_kev: pd.DataFrame, published: pd.DataFrame) -> pd.DataFrame:
    """KEV CVEs that had no NVD CPE configuration until KEV entry."""
    d = at_kev[at_kev["had_products"] == 0].merge(published, on="cve")
    d["days_published_to_kev"] = (d["kev_time"] - d["published"]).dt.total_seconds() / 86400
    return d[["cve", "group", "published", "kev_time", "days_published_to_kev"]].sort_values(
        "days_published_to_kev", ascending=False
    )


def epss_before_kev(con) -> pd.DataFrame:
    d = con.sql(
        """SELECT "group", epss, percentile FROM epss_before_kev
           WHERE "group" IN ('kev_after', 'kev_before')"""
    ).df()
    rows = []
    for group, g in d.groupby("group"):
        s = g["epss"].dropna()
        rows.append(
            {
                "group": group,
                "n": len(g),
                "with_score": len(s),
                "median_epss": s.median(),
                "median_percentile": g["percentile"].median(),
                "share_epss_ge_0.1": (s >= 0.1).mean(),
            }
        )
    return pd.DataFrame(rows)


def epss_lag(con) -> pd.DataFrame:
    """Days from publication to the first EPSS score, for CVEs published after the policy."""
    d = con.sql(
        """SELECT s."group", datediff('day', p.published::DATE, e.first_day) AS days
           FROM study s JOIN published p USING (cve) LEFT JOIN epss_first e USING (cve)
           WHERE s.period = 'post'"""
    ).df()
    return pd.DataFrame(
        [
            {
                "n": len(d),
                "never_scored": int(d["days"].isna().sum()),
                "median_days": d["days"].median(),
                "p90_days": d["days"].quantile(0.9),
            }
        ]
    )


def kev_clock(con) -> pd.DataFrame:
    """Days between CISA's catalog date and the KEV event in the NVD history."""
    d = con.sql(
        """SELECT datediff('day', s.kev_added, a.kev_time::DATE) AS lag_days
           FROM at_kev a JOIN study s USING (cve)"""
    ).df()
    return d["lag_days"].value_counts().sort_index().rename_axis("lag_days").reset_index()


def never_kev_by_month(times: pd.DataFrame, published: pd.DataFrame) -> pd.DataFrame:
    """Share of the random sample still without an NVD CPE configuration, by month."""
    t = times[times["group"].str.startswith("never_kev") & (times["field"] == "products")]
    t = t.merge(published, on="cve")
    t["month"] = t["published"].dt.strftime("%Y-%m")
    rows = []
    for month, g in t.groupby("month"):
        tab = survival.share_without(g.assign(group=month), "products", month).set_index("day")
        follow_up = g["days"].max()
        rows.append(
            {
                "month": month,
                "n": len(g),
                "max_follow_up_days": follow_up,
                "without_day7": tab.loc[7, "without"],
                "without_day30": tab.loc[30, "without"] if follow_up >= 30 else np.nan,
            }
        )
    return pd.DataFrame(rows)


def nvd_status(study: pd.DataFrame) -> pd.DataFrame:
    listed = cve_list()[["cve", "nvd_status"]]
    d = study[study["group"] == "never_kev"].merge(listed, on="cve")
    return pd.crosstab(d["period"], d["nvd_status"], normalize="index").round(3).reset_index()


def history_vs_current(con) -> pd.DataFrame:
    """Compare what the history says was added with what the current record holds."""
    rows = []
    for f in sorted((RAW / "nvd_cves").glob("*.json")):
        for v in json.loads(f.read_text())["vulnerabilities"]:
            c = v["cve"]
            rows.append(
                {
                    "cve": c["id"],
                    "now_severity": any(k.startswith("cvssMetric") for k in c.get("metrics", {})),
                    "now_products": bool(c.get("configurations")),
                }
            )
    now = pd.DataFrame(rows).drop_duplicates("cve")
    hist = con.sql(
        """SELECT s.cve,
                  count(*) FILTER (WHERE fa.field = 'severity') > 0 AS hist_severity,
                  count(*) FILTER (WHERE fa.field = 'products') > 0 AS hist_products
           FROM study s LEFT JOIN first_any fa USING (cve)
           WHERE s."group" != 'kev_old' GROUP BY s.cve"""
    ).df()
    d = hist.merge(now, on="cve")
    out = []
    for field in ["severity", "products"]:
        h, n = d[f"hist_{field}"], d[f"now_{field}"]
        out.append(
            {
                "field": field,
                "cves": len(d),
                "both": int((h & n).sum()),
                "neither": int((~h & ~n).sum()),
                "history_only": int((h & ~n).sum()),
                "current_only": int((~h & n).sum()),
            }
        )
    return pd.DataFrame(out)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "logrank.csv").unlink(missing_ok=True)
    con = duckdb.connect()
    con.execute(Path("sql/analysis.sql").read_text()).fetchall()
    study = con.sql("SELECT * FROM study").df()
    published = con.sql("SELECT * FROM published").df()
    times = con.sql("SELECT * FROM times").df().merge(study[["cve", "period"]], on="cve")
    # The random sample is split by publication period: before and after 15 April.
    is_control = times["group"] == "never_kev"
    times.loc[is_control, "group"] = "never_kev_" + times.loc[is_control, "period"]

    at_kev = con.sql(
        """SELECT a.*,
                  CASE WHEN a.kev_time IS NOT NULL THEN
                       coalesce(v3.first_v3 < a.kev_time, false)::INT END AS had_severity_v3
           FROM at_kev a
           LEFT JOIN (SELECT cve, min(created) AS first_v3 FROM events
                      WHERE action = 'Added' AND type IN ('CVSS V3', 'CVSS V3.1')
                      GROUP BY cve) v3 USING (cve)"""
    ).df()

    at_kev_shares(at_kev).to_csv(OUT / "at_kev_shares.csv", index=False)
    kev_to_products(at_kev).to_csv(OUT / "kev_to_products.csv", index=False)
    blind_window(at_kev, published).to_csv(OUT / "kev_blind_window.csv", index=False)
    epss_before_kev(con).to_csv(OUT / "epss_before_kev.csv", index=False)
    epss_lag(con).to_csv(OUT / "epss_lag.csv", index=False)
    kev_clock(con).to_csv(OUT / "kev_clock.csv", index=False)
    never_kev_by_month(times, published).to_csv(OUT / "never_kev_by_month.csv", index=False)
    nvd_status(study).to_csv(OUT / "never_kev_nvd_status.csv", index=False)
    history_vs_current(con).to_csv(OUT / "history_vs_current.csv", index=False)

    curves = pd.concat(
        survival.share_without(times, f, g)
        for f in ["severity", "products"]
        for g in [*survival.GROUP_LABELS, "kev_before"]
    )
    curves.to_csv(OUT / "share_without.csv", index=False)
    survival.figure(times, str(OUT / "km.png"))


if __name__ == "__main__":
    main()
