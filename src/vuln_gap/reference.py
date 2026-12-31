"""Independent Python computation of the study tables.

The main analysis is written in SQL (sql/*.sql). This module computes the same tables
from the raw files with pandas only, so that tests can check the SQL against it.
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd

RAW = Path("data/raw")
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
# CISA's own account. It files the KEV update events, but CISA also uses it as a CNA
# when it publishes CVEs, so the role is read from the event name, not from this ID.
CISA_CNA = "9119a7d8-5eab-497f-8521-727c672e3725"
NIST = "nvd@nist.gov"
KEV_EVENT = "CVE CISA KEV Update"


def source_kind(source_id: str | None, event_name: str | None = None) -> str:
    if event_name == KEV_EVENT:
        return "KEV"
    if source_id == NIST:
        return "NIST"
    if source_id == CISA_ADP:
        return "CISA-ADP"
    return "CNA"


def field_of(detail_type: str | None) -> str | None:
    if detail_type is None:
        return None
    if detail_type.startswith("CVSS"):
        return "severity"
    if detail_type == "CPE Configuration":
        return "products"
    return None


def events_from_file(path: Path) -> pd.DataFrame:
    """Events of one history file, keyed by the requested CVE (the file name).

    NVD sometimes files one KEV update event for a whole batch under another CVE's
    cveId, so the cveId inside the record is kept only as a check (column record_cve).
    """
    data = json.loads(path.read_text())
    rows = []
    for item in data.get("cveChanges", []):
        ch = item["change"]
        for d in ch.get("details", []):
            rows.append(
                {
                    "cve": path.stem,
                    "record_cve": ch["cveId"],
                    "created": ch["created"],
                    "event_name": ch["eventName"],
                    "source_id": ch.get("sourceIdentifier"),
                    "action": d.get("action"),
                    "type": d.get("type"),
                    "fetched_at": data["fetched_at"],
                }
            )
    return pd.DataFrame(rows)


def events(history_dir: Path = RAW / "nvd_history") -> pd.DataFrame:
    frames = [events_from_file(p) for p in sorted(history_dir.glob("*.json"))]
    df = pd.concat([f for f in frames if len(f)], ignore_index=True)
    df["created"] = pd.to_datetime(df["created"])
    df["fetched_at"] = pd.to_datetime(df["fetched_at"]).dt.tz_localize(None)
    df["source_kind"] = [
        source_kind(s, e) for s, e in zip(df["source_id"], df["event_name"], strict=True)
    ]
    df["field"] = df["type"].map(field_of)
    return df


def first_seen(ev: pd.DataFrame) -> pd.DataFrame:
    added = ev[(ev["action"] == "Added") & ev["field"].notna()]
    return (
        added.groupby(["cve", "field", "source_kind"], as_index=False)["created"]
        .min()
        .rename(columns={"created": "first_time"})
    )


def first_any(fs: pd.DataFrame) -> pd.DataFrame:
    return fs.groupby(["cve", "field"], as_index=False)["first_time"].min()


def fetched_times(history_dir: Path = RAW / "nvd_history") -> pd.DataFrame:
    """Download time of every history file, also for files with no events."""
    rows = [
        (p.stem, json.loads(p.read_text())["fetched_at"])
        for p in sorted(history_dir.glob("*.json"))
    ]
    df = pd.DataFrame(rows, columns=["cve", "fetched_at"])
    df["fetched_at"] = pd.to_datetime(df["fetched_at"]).dt.tz_localize(None)
    return df


def times(
    study: pd.DataFrame,
    published: pd.DataFrame,
    ev: pd.DataFrame,
    fetched: pd.DataFrame,
) -> pd.DataFrame:
    """Days from publication to first appearance of each field, censored at download time.

    CVEs published before 2026 (group kev_old) are left out.
    """
    fa = first_any(first_seen(ev))
    study = study[study["group"] != "kev_old"]
    grid = study[["cve", "group"]].merge(
        pd.DataFrame({"field": ["severity", "products"]}), how="cross"
    )
    df = grid.merge(fetched, on="cve").merge(published, on="cve", how="left")
    df = df.merge(fa, on=["cve", "field"], how="left")
    end = df["first_time"].fillna(df["fetched_at"])
    df["days"] = (end - df["published"]).dt.total_seconds() / 86400
    df["observed"] = df["first_time"].notna().astype(int)
    return df[["cve", "group", "field", "days", "observed"]]


KEV_GROUPS = ["kev_after", "kev_before", "kev_mixed"]


def kev_times(ev: pd.DataFrame) -> pd.DataFrame:
    """Time NVD recorded the KEV entry: the first 'CVE CISA KEV Update' event."""
    kev = ev[ev["event_name"] == KEV_EVENT]
    return (
        kev.groupby("cve", as_index=False)["created"].min().rename(columns={"created": "kev_time"})
    )


def at_kev(study: pd.DataFrame, ev: pd.DataFrame) -> pd.DataFrame:
    """State of each KEV CVE when NVD recorded its KEV entry.

    A field counts as present only if it was added strictly before the KEV event.
    had_* is missing (not 0) when no KEV event was found.
    """
    kev_groups = study[study["group"].isin(KEV_GROUPS)]
    kev_time = kev_times(ev)
    fs = first_seen(ev)
    fa = first_any(fs).pivot(index="cve", columns="field", values="first_time").reset_index()
    nist_products = fs[(fs["field"] == "products") & (fs["source_kind"] == "NIST")][
        ["cve", "first_time"]
    ].rename(columns={"first_time": "nist_products_time"})
    df = kev_groups.merge(kev_time, on="cve", how="left").merge(fa, on="cve", how="left")
    df = df.merge(nist_products, on="cve", how="left")
    for field in ["severity", "products"]:
        col = df[field] if field in df else pd.Series(pd.NaT, index=df.index)
        had = (col < df["kev_time"]).astype("Int64")
        df[f"had_{field}"] = had.mask(df["kev_time"].isna())
    delta = df["nist_products_time"] - df["kev_time"]
    df["nist_products_hours"] = delta.dt.total_seconds() / 3600
    return df[["cve", "group", "kev_time", "had_severity", "had_products", "nist_products_hours"]]


def kev_summary(ak: pd.DataFrame) -> pd.DataFrame:
    ak = ak[ak["kev_time"].notna()]
    out = ak.groupby("group").agg(
        n=("cve", "size"),
        severity=("had_severity", "mean"),
        products=("had_products", "mean"),
    )
    both = (ak["had_severity"] & ak["had_products"]).groupby(ak["group"]).mean()
    neither = ((1 - ak["had_severity"]) * (1 - ak["had_products"])).groupby(ak["group"]).mean()
    out["both"] = both
    out["neither"] = neither
    return out.reset_index()


def at_kev_sources(
    ak: pd.DataFrame, ev: pd.DataFrame, published: pd.DataFrame, ghsa: pd.DataFrame
) -> pd.DataFrame:
    """Which product data existed at KEV entry: NVD CPE, CNA "affected" list, GitHub advisory."""
    pub = published.set_index("cve")["published"]
    affected = ev[(ev["action"] == "Added") & (ev["type"] == "Affected")]
    affected = affected.groupby("cve")["created"].min()
    reviewed = pd.to_datetime(ghsa["reviewed_at"], utc=True).dt.tz_localize(None)
    reviewed = reviewed.groupby(ghsa["cve"]).min()
    d = ak[ak["kev_time"].notna()]
    return pd.DataFrame(
        {
            "cve": d["cve"],
            "group": d["group"],
            "published_with_field": d["cve"].map(pub) >= pd.Timestamp("2026-06-17"),
            "had_cpe": d["had_products"].astype(int),
            # A missing time compares as False, so "never added" counts as absent.
            "had_affected": (d["cve"].map(affected) < d["kev_time"]).astype(int),
            "had_ghsa": (d["cve"].map(reviewed) < d["kev_time"]).astype(int),
        }
    )


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    centre = (p + z**2 / (2 * n)) / (1 + z**2 / n)
    half = z * np.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / (1 + z**2 / n)
    return (max(0.0, centre - half), min(1.0, centre + half))
