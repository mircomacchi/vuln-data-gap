"""Download the public sources used in the study.

Every download is cached under data/raw, so a run can be stopped and restarted.
Nothing in data/ is committed: running the commands again rebuilds it.

Usage: uv run python -m vuln_gap.download <step>
Steps, in order: kev, cves, sample, history, epss, ghsa, euvd.

This product uses the NVD API but is not endorsed or certified by the NVD.
"""

import gzip
import io
import json
import os
import sys
import time
import zipfile
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import requests

RAW = Path("data/raw")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_HISTORY = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
OSV_GHSA_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/enisaid"

POLICY_DATE = date(2026, 4, 15)
STUDY_START = date(2026, 1, 1)
SAMPLE_SIZE = 2000
SEED = 20261216

SESSION = requests.Session()
SESSION.headers["User-Agent"] = "vuln-data-gap research script"


def _nvd_pause() -> float:
    # NVD allows 5 requests per 30 s without a key and 50 with one.
    return 0.7 if os.environ.get("NVD_API_KEY") else 6.5


def get_json(url: str, params: dict | None = None, nvd: bool = False, tries: int = 5) -> dict:
    headers = {}
    if nvd and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    status = None
    for attempt in range(tries):
        try:
            r = SESSION.get(url, params=params, headers=headers, timeout=60)
            status = r.status_code
            if status == 200:
                return r.json()
            if status == 404 and not nvd:
                return {}
            # The NVD answers 200 for a CVE without changes, so a 404 there is an error.
            # Saving it would make the CVE look as if it had never been enriched.
            if status == 404:
                break
        except requests.RequestException:
            pass
        time.sleep(10 * (attempt + 1))
    raise RuntimeError(f"failed (last HTTP status {status}): {url} {params}")


def save(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj))
    tmp.rename(path)


# --- KEV -------------------------------------------------------------------


def kev() -> None:
    data = get_json(KEV_URL)
    data["fetched_at"] = datetime.now(UTC).isoformat()
    save(RAW / "kev.json", data)
    print(f"KEV {data['catalogVersion']}: {len(data['vulnerabilities'])} entries")


# --- NVD: all CVEs published since STUDY_START ---------------------------------


def cves(end: date | None = None) -> None:
    """List CVEs published since STUDY_START, in windows of at most 120 days."""
    end = end or datetime.now(UTC).date()
    start = STUDY_START
    while start <= end:
        stop = min(start + timedelta(days=110), end + timedelta(days=1))
        index, total = 0, None
        while total is None or index < total:
            out = RAW / "nvd_cves" / f"{start}_{index:06d}.json"
            if out.exists():
                page = json.loads(out.read_text())
            else:
                params = {
                    "pubStartDate": f"{start}T00:00:00.000Z",
                    "pubEndDate": f"{stop}T00:00:00.000Z",
                    "startIndex": index,
                    "resultsPerPage": 2000,
                }
                page = get_json(NVD_CVES, params, nvd=True)
                page["fetched_at"] = datetime.now(UTC).isoformat()
                save(out, page)
                time.sleep(_nvd_pause())
            total = page["totalResults"]
            index += page["resultsPerPage"] or 2000
            print(f"{start} {min(index, total)}/{total}", flush=True)
        start = stop


def cve_list() -> pd.DataFrame:
    """One row per CVE published since STUDY_START: id, publication time, NVD status."""
    rows = []
    for f in sorted((RAW / "nvd_cves").glob("*.json")):
        for v in json.loads(f.read_text())["vulnerabilities"]:
            c = v["cve"]
            rows.append((c["id"], c["published"], c.get("vulnStatus")))
    df = pd.DataFrame(rows, columns=["cve", "published", "nvd_status"])
    return df.drop_duplicates("cve")


# --- Study groups --------------------------------------------------------------


def sample() -> None:
    """Assign each studied CVE to a group and save data/study_cves.csv.

    All groups are defined by NVD publication date:
    - kev_after: published on or after POLICY_DATE, added to KEV in the study period.
    - kev_before: published in 2026 and added to KEV before POLICY_DATE.
    - kev_mixed: published in 2026 before POLICY_DATE, added to KEV on or after it.
    - kev_old: added to KEV in the study period but published before 2026 (left out).
    - never_kev: random sample of the other CVEs published since STUDY_START.
    period says whether the CVE was published before or after POLICY_DATE.
    """
    kev_rows = pd.DataFrame(json.loads((RAW / "kev.json").read_text())["vulnerabilities"])
    kev_rows = kev_rows[["cveID", "dateAdded"]].rename(columns={"cveID": "cve"})
    kev_rows["kev_added"] = pd.to_datetime(kev_rows["dateAdded"]).dt.date
    kev_rows = kev_rows[kev_rows["kev_added"] >= STUDY_START]

    listed = cve_list()
    pub = pd.to_datetime(listed.set_index("cve")["published"]).dt.date
    kev_pub = kev_rows["cve"].map(pub)
    in_2026 = kev_pub.notna()
    pub_after = in_2026 & (kev_pub.fillna(STUDY_START) >= POLICY_DATE)
    kev_after_date = kev_rows["kev_added"] >= POLICY_DATE
    kev_rows["group"] = np.select(
        [pub_after, in_2026 & ~kev_after_date, in_2026 & kev_after_date],
        ["kev_after", "kev_before", "kev_mixed"],
        default="kev_old",
    )

    listed["month"] = listed["published"].str[:7]
    pool = listed[~listed["cve"].isin(kev_rows["cve"])]
    pool = pool[pool["nvd_status"] != "Rejected"]
    # Proportional allocation by publication month, fixed seed.
    share = pool["month"].value_counts(normalize=True)
    parts = []
    rng = np.random.default_rng(SEED)
    for month, p in share.sort_index().items():
        n = round(p * SAMPLE_SIZE)
        candidates = pool[pool["month"] == month]
        idx = rng.choice(len(candidates), size=min(n, len(candidates)), replace=False)
        parts.append(candidates.iloc[np.sort(idx)])
    control = pd.concat(parts)[["cve"]].assign(group="never_kev", kev_added=pd.NaT)

    out = pd.concat([kev_rows[["cve", "group", "kev_added"]], control], ignore_index=True)
    out_pub = out["cve"].map(pub)
    out["period"] = np.where(
        out_pub.isna(), "", np.where(out_pub.fillna(STUDY_START) >= POLICY_DATE, "post", "pre")
    )
    out.to_csv("data/study_cves.csv", index=False)
    print(out["group"].value_counts().to_string())


def study_cves() -> pd.DataFrame:
    return pd.read_csv("data/study_cves.csv")


# --- NVD change history -------------------------------------------------------


def history() -> None:
    todo = study_cves()["cve"].tolist()
    for i, cve in enumerate(todo, 1):
        out = RAW / "nvd_history" / f"{cve}.json"
        if out.exists():
            continue
        data = get_json(NVD_HISTORY, {"cveId": cve}, nvd=True)
        if "cveChanges" not in data:
            raise RuntimeError(f"no change history in the NVD answer for {cve}")
        data["fetched_at"] = datetime.now(UTC).isoformat()
        save(out, data)
        if i % 50 == 0:
            print(f"history {i}/{len(todo)}", flush=True)
        time.sleep(_nvd_pause())
    print("history done")


# --- EPSS ----------------------------------------------------------------------


def epss(end: date | None = None) -> None:
    """Keep, for each day, the EPSS scores of the studied CVEs only."""
    wanted = set(study_cves()["cve"])
    end = end or datetime.now(UTC).date()
    day = STUDY_START
    while day <= end:
        out = RAW / "epss" / f"{day}.parquet"
        if not out.exists():
            r = SESSION.get(EPSS_URL.format(day=day), timeout=120)
            if r.status_code == 200:
                text = gzip.decompress(r.content).decode()
                df = pd.read_csv(io.StringIO(text), comment="#")
                df = df[df["cve"].isin(wanted)].assign(day=day)
                out.parent.mkdir(parents=True, exist_ok=True)
                df.to_parquet(out, index=False)
            else:
                print(f"EPSS {day}: HTTP {r.status_code}")
        day += timedelta(days=1)
    print("epss done")


# --- GitHub Advisory Database (through OSV) -----------------------------------

ECOSYSTEMS = [
    "PyPI", "npm", "Maven", "Go", "NuGet", "RubyGems", "crates.io", "Packagist",
    "Pub", "Hex", "SwiftURL", "GitHub Actions",
]  # fmt: skip


def ghsa() -> None:
    """Keep GitHub advisories (GHSA-*) that name a studied CVE."""
    wanted = set(study_cves()["cve"])
    rows = []
    for eco in ECOSYSTEMS:
        r = SESSION.get(OSV_GHSA_ZIP.format(eco=eco.replace(" ", "%20")), timeout=300)
        if r.status_code != 200:
            print(f"OSV {eco}: HTTP {r.status_code}")
            continue
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            for name in z.namelist():
                if not name.startswith("GHSA-"):
                    continue
                rec = json.loads(z.read(name))
                for alias in rec.get("aliases", []):
                    if alias in wanted:
                        rows.append(
                            {
                                "cve": alias,
                                "ghsa": rec["id"],
                                "ecosystem": eco,
                                "published": rec.get("published"),
                                "modified": rec.get("modified"),
                                "reviewed_at": rec.get("database_specific", {}).get(
                                    "github_reviewed_at"
                                ),
                                "severity": rec.get("database_specific", {}).get("severity"),
                                "n_affected": len(rec.get("affected", [])),
                            }
                        )
        print(f"OSV {eco}: {len(rows)} matches so far", flush=True)
    out = pd.DataFrame(rows).drop_duplicates(["cve", "ghsa"])
    out.to_parquet(RAW / "ghsa.parquet", index=False)
    print(f"ghsa done: {len(out)} rows")


# --- EUVD ------------------------------------------------------------------------


def euvd() -> None:
    todo = study_cves()["cve"].tolist()
    for i, cve in enumerate(todo, 1):
        out = RAW / "euvd" / f"{cve}.json"
        if out.exists():
            continue
        data = get_json(EUVD_URL, {"id": cve})
        data = data if isinstance(data, dict) else {}
        data["fetched_at"] = datetime.now(UTC).isoformat()
        save(out, data)
        if i % 100 == 0:
            print(f"euvd {i}/{len(todo)}", flush=True)
        time.sleep(1.0)
    print("euvd done")


STEPS = {
    "kev": kev,
    "cves": cves,
    "sample": sample,
    "history": history,
    "epss": epss,
    "ghsa": ghsa,
    "euvd": euvd,
}

if __name__ == "__main__":
    for step in sys.argv[1:]:
        STEPS[step]()
