-- Main analysis (DuckDB)
--
-- Run from the project root:
--   uv run python -c "import duckdb; con = duckdb.connect('data/vuln.duckdb'); con.execute(open('sql/analysis.sql').read()).fetchall()"


-- ============================================================================
-- Step 1: input tables
-- ============================================================================

CREATE OR REPLACE TABLE study AS
SELECT
    cve,
    "group",
    kev_added::DATE AS kev_added,
    period
FROM read_csv('data/study_cves.csv', header = true);

CREATE OR REPLACE TABLE kev AS
SELECT DISTINCT
    v.cveID AS cveID,
    v.dateAdded::DATE AS dateAdded
FROM (
    SELECT unnest(vulnerabilities) AS v
    FROM read_json('data/raw/kev.json')
);

-- One row per CVE: GROUP BY removes any duplicates between adjacent download windows.
CREATE OR REPLACE TABLE published AS
SELECT
    v.cve.id AS cve,
    min(v.cve.published::TIMESTAMP) AS published
FROM (
    SELECT unnest(vulnerabilities) AS v
    FROM read_json('data/raw/nvd_cves/*.json')
)
GROUP BY v.cve.id;

-- Check for step 1: number of rows in study
SELECT count(*) AS study_rows FROM study;


-- ============================================================================
-- Step 2: the events table
-- ============================================================================
-- Note on unnest(details): events without details (empty list) are dropped by unnest,
-- exactly as `for d in ch.get("details", [])` does in reference.py.
-- `fetched_at AT TIME ZONE 'UTC'` removes the time zone and keeps the UTC time,
-- in line with `created` and `published` (naive UTC) and `tz_localize(None)` in Python.

-- Revised on 17 December: the CVE is taken from the file name, not from change.cveId.
-- NVD sometimes files the KEV event of a whole batch under the cveId of another CVE
-- (e.g. the file of CVE-2026-136858 has a KEV event with cveId CVE-2026-147577).
-- record_cve keeps the original cveId, for checking only.
CREATE OR REPLACE TABLE events AS
SELECT
    regexp_extract(filename, '(CVE-[0-9]+-[0-9]+)\.json$', 1) AS cve,
    ch.change.cveId AS record_cve,
    ch.change.created::TIMESTAMP AS created,
    ch.change.eventName AS event_name,
    ch.change.sourceIdentifier AS source_id,
    d.action AS action,
    d.type AS type,
    (fetched_at AT TIME ZONE 'UTC') AS fetched_at
FROM (
    SELECT
        unnest(cveChanges) AS ch,
        fetched_at,
        filename
    FROM read_json('data/raw/nvd_history/*.json', filename = true, union_by_name = true)
),
LATERAL (
    SELECT unnest(ch.change.details) AS d
);

-- Check for step 2: at least 7 distinct events for CVE-2026-142119
SELECT count(DISTINCT created) AS cve_2026_142119_events
FROM events
WHERE cve = 'CVE-2026-142119';


-- ============================================================================
-- Step 3: type of source
-- ============================================================================

ALTER TABLE events ADD COLUMN IF NOT EXISTS source_kind VARCHAR;

-- Revised on 17 December: 9119a7d8-... is CISA's account. It files the KEV events,
-- but CISA also uses it as a CNA when it publishes a CVE. The role is therefore read
-- from the event name, not from the source ID.
UPDATE events
SET source_kind = CASE
    WHEN event_name = 'CVE CISA KEV Update' THEN 'KEV'
    WHEN source_id = 'nvd@nist.gov' THEN 'NIST'
    WHEN source_id = '134c704f-9b21-4f2e-91b3-4a467353bcc0' THEN 'CISA-ADP'
    ELSE 'CNA'
END;


-- ============================================================================
-- Step 4: first time each field appears
-- ============================================================================

CREATE OR REPLACE TABLE first_seen AS
SELECT
    cve,
    CASE
        WHEN type LIKE 'CVSS%' THEN 'severity'
        WHEN type = 'CPE Configuration' THEN 'products'
    END AS field,
    source_kind,
    min(created) AS first_time
FROM events
WHERE action = 'Added'
  AND (type LIKE 'CVSS%' OR type = 'CPE Configuration')
GROUP BY cve, field, source_kind;

CREATE OR REPLACE VIEW first_any AS
SELECT
    cve,
    field,
    min(first_time) AS first_time
FROM first_seen
GROUP BY cve, field;


-- ============================================================================
-- Step 5: times and censoring
-- ============================================================================
-- Notes:
-- - `fetched` reads `fetched_at` directly from the `data/raw/nvd_history/*.json` files
--   (not from `events`), so a CVE with a history file but no rows in `events`
--   (e.g. empty `details` or `cveChanges`) stays in `times` as censored (`observed = 0`).
-- - The `kev_old` group (CVEs published before 2026, not in `nvd_cves`) is excluded
--   explicitly instead of disappearing through an inner JOIN on `published`.

CREATE OR REPLACE TABLE times AS
WITH fields AS (
    SELECT unnest(['severity', 'products']) AS field
),
fetched AS (
    SELECT
        regexp_extract(filename, '(CVE-[0-9]+-[0-9]+)\.json$', 1) AS cve,
        max(fetched_at AT TIME ZONE 'UTC') AS fetched_at
    FROM read_json('data/raw/nvd_history/*.json', filename = true, union_by_name = true)
    GROUP BY 1
)
SELECT
    s.cve,
    s."group",
    f.field,
    epoch(coalesce(fa.first_time, ft.fetched_at) - p.published) / 86400.0 AS days,
    CASE WHEN fa.first_time IS NOT NULL THEN 1 ELSE 0 END AS observed
FROM study s
CROSS JOIN fields f
JOIN fetched ft ON ft.cve = s.cve
LEFT JOIN published p ON p.cve = s.cve
LEFT JOIN first_any fa ON fa.cve = s.cve AND fa.field = f.field
WHERE s."group" != 'kev_old';

-- Check for step 5: any negative values of days
SELECT *
FROM times
WHERE days < 0
ORDER BY days;

-- Check for step 5: number of CVEs in study and in times, by group
SELECT
    s."group",
    count(DISTINCT s.cve) AS study_cves,
    count(DISTINCT t.cve) AS times_cves,
    count(t.cve) AS times_rows
FROM study s
LEFT JOIN times t ON t.cve = s.cve
GROUP BY s."group"
ORDER BY s."group";


-- ============================================================================
-- Step 6: state at KEV entry
-- ============================================================================

CREATE OR REPLACE TABLE at_kev AS
WITH kev_time AS (
    SELECT
        cve,
        min(created) AS kev_time
    FROM events
    WHERE event_name = 'CVE CISA KEV Update'
    GROUP BY cve
),
nist_products AS (
    SELECT
        cve,
        first_time AS nist_products_time
    FROM first_seen
    WHERE field = 'products'
      AND source_kind = 'NIST'
)
SELECT
    s.cve,
    s."group",
    kt.kev_time,
    -- Revised on 17 December: without a KEV event the result stays NULL instead of 0.
    CASE WHEN kt.kev_time IS NOT NULL THEN
        max(CASE WHEN fa.field = 'severity' AND fa.first_time < kt.kev_time THEN 1 ELSE 0 END)
    END AS had_severity,
    CASE WHEN kt.kev_time IS NOT NULL THEN
        max(CASE WHEN fa.field = 'products' AND fa.first_time < kt.kev_time THEN 1 ELSE 0 END)
    END AS had_products,
    epoch(any_value(np.nist_products_time) - kt.kev_time) / 3600.0 AS nist_products_hours
FROM study s
LEFT JOIN kev_time kt ON kt.cve = s.cve
LEFT JOIN first_any fa ON fa.cve = s.cve
LEFT JOIN nist_products np ON np.cve = s.cve
WHERE s."group" IN ('kev_after', 'kev_before', 'kev_mixed')
GROUP BY s.cve, s."group", kt.kev_time;

-- Check for step 6: every KEV CVE must have a KEV event (expected: 0 rows)
SELECT cve, "group" FROM at_kev WHERE kev_time IS NULL;

-- Summary by group (shares 0..1 and percentages, in line with reference.kev_summary)
SELECT
    "group",
    count(*) AS n,
    avg(had_severity) AS severity_share,
    round(100.0 * avg(had_severity), 1) AS severity_pct,
    avg(had_products) AS products_share,
    round(100.0 * avg(had_products), 1) AS products_pct,
    avg(CASE WHEN had_severity = 1 AND had_products = 1 THEN 1 ELSE 0 END) AS both_share,
    round(100.0 * avg(CASE WHEN had_severity = 1 AND had_products = 1 THEN 1 ELSE 0 END), 1) AS both_pct,
    avg(CASE WHEN had_severity = 0 AND had_products = 0 THEN 1 ELSE 0 END) AS neither_share,
    round(100.0 * avg(CASE WHEN had_severity = 0 AND had_products = 0 THEN 1 ELSE 0 END), 1) AS neither_pct
FROM at_kev
WHERE kev_time IS NOT NULL
GROUP BY "group"
ORDER BY "group";


-- ============================================================================
-- Step 7: EPSS
-- ============================================================================

CREATE OR REPLACE TABLE epss_first AS
SELECT
    cve,
    min(day) AS first_day,
    arg_min(epss, day) AS first_epss,
    arg_min(percentile, day) AS first_percentile
FROM read_parquet('data/raw/epss/*.parquet')
GROUP BY cve;

CREATE OR REPLACE TABLE epss_before_kev AS
SELECT
    s.cve,
    s."group",
    s.kev_added,
    e.day AS epss_day,
    e.epss,
    e.percentile
FROM study s
LEFT JOIN read_parquet('data/raw/epss/*.parquet') e
    ON e.cve = s.cve
   AND e.day = s.kev_added - INTERVAL 1 DAY
WHERE s."group" IN ('kev_after', 'kev_before', 'kev_mixed', 'kev_old');


-- ============================================================================
-- Step 8: GitHub Advisory
-- ============================================================================

CREATE OR REPLACE TABLE ghsa_first AS
SELECT
    cve,
    min(reviewed_at::TIMESTAMPTZ AT TIME ZONE 'UTC') AS first_reviewed_at
FROM read_parquet('data/raw/ghsa.parquet')
WHERE reviewed_at IS NOT NULL
GROUP BY cve;

-- Comparison with the first NVD severity score, limited to the CVEs in study.
-- hours_diff > 0: GHSA came before NVD (by N hours).
-- hours_diff < 0: NVD came before GHSA.
CREATE OR REPLACE VIEW ghsa_vs_nvd_severity AS
SELECT
    g.cve,
    s."group",
    g.first_reviewed_at AS ghsa_time,
    fa.first_time AS nvd_severity_time,
    CASE
        WHEN fa.first_time IS NULL THEN 'only_ghsa'
        WHEN g.first_reviewed_at < fa.first_time THEN 'GHSA'
        WHEN fa.first_time < g.first_reviewed_at THEN 'NVD'
        ELSE 'same'
    END AS faster_source,
    epoch(fa.first_time - g.first_reviewed_at) / 3600.0 AS hours_diff
FROM ghsa_first g
JOIN study s ON s.cve = g.cve
LEFT JOIN first_any fa
    ON fa.cve = g.cve
   AND fa.field = 'severity';

-- Summary by group with the median (the mean is dominated by a few old CVEs)
SELECT
    "group",
    count(*) AS n_ghsa,
    count(nvd_severity_time) AS n_with_nvd,
    count(*) FILTER (WHERE faster_source = 'GHSA') AS ghsa_faster,
    count(*) FILTER (WHERE faster_source = 'NVD') AS nvd_faster,
    count(*) FILTER (WHERE faster_source = 'only_ghsa') AS only_ghsa,
    round(median(hours_diff), 2) AS median_hours_diff
FROM ghsa_vs_nvd_severity
GROUP BY "group"
ORDER BY "group";


-- ============================================================================
-- Step 9: other product data at KEV entry
-- ============================================================================
-- Added on 31 December, after the first results were published.
-- Since 17 June 2026 the NVD also shows the "affected" list written by the CNA. It is not
-- in CPE form. The history gives the time it was added, not what it contained.
-- CVEs published earlier got the field in one bulk update (first events on 16 June, UTC),
-- so for them the time says when the NVD added the field, not when the CNA wrote the list.

CREATE OR REPLACE TABLE first_affected AS
SELECT cve, min(created) AS first_time
FROM events
WHERE action = 'Added' AND type = 'Affected'
GROUP BY cve;

CREATE OR REPLACE TABLE at_kev_sources AS
SELECT
    k.cve,
    k."group",
    p.published >= TIMESTAMP '2026-06-17' AS published_with_field,
    k.had_products AS had_cpe,
    coalesce(a.first_time < k.kev_time, false)::INT AS had_affected,
    coalesce(g.first_reviewed_at < k.kev_time, false)::INT AS had_ghsa
FROM at_kev k
JOIN published p ON p.cve = k.cve
LEFT JOIN first_affected a ON a.cve = k.cve
LEFT JOIN ghsa_first g ON g.cve = k.cve
WHERE k.kev_time IS NOT NULL;

-- Random sample: was a reviewed GitHub advisory there before the first NVD CPE configuration?
-- CVEs still without a CPE configuration at download count as "GitHub first".
CREATE OR REPLACE VIEW ghsa_vs_products AS
SELECT
    s.cve,
    s.period,
    g.first_reviewed_at IS NOT NULL AS has_ghsa,
    fa.first_time IS NULL AS no_cpe_at_download,
    g.first_reviewed_at IS NOT NULL
        AND (fa.first_time IS NULL OR g.first_reviewed_at < fa.first_time) AS ghsa_first
FROM study s
LEFT JOIN ghsa_first g ON g.cve = s.cve
LEFT JOIN first_any fa ON fa.cve = s.cve AND fa.field = 'products'
WHERE s."group" = 'never_kev';
