# vuln-data-gap

## In short

Every year tens of thousands of security flaws are found in software. Each one gets a public ID. A US government database, the NVD, then adds two things that companies need to protect themselves: how serious the flaw is, and which products it affects. Without the list of products, a company's tools cannot tell whether it is exposed.

There are now too many flaws for the NVD to handle them all. Since April 2026 it fills in the data quickly only for flaws that attackers are already known to use. The others wait, often for months.

This project measures how long flaws stay without these data, using public records for every flaw in the study. The main findings so far:

- Once a flaw is known to be used by attackers, the NVD usually adds the product list within a few hours.
- Before that point, most of these flaws had no product list at all. For 143 of 202 flaws, the list arrived only after attackers were known to use them.
- For flaws that attackers are not known to use, waits got longer after the change. Two thirds still had no product list a month after publication, against about one third before.

The details, the numbers and their limits are below.

## What is measured

Since 15 April 2026 NIST enriches CVEs in the CISA Known Exploited Vulnerabilities (KEV) catalog within one business day, plus federal and critical software. All other CVEs get the lowest priority. This project uses the NVD change history to measure what that means for CVEs published in 2026. It looks at two fields:

- **Severity score:** any CVSS score in the NVD record, from any source (CNA, CISA's ADP, or NIST). Under the new policy NIST does not routinely add its own score when the CNA has given one, so "any source" is what a defender sees.
- **NVD CPE configuration:** the list of affected products in CPE form that the NVD adds. In this data only NIST adds it. CNA "affected" product data, purl and OSV ranges are not counted, so a CVE without a CPE configuration is not always invisible to every tool.

The study plan and the list of changes made after the first run are in [PROTOCOL.md](PROTOCOL.md).

## Results

The data were downloaded on 16 December 2026: 2,345 CVEs. A review on 17 December found a bug in how the KEV entry time was read. The numbers below are after the fix.

30 CVEs were then compared with the change history shown on the NVD website: 26 drawn at random within the groups and 4 chosen because they were unusual cases. Publication date, first severity score and its source, first CPE configuration and KEV entry matched for all 30 (`checks/manual_check_30.csv`). This checks that the history was read correctly. It does not check whether the NVD history itself is complete.

### 1. NIST meets the one business day target for KEV CVEs

143 of the 202 KEV CVEs published after 15 April had no NVD CPE configuration when NVD recorded their KEV entry. For these, NIST added it a median of 2.8 hours after KEV entry (90th percentile 20 hours, maximum 69 hours). 10 took more than 24 hours. 2 took more than one business day, counting weekdays only and ignoring US holidays.

For KEV CVEs published and added to KEV before 15 April (28 without CPE at KEV entry), the median was 14 hours.

### 2. Before KEV entry there is a blind window

For those 143 CVEs, the NVD had no CPE configuration from publication until KEV entry. The median time from publication to KEV entry was 1.2 days. 36 CVEs waited more than 7 days, and the 90th percentile was 19 days. The full list is in `results/kev_blind_window.csv`.

On the day of KEV entry (202 CVEs published after 15 April):

| | CVEs | Share | 95% interval |
|---|---|---|---|
| Had a severity score, any CVSS version | 200 | 99% | 96 to 100% |
| Had a CVSS v3.x score | 166 | 82% | 76 to 87% |
| Had an NVD CPE configuration | 59 | 29% | 23 to 36% |

The first severity score came from the CNA for 179 of the 202 CVEs, from CISA's ADP for 21, and from NIST for 2. The gap between "any version" and "v3.x" matters because some CNAs now give only a CVSS v4.0 score, and many scanners still read v3.1.

### 3. Outside KEV, enrichment slowed after the policy

Share of the random sample of CVEs not in KEV that still had no NVD CPE configuration (Kaplan-Meier, censored at the download date):

| Published | n | Day 7 | Day 30 | Day 90 |
|---|---|---|---|---|
| Before 15 April | 306 | 59% | 36% | 30% |
| After 15 April | 1,695 | 80% | 67% | 64% |

By month, the share still without a CPE configuration at day 7 was 49 to 57% for CVEs published in February to April, and 89 to 92% for October and November (`results/never_kev_by_month.csv`). At download, 40% of the post-policy sample had NVD status "Deferred", against 28% before. Deferred records may never be enriched.

This is a before and after comparison, not a controlled one. The number of new CVEs kept rising during the year, and later months have shorter follow-up.

![Kaplan-Meier curves](results/km.png)

The red curve (KEV CVEs) is shown for reference only. A CVE is in that group because it entered KEV, and entering KEV is what makes NIST enrich it. The gap between the red and dark grey curves is therefore built in by how the groups are defined, and it says nothing on its own about the policy. Before KEV entry, KEV CVEs were also enriched faster than other CVEs, which suggests they differ in other ways too (for example, more widely used vendors).

### 4. EPSS gave little warning

78 of the 202 KEV CVEs had no EPSS score the day before CISA added them to KEV. All 78 were published that day or later. EPSS scores a new CVE one day after publication (median and 90th percentile, 1,897 CVEs published after 15 April; 3 never scored). For the 124 KEV CVEs that had a score, the median EPSS the day before KEV entry was 0.006 (median percentile 0.45). 9% had a score of 0.1 or more.

## Groups

All groups are defined by NVD publication date.

- `kev_after` (202): published on or after 15 April 2026, added to KEV later.
- `kev_before` (41): published in 2026 and added to KEV before 15 April.
- `kev_mixed` (18): published before 15 April, added to KEV after it. Reported in the tables, left out of the comparisons.
- `kev_old` (83): added to KEV in 2026 but published earlier. Left out.
- `never_kev` (2,001): random sample of the other CVEs published in 2026, in proportion to each month (seed 20261216, rejected CVEs excluded). Split into before (306) and after (1,695) 15 April.

## How to run

Requires [uv](https://docs.astral.sh/uv/). An NVD API key is optional. Without one the history download takes about four hours. With one, set it yourself as the `NVD_API_KEY` environment variable.

```bash
uv sync
uv run python -m vuln_gap.download kev cves sample history epss ghsa euvd
uv run python -m vuln_gap.report
uv run pytest -q
```

The downloads are cached in `data/raw/`, which is not part of the repository. The analysis is written in SQL (DuckDB) in `sql/analysis.sql`. `src/vuln_gap/reference.py` recomputes the main tables independently in pandas, and `tests/test_sql.py` checks that the two agree. The tests also check two data rules: every KEV CVE has a KEV event in its NVD history, and that event falls within a week of CISA's catalog date. `vuln_gap.report` writes all tables and the figure to `results/`.

## How the NVD history is read

- Events are attached to the CVE that was requested, not to the `cveId` inside the event. NVD sometimes files the KEV update for a whole batch under one CVE's ID, and that event then appears in the history of every CVE in the batch.
- KEV entry is the first "CVE CISA KEV Update" event. The source ID that files these events also belongs to CISA when it publishes CVEs as a CNA, so the source ID alone does not mean KEV.
- KEV time is when NVD recorded the entry. For 226 of 261 KEV CVEs this was the same day as CISA's catalog date, for 35 it was 1 to 4 days later. The EPSS check uses CISA's catalog date.
- A field counts as present at KEV entry only if it was added strictly before the KEV event.
- The history agrees with the current NVD record for CPE configurations in all 2,262 CVEs checked. For severity, 3 CVEs had a score in the history that is no longer in the current record.

## Limits

- The KEV date is when CISA had enough evidence, not when exploitation began. Measured windows are a lower bound.
- KEV reflects what US agencies see.
- Only the NVD CPE configuration is measured, not CNA product data.
- The before and after comparison has no control for the growth in CVE volume.
- Commercial vulnerability feeds are not included.
- The GitHub Advisory Database and EUVD data are downloaded but not yet analysed. EUVD keeps no history.
- The protocol was written on the day of the download, and the first results were seen the same day. Changes since then are listed in the protocol.

## Related work

- NIST (2026). NIST Updates NVD Operations to Address Record CVE Growth. 15 April 2026. https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- Cloud Security Alliance (2026). Research note on the NVD enrichment policy change. https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-nvd-enrichment-policy-change-20260419/
- US Department of Commerce, Office of Inspector General (2026). OIG-26-020. https://www.oig.doc.gov/wp-content/OIGPublications/OIG-26-020-I-SECURED.pdf
- VulnCheck. NVD backlog: exploitation lurking. https://www.vulncheck.com/blog/nvd-backlog-exploitation-lurking
- Ruohonen (2026). The Baby Steps of the European Union Vulnerability Database: An Empirical Inquiry. arXiv:2602.14313.
- Zhang, Massacci and Zhang (2026). The Cathedral and the Bazaar of Software Vulnerabilities: From the NVD to the CNAs. arXiv:2607.05670.

This project adds event-level timing after the policy change, split by source, with code that rebuilds it from public data.

## Data sources and attribution

- This product uses the NVD API but is not endorsed or certified by the NVD.
- CISA Known Exploited Vulnerabilities Catalog (CC0).
- EPSS scores. Source: EPSS, FIRST.org.
- GitHub Advisory Database through the OSV data dumps (CC-BY-4.0).
- European Union Vulnerability Database (ENISA). No EUVD records are redistributed.
