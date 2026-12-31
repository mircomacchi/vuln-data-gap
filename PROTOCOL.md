# Protocol: how long do exploited vulnerabilities stay without usable data after NIST's April 2026 change?

Draft, 16 December 2026. Written before the full data are collected. Changes made after the first run will be listed at the end, with the reason.

## Background

On 15 April 2026 NIST changed how the National Vulnerability Database (NVD) handles new vulnerabilities (CVEs). Before, NIST aimed to add a severity score and a list of affected products (CPE) to every CVE. Since then it does this first for three groups: CVEs in CISA's Known Exploited Vulnerabilities catalogue (KEV), "within one business day of receipt"; software used by the US federal government; and critical software as defined by Executive Order 14028. All other CVEs are marked "Lowest Priority" (NIST, 2026).

Scanners and patching teams depend on these two fields. A CVE without a product list is not matched to the software a company runs. A CVE without a severity score falls to the bottom of most patching queues.

The rule has a gap built in. NIST adds the data quickly once a CVE is in KEV, that is, once exploitation is already known. Before that point, other sources may or may not provide the data: the organisation that assigned the CVE (the CNA), CISA's own enrichment (Vulnrichment), the GitHub Advisory Database, the EU Vulnerability Database (EUVD) run by ENISA, and the EPSS exploitation score.

## Question

For CVEs added to KEV after 15 April 2026:

1. How long after publication did each kind of data first become available (a severity score, a list of affected products, an EPSS score), and from which source?
2. On the day a CVE entered KEV, how many still had no severity score, or no product list, in the NVD?
3. Do CVEs published after 15 April differ from those published in the three months before, and from CVEs that never entered KEV?

## Example

CVE-2026-142119 (ONLYOFFICE Workspace) was published on 7 December 2026. The CNA, Airbus CERT, provided a CVSS 3.1 score (9.8) on the same day, and an SSVC decision record was added hours later. NIST added the list of affected products on 15 December at 20:50, 50 minutes after the CVE entered KEV. For eight days the NVD had a severity score for this CVE but no list of affected products. A GitHub advisory existed (GHSA-r38c-jr6x-492v); whether it listed the products, and from when, is one of the things the project measures.

## Data

| Source | What it gives | Licence or terms | History available? |
|---|---|---|---|
| CISA KEV catalogue | date each CVE entered KEV | CC0 | yes (dateAdded) |
| NVD CVE API 2.0 and CVE Change History API | publication date, every change with its time and its source (CNA, CISA-ADP, NIST) | NIST terms of use (to be read; attribution notice required) | yes, per event |
| EPSS daily files | daily exploitation score for each CVE | FIRST terms of use (to be read) | yes, one file per day |
| GitHub Advisory Database | severity and affected packages, mainly open source | CC-BY-4.0 | yes, through the git history |
| EUVD (ENISA) API | EU record, severity score, products | ENISA terms (to be read) | no: current state only |

On 15 December 2026, KEV listed 260 CVEs added since 15 April 2026. 214 of them have a 2026 identifier. The others are older CVEs that were exploited later; they are analysed separately.

The NVD API allows 5 requests every 30 seconds without a key and 50 with a free key. About 2,500 history requests are needed, which takes about 4 hours without a key.

## Groups

- **Main group:** CVEs added to KEV between 15 April and the data cutoff, with a 2026 identifier.
- **Comparison groups:** a random sample of CVEs published in the same months that never entered KEV (2,000, stratified by month, fixed seed); and CVEs added to KEV between 1 January and 14 April 2026.

## Measures

- **Time to first severity score**, any source and per source (CNA, CISA-ADP, NIST, GitHub, EUVD where dates allow).
- **Time to first product list** in the NVD (CPE configuration).
- **Time to first EPSS score**, and the score on the day before the CVE entered KEV.
- **Data available on the day of KEV entry:** share of CVEs with a severity score, a product list, both or neither.

Times are measured in days from the NVD publication date. CVEs that have not received a field by the data cutoff are censored at the cutoff. Curves are estimated with the Kaplan-Meier method, with 95% intervals. Groups are compared with the log-rank test. Shares are given with Wilson intervals.

## Analysis plan

1. Load all sources into DuckDB. One table of events: CVE, field, source, time.
2. SQL queries that find the first time each field appears, by source, and the state of each CVE on the day it entered KEV.
3. Kaplan-Meier curves and tests in Python, from the tables produced in step 2.
4. One figure per question and a short report.

## Checks

- A sample of 30 CVEs is checked by hand against the NVD website, the EUVD page and the GitHub advisory.
- Every table is recomputed by a second, independent script.
- The NVD change history is compared with the current NVD record: a field present now must have an event that added it.

## Division of work

- I write the SQL (steps 1 and 2) and do the manual check.
- The Python that downloads the data and draws the curves is written with an AI coding assistant under this protocol, and tested.

## Limits known in advance

- The KEV entry date is not the date exploitation started. It is the date CISA had enough evidence. Exploitation may have started weeks earlier, so the measured gap is a lower bound.
- KEV reflects what US agencies observe. Exploitation seen only in Europe may be missing.
- EUVD keeps no history. For EUVD only the current state and the publication date can be compared. A prospective part, with daily snapshots from now on, would fix this for new CVEs.
- Eight months of data after the change. The curves will have wide intervals after the first weeks.
- Commercial sources (VulnCheck and others) are not included. They may fill part of the gap for paying customers.
- The NVD change history may itself be incomplete. The check against the current record measures this.

## What could be useful to others

- A table of CVEs that stayed without NVD data until they were exploited, which vulnerability teams can use to judge how much to rely on the NVD.
- Code that rebuilds the analysis from public data each month.
- Any data errors found in public sources will be reported to their maintainers.

## References

- NIST (2026). NIST Updates NVD Operations to Address Record CVE Growth. 15 April 2026. https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- Ruohonen (2026). The Baby Steps of the European Union Vulnerability Database: An Empirical Inquiry. arXiv:2602.14313.
- Zhang, Massacci and Zhang (2026). The Cathedral and the Bazaar of Software Vulnerabilities: From the NVD to the CNAs. arXiv:2607.05670.
- CISA. Known Exploited Vulnerabilities Catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## Changes after the first run

The protocol above was written on 16 December 2026, while the data were downloading. The first results were seen the same day. On 17 December two AI-assisted reviews (one on the vulnerability data, one on methods and code) led to the changes below. The text above is left as it was.

1. **Bug: events were keyed on the `cveId` inside each event.** NVD sometimes files one KEV update event for a whole batch under another CVE's ID. 6 KEV CVEs lost their KEV time and were counted as having no data. Events are now keyed on the requested CVE (the file name).
2. **Bug: the CISA source ID was read as "KEV" for every event.** CISA uses the same ID when it publishes CVEs as a CNA. For 5 KEV CVEs the KEV time was set to the publication date, up to 27 days early. KEV entry is now the first "CVE CISA KEV Update" event.
3. **A missing KEV time now stays missing** instead of counting as "no data at KEV entry". Tests now check that every KEV CVE has a KEV event within a week of CISA's catalog date, and include synthetic cases for both bugs. The previous check could not catch them, because the SQL and the Python reference made the same two assumptions.
4. **Groups are defined by NVD publication date.** Before, the KEV groups were defined by KEV date and ID year, while the random sample was defined by publication date. 14 CVEs in the main group had been published before 15 April. The new groups are `kev_after`, `kev_before`, `kev_mixed` and `kev_old` (see the README). The random sample is unchanged. It has 2,001 CVEs, not 2,000, because of rounding by month.
5. **The KEV versus never-KEV comparison is no longer a test.** KEV entry defines the group and also triggers enrichment, so the difference is built in. The log-rank test is dropped. The curves are kept as description.
6. **New main analyses:** time from KEV entry to the NIST CPE configuration (the one business day target), the window before KEV entry without CPE data, and the random sample split before and after 15 April, also by month.
7. **New checks and sensitivity analyses:** CVSS v3.x only, NVD status of the random sample, NVD KEV time against CISA's catalog date, EPSS score the day before KEV entry, and the history compared with the current record.
8. **"Products" is renamed "NVD CPE configuration"**, since only NIST adds it and CNA product data are not measured.
9. **GitHub Advisory and EUVD** are downloaded but not yet analysed.
10. **The check of 30 CVEs** was done on 18 December against the NVD website only, not the EUVD page or the GitHub advisory, since those sources are not analysed. 26 CVEs were drawn at random within the groups and 4 were chosen as unusual cases. All 30 matched.

On 31 December further AI-assisted reviews, after the first results were online, led to these changes. They were made after seeing the results.

11. **The summary said "no product list" where it meant "no CPE configuration".** The NVD also shows the CNA "affected" list since 17 June. 123 of the 143 KEV CVEs without a CPE configuration at KEV entry already had it. The text is corrected and a new table shows both kinds of data.
12. **The slowdown is described as gradual.** The text compared everything before 15 April with everything after. The two months around the date and the later months are now shown separately, and the "before" group is also cut at 15 April, because NIST moved its older backlog to "Not Scheduled". **January is now reported.** The text gave the monthly shares from February to April as the period before the policy and did not mention that January was much higher.
13. **The GitHub Advisory data are now analysed**, against the first CPE configuration. Point 9 now applies only to EUVD.
14. **The SQL is also tested on a small made-up dataset**, because the tests on real data are skipped where the data are not downloaded. The list of studied CVEs is now in `results/`.
15. **143 CVEs without a CPE configuration at KEV entry included 52 published on the KEV date or later.** The main figure is now 91 of the 148 published before their KEV date.
16. **The one business day target is counted from two dates**, the NVD event and CISA's catalog date.
17. **A 404 answer from the NVD is now an error.** Before, it would have been saved as a CVE without any history. No file in this study was affected.
18. **The calculations in `report.py` now have tests.** The changes to the code on this date, including step 9 of the SQL, were written with an AI coding assistant.
