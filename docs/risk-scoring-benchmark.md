# Newly Observed Domain Risk Scoring, Benchmark Report

DomainProbe `risk-score` command · Benchmark run 10 December 2026

## What was measured

DomainProbe now scores a domain 0–100 from registration-lifecycle signals fetched over RDAP. The largest component (0–50 points) is **registration age**: a smooth decay that gives a brand-new domain 50 points, about 30 points at 90 days, about 13 at one year, and near zero for established domains. Smaller components add points for a short registration term (≤1 year: +12), a registry change in the last 7 days on a young domain (+8), registrar/registry hold statuses (+20), and unsigned DNSSEC (+5).

This benchmark measures the **age component only**, because it is the newly observed domain signal the feature is built on and the only component the historical dataset can validate. The other components are documented heuristics; no performance is claimed for them.

**Design constraint:** age is a risk signal, never a verdict. The score cannot reach the top band on age alone, and every output states that a young domain needs closer review rather than being labelled malicious.

## Data

- **Malicious set:** the open dataset from Mashood & Nabeel, *A Longitudinal Study of Recently Observed Malicious Domains* (arXiv:2606.11111), shared at github.com/mufimash/malicious_domains. It contains 1,520,050 domains first seen on VirusTotal between January and May 2026, each flagged by at least five independent scanning engines. WHOIS creation dates were available for **1,362,459** of them (89.6%); those form the measured malicious sample.
- **Benign set:** a stratified random sample of 600 domains from the Tranco Top 1M popularity list (100 per rank band, seed 42). Creation dates were fetched live via RDAP (rdap.org) on 10 December 2026; **379** returned a registration date and form the measured benign sample.

## Method

Domain age is measured at a single reference date, **31 May 2026** (the end of the malicious dataset's observation window), for both sets. This is deliberate and conservative: for a malicious domain first detected in, say, February, its age on 31 May overstates its age at detection, so the flag rates below are **lower bounds** on detection-time performance. The source paper, using per-domain detection dates, reports a median attacker-domain age of 60 days at first detection; our window-end median is 194 days, consistent with that gap.

Flag rate at threshold *T* = share of domains with age ≤ *T* days. AUC is the probability that a randomly chosen malicious domain is younger than a randomly chosen benign one (Mann–Whitney, subsampled).

## Results

Age at 31 May 2026:

| Set | n | Median | p25 | p75 | p90 |
|---|---|---|---|---|---|
| Malicious | 1,362,459 | 194 days | 95 | 475 | 1,599 |
| Benign (Tranco) | 379 | 5,700 days | 2,685 | 8,767 | 10,751 |

Flag rates by age threshold:

| Threshold | Malicious flagged | Benign flagged |
|---|---|---|
| ≤ 7 days | 1.01% | 1.06% |
| ≤ 30 days | 5.84% | 1.06% |
| ≤ 90 days | 23.63% | 4.49% |
| ≤ 180 days | 48.49% | 5.54% |
| ≤ 365 days | 64.10% | 8.71% |
| ≤ 730 days | 82.71% | 11.35% |

**AUC of the age signal: 0.90.**

Flag rates at the score's own age-component cut-offs:

| Age score | Malicious flagged | Benign flagged |
|---|---|---|
| ≥ 40 (≈ ≤40 days) | 8.06% | 1.32% |
| ≥ 30 (≈ ≤92 days) | 24.10% | 4.49% |
| ≥ 20 (≈ ≤165 days) | 46.51% | 5.28% |
| ≥ 10 (≈ ≤290 days) | 58.71% | 8.18% |

Registrar concentration in the malicious set: the top 10 registrars account for 58.1% of dated malicious domains (Gname.com 169,643; Dynadot 136,314; NameSilo 118,589; Namecheap 96,648). Registrar is reported by the demo for analyst context but is **not** scored, concentration reflects market share and pricing as well as abuse, and scoring it would punish legitimate customers of large registrars.

![Benchmark chart](benchmark_chart.svg)

## Interpretation

- Age is a strong triage signal: at a 180-day threshold, roughly half of malicious domains are flagged while only about 1 in 18 popular benign domains is. In a SOC queue, that is a useful prioritisation lever, not a block rule.
- The signal is weakest at the very youngest band in this measurement (≤7 days flags similar shares of both sets), an artefact of measuring age at window end: a domain detected on day 3 in January is 150 days old by 31 May. Detection-time measurement would shift malicious mass toward younger ages.
- About 35% of malicious domains were over a year old even at window end, and 17% over two years. Age alone will miss compromised legitimate domains and aged attacker stock. That is why the score caps age at half the total and why DomainProbe pairs it with DNS, mail-authentication and blacklist checks.

## Limitations

1. **Benign baseline bias.** Tranco domains are popular and therefore old. Real-world benign traffic includes many young legitimate domains (new businesses, campaigns), so the benign flag rates here understate false-positive rates against all benign domains. The comparison shows separation from *established* domains, not from *all* legitimate ones.
2. **Window-end ages.** As described above, malicious ages are upper bounds; true detection-time performance is better than reported.
3. **WHOIS coverage.** 10.4% of malicious domains had no creation date and were excluded; if missingness correlates with registrar or TLD, results shift slightly.
4. **Benign RDAP coverage.** 221 of 600 sampled Tranco domains returned no RDAP registration date (ccTLDs and non-RDAP registries are over-represented among the missing).
5. **One signal, one window.** Results describe Jan–May 2026 abuse patterns. Attacker registration behaviour changes; the score should be re-benchmarked as new data appears.
6. **Only the age component is benchmarked.** Term length, recent-change, hold-status and DNSSEC components are heuristics with face validity, not measured performance.

## Reproducing

Dataset: `data/vt_domains_jan_may_2026.zip`, `data/whois.zip`, `data/tranco_top_1m.zip` from github.com/mufimash/malicious_domains. Benchmark script and raw results (`benchmark_results.json`) accompany this report in the project repository. Benign RDAP responses were fetched 10 December 2026 and will drift as domains renew or lapse.
