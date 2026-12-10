# How young is too young? Scoring newly observed domains in DomainProbe

*Owusu-Debrah Boateng · December 2026 · Code: DomainProbe (`risk-score` command)*

## The problem I kept seeing

Working DNS and domain-abuse queues, the same pattern repeats: a phishing or impersonation report lands, and the domain behind it was registered days or weeks earlier. Attackers burn domains quickly, so infrastructure is disposable, registered, weaponised, abandoned. My triage tool, DomainProbe, could already check DNS records, mail authentication and blacklists. What it could not do was answer the first question an analyst asks about an unfamiliar domain: *how new is this, and how much should that worry me?*

## What I built

A `risk-score` command that fetches the domain's RDAP record and scores registration-lifecycle signals from 0 to 100:

- **Age (0–50 points)**, a smooth decay: 50 points on day zero, about 30 at 90 days, about 13 at a year, near zero once a domain is established.
- **Registration term (0–12)**, a one-year term scores more than a multi-year commitment; disposable infrastructure rarely pays for five years.
- **Recent registry change (0–8)**, a record changed in the last week on a young domain suggests fresh setup.
- **Hold statuses (0–20)**, if a registrar or registry has already placed the domain on hold, someone upstream has acted.
- **DNSSEC (0–5)**, a small hygiene signal.

Two design rules mattered to me. First, **age is a signal, not a verdict**: the score cannot reach its top band on age alone, and every result explains each point in plain language and states that a young domain needs closer review, it is not proof of abuse. New legitimate domains exist every day, and a tool that calls them malicious is worse than useless. Second, **every number must be earned**: before shipping, I benchmarked the age signal against real data.

## The benchmark

I used the open dataset from Mashood & Nabeel's longitudinal study of malicious domains (arXiv:2606.11111): 1.52 million domains first seen on VirusTotal between January and May 2026, each flagged by at least five scanning engines. Of those, 1,362,459 had WHOIS creation dates. As a benign baseline I sampled 600 domains from the Tranco Top 1M popularity list and fetched their registration dates over RDAP (379 returned dates).

Ages were measured at 31 May 2026, the end of the observation window. That choice is conservative, a domain caught in February looks older in May than it was when detected, so the numbers below understate detection-time performance.

## What the data said

- The median malicious domain was **194 days old** at window end; the median benign domain was **5,700 days** (about 15.6 years).
- The age signal separates the two sets with an **AUC of 0.90**.
- At a 180-day threshold, **48.5% of malicious domains** are flagged against **5.5% of benign** ones. At 90 days: 23.6% against 4.5%.

In SOC terms, that is a prioritisation lever: sort the queue so young domains surface first, and roughly half the malicious volume is in the top slice while very little established traffic is disturbed. It is not a block rule, about a third of malicious domains were over a year old, including compromised legitimate sites that age will never catch. That is exactly why DomainProbe pairs this score with its DNS, SPF/DMARC and blacklist checks instead of pretending one signal is enough.

One more pattern worth knowing: the top 10 registrars account for 58% of dated malicious domains. I deliberately do **not** score registrar, concentration reflects pricing and market share as much as abuse, and punishing every customer of a large registrar would be sloppy analysis. The demo reports the registrar for context and leaves judgement to the analyst.

## Honest limitations

The benign baseline is popular domains, which are old by construction; against *all* legitimate domains, including brand-new businesses, false positives would be higher. Ages measured at window end flatter the benign side and understate the malicious signal. And only the age component is benchmarked, the smaller components are documented heuristics, not measured claims. The full benchmark report states the method, sample and caveats in detail.

## Try it

```
$ python3 domainprobe.py risk-score example.com
Domain:     example.com
Risk score: 0/100 (Low)
Registered: 1995-08-14 (11440 days ago)
...
```

```
$ python3 domainprobe.py risk-score dpdyx.one
Domain:     dpdyx.one
Risk score: 34/100 (Guarded)
Registered: 2026-05-26 (198 days ago)
Registrar:  Gname.com Pte. Ltd.
Why this score:
  - Registered 198 days ago, under a year old, some age risk remains (+16.6).
  - Short registration term (~1.0 year), disposable registrations skew malicious (+12).
  - DNSSEC not signed, weak hygiene signal only (+5).
```

The second example is a real domain from the malicious dataset, and note the score: Guarded, not condemned. That restraint is the point. The score tells an analyst where to look first; the investigation still decides.

*Full method and results: [risk-scoring-benchmark.md](risk-scoring-benchmark.md). Dataset: Mashood & Nabeel, arXiv:2606.11111 (github.com/mufimash/malicious_domains).*
