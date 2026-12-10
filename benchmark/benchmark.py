#!/usr/bin/env python3
"""Benchmark the newly-observed-domain age signal.

Malicious set: mufimash/malicious_domains (arXiv:2606.11111) - 1,520,050 domains
first seen on VirusTotal Jan-May 2026, flagged by >=5 engines. WHOIS created_date
available for a subset. Age is measured at the dataset window end (2026-05-31),
which is an upper bound on age at first detection.

Benign set: stratified sample of Tranco Top 1M (popularity-ranked legitimate
domains), creation dates fetched live via RDAP (rdap.org). This baseline is
biased toward established domains; that limitation is reported, not hidden.
"""
import csv, json, math, random, statistics, sys, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import urllib.request

BASE = Path(__file__).parent
REF = datetime(2026, 5, 31, tzinfo=timezone.utc)
random.seed(42)

def parse_dt(s):
    if not s: return None
    s = s.strip().replace(" UTC", "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d"):
        try:
            d = datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None

def age_score(age_days):
    """Age component of the DomainProbe risk score (0-50)."""
    if age_days is None: return None
    if age_days < 0: age_days = 0
    # smooth decay: 50 at 0 days, ~25 at 90 days, ~12 at 365, ~5 at 730
    return round(50 * math.exp(-age_days / 180.0), 1)

# ---- Malicious set -------------------------------------------------------
mal_ages, mal_registrars, total_rows, dated = [], {}, 0, 0
with open(BASE / "data/whois.csv", newline="", encoding="utf-8", errors="replace") as f:
    for row in csv.DictReader(f):
        total_rows += 1
        d = parse_dt(row.get("created_date", ""))
        if d:
            dated += 1
            mal_ages.append((REF - d).days)
            r = (row.get("registrar") or "").strip()
            if r: mal_registrars[r] = mal_registrars.get(r, 0) + 1
print(f"malicious rows={total_rows} with created_date={dated}", file=sys.stderr)

# ---- Benign set: Tranco stratified sample + RDAP -------------------------
tranco = []
with open(BASE / "data/tranco_top_1m.csv", encoding="utf-8") as f:
    for line in f:
        parts = line.strip().split(",", 1)
        if len(parts) == 2: tranco.append(parts[1])
# log-stratified: 100 per rank band
bands = [(0,1000),(1000,10000),(10000,50000),(50000,200000),(200000,500000),(500000,1000000)]
sample = []
for lo, hi in bands:
    sample += random.sample(tranco[lo:hi], 100)
print(f"benign sample={len(sample)}", file=sys.stderr)

def rdap_created(domain):
    url = f"https://rdap.org/domain/{domain}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "DomainProbe-benchmark/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                d = parse_dt(ev.get("eventDate", ""))
                return (REF - d).days if d else None
    except Exception:
        return None
    return None

with ThreadPoolExecutor(max_workers=6) as ex:
    ben_ages = [a for a in ex.map(rdap_created, sample) if a is not None]
print(f"benign with RDAP creation={len(ben_ages)}", file=sys.stderr)

# ---- Metrics -------------------------------------------------------------
def pct(vals, pred): return round(100 * sum(1 for v in vals if pred(v)) / len(vals), 2) if vals else None
def quantiles(vals):
    s = sorted(vals)
    q = lambda p: s[min(len(s)-1, int(p*len(s)))]
    return {"n": len(s), "median": statistics.median(s), "p10": q(.10), "p25": q(.25), "p75": q(.75), "p90": q(.90), "p99": q(.99)}

thresholds = [7, 30, 90, 180, 365, 730]
flag = {t: {"malicious_pct": pct(mal_ages, lambda a, t=t: a <= t),
            "benign_pct": pct(ben_ages, lambda a, t=t: a <= t)} for t in thresholds}

# AUC for age signal (lower age = higher risk): Mann-Whitney on subsamples
mal_sub = random.sample(mal_ages, min(20000, len(mal_ages)))
wins = ties = pairs = 0
for b in ben_ages:
    for m in mal_sub[:2000]:
        pairs += 1
        if m < b: wins += 1
        elif m == b: ties += 1
auc = round((wins + 0.5*ties) / pairs, 4) if pairs else None

score_bands = [(40, "age score >=40 (~<=40 days)"), (30, ">=30 (~<=92 days)"), (20, ">=20 (~<=165 days)"), (10, ">=10 (~<=290 days)")]
score_flag = {label: {"malicious_pct": pct(mal_ages, lambda a, t=t: age_score(a) >= t),
                      "benign_pct": pct(ben_ages, lambda a, t=t: age_score(a) >= t)} for t, label in score_bands}

top_reg = sorted(mal_registrars.items(), key=lambda x: -x[1])[:10]
reg_total = sum(mal_registrars.values())
top_reg_pct = round(100 * sum(v for _, v in top_reg) / reg_total, 1) if reg_total else None

out = {
  "reference_date": "2026-05-31",
  "malicious": {"rows": total_rows, "with_created_date": dated, "age_days_at_ref": quantiles(mal_ages)},
  "benign": {"sampled": len(sample), "with_rdap_creation": len(ben_ages), "age_days_at_ref": quantiles(ben_ages)},
  "flag_rate_by_age_threshold_days": flag,
  "flag_rate_by_age_score": score_flag,
  "auc_age_signal": auc,
  "top10_registrars_share_pct_of_dated": top_reg_pct,
  "top_registrars": top_reg,
}
(BASE / "benchmark_results.json").write_text(json.dumps(out, indent=2))
print(json.dumps(out, indent=2))
