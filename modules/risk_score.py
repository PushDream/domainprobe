"""
Newly Observed Domain Risk Scoring
──────────────────────────────────
Scores a domain 0-100 from registration-lifecycle signals, led by domain age.

Design rules (see docs/risk-scoring-benchmark.md for the measured evidence):
• Age is a risk *signal*, never a verdict. A young domain is flagged for
  closer review, not labelled malicious.
• Every point in the score is explained in plain language.
• Stdlib-only RDAP fetch so the demo runs anywhere DomainProbe runs.

Benchmark summary (Jan-May 2026 malicious-domain dataset, 1.36M dated
domains vs 379 Tranco benign domains, age at 2026-05-31):
• Age signal AUC 0.90. At a 180-day threshold it flags 48.5% of malicious
  domains and 5.5% of benign ones. Because ages were measured at the end
  of the observation window rather than at first detection, these flag
  rates are conservative lower bounds.
"""

import json
import math
import urllib.request
from datetime import datetime, timezone

RDAP_URL = "https://rdap.org/domain/{domain}"
USER_AGENT = "DomainProbe-risk-score/1.0 (+https://owusuboateng.me)"

HOLD_STATUSES = {"serverhold", "clienthold"}
ABUSE_STATUSES = {"serverhold", "clienthold", "pendingdelete", "redemptionperiod"}


def _parse_date(value):
    if not value:
        return None
    value = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fetch_rdap(domain, timeout=15):
    """Return parsed RDAP JSON for a domain, or raise on failure."""
    req = urllib.request.Request(
        RDAP_URL.format(domain=domain),
        headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def extract_registration(rdap):
    """Pull registration facts out of an RDAP response."""
    events = {}
    for ev in rdap.get("events", []):
        action = ev.get("eventAction")
        if action and action not in events:
            events[action] = _parse_date(ev.get("eventDate"))
    registrar = None
    for ent in rdap.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for item in ent.get("vcardArray", [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
                    break
    statuses = [s.lower().replace(" ", "") for s in rdap.get("status", [])]
    return {
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "registrar": registrar,
        "statuses": statuses,
        "dnssec_signed": bool((rdap.get("secureDNS") or {}).get("delegationSigned")),
    }


def age_component(age_days):
    """0-50 points from registration age: smooth decay, 50 at day 0."""
    if age_days is None:
        return 0.0
    return round(50.0 * math.exp(-max(age_days, 0) / 180.0), 1)


def score_registration(reg, now=None):
    """
    Score registration facts. Returns (score 0-100, band, [explanations]).

    Components:
      age            0-50  newly observed / young registration
      term           0-12  short registration term (<=1y: 12, <=2y: 6)
      recent change  0-8   registry update in last 7 days on a young domain
      hold status    0-20  serverHold/clientHold (registrar/registry action)
      no DNSSEC      0-5   unsigned delegation (weak hygiene signal)
    """
    now = now or datetime.now(timezone.utc)
    points, notes = 0.0, []

    registered = reg.get("registered")
    age_days = (now - registered).days if registered else None
    if age_days is not None:
        pts = age_component(age_days)
        points += pts
        if age_days <= 7:
            notes.append(f"Registered {age_days} day(s) ago, brand-new domains are the highest-risk age band (+{pts}).")
        elif age_days <= 30:
            notes.append(f"Registered {age_days} days ago, still in the first month, when attacker-created domains are most active (+{pts}).")
        elif age_days <= 90:
            notes.append(f"Registered {age_days} days ago, young domain, limited history to trust (+{pts}).")
        elif age_days <= 365:
            notes.append(f"Registered {age_days} days ago, under a year old, some age risk remains (+{pts}).")
        else:
            years = round(age_days / 365.25, 1)
            notes.append(f"Registered {years} years ago, established age lowers risk (+{pts}).")
    else:
        notes.append("Registration date unavailable from RDAP, age signal not scored.")

    expires = reg.get("expires")
    if registered and expires:
        term_days = (expires - registered).days
        if term_days <= 400:
            points += 12
            notes.append(f"Short registration term (~{round(term_days/365.25,1)} year), disposable registrations skew malicious (+12).")
        elif term_days <= 800:
            points += 6
            notes.append(f"Registration term under two years (+6).")
        else:
            notes.append(f"Multi-year registration term (~{round(term_days/365.25,1)} years), a small trust signal (+0).")

    changed = reg.get("last_changed")
    if changed and age_days is not None and age_days <= 90 and (now - changed).days <= 7:
        points += 8
        notes.append("Registry record changed within the last 7 days on a young domain, fresh setup activity (+8).")

    holds = [s for s in reg.get("statuses", []) if s in HOLD_STATUSES]
    if holds:
        points += 20
        notes.append(f"Hold status present ({', '.join(holds)}), a registrar or registry has already acted on this domain (+20).")

    if not reg.get("dnssec_signed"):
        points += 5
        notes.append("DNSSEC not signed, weak hygiene signal only (+5).")

    score = int(round(min(points, 100)))
    if score >= 80:
        band = "Very high"
    elif score >= 60:
        band = "High"
    elif score >= 40:
        band = "Elevated"
    elif score >= 20:
        band = "Guarded"
    else:
        band = "Low"
    return score, band, notes


def risk_score(domain, now=None):
    """Fetch RDAP for `domain` and return a scored, explained result dict."""
    import urllib.error
    try:
        rdap = fetch_rdap(domain)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ValueError(
                f"No RDAP record for {domain} (HTTP 404), the TLD may not publish RDAP, "
                "or the domain is not registered. Try the WHOIS lookup instead."
            ) from e
        raise ValueError(f"RDAP lookup failed for {domain}: HTTP {e.code}") from e
    except Exception as e:
        raise ValueError(f"RDAP lookup failed for {domain}: {e}") from e
    reg = extract_registration(rdap)
    score, band, notes = score_registration(reg, now=now)
    now = now or datetime.now(timezone.utc)
    age_days = (now - reg["registered"]).days if reg.get("registered") else None
    return {
        "domain": domain,
        "score": score,
        "band": band,
        "age_days": age_days,
        "registered": reg["registered"].date().isoformat() if reg.get("registered") else None,
        "expires": reg["expires"].date().isoformat() if reg.get("expires") else None,
        "registrar": reg.get("registrar"),
        "statuses": reg.get("statuses", []),
        "explanation": notes,
        "disclaimer": "Age and registration signals indicate risk, not maliciousness. "
                      "A young domain needs closer review; it is not proof of abuse.",
    }


def render_text(result):
    lines = [
        f"Domain:     {result['domain']}",
        f"Risk score: {result['score']}/100 ({result['band']})",
        f"Registered: {result['registered'] or 'unknown'}"
        + (f" ({result['age_days']} days ago)" if result["age_days"] is not None else ""),
        f"Registrar:  {result['registrar'] or 'unknown'}",
        f"Expires:    {result['expires'] or 'unknown'}",
        "",
        "Why this score:",
    ]
    lines += [f"  - {n}" for n in result["explanation"]]
    lines += ["", result["disclaimer"]]
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python3 -m modules.risk_score <domain> [--json]")
        raise SystemExit(2)
    try:
        res = risk_score(sys.argv[1])
    except ValueError as e:
        print(f"[!] {e}")
        raise SystemExit(1)
    print(json.dumps(res, indent=2) if "--json" in sys.argv else render_text(res))
