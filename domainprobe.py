#!/usr/bin/env python3
"""
Owusu DomainProbe
Operator-focused DNS, web, mail, and registrar diagnostics
"""

import argparse
import sys

# ── Dependency pre-check ──────────────────────────────────────────────────────
DEPS = [("dnspython","dns"), ("python-whois","whois"),
        ("requests","requests"), ("rich","rich")]
MISSING = []
for pkg, imp in DEPS:
    try: __import__(imp)
    except ImportError: MISSING.append(pkg)
if MISSING:
    print(f"\n[!] Missing packages. Install with:\n    pip install {' '.join(MISSING)}\n")
    sys.exit(1)

# ── Module imports ─────────────────────────────────────────────────────────────
from rich.prompt   import Prompt, Confirm

from modules.display      import console, banner, section, ok, warn, err, info, press_enter
from modules.meta         import APP_NAME, APP_TAGLINE, APP_VERSION, app_label
from modules              import session
from modules.audit_engine import actionable_audit, render_audit_text, run_actionable_audit, save_audit_report, should_fail
from modules.diagnose     import diagnose_domain, diagnose_website, diagnose_email, render_domain_diagnosis_text, render_website_diagnosis_text, render_email_diagnosis_text, run_domain_diagnosis, run_website_diagnosis, run_email_diagnosis, save_diagnosis_report
from modules.dns_core     import dns_lookup, propagation_check, ns_consistency_check, cname_ttl_analyzer, subdomain_enum
from modules.whois_rdap   import whois_lookup, rdap_lookup, epp_decoder
from modules.email_suite  import spf_analyzer, dmarc_inspector, dkim_prober, mx_validator, rbl_checker
from modules.security     import ssl_inspector, dnssec_validator, doh_probe, caa_analyzer, zone_transfer_test
from modules.diagnostics  import dns_health_score, redirect_chain, transfer_eligibility, expiry_calendar
from modules.connectivity import connectivity_check, asn_lookup
from modules.reporter     import ticket_summary, diff_mode, live_watcher

# ── Bulk lookup ───────────────────────────────────────────────────────────────
def bulk_lookup():
    section("Bulk Domain Lookup")
    raw = Prompt.ask("  [cyan]Enter domains[/cyan] [dim](comma or space separated)[/dim]")
    import re
    domains = [d.strip() for d in re.split(r'[,\s]+', raw) if d.strip()]
    if not domains:
        warn("No domains entered."); return

    rtype = Prompt.ask("  [cyan]Record type[/cyan]", default="A").upper()
    info(f"Querying {len(domains)} domain(s) for [{rtype}] records…")

    from modules.dns_core import resolve_safe
    from rich.table import Table
    from rich import box

    table = Table(box=box.ROUNDED, border_style="cyan", header_style="bold white")
    table.add_column("Domain",  style="white")
    table.add_column("Answer",  style="cyan")
    table.add_column("TTL",     style="dim", width=7)
    table.add_column("Status",  width=14)

    import concurrent.futures
    def query(d):
        vals, ttl, status = resolve_safe(d, rtype)
        return d, vals, ttl, status

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(query, domains))

    for d, vals, ttl, status in results:
        if status == "ok" and vals:
            table.add_row(d, "\n".join(vals), str(ttl), "[green]✓ OK[/green]")
        elif status == "NXDOMAIN":
            table.add_row(d, "[red]NXDOMAIN[/red]", "–", "[red]NXDOMAIN[/red]")
        else:
            table.add_row(d, f"[dim]{status}[/dim]", "–", "[yellow]–[/yellow]")

    console.print(table)

# ── Export session ────────────────────────────────────────────────────────────
def export_menu():
    from pathlib import Path
    section("Export Session Results")
    if session.count() == 0:
        warn("No results in this session yet."); return

    info(f"{session.count()} result(s) stored this session.")
    fmt = Prompt.ask("  [cyan]Format[/cyan]", choices=["json","csv"], default="json")

    default_path = str(Path.home() / f"domainprobe_session.{fmt}")
    fn = Prompt.ask("  [cyan]Filename[/cyan]", default=default_path)

    try:
        if fmt == "json":  session.export_json(fn)
        else:              session.export_csv(fn)
        ok(f"Exported → [bold]{fn}[/bold]")
    except PermissionError:
        err(f"Permission denied: cannot write to [bold]{fn}[/bold]")
        info("Try entering a path you own, e.g. your Desktop or home folder.")
    except OSError as e:
        err(f"Could not write file: {e}")

# ── Menu definition ───────────────────────────────────────────────────────────
ADVANCED_MENU_ITEMS = [
    (None, "DNS CORE", None),
    ("1",  "DNS Record Lookup",                    dns_lookup),
    ("2",  "NS Consistency & SOA Validation",      ns_consistency_check),
    ("3",  "Propagation Check",                    propagation_check),
    ("4",  "CNAME Conflict & TTL Analyzer",        cname_ttl_analyzer),
    ("5",  "Subdomain Enumeration",                subdomain_enum),

    (None, "DOMAIN LIFECYCLE", None),
    ("6",  "WHOIS Lookup",                         whois_lookup),
    ("7",  "RDAP Lookup",                          rdap_lookup),
    ("8",  "EPP / IANA Status Decoder",            epp_decoder),
    ("9",  "Expiry Calendar",                      expiry_calendar),

    (None, "EMAIL & SECURITY", None),
    ("10", "SPF Analyzer",                         spf_analyzer),
    ("11", "DMARC Inspector",                      dmarc_inspector),
    ("12", "DKIM Selector Prober",                 dkim_prober),
    ("13", "MX Validator + Port Check",            mx_validator),
    ("14", "Blacklist / RBL Checker",              rbl_checker),
    ("15", "SSL / TLS Certificate Inspector",      ssl_inspector),
    ("16", "DNSSEC Validator",                     dnssec_validator),
    ("17", "DNS-over-HTTPS Probe",                 doh_probe),
    ("18", "CAA Record Analyzer",                  caa_analyzer),
    ("19", "Zone Transfer Test (AXFR)",            zone_transfer_test),

    (None, "WEB / NETWORK", None),
    ("20", "Redirect Chain Follower",              redirect_chain),
    ("21", "Network Connectivity",                 connectivity_check),
    ("22", "ASN / BGP Lookup",                     asn_lookup),
    ("23", "Live Propagation Watcher",             live_watcher),
    ("0",  "Back",                                 None),
]

REPORT_MENU_ITEMS = [
    ("1", "Actionable Audit Report",               actionable_audit),
    ("2", "Ticket-Ready Summary Generator",        ticket_summary),
    ("3", "DNS Health Score",                      dns_health_score),
    ("4", "Diff Mode",                             diff_mode),
    ("5", "Bulk Domain Lookup",                    bulk_lookup),
    ("6", "Export Session Results",                export_menu),
    ("0", "Back",                                  None),
]

MAIN_MENU_ITEMS = [
    ("1", "Diagnose Domain",                       diagnose_domain),
    ("2", "Diagnose Website",                      diagnose_website),
    ("3", "Diagnose Email",                        diagnose_email),
    ("4", "Transfer Diagnosis",                    transfer_eligibility),
    ("5", "Advanced Tools",                        "advanced"),
    ("6", "Reports / Export",                      "reports"),
    ("0", "Exit",                                  None),
]

def _run_menu(title, items, default_choice):
    dispatch = {item[0]: item[2] for item in items if item[0] not in (None, "0")}

    while True:
        section(title)
        for key, label, fn in items:
            if key is None:
                console.print(f"\n  [bold dim]── {label}[/bold dim]")
            elif key == "0":
                console.print(f"\n   [dim]0[/dim]   {label}")
            else:
                console.print(f"   [cyan]{key.rjust(2)}[/cyan]  {label}")
        console.print()

        choice = Prompt.ask("  [bold cyan]Select[/bold cyan]", default=default_choice).strip()
        if choice == "0":
            return None

        fn = dispatch.get(choice)
        if fn is None:
            warn("Invalid option — enter a number from the menu.")
            continue

        try:
            fn()
        except KeyboardInterrupt:
            console.print()
            warn("Interrupted — returning to menu.")
        except Exception as e:
            err(f"Unexpected error: {e}")
            import traceback
            console.print(f"[dim]{traceback.format_exc()}[/dim]")

        press_enter()

def advanced_menu():
    _run_menu("Advanced Tools", ADVANCED_MENU_ITEMS, "1")

def reports_menu():
    _run_menu("Reports / Export", REPORT_MENU_ITEMS, "1")

MAIN_DISPATCH = {
    "1": diagnose_domain,
    "2": diagnose_website,
    "3": diagnose_email,
    "4": transfer_eligibility,
    "5": advanced_menu,
    "6": reports_menu,
}

def print_main_menu():
    section("Main Menu")
    console.print("  [dim]Focused workflows first. Granular checks live under Advanced Tools.[/dim]\n")
    for key, label, _ in MAIN_MENU_ITEMS:
        if key == "0":
            console.print(f"\n   [dim]0[/dim]   {label}")
        else:
            console.print(f"   [cyan]{key.rjust(2)}[/cyan]  {label}")
    console.print()

# ── CLI mode ──────────────────────────────────────────────────────────────────
def build_parser():
    parser = argparse.ArgumentParser(
        description=f"{app_label()} — {APP_TAGLINE}"
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"{APP_NAME} v{APP_VERSION}",
    )
    subparsers = parser.add_subparsers(dest="command")

    domain_parser = subparsers.add_parser(
        "diagnose-domain",
        help="Run the flagship domain resolution diagnosis flow",
    )
    domain_parser.add_argument("domain", help="Domain name to diagnose")
    domain_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format for stdout or --output",
    )
    domain_parser.add_argument(
        "--output",
        help="Write the diagnosis report to a file instead of stdout",
    )
    domain_parser.add_argument(
        "--fail-on",
        choices=["never", "critical", "high", "medium", "low"],
        default="never",
        help="Exit with code 2 if a finding at or above this severity is present",
    )

    website_parser = subparsers.add_parser(
        "diagnose-website",
        help="Run the flagship website diagnosis flow",
    )
    website_parser.add_argument("domain", help="Domain name to diagnose")
    website_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format for stdout or --output",
    )
    website_parser.add_argument(
        "--output",
        help="Write the diagnosis report to a file instead of stdout",
    )
    website_parser.add_argument(
        "--fail-on",
        choices=["never", "critical", "high", "medium", "low"],
        default="never",
        help="Exit with code 2 if a finding at or above this severity is present",
    )

    email_parser = subparsers.add_parser(
        "diagnose-email",
        help="Run the flagship email deliverability diagnosis flow",
    )
    email_parser.add_argument("domain", help="Domain name to diagnose")
    email_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format for stdout or --output",
    )
    email_parser.add_argument(
        "--output",
        help="Write the diagnosis report to a file instead of stdout",
    )
    email_parser.add_argument(
        "--fail-on",
        choices=["never", "critical", "high", "medium", "low"],
        default="never",
        help="Exit with code 2 if a finding at or above this severity is present",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run a structured actionable audit for a domain",
    )
    audit_parser.add_argument("domain", help="Domain name to audit")
    audit_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format for stdout or --output",
    )
    audit_parser.add_argument(
        "--output",
        help="Write the audit report to a file instead of stdout",
    )
    audit_parser.add_argument(
        "--fail-on",
        choices=["never", "critical", "high", "medium", "low"],
        default="never",
        help="Exit with code 2 if a finding at or above this severity is present",
    )

    risk_parser = subparsers.add_parser(
        "risk-score",
        help="Score newly observed domain risk from registration signals (RDAP)",
    )
    risk_parser.add_argument("domain", help="Domain name to score")
    risk_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format",
    )
    risk_parser.add_argument(
        "--fail-on-score",
        type=int,
        default=None,
        help="Exit with code 2 if the risk score is at or above this value",
    )

    return parser


def run_cli(argv):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        return None

    if args.command == "diagnose-domain":
        report = run_domain_diagnosis(args.domain)
        if args.output:
            save_diagnosis_report(report, args.output, args.format, render_domain_diagnosis_text)
            print(f"Saved {args.format} diagnosis report to {args.output}")
        elif args.format == "json":
            import json
            print(json.dumps(report, indent=2, default=str))
        else:
            print(render_domain_diagnosis_text(report))

        return 2 if should_fail(report["findings"], args.fail_on) else 0

    if args.command == "diagnose-website":
        report = run_website_diagnosis(args.domain)
        if args.output:
            save_diagnosis_report(report, args.output, args.format, render_website_diagnosis_text)
            print(f"Saved {args.format} diagnosis report to {args.output}")
        elif args.format == "json":
            import json
            print(json.dumps(report, indent=2, default=str))
        else:
            print(render_website_diagnosis_text(report))

        return 2 if should_fail(report["findings"], args.fail_on) else 0

    if args.command == "diagnose-email":
        report = run_email_diagnosis(args.domain)
        if args.output:
            save_diagnosis_report(report, args.output, args.format, render_email_diagnosis_text)
            print(f"Saved {args.format} diagnosis report to {args.output}")
        elif args.format == "json":
            import json
            print(json.dumps(report, indent=2, default=str))
        else:
            print(render_email_diagnosis_text(report))

        return 2 if should_fail(report["findings"], args.fail_on) else 0

    if args.command == "audit":
        audit = run_actionable_audit(args.domain)
        if args.output:
            save_audit_report(audit, args.output, args.format)
            print(f"Saved {args.format} audit report to {args.output}")
        elif args.format == "json":
            import json
            print(json.dumps(audit, indent=2, default=str))
        else:
            print(render_audit_text(audit))

        return 2 if should_fail(audit["findings"], args.fail_on) else 0

    if args.command == "risk-score":
        from modules.risk_score import risk_score, render_text
        try:
            result = risk_score(args.domain)
        except Exception as e:
            print(f"Risk scoring failed for {args.domain}: {e}")
            return 1
        if args.format == "json":
            import json
            print(json.dumps(result, indent=2, default=str))
        else:
            print(render_text(result))
        if args.fail_on_score is not None and result["score"] >= args.fail_on_score:
            return 2
        return 0

    return 0


# ── Main loop ─────────────────────────────────────────────────────────────────
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        cli_code = run_cli(argv)
        if cli_code is not None:
            return cli_code

    banner()

    while True:
        print_main_menu()
        choice = Prompt.ask("  [bold cyan]Select[/bold cyan]", default="1").strip()

        if choice == "0":
            if session.count() > 0:
                if Confirm.ask(f"  [cyan]Export {session.count()} session result(s) before exiting?[/cyan]", default=False):
                    export_menu()
            console.print(f"\n  [dim]{APP_NAME} v{APP_VERSION} — goodbye.[/dim]\n")
            return 0

        fn = MAIN_DISPATCH.get(choice)
        if fn is None:
            warn("Invalid option — enter a number from the menu.")
            continue

        try:
            fn()
            if choice in ("5", "6"):
                continue
        except KeyboardInterrupt:
            console.print()
            warn("Interrupted — returning to menu.")
        except Exception as e:
            err(f"Unexpected error: {e}")
            import traceback
            console.print(f"[dim]{traceback.format_exc()}[/dim]")

        press_enter()

if __name__ == "__main__":
    sys.exit(main())
