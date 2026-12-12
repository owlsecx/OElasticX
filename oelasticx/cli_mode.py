from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, __website__
from .audit_orchestration_scoring import audit_targets, filter_min, worst_severity
from .configuration import CONFIG
from .demo_self_test import run_demo
from .discovery_root_scan import discover
from .elasticsearch_opensearch_config_model import ESConf
from .finding_model import RULES, SEVERITIES, sev_at_least
from .hardened_template import HARDENED_TEMPLATE
from .interactive_modules import dump_parsed
from .knowledge_base import file_kind
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, _md_esc, render_result

_EPILOG = """examples:
  OElasticX --conf /etc/elasticsearch/elasticsearch.yml   audit one file (+ siblings)
  OElasticX --conf opensearch.yml --conf jvm.options      audit several files
  OElasticX --root /mnt/image                             discover & audit an offline tree
  OElasticX --scan                                        discover configs on this host
  OElasticX --root /mnt/img --format sarif -o oelasticx.sarif
  OElasticX --conf elasticsearch.yml --min-severity medium --fail-on high
  OElasticX --conf elasticsearch.yml --md -o report.md
  OElasticX --conf elasticsearch.yml --dump               show parsed dotted settings
  OElasticX --list-rules --format md
  OElasticX --demo                                        self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _list_rules_text(fmt: str) -> str:
    if fmt == "json":
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cis", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cis"], r["cwe"],
                        r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CIS | CWE | ATT&CK |",
             "|---|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cis"], r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        refs = " ".join(x for x in (r["cis"], r["cwe"], r["mitre"]) if x)
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(11) +
                 r["title"] + ("  [" + refs + "]" if refs else ""))
    return "\n".join(L)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OElasticX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OElasticX — offline Elasticsearch / OpenSearch configuration auditor")
    parser.add_argument("-c", "--conf", metavar="FILE", action="append",
                        help="config file to audit (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true",
                        help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-pass", action="store_true", help="hide positive (pass) controls")
    parser.add_argument("--no-siblings", action="store_true",
                        help="do not review jvm.options / users / security YAML next to the config")
    parser.add_argument("--no-audit-expect", action="store_true",
                        help="do not flag missing audit logging (Basic licence / OSS builds)")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--dump", action="store_true", help="print parsed dotted settings and exit")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--template", action="store_true", help="print a hardened elasticsearch.yml")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OElasticX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_pass:
        CONFIG["show_pass"] = False
    if args.no_siblings:
        CONFIG["check_siblings"] = False
    if args.no_audit_expect:
        CONFIG["expect_audit"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = args.format or "txt"
    for flag in ("json", "sarif", "md", "csv", "txt"):
        if getattr(args, flag):
            fmt = flag

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.template:
        return _emit(HARDENED_TEMPLATE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    paths: List[Path] = []
    for c in args.conf or []:
        p = ctx.real(c) if (ctx.root and c.startswith("/") and
                            not Path(c).expanduser().exists()) else Path(c).expanduser()
        if not p.is_file():
            print(f"[ERROR] config not found: {c}", file=sys.stderr)
            return 1
        paths.append(p)
    if args.dump:
        if not paths:
            print("[ERROR] --dump needs --conf FILE", file=sys.stderr)
            return 1
        dumps = [dump_parsed(ESConf(p, ctx).load()) if file_kind(p) == "main"
                 else "# " + str(p) + " — not a main configuration file" for p in paths]
        return _emit("\n\n".join(dumps), args.output)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for p in paths}
        for f in found:
            if str(f.resolve()) not in known:
                paths.append(f)
        if not found:
            print(f"[!] no Elasticsearch / OpenSearch configs discovered under {base}", file=sys.stderr)
    if not paths:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(paths, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
