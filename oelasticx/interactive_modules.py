from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .audit_orchestration_scoring import audit_targets, filter_min
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_self_test import run_demo
from .discovery_root_scan import discover
from .elasticsearch_opensearch_config_model import ESConf
from .finding_model import CATEGORIES, CIS_CONTROLS, RULES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_template import HARDENED_TEMPLATE
from .knowledge_base import SECRET_RE
from .path_helpers_root_aware import Ctx, mask_secret
from .rendering import render_findings, render_result, top_actions
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, table, warn, wrap_print

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not p.is_file():
        err("Not a file: " + str(p))
        return None
    return p


def _run_and_show(paths: List[Path], ctx: Ctx, label: str = "") -> None:
    if not paths:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(paths, 1):
        print(progress_bar(i, len(paths), label=ctx.display(p)), end="\r")
    if paths:
        print()
    res = audit_targets(paths, ctx)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
            wrap_print(f["fix"], indent=8, clr=C.GREEN)
    offer_export(res, label)


def module_audit_file() -> None:
    print_header("Audit a configuration file")
    hint("elasticsearch.yml / opensearch.yml (siblings: jvm.options, users, roles.yml,")
    hint("opensearch-security/*.yml are reviewed automatically). jvm.options, users,")
    hint("users_roles, roles.yml, internal_users.yml can also be audited on their own. Read-only.")
    p = _ask_path("Path to config file")
    if p:
        _run_and_show([p], Ctx(None), label=_safe_name(str(p)))


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    info("Discovering Elasticsearch / OpenSearch configuration files ...")
    found = discover(ctx.root or p)
    if not found:
        warn("No elasticsearch.yml / opensearch.yml found under " + str(p))
    else:
        for f in found:
            ok(ctx.display(f))
    _run_and_show(found, ctx, label=_safe_name(str(p)))


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /usr/share ... for configs. Read-only.")
    ctx = Ctx(None)
    found = discover(Path("/"))
    if not found:
        warn("No Elasticsearch / OpenSearch configuration found on this host.")
    else:
        for f in found:
            ok(str(f))
    _run_and_show(found, ctx, label="localhost")


def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])


def module_parsed_view() -> None:
    print_header("Show parsed settings (dotted view)")
    hint("Shows exactly how OElasticX understood the file — nested and flat keys unified.")
    p = _ask_path("Path to elasticsearch.yml / opensearch.yml")
    if not p:
        return
    print(dump_parsed(ESConf(p, Ctx(None)).load(), colour=True))


def dump_parsed(conf: ESConf, colour: bool = False) -> str:
    L: List[str] = []
    L.append("# " + conf.display + "  (flavour=" + conf.flavor + ", " + str(len(conf.entries)) + " settings)")
    if conf.read_error:
        L.append("# ERROR: " + conf.read_error)
        return "\n".join(L)
    for k in conf.order:
        e = conf.entries[k]
        v = e.text()
        if SECRET_RE.search(k.rsplit(".", 1)[-1]) and "secure_" not in k:
            v = mask_secret(v)
        ln = ("L" + str(e.line)).rjust(5)
        if colour:
            L.append("  " + color(ln, C.DIM) + "  " + color(k, C.CYAN) + " = " + color(v, C.WHITE))
        else:
            L.append(ln + "  " + k + " = " + v)
    for k, ln in conf.aliased:
        L.append(("  " if colour else "") + "# alias L" + str(ln) + " " + k + " → plugins.security.*")
    for i in conf.issues:
        L.append(("  " if colour else "") + "# issue L" + str(i.line) + " [" + i.kind + "] " + i.text[:70])
    return "\n".join(L)


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cis"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CIS", "CWE", "ATT&CK"], rows, max_col=50)
    print()
    info(str(len(RULES)) + " rules.")
    section("CIS-ES control groups")
    for k, v in CIS_CONTROLS.items():
        print("  │ " + color(k.ljust(10), C.CYAN) + color(v, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "elasticsearch-hardened.yml")
    offer_clipboard(HARDENED_TEMPLATE)


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OElasticX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: configuration files are only read, never modified.")
    hint("No network connections are made; no Elasticsearch client or PyYAML required.")
    hint("CIS-ES ids are OElasticX control groups aligned with CIS Controls v8 —")
    hint("there is no official CIS Benchmark for Elasticsearch / OpenSearch.")
    hint("Audit only systems you own or are authorised to assess.")
