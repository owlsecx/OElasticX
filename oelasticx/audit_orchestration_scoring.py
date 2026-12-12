from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from . import __version__
from .ansi_colour_system import C
from .auxiliary_files import sibling_files
from .check_helpers import audit_aux, check_audit, check_auth, check_cors, check_discovery, check_hygiene, check_network, check_perms, check_scripting, check_security, check_storage, check_tls, http_exposure, transport_exposure
from .configuration import CONFIG
from .elasticsearch_opensearch_config_model import ESConf
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .knowledge_base import file_kind
from .path_helpers_root_aware import Ctx
from .positive_controls import finding
from .ui_primitives import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_CHECKS = (check_network, check_security, check_auth, check_tls, check_scripting,
           check_cors, check_discovery, check_storage, check_audit, check_perms,
           check_hygiene)


def _overall_line(conf: ESConf) -> str:
    return (conf.flavor + ", " + str(len(conf.entries)) + " option(s), http=" +
            http_exposure(conf) + ", transport=" + transport_exposure(conf) +
            ", security=" + conf.security_state() + ", http-tls=" + conf.http_tls() +
            ", transport-tls=" + conf.transport_tls())


def audit_conf(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    kind = file_kind(path)
    if kind != "main":
        ff = audit_aux(path, kind, ctx)
        if not CONFIG.get("show_pass", True):
            ff = [f for f in ff if f["severity"] != "pass"]
        ff = sort_findings(dedupe(ff))
        return {
            "target": ctx.display(path), "path": str(path), "format": kind, "role": kind,
            "flavor": "-", "summary": {}, "files": [ctx.display(path)],
            "findings": ff, "score": compute_score(ff),
            "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
        }
    conf = ESConf(path, ctx).load()
    ff: List[Dict[str, Any]] = []
    files = [conf.display]
    if conf.read_error:
        ff.append(finding("ESX-143", title="Configuration file unreadable",
                          evidence=conf.read_error, file=conf.display))
    else:
        for fn in _CHECKS:
            try:
                ff.extend(fn(conf))
            except Exception as e:  # never let one check kill the audit
                ff.append(finding("ESX-145", evidence=fn.__name__ + ": " + type(e).__name__ +
                                  ": " + str(e), file=conf.display))
        if CONFIG.get("check_siblings", True):
            for sp, sk in sibling_files(path):
                files.append(ctx.display(sp))
                ff.extend(audit_aux(sp, sk, ctx))
        ff.append(finding("ESX-144", file=conf.display, evidence=_overall_line(conf)))
    if not CONFIG.get("show_pass", True):
        ff = [f for f in ff if f["severity"] != "pass"]
    ff = sort_findings(dedupe(ff))
    return {
        "target": conf.display, "path": str(path), "format": "yaml",
        "role": conf.flavor, "flavor": conf.flavor,
        "summary": conf.summary() if not conf.read_error else {}, "files": files,
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }


def audit_targets(paths: List[Path], ctx: Ctx) -> Dict[str, Any]:
    reports = []
    covered: Set[str] = set()
    for p in paths:
        try:
            rp = str(p.resolve())
        except OSError:
            rp = str(p)
        if rp in covered:
            continue
        covered.add(rp)
        rep = audit_conf(p, ctx)
        if file_kind(p) == "main" and CONFIG.get("check_siblings", True):
            for sp, _k in sibling_files(p):
                try:
                    covered.add(str(sp.resolve()))
                except OSError:
                    pass
        reports.append(rep)
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OElasticX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
