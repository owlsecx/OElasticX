from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import __version__
from .audit_orchestration_scoring import audit_conf, compute_score
from .configuration import CONFIG
from .discovery_root_scan import discover
from .finding_model import RULES
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, render_report
from .ui_primitives import err, info, ok, print_header, section, stamp

_DEMO_WEAK = """# OElasticX demo — deliberately insecure elasticsearch.yml
node.name: demo-node-1
path.data: /tmp/es-data
path.logs: /tmp/es-logs
path.repo: ["{repo}"]
network.host: 0.0.0.0
http.port: 9200
http.max_content_length: 2gb
http.detailed_errors.enabled: true
http.cors.enabled: true
http.cors.allow-origin: "*"
http.cors.allow-credentials: true
xpack:
  security:
    enabled: false
    authc:
      anonymous:
        username: anonymous_user
        roles: superuser
xpack.security.enabeld: true          # typo — silently ignored by a naive reader
xpack.security.transport.ssl.verification_mode: none
xpack.security.http.ssl.supported_protocols: [TLSv1, TLSv1.1, TLSv1.2]
bootstrap.password: changeme
script.allowed_types: inline, stored
script.painless.regex.enabled: true
script.groovy.sandbox.enabled: true
discovery.zen.ping.multicast.enabled: true
discovery.seed_hosts: ["203.0.113.10:9300", "10.0.0.5"]
action.destructive_requires_name: false
"""


_DEMO_WEAK_JVM = """# OElasticX demo jvm.options
-Xms1g
-Xmx2g
-XX:+HeapDumpOnOutOfMemoryError
-XX:HeapDumpPath=/tmp
-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005
-Dcom.sun.management.jmxremote.authenticate=false
-Dcom.sun.management.jmxremote.ssl=false
"""


_DEMO_WEAK_USERS = """admin:changeme
analyst:$2a$04$abcdefghijklmnopqrstuuJDtR1F8bU1t5Rjvq3yQh6l1c3X1GgIu
"""


_DEMO_OS = """# OElasticX demo — OpenSearch with demo security configuration
cluster.name: opensearch
network.host: 0.0.0.0
plugins.security.ssl.transport.pemcert_filepath: esnode.pem
plugins.security.ssl.transport.pemkey_filepath: esnode-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: root-ca.pem
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.http.enabled: false
plugins.security.allow_unsafe_democertificates: true
plugins.security.allow_default_init_securityindex: true
plugins.security.authcz.admin_dn:
  - CN=kirk,OU=client,O=client,L=test,C=de
"""


_DEMO_OS_USERS = """_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$2a$12$VcCDgh2NDk07JGN0rjGbM.Ad41qVR/YFJcgHp0UGns5JDymv..TOG"
  reserved: true
  backend_roles:
  - "admin"
  description: "Demo admin user"
"""


_DEMO_OS_CONFIG = """_meta:
  type: "config"
  config_version: 2
config:
  dynamic:
    http:
      anonymous_auth_enabled: true
"""


_DEMO_HARD = """# OElasticX demo — hardened elasticsearch.yml
cluster.name: prod-logs-eu1
node.name: es01
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 10.0.0.12
http.host: [_local_, 10.0.0.12]
http.port: 9201
transport.port: 9301
discovery.seed_hosts: ["10.0.0.12", "10.0.0.13", "10.0.0.14"]
xpack.security.enabled: true
xpack.security.http.ssl:
  enabled: true
  keystore.path: certs/http.p12
  supported_protocols: [TLSv1.3, TLSv1.2]
xpack.security.transport.ssl:
  enabled: true
  verification_mode: full
  client_authentication: required
  keystore.path: certs/transport.p12
  truststore.path: certs/transport.p12
xpack.security.audit.enabled: true
script.allowed_types: stored
script.allowed_contexts: score, update
action.destructive_requires_name: true
http.cors.enabled: false
"""


_DEMO_HARD_JVM = """-Xms4g
-Xmx4g
-XX:+HeapDumpOnOutOfMemoryError
-XX:HeapDumpPath=/var/lib/elasticsearch
-Dlog4j2.formatMsgNoLookups=true
"""


_DEMO_EXPECT_WEAK: List[Tuple[str, str]] = [
    ("ESX-002", "network.host 0.0.0.0"), ("ESX-004", "REST API exposed without security"),
    ("ESX-005", "transport exposed without TLS"), ("ESX-006", "default port 9200 exposed"),
    ("ESX-010", "detailed errors"), ("ESX-020", "xpack.security.enabled: false"),
    ("ESX-030", "anonymous → superuser"), ("ESX-034", "bootstrap.password changeme"),
    ("ESX-035", "plaintext bootstrap.password"), ("ESX-043", "verification_mode none"),
    ("ESX-044", "TLSv1 / TLSv1.1 allowed"), ("ESX-053", "Groovy sandbox"),
    ("ESX-056", "script.allowed_types inline"), ("ESX-058", "painless regex unlimited"),
    ("ESX-060", "CORS *"), ("ESX-061", "CORS * + credentials"), ("ESX-070", "multicast discovery"),
    ("ESX-071", "public seed host"), ("ESX-072", "default cluster.name"),
    ("ESX-080", "world-writable path.repo"), ("ESX-081", "path.data in /tmp"),
    ("ESX-085", "destructive_requires_name false"), ("ESX-090", "plain file-realm password"),
    ("ESX-094", "generic user admin"), ("ESX-039", "bcrypt cost 4"), ("ESX-110", "JDWP agent"),
    ("ESX-111", "JMX without auth"), ("ESX-112", "JMX without SSL"), ("ESX-114", "heap dump in /tmp"),
    ("ESX-115", "-Xms != -Xmx"), ("ESX-117", "Log4Shell mitigation absent"),
    ("ESX-141", "typo xpack.security.enabeld"),
]


_DEMO_EXPECT_OS: List[Tuple[str, str]] = [
    ("ESX-002", "network.host 0.0.0.0"), ("ESX-024", "demo certificates allowed"),
    ("ESX-025", "demo kirk admin DN / esnode.pem"), ("ESX-026", "default security index init"),
    ("ESX-033", "anonymous_auth_enabled"), ("ESX-036", "demo admin hash"), ("ESX-041", "HTTP TLS disabled"),
    ("ESX-047", "hostname verification off"), ("ESX-072", "default cluster.name"),
    ("ESX-101", "no audit log"),
]


_DEMO_EXPECT_HARD_PASS: List[str] = ["ESX-200", "ESX-201", "ESX-202", "ESX-203", "ESX-204",
                                     "ESX-205", "ESX-206", "ESX-207"]


def _verify(label: str, rep: Dict[str, Any], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    got = {f["rule"] for f in rep["findings"]}
    section(label)
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(label + ":" + rid)


def _write(p: Path, text: str, mode: int) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oelasticx-demo-"))
    rc = 0
    saved = {k: CONFIG[k] for k in ("check_perms", "show_pass", "expect_audit",
                                    "flag_default_port", "check_siblings")}
    CONFIG.update({"check_perms": True, "show_pass": True, "expect_audit": True,
                   "flag_default_port": True, "check_siblings": True})
    try:
        os.chmod(tmp, 0o700)
        # ── weak Elasticsearch ──
        wd = tmp / "weak"
        repo = wd / "snapshots"
        repo.mkdir(parents=True)
        os.chmod(repo, 0o777)
        os.chmod(repo, 0o777 & ~stat.S_ISVTX)
        weak = wd / "elasticsearch.yml"
        _write(weak, _DEMO_WEAK.replace("{repo}", str(repo)), 0o644)
        _write(wd / "jvm.options", _DEMO_WEAK_JVM, 0o644)
        _write(wd / "users", _DEMO_WEAK_USERS, 0o644)
        # ── weak OpenSearch with demo security config ──
        od = tmp / "os"
        osconf = od / "opensearch.yml"
        _write(osconf, _DEMO_OS, 0o640)
        _write(od / "opensearch-security" / "internal_users.yml", _DEMO_OS_USERS, 0o640)
        _write(od / "opensearch-security" / "config.yml", _DEMO_OS_CONFIG, 0o640)
        # ── hardened (laid out as an offline --root tree) ──
        hr = tmp / "hardroot"
        etc = hr / "etc" / "elasticsearch"
        for d in (hr / "var" / "lib" / "elasticsearch", hr / "var" / "log" / "elasticsearch", etc / "certs"):
            d.mkdir(parents=True)
            os.chmod(d, 0o750)
        for n in ("http.p12", "transport.p12"):
            _write(etc / "certs" / n, "DEMO-PKCS12\n", 0o600)
        hard = etc / "elasticsearch.yml"
        _write(hard, _DEMO_HARD, 0o640)
        _write(etc / "jvm.options", _DEMO_HARD_JVM, 0o640)

        rw = audit_conf(weak, Ctx(None))
        ro = audit_conf(osconf, Ctx(None))
        found = discover(hr)
        if not found:
            err("discovery did not find the hardened config under --root")
            rh = audit_conf(hard, Ctx(str(hr)))
        else:
            rh = audit_conf(found[0], Ctx(str(hr)))
        if verbose:
            for r in (rw, ro, rh):
                render_report(r, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        if not found:
            missed.append("discovery")
        _verify("weak elasticsearch.yml (+ jvm.options, users)", rw, _DEMO_EXPECT_WEAK, missed)
        _verify("weak opensearch.yml (+ demo security config)", ro, _DEMO_EXPECT_OS, missed)
        section("hardened elasticsearch.yml (security + TLS + audit)")
        got_h = {f["rule"] for f in rh["findings"]}
        for rid in _DEMO_EXPECT_HARD_PASS:
            if rid in got_h:
                ok(rid + "  pass control recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  pass control NOT recognised — " + RULES[rid]["title"])
                missed.append("hard:" + rid)
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if bad:
            for f in bad:
                err("hardened config false positive: " + f["rule"] + " " + f["title"] + " (" + f["evidence"] + ")")
            missed.append("hardened-fp")
        else:
            ok("hardened config: no high/critical findings (grade " + rh["score"]["grade"] +
               ", score " + str(rh["score"]["score"]) + ")")
        for rid in ("ESX-002", "ESX-004", "ESX-020", "ESX-041", "ESX-042", "ESX-060"):
            if rid in got_h:
                err(rid + " wrongly raised on hardened config")
                missed.append("hard-fp:" + rid)
        for label, r in (("weak-es", rw), ("weak-os", ro)):
            if r["score"]["grade"] not in ("E", "F"):
                err(label + " config graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + label)
        section("exporters")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn({"tool": "OElasticX", "version": __version__, "generated": stamp(True),
                          "root": None, "reports": [rw, ro, rh],
                          "overall": compute_score(rw["findings"] + ro["findings"] +
                                                   rh["findings"])})
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        CONFIG.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
