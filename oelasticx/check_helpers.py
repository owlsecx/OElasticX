from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Set

from .auxiliary_files import AuxFile, jvm_flags, parse_users_file, parse_users_roles, yaml_blocks, yaml_list_after
from .configuration import CONFIG
from .elasticsearch_opensearch_config_model import ESConf, _ENV_RE
from .knowledge_base import DEMO_HASHES, SECRET_RE, _BROAD_REPO_DIRS, _DEFAULT_PASSWORDS, _DEMO_ADMIN_DN_RE, _DEMO_CERT_RE, _GENERIC_USERS, _GLOBAL_RE, _IFACE_RE, _IPV4_RE, _LEGACY_TLS, _LOOPBACK_RE, _PRIVATE_RE, _TEMP_DIRS, _TRUE, _WEAK_CIPHER_RE, _WILDCARD_BINDS
from .path_helpers_root_aware import Ctx, YamlSubset, file_mode, is_group_writable, is_sticky, is_world_readable, is_world_writable, mask_secret, mode_str
from .positive_controls import finding

def F(rule: str, conf: Any, line: int = 0, evidence: str = "", **kw: Any) -> Dict[str, Any]:
    return finding(rule, evidence=evidence, file=conf.display, line=line, **kw)


def addr_class(a: str) -> str:
    """wildcard | public | private | loopback | iface"""
    aa = a.strip().strip("[]")
    if aa in _WILDCARD_BINDS or a in _WILDCARD_BINDS:
        return "wildcard"
    if _GLOBAL_RE.match(aa):
        return "public"
    if _LOOPBACK_RE.match(aa):
        return "loopback"
    if _PRIVATE_RE.match(aa):
        return "private"
    if _IFACE_RE.match(aa):
        return "iface"
    if _IPV4_RE.match(aa) or ":" in aa:
        return "public"
    return "private"   # hostname — cannot resolve offline


_CLASS_RANK = {"loopback": 0, "private": 1, "iface": 2, "public": 3, "wildcard": 4}


def bind_class(binds: List[str]) -> str:
    worst = "loopback"
    for b in binds:
        c = addr_class(b)
        if _CLASS_RANK[c] > _CLASS_RANK[worst]:
            worst = c
    return worst


def http_exposure(conf: ESConf) -> str:
    return bind_class(conf.http_binds()[0])


def transport_exposure(conf: ESConf) -> str:
    return bind_class(conf.transport_binds()[0])


def is_exposed(cls: str) -> bool:
    return cls != "loopback"


def check_network(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    hb, hkey = conf.http_binds()
    tb, tkey = conf.transport_binds()
    hcls, tcls = bind_class(hb), bind_class(tb)
    sec = conf.security_state()
    if not hkey and not tkey:
        out.append(F("ESX-001", conf, 0, "no network.host / http.host / transport.host"))
    for b in hb:
        c = addr_class(b)
        if c == "wildcard":
            out.append(F("ESX-002", conf, conf.line(hkey), hkey + ": " + b))
        elif c == "public":
            out.append(F("ESX-003", conf, conf.line(hkey), hkey + ": " + b))
    if hcls in ("loopback", "private", "iface"):
        out.append(F("ESX-201", conf, conf.line(hkey) if hkey else 0, (hkey or "default") + " → " + ", ".join(hb)))
    if is_exposed(hcls) and sec in ("off", "absent", "default"):
        sev = "critical" if sec in ("off", "absent") else "high"
        out.append(F("ESX-004", conf, conf.line(hkey), (hkey or "?") + "=" + ", ".join(hb) +
                     " · security=" + sec, severity=sev))
    if tcls == "wildcard" and tkey not in ("http.bind_host", "http.host"):
        out.append(F("ESX-011", conf, conf.line(tkey), tkey + ": " + ", ".join(tb)))
    if is_exposed(tcls) and not conf.is_single_node():
        ttls = conf.transport_tls()
        if sec in ("off", "absent") or (ttls in ("off",) or (ttls == "unset" and sec != "on")):
            out.append(F("ESX-005", conf, conf.line(tkey), (tkey or "?") + "=" + ", ".join(tb) +
                         " · security=" + sec + " · transport TLS=" + ttls,
                         severity="critical" if tcls in ("wildcard", "public") else "high"))
    if CONFIG.get("flag_default_port", True):
        hp = conf.sval("http.port", "9200").strip() or "9200"
        if hp.split("-")[0] == "9200" and is_exposed(hcls):
            out.append(F("ESX-006", conf, conf.line("http.port"), "http.port " + hp +
                         ("" if conf.has("http.port") else " (implicit)")))
    if conf.bval("http.detailed_errors.enabled") is True and is_exposed(hcls):
        out.append(F("ESX-010", conf, conf.line("http.detailed_errors.enabled"), "http.detailed_errors.enabled: true"))
    return out


def check_security(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    st = conf.security_state()
    if conf.flavor == "opensearch":
        if st == "off":
            out.append(F("ESX-021", conf, conf.line("plugins.security.disabled"), "plugins.security.disabled: true"))
        elif st == "absent":
            out.append(F("ESX-023", conf, 0, "no plugins.security.* / opendistro_security.* settings"))
        else:
            out.append(F("ESX-200", conf, 0, "OpenSearch Security plugin configured"))
        if conf.bval("plugins.security.allow_unsafe_democertificates") is True:
            out.append(F("ESX-024", conf, conf.line("plugins.security.allow_unsafe_democertificates"),
                         "allow_unsafe_democertificates: true"))
        demo: List[str] = []
        for k, e in conf.prefixed("plugins.security.").items():
            for v in (e.value if isinstance(e.value, list) else [e.text()]):
                sv = str(v)
                if k.endswith(("_filepath",)) and _DEMO_CERT_RE.search(sv.strip()):
                    demo.append(k.rsplit(".", 1)[-1] + "=" + sv)
                if (k.endswith("admin_dn") or k.endswith("nodes_dn")) and _DEMO_ADMIN_DN_RE.search(sv):
                    demo.append(k.rsplit(".", 1)[-1] + "=" + sv)
        if demo:
            out.append(F("ESX-025", conf, conf.line("plugins.security.authcz.admin_dn",
                                                    "plugins.security.ssl.transport.pemcert_filepath"),
                         "; ".join(demo[:3])))
        if conf.bval("plugins.security.allow_default_init_securityindex") is True:
            out.append(F("ESX-026", conf, conf.line("plugins.security.allow_default_init_securityindex"),
                         "allow_default_init_securityindex: true"))
        if conf.bval("plugins.security.unsupported.restapi.allow_securityconfig_modification") is True:
            out.append(F("ESX-027", conf,
                         conf.line("plugins.security.unsupported.restapi.allow_securityconfig_modification"),
                         "allow_securityconfig_modification: true"))
    else:
        if st == "off":
            out.append(F("ESX-020", conf, conf.line("xpack.security.enabled"),
                         "xpack.security.enabled: " + conf.sval("xpack.security.enabled")))
        elif st == "default":
            sev = "high" if is_exposed(http_exposure(conf)) else None
            out.append(F("ESX-022", conf, 0, "xpack.security.enabled not set", severity=sev))
        else:
            out.append(F("ESX-200", conf, conf.line("xpack.security.enabled"),
                         "xpack.security.enabled: " + (conf.sval("xpack.security.enabled") or
                                                       "implied by auto-configured TLS")))
        if conf.flavor == "elasticsearch" and conf.prefixed("plugins.security."):
            out.append(F("ESX-141", conf, 0, "plugins.security.* keys in an Elasticsearch config", severity="medium"))
    return out


_PRIV_ROLES = {"superuser", "admin", "all_access", "kibana_admin", "kibana_system",
               "security_manager", "manage_security", "elastic", "root"}


def check_auth(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    roles = conf.vals("xpack.security.authc.anonymous.roles")
    if roles:
        ln = conf.line("xpack.security.authc.anonymous.roles")
        priv = [r for r in roles if r.lower() in _PRIV_ROLES or "admin" in r.lower()
                or "superuser" in r.lower() or r == "*"]
        if priv:
            out.append(F("ESX-030", conf, ln, "anonymous.roles: " + ", ".join(roles)))
        else:
            out.append(F("ESX-031", conf, ln, "anonymous.roles: " + ", ".join(roles)))
    # plaintext secrets / default passwords in the YAML
    for k in conf.order:
        e = conf.entries[k]
        leaf = k.rsplit(".", 1)[-1]
        if not SECRET_RE.search(leaf) or e.value in (None, ""):
            continue
        if "secure_" in leaf or _ENV_RE.search(e.text()):
            continue
        val = e.text()
        if re.search(r"(ssl|keystore|truststore)", k) or leaf in ("pemkey_password",
                                                                  "keystore_password",
                                                                  "truststore_password"):
            rid = "ESX-046"
        else:
            rid = "ESX-035"
        out.append(F(rid, conf, e.line, k + " = " + mask_secret(val)))
        if val.strip().lower() in _DEFAULT_PASSWORDS:
            out.append(F("ESX-034", conf, e.line, k + " uses a well-known value (" + mask_secret(val) + ")"))
    if conf.bval("xpack.security.authc.accept_default_password") is True:
        out.append(F("ESX-034", conf, conf.line("xpack.security.authc.accept_default_password"),
                     "accept_default_password: true (6.x `changeme`)"))
    # realms (LDAP / AD over plaintext, weak credential cache) and password hashing
    for k, e in conf.prefixed("xpack.security.authc.realms.").items():
        leaf = k.split(".")[-1]
        vals = [str(u) for u in (e.value if isinstance(e.value, list) else [e.text()])]
        if leaf == "url" and any(u.lower().startswith("ldap://") for u in vals):
            out.append(F("ESX-037", conf, e.line, k + ": " + ", ".join(vals)))
        if k.endswith("cache.hash_algo") and e.text().lower() in ("noop", "clear_text", "md5", "sha1"):
            out.append(F("ESX-039", conf, e.line, k + ": " + e.text()))
    algo = conf.sval("xpack.security.authc.password_hashing.algorithm").lower()
    m = re.match(r"^(bcrypt|pbkdf2(?:_stretch)?)_?(\d+)?$", algo)
    if algo in ("noop", "clear_text", "ssha256") or (m and m.group(2) and int(m.group(2)) <
                                                     (10 if m.group(1) == "bcrypt" else 10000)):
        out.append(F("ESX-039", conf, conf.line("xpack.security.authc.password_hashing.algorithm"),
                     "password_hashing.algorithm: " + algo))
    return out


def check_tls(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    st = conf.security_state()
    htls, ttls = conf.http_tls(), conf.transport_tls()
    hcls = http_exposure(conf)
    if conf.flavor == "opensearch":
        hkey, tkey = "plugins.security.ssl.http.enabled", "plugins.security.ssl.transport.enabled"
    else:
        hkey, tkey = "xpack.security.http.ssl.enabled", "xpack.security.transport.ssl.enabled"
    if st in ("on", "default") or htls == "off":
        if htls == "on":
            out.append(F("ESX-202", conf, conf.line(hkey), hkey + ": true"))
        elif htls == "off" or (htls == "unset" and st == "on"):
            sev = None if is_exposed(hcls) else "medium"
            out.append(F("ESX-041", conf, conf.line(hkey), hkey + ": " + (conf.sval(hkey) or "unset"), severity=sev))
    if st in ("on", "default") or ttls == "off":
        if ttls == "on":
            out.append(F("ESX-203", conf, conf.line(tkey, "plugins.security.ssl.transport.pemcert_filepath"),
                         tkey + ": " + (conf.sval(tkey) or "certificates configured")))
        elif ttls == "off" or (ttls == "unset" and st == "on" and not conf.is_single_node()):
            sev = None if is_exposed(transport_exposure(conf)) else "medium"
            out.append(F("ESX-042", conf, conf.line(tkey), tkey + ": " + (conf.sval(tkey) or "unset"), severity=sev))
    for layer in conf.ssl_layers():
        vm = conf.get(layer + ".verification_mode")
        if vm is not None:
            v = vm.text().strip().lower()
            if v == "none":
                rid = "ESX-038" if ".realms." in layer else "ESX-043"
                out.append(F(rid, conf, vm.line, layer + ".verification_mode: none"))
        for pk in ("supported_protocols", "enabled_protocols"):
            protos = conf.vals(layer + "." + pk)
            bad = [p for p in protos if p.lower().replace(" ", "") in _LEGACY_TLS]
            if bad:
                out.append(F("ESX-044", conf, conf.line(layer + "." + pk), layer + "." + pk + ": " + ", ".join(bad)))
        for ck in ("cipher_suites", "enabled_ciphers"):
            ciphers = conf.vals(layer + "." + ck)
            weak = [c for c in ciphers if _WEAK_CIPHER_RE.search(c)]
            if weak:
                out.append(F("ESX-048", conf, conf.line(layer + "." + ck),
                             layer + "." + ck + ": " + ", ".join(weak[:4])))
        ca = conf.get(layer + ".client_authentication")
        if ca is not None and ca.text().lower() == "none" and "transport" in layer:
            out.append(F("ESX-045", conf, ca.line, layer + ".client_authentication: none"))
    if conf.bval("plugins.security.ssl.transport.enforce_hostname_verification") is False:
        out.append(F("ESX-047", conf,
                     conf.line("plugins.security.ssl.transport.enforce_hostname_verification"),
                     "enforce_hostname_verification: false"))
    if CONFIG.get("check_perms", True):
        out.extend(_key_file_perms(conf))
    return out


_KEY_SETTING_RE = re.compile(r"(\.ssl\.key|\.keystore\.path|pemkey_filepath|keystore_filepath|"
                             r"\.ssl\.keystore\.path)$")


def _key_file_perms(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for k, e in conf.entries.items():
        if not _KEY_SETTING_RE.search(k) or not e.text() or _ENV_RE.search(e.text()):
            continue
        rp = conf.ctx.real(e.text(), base=conf.path.parent)
        if str(rp) in seen or not rp.is_file():
            continue
        seen.add(str(rp))
        if is_world_readable(rp) or is_group_writable(rp) or is_world_writable(rp):
            out.append(F("ESX-050", conf, e.line, k + " → " + conf.ctx.display(rp) + " mode " +
                         mode_str(rp), severity="high" if is_world_readable(rp) else None))
    return out


def check_scripting(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    dd = conf.bval("script.disable_dynamic")
    if dd is False:
        out.append(F("ESX-052", conf, conf.line("script.disable_dynamic"), "script.disable_dynamic: false"))
    groovy = [(k, e) for k, e in conf.entries.items()
              if k.startswith(("script.groovy.", "script.engine.groovy.")) and
              str(e.text()).lower() in _TRUE | {"sandbox"}]
    if groovy:
        out.append(F("ESX-053", conf, groovy[0][1].line, ", ".join(k + ": " + e.text() for k, e in groovy[:3])))
    legacy = [(k, e) for k, e in conf.entries.items()
              if k in ("script.inline", "script.stored", "script.indexed", "script.file")
              and str(e.text()).lower() in _TRUE | {"sandbox"}]
    if legacy:
        out.append(F("ESX-054", conf, legacy[0][1].line, ", ".join(k + ": " + e.text() for k, e in legacy)))
    types = [t.lower() for t in conf.vals("script.allowed_types")]
    if conf.has("script.allowed_types"):
        if "inline" in types:
            out.append(F("ESX-056", conf, conf.line("script.allowed_types"),
                         "script.allowed_types: " + ", ".join(types),
                         severity="medium" if is_exposed(http_exposure(conf)) else "low"))
        else:
            out.append(F("ESX-205", conf, conf.line("script.allowed_types"),
                         "script.allowed_types: " + (", ".join(types) or "none")))
    elif not legacy:
        out.append(F("ESX-057", conf, 0, "script.allowed_types / allowed_contexts unset"))
    rx = conf.sval("script.painless.regex.enabled").lower()
    if rx == "true":
        out.append(F("ESX-058", conf, conf.line("script.painless.regex.enabled"),
                     "script.painless.regex.enabled: true"))
    return out


_BROAD_ORIGIN_RE = re.compile(r"^/\^?(\.\*|\.\+|https?\??:?\\?/\\?/\.\*|https?\??:\\/\\/\.\*|"
                              r"\(https\?\|http\)\.\*|\[\^/\]\*)\$?/$")


def _origin_is_regex(o: str) -> bool:
    return len(o) >= 2 and o.startswith("/") and o.endswith("/")


def _regex_too_broad(o: str) -> bool:
    if _BROAD_ORIGIN_RE.match(o):
        return True
    body = o[1:-1]
    try:
        rx = re.compile(body)
    except re.error:
        return False
    probes = ("https://evil.example", "http://attacker.invalid", "null", "https://kibana.corp.example.attacker.net")
    return sum(1 for p in probes if rx.search(p)) >= 2


def check_cors(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if conf.bval("http.jsonp.enable") is True:
        out.append(F("ESX-064", conf, conf.line("http.jsonp.enable"), "http.jsonp.enable: true"))
    if conf.bval("http.cors.enabled") is not True:
        out.append(F("ESX-206", conf, conf.line("http.cors.enabled"),
                     "http.cors.enabled: " + (conf.sval("http.cors.enabled") or "false (default)")))
        return out
    origin = conf.sval("http.cors.allow-origin").strip()
    ln = conf.line("http.cors.allow-origin", "http.cors.enabled")
    creds = conf.bval("http.cors.allow-credentials") is True
    if not origin:
        return out
    origins = [o.strip() for o in (origin.split(",") if not _origin_is_regex(origin) else [origin])]
    broad = False
    for o in origins:
        if o == "*":
            broad = True
            out.append(F("ESX-060", conf, ln, "http.cors.allow-origin: \"*\""))
        elif _origin_is_regex(o):
            if _regex_too_broad(o):
                broad = True
                out.append(F("ESX-062", conf, ln, "http.cors.allow-origin: " + o))
    if broad and creds:
        out.append(F("ESX-061", conf, conf.line("http.cors.allow-credentials"),
                     "allow-origin " + origin + " + allow-credentials: true"))
    if not broad:
        out.append(F("ESX-206", conf, ln, "allow-origin " + origin))
    return out


def check_discovery(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    mc = conf.bval("discovery.zen.ping.multicast.enabled")
    if mc is True:
        out.append(F("ESX-070", conf, conf.line("discovery.zen.ping.multicast.enabled"),
                     "discovery.zen.ping.multicast.enabled: true"))
    seeds_key = "discovery.seed_hosts" if conf.has("discovery.seed_hosts") else \
        "discovery.zen.ping.unicast.hosts"
    seeds = conf.vals(seeds_key)
    pub = []
    for s in seeds:
        host = re.sub(r":\d+(-\d+)?$", "", s) if s.count(":") <= 1 else s
        c = addr_class(host)
        if c == "public":
            pub.append(s)
    if pub:
        out.append(F("ESX-071", conf, conf.line(seeds_key), seeds_key + ": " + ", ".join(pub)))
    cname = conf.sval("cluster.name").strip()
    texp = transport_exposure(conf)
    if not cname or cname.lower() in ("elasticsearch", "opensearch", "docker-cluster"):
        sev = None
        if is_exposed(texp) and conf.transport_tls() != "on" and not conf.is_single_node():
            sev = "medium"
        out.append(F("ESX-072", conf, conf.line("cluster.name"),
                     "cluster.name: " + (cname or "(unset → " + conf.flavor + ")"), severity=sev))
    return out


def _path_checks(conf: ESConf, key: str, p: str, line: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not p or _ENV_RE.search(p):
        return out
    norm = "/" + p.strip().strip("/") if p.startswith("/") else p
    if any(norm == t or norm.startswith(t + "/") for t in _TEMP_DIRS) and key != "path.repo":
        out.append(F("ESX-081", conf, line, key + ": " + p))
    if key == "path.repo" and (norm in _BROAD_REPO_DIRS or norm == "/"):
        out.append(F("ESX-083", conf, line, "path.repo: " + p,
                     severity="high" if norm in ("/", "/etc", "/root") else None))
    if not CONFIG.get("check_perms", True):
        return out
    rp = conf.ctx.real(p, base=conf.path.parent)
    if not rp.exists():
        return out
    if is_world_writable(rp) and not is_sticky(rp):
        out.append(F("ESX-080", conf, line, key + " " + conf.ctx.display(rp) + " mode " + mode_str(rp)))
    elif is_world_writable(rp):
        out.append(F("ESX-080", conf, line, key + " " + conf.ctx.display(rp) + " mode " +
                     mode_str(rp) + " (sticky)", severity="medium"))
    elif is_world_readable(rp) and key in ("path.data", "path.logs"):
        m = file_mode(rp) or 0
        if m & stat.S_IXOTH or rp.is_file():
            out.append(F("ESX-082", conf, line, key + " " + conf.ctx.display(rp) + " mode " + mode_str(rp)))
    return out


def check_storage(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key in ("path.data", "path.logs", "path.repo"):
        for p in conf.vals(key):
            out.extend(_path_checks(conf, key, p, conf.line(key)))
    drn = conf.bval("action.destructive_requires_name")
    if drn is False:
        out.append(F("ESX-085", conf, conf.line("action.destructive_requires_name"),
                     "action.destructive_requires_name: false"))
    elif drn is True:
        out.append(F("ESX-207", conf, conf.line("action.destructive_requires_name"),
                     "action.destructive_requires_name: true"))
    return out


def check_audit(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if conf.flavor == "elasticsearch":
        ae = conf.bval("xpack.security.audit.enabled")
        if ae is True:
            out.append(F("ESX-204", conf, conf.line("xpack.security.audit.enabled"),
                         "xpack.security.audit.enabled: true"))
        elif CONFIG.get("expect_audit", True) and conf.security_state() in ("on", "default"):
            out.append(F("ESX-100", conf, conf.line("xpack.security.audit.enabled"),
                         "xpack.security.audit.enabled: " + (conf.sval("xpack.security.audit.enabled")
                                                             or "unset")))
        if conf.bval("xpack.security.audit.logfile.events.emit_request_body") is True:
            out.append(F("ESX-103", conf,
                         conf.line("xpack.security.audit.logfile.events.emit_request_body"),
                         "emit_request_body: true"))
    else:
        at = conf.sval("plugins.security.audit.type").strip()
        if at and at.lower() != "noop":
            out.append(F("ESX-204", conf, conf.line("plugins.security.audit.type"),
                         "plugins.security.audit.type: " + at))
        elif CONFIG.get("expect_audit", True) and conf.security_state() == "on":
            out.append(F("ESX-101", conf, conf.line("plugins.security.audit.type"),
                         "plugins.security.audit.type: " + (at or "unset")))
        if conf.bval("plugins.security.audit.config.log_request_body") is True:
            out.append(F("ESX-103", conf, conf.line("plugins.security.audit.config.log_request_body"),
                         "log_request_body: true"))
    return out


def conf_has_secrets(conf: ESConf) -> List[str]:
    hits = []
    for k, e in conf.entries.items():
        if SECRET_RE.search(k.rsplit(".", 1)[-1]) and "secure_" not in k and e.value not in (None, ""):
            hits.append(k)
    return hits


def check_perms(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not conf.path.exists():
        return out
    p = conf.path
    if is_world_writable(p):
        out.append(F("ESX-120", conf, 0, conf.display + " mode " + mode_str(p)))
    elif is_group_writable(p):
        out.append(F("ESX-122", conf, 0, conf.display + " mode " + mode_str(p)))
    sec = conf_has_secrets(conf)
    if sec and is_world_readable(p):
        out.append(F("ESX-121", conf, 0, conf.display + " mode " + mode_str(p) + " holds " + ", ".join(sec[:3])))
    return out


def check_hygiene(conf: ESConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tabs = [i for i in conf.issues if i.kind == "tab"]
    if tabs:
        out.append(F("ESX-140", conf, tabs[0].line, str(len(tabs)) + " line(s) indented with tabs"))
    for k, ln, sug in conf.unknown:
        ev = k + (" → did you mean `" + sug + "`?" if sug else "")
        sev = None
        if sug and any(s in sug for s in ("security", "ssl", "host", "cors", "script", "anonymous")):
            sev = "medium"
        out.append(F("ESX-141", conf, ln, ev, severity=sev))
    for k, a, b in conf.duplicates:
        out.append(F("ESX-142", conf, b, k + " defined at lines " + str(a) + " and " + str(b)))
    bad = [i for i in conf.issues if i.kind in ("garbage", "orphan-list", "flow", "nospace")]
    if bad:
        out.append(F("ESX-143", conf, bad[0].line, str(len(bad)) + " unparsed line(s), first: " + bad[0].text[:60]))
    for k in ("xpack.security.enabled", "plugins.security.disabled", "http.cors.enabled",
              "xpack.security.http.ssl.enabled", "xpack.security.transport.ssl.enabled",
              "action.destructive_requires_name", "xpack.security.audit.enabled"):
        e = conf.get(k)
        if e is not None and e.text() and conf.bval(k) is None and not _ENV_RE.search(e.text()):
            out.append(F("ESX-146", conf, e.line, k + ": " + e.text() + " (expected true|false)"))
    return out


def check_jvm(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    flags = jvm_flags(aux)
    xms = xmx = None
    seen_log4j = False
    for ln, f in flags:
        lf = f.lower()
        if lf.startswith("-agentlib:jdwp") or lf.startswith("-xrunjdwp") or "jdwp=" in lf:
            out.append(F("ESX-110", aux, ln, f[:90]))
        if "com.sun.management.jmxremote.authenticate=false" in lf:
            out.append(F("ESX-111", aux, ln, f))
        if "com.sun.management.jmxremote.ssl=false" in lf:
            out.append(F("ESX-112", aux, ln, f))
        if "es.allow_insecure_settings=true" in lf or "opensearch.allow_insecure_settings=true" in lf:
            out.append(F("ESX-113", aux, ln, f))
        m = re.match(r"^-xx:heapdumppath=(.+)$", lf)
        if m:
            hp = m.group(1).strip()
            if any(hp == t or hp.startswith(t + "/") for t in _TEMP_DIRS):
                out.append(F("ESX-114", aux, ln, f))
        if lf.startswith("-xms"):
            xms = (ln, f[4:])
        if lf.startswith("-xmx"):
            xmx = (ln, f[4:])
        if "log4j2.formatmsgnolookups=true" in lf:
            seen_log4j = True
    if xms and xmx and xms[1].lower() != xmx[1].lower():
        out.append(F("ESX-115", aux, xmx[0], "-Xms" + xms[1] + " / -Xmx" + xmx[1]))
    if flags and not seen_log4j and aux.path.name == "jvm.options":
        out.append(F("ESX-117", aux, 0, "-Dlog4j2.formatMsgNoLookups=true not present"))
    return out


_HASH_OK_RE = re.compile(r"^(\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\{PBKDF2(_STRETCH)?\}.+|"
                         r"\{SSHA256\}.+|\$argon2.+)$")


def check_users_file(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for ln, user, h in parse_users_file(aux):
        if not h:
            out.append(F("ESX-090", aux, ln, user + ": <empty hash>", severity="critical"))
        elif not _HASH_OK_RE.match(h):
            out.append(F("ESX-090", aux, ln, user + ": " + mask_secret(h) + " (not bcrypt/PBKDF2)"))
        elif h.startswith("{SSHA256}"):
            out.append(F("ESX-039", aux, ln, user + ": salted SHA-256 (fast hash)"))
        else:
            m = re.match(r"^\$2[abxy]?\$(\d{2})\$", h)
            if m and int(m.group(1)) < 10:
                out.append(F("ESX-039", aux, ln, user + ": bcrypt cost " + m.group(1)))
        if user.lower() in _GENERIC_USERS:
            out.append(F("ESX-094", aux, ln, "file-realm user `" + user + "`"))
    return out


def check_users_roles(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for role, (ln, users) in parse_users_roles(aux).items():
        if role == "superuser" and len(users) > 2:
            out.append(F("ESX-091", aux, ln, "superuser: " + ", ".join(users)))
        if role in ("superuser",) and any(u in ("_anonymous", "anonymous", "*") for u in users):
            out.append(F("ESX-030", aux, ln, "superuser granted to " + ", ".join(users)))
    return out


def check_roles_yml(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, ln, body in yaml_blocks(aux.text):
        cluster = [c.lower() for c in yaml_list_after(body, "cluster")]
        names = yaml_list_after(body, "names")
        privs = [p.lower() for p in yaml_list_after(body, "privileges")]
        runas = yaml_list_after(body, "run_as")
        if aux.kind == "os_roles":
            cluster = [c.lower() for c in yaml_list_after(body, "cluster_permissions")]
            names = yaml_list_after(body, "index_patterns")
            privs = [p.lower() for p in yaml_list_after(body, "allowed_actions")]
        if ("all" in cluster or "*" in cluster or "cluster_all" in cluster) and \
                "*" in names and ("all" in privs or "*" in privs or "indices_all" in privs):
            out.append(F("ESX-092", aux, ln, "role `" + name + "`: cluster all + indices * all"))
        if "*" in runas:
            out.append(F("ESX-093", aux, ln, "role `" + name + "`: run_as *"))
    return out


def check_internal_users(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, ln, body in yaml_blocks(aux.text):
        if name.startswith("_"):
            continue
        hv = yaml_list_after(body, "hash")
        h = hv[0] if hv else ""
        demo = ""
        for pre, who in DEMO_HASHES.items():
            if h.startswith(pre):
                demo = who
                break
        if demo:
            out.append(F("ESX-036", aux, ln, "user `" + name + "` uses the demo hash for `" + demo +
                         "` (password: " + demo + ")"))
        elif not h and not yaml_list_after(body, "password"):
            pass
        elif yaml_list_after(body, "password"):
            out.append(F("ESX-035", aux, ln, "user `" + name + "` has a plaintext `password:`"))
        elif h and not _HASH_OK_RE.match(h):
            out.append(F("ESX-090", aux, ln, "user `" + name + "` hash is not bcrypt"))
        if name.lower() in _GENERIC_USERS:
            out.append(F("ESX-094", aux, ln, "internal user `" + name + "`"))
    return out


def check_secconfig(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    y = YamlSubset(aux.text).parse()
    for k, e in y.entries.items():
        if k.endswith("anonymous_auth_enabled") and str(e.text()).lower() in _TRUE:
            out.append(F("ESX-033", aux, e.line, k.rsplit(".", 2)[-1] + ": true"))
        if k.endswith(".hosts") and any(str(u).lower().startswith("ldap://") for u in
                                        (e.value if isinstance(e.value, list) else [e.text()])):
            out.append(F("ESX-037", aux, e.line, k + ": " + e.text()))
        if k.endswith("password") and e.text() and "${" not in e.text():
            out.append(F("ESX-035", aux, e.line, k + " = " + mask_secret(e.text())))
    return out


def check_aux_perms(aux: AuxFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not aux.path.exists():
        return out
    if is_world_writable(aux.path):
        out.append(F("ESX-120", aux, 0, aux.display + " mode " + mode_str(aux.path)))
    if aux.kind in ("users", "internal_users", "keystore") and is_world_readable(aux.path):
        out.append(F("ESX-123", aux, 0, aux.display + " mode " + mode_str(aux.path)))
    return out


_AUX_CHECKS: Dict[str, Any] = {
    "jvm": check_jvm, "users": check_users_file, "users_roles": check_users_roles,
    "roles": check_roles_yml, "os_roles": check_roles_yml,
    "internal_users": check_internal_users,
    "secconfig": check_secconfig, "keystore": lambda a: [],
}


def audit_aux(path: Path, kind: str, ctx: Ctx) -> List[Dict[str, Any]]:
    aux = AuxFile(path, kind, ctx).load()
    ff: List[Dict[str, Any]] = []
    if aux.read_error:
        ff.append(finding("ESX-143", title="Auxiliary file unreadable", evidence=aux.read_error, file=aux.display))
        return ff
    try:
        ff.extend(_AUX_CHECKS.get(kind, lambda a: [])(aux))
    except Exception as e:
        ff.append(finding("ESX-145", evidence=kind + ": " + type(e).__name__ + ": " + str(e), file=aux.display))
    ff.extend(check_aux_perms(aux))
    return ff
