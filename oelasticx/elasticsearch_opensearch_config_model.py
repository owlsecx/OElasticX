from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .knowledge_base import KNOWN_KEYS, _CHECKED_PREFIXES, _FALSE, _FREEFORM_PREFIXES, _TRUE
from .path_helpers_root_aware import Ctx, Entry, ParseIssue, YamlSubset

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_.]*)(:[^}]*)?\}")


class ESConf:
    """Effective view of one elasticsearch.yml / opensearch.yml."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.text = ""
        self.flavor = "elasticsearch"
        self.entries: Dict[str, Entry] = {}
        self.order: List[str] = []
        self.issues: List[ParseIssue] = []
        self.duplicates: List[Tuple[str, int, int]] = []
        self.unknown: List[Tuple[str, int, str]] = []
        self.aliased: List[Tuple[str, int]] = []
        self.env_refs: List[Tuple[str, int]] = []
        self.read_error: Optional[str] = None

    # -- loading ---------------------------------------------------
    def load(self) -> "ESConf":
        try:
            data = self.path.read_bytes()
        except OSError as e:
            self.read_error = type(e).__name__ + ": " + str(e)
            return self
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        self.text = data.decode("utf-8", errors="replace")
        y = YamlSubset(self.text).parse()
        self.issues, self.duplicates = y.issues, y.duplicates
        for k in y.order:
            e = y.entries[k]
            nk = k
            if k.startswith("opendistro_security."):
                nk = "plugins.security." + k[len("opendistro_security."):]
                self.aliased.append((k, e.line))
            if nk in self.entries and nk != k:
                self.duplicates.append((nk, self.entries[nk].line, e.line))
            if nk not in self.entries:
                self.order.append(nk)
            e.key = nk
            self.entries[nk] = e
            for m in _ENV_RE.finditer(e.text()):
                self.env_refs.append((m.group(1), e.line))
        self.flavor = self._detect_flavor()
        self._find_unknown()
        return self

    def _detect_flavor(self) -> str:
        n = self.path.name.lower()
        if "opensearch" in n:
            return "opensearch"
        if any(k.startswith(("plugins.security.", "plugins.")) for k in self.entries) or self.aliased:
            return "opensearch"
        if "cluster.initial_cluster_manager_nodes" in self.entries:
            return "opensearch"
        return "elasticsearch"

    def _find_unknown(self) -> None:
        known_sorted = sorted(KNOWN_KEYS)
        for k in self.order:
            e = self.entries[k]
            base = re.sub(r"\[\d+\].*$", "", k)
            if base in KNOWN_KEYS:
                continue
            if not base.startswith(_CHECKED_PREFIXES):
                top = base.split(".")[0]
                sug = difflib.get_close_matches(top, ["xpack", "plugins", "network", "discovery",
                                                      "script", "transport"], n=1, cutoff=0.8)
                if sug and sug[0] != top:
                    self.unknown.append((base, e.line, sug[0] + base[len(top):]))
                continue
            if any(base.startswith(p) for p in _FREEFORM_PREFIXES):
                continue
            sug = difflib.get_close_matches(base, known_sorted, n=1, cutoff=0.8)
            self.unknown.append((base, e.line, sug[0] if sug else ""))

    # -- accessors -------------------------------------------------
    def has(self, key: str) -> bool:
        return key in self.entries

    def get(self, key: str) -> Optional[Entry]:
        return self.entries.get(key)

    def first(self, *keys: str) -> Optional[Entry]:
        for k in keys:
            if k in self.entries:
                return self.entries[k]
        return None

    def sval(self, key: str, default: str = "") -> str:
        e = self.entries.get(key)
        if e is None or e.value is None:
            return default
        return e.text()

    def bval(self, *keys: str) -> Optional[bool]:
        e = self.first(*keys)
        if e is None:
            return None
        v = e.value
        if isinstance(v, bool):
            return v
        lv = str(v).strip().lower()
        if lv in _TRUE:
            return True
        if lv in _FALSE:
            return False
        return None

    def line(self, *keys: str) -> int:
        e = self.first(*keys)
        return e.line if e else 0

    def vals(self, key: str) -> List[str]:
        """Return a setting as a list (YAML list or comma-separated string)."""
        e = self.entries.get(key)
        if e is None or e.value is None:
            return []
        raw = e.value if isinstance(e.value, list) else [e.value]
        out: List[str] = []
        for v in raw:
            for p in str(v).split(","):
                p = p.strip().strip("'\"")
                if p:
                    out.append(p)
        return out

    def prefixed(self, prefix: str) -> Dict[str, Entry]:
        return {k: e for k, e in self.entries.items() if k.startswith(prefix)}

    # -- derived state ---------------------------------------------
    def http_binds(self) -> Tuple[List[str], str]:
        for k in ("http.bind_host", "http.host", "network.bind_host", "network.host"):
            v = self.vals(k)
            if v:
                return v, k
        return ["_local_"], ""

    def transport_binds(self) -> Tuple[List[str], str]:
        for k in ("transport.bind_host", "transport.host", "network.bind_host", "network.host"):
            v = self.vals(k)
            if v:
                return v, k
        return ["_local_"], ""

    def security_state(self) -> str:
        """on | off | default (ES, unset) | absent (OpenSearch, plugin not configured)."""
        if self.flavor == "opensearch":
            if self.bval("plugins.security.disabled") is True:
                return "off"
            if any(k.startswith("plugins.security.") and k != "plugins.security.disabled" for k in self.entries):
                return "on"
            return "absent"
        b = self.bval("xpack.security.enabled")
        if b is True:
            return "on"
        if b is False:
            return "off"
        # ES 8 auto-configuration writes these blocks into elasticsearch.yml
        if self.bval("xpack.security.http.ssl.enabled") or self.bval("xpack.security.transport.ssl.enabled") \
                or self.bval("xpack.security.enrollment.enabled"):
            return "on"
        return "default"

    def http_tls(self) -> str:
        """on | off | unset"""
        if self.flavor == "opensearch":
            b = self.bval("plugins.security.ssl.http.enabled")
            if b is None:
                return "unset"
            return "on" if b else "off"
        b = self.bval("xpack.security.http.ssl.enabled")
        if b is None:
            return "unset"
        return "on" if b else "off"

    def transport_tls(self) -> str:
        if self.flavor == "opensearch":
            b = self.bval("plugins.security.ssl.transport.enabled")
            if b is False:
                return "off"
            if self.first("plugins.security.ssl.transport.pemcert_filepath",
                          "plugins.security.ssl.transport.keystore_filepath"):
                return "on"
            return "on" if b else "unset"
        b = self.bval("xpack.security.transport.ssl.enabled")
        if b is None:
            return "unset"
        return "on" if b else "off"

    def ssl_layers(self) -> List[str]:
        """SSL setting prefixes in use (ES & OpenSearch, plus realm SSL blocks)."""
        pre: Set[str] = set()
        for k in self.entries:
            m = re.match(r"^(xpack\.security\.(http|transport)\.ssl|xpack\.ssl|"
                         r"plugins\.security\.ssl\.(http|transport)|"
                         r"xpack\.security\.authc\.realms\.[^.]+(\.[^.]+)?\.ssl|"
                         r"transport\.profiles\.[^.]+\.xpack\.security\.ssl)\.", k)
            if m:
                pre.add(m.group(0)[:-1])
        return sorted(pre)

    def is_single_node(self) -> bool:
        return self.sval("discovery.type").strip().lower() == "single-node"

    def summary(self) -> Dict[str, Any]:
        hb, _ = self.http_binds()
        tb, _ = self.transport_binds()
        return {
            "flavor": self.flavor,
            "cluster": self.sval("cluster.name", "(default)"),
            "node": self.sval("node.name", "-"),
            "http_bind": hb, "http_port": self.sval("http.port", "9200"),
            "transport_bind": tb, "transport_port": self.sval("transport.port",
                                                              self.sval("transport.tcp.port", "9300")),
            "security": self.security_state(),
            "http_tls": self.http_tls(), "transport_tls": self.transport_tls(),
            "anonymous": ", ".join(self.vals("xpack.security.authc.anonymous.roles")) or "-",
            "script_types": ", ".join(self.vals("script.allowed_types")) or "(all)",
            "cors": (self.sval("http.cors.allow-origin") or "-") if self.bval("http.cors.enabled")
            else "disabled",
            "discovery": self.sval("discovery.type") or ", ".join(
                self.vals("discovery.seed_hosts") or self.vals("discovery.zen.ping.unicast.hosts")) or "-",
            "path_data": ", ".join(self.vals("path.data")) or "(default)",
            "path_logs": self.sval("path.logs", "(default)"),
            "audit": self.sval("xpack.security.audit.enabled",
                               self.sval("plugins.security.audit.type", "-")),
            "options": len(self.entries),
        }
