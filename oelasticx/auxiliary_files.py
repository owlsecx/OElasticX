from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .knowledge_base import AUX_KINDS
from .path_helpers_root_aware import Ctx, split_flow, strip_comment, unquote

class AuxFile:
    """A small auxiliary file read alongside the main configuration."""

    def __init__(self, path: Path, kind: str, ctx: Ctx) -> None:
        self.path = path
        self.kind = kind
        self.display = ctx.display(path)
        self.lines: List[Tuple[int, str]] = []
        self.text = ""
        self.read_error: Optional[str] = None

    def load(self) -> "AuxFile":
        try:
            if self.kind == "keystore":
                return self
            if self.path.stat().st_size > 4 * 1024 * 1024:
                self.read_error = "file larger than 4 MiB — skipped"
                return self
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = type(e).__name__ + ": " + str(e)
            return self
        for i, raw in enumerate(self.text.splitlines(), 1):
            s = raw.strip()
            if s and not s.startswith("#"):
                self.lines.append((i, s))
        return self


_JVM_COND_RE = re.compile(r"^(\d+)(-(\d*))?:(.*)$")


def jvm_flags(aux: AuxFile) -> List[Tuple[int, str]]:
    """Return (line, flag) honouring the `8-:` / `17:` version-conditional prefixes."""
    out: List[Tuple[int, str]] = []
    for ln, s in aux.lines:
        m = _JVM_COND_RE.match(s)
        if m:
            s = m.group(4).strip()
        if s:
            out.append((ln, s))
    return out


def parse_users_file(aux: AuxFile) -> List[Tuple[int, str, str]]:
    out: List[Tuple[int, str, str]] = []
    for ln, s in aux.lines:
        user, _, h = s.partition(":")
        out.append((ln, user.strip(), h.strip()))
    return out


def parse_users_roles(aux: AuxFile) -> Dict[str, Tuple[int, List[str]]]:
    out: Dict[str, Tuple[int, List[str]]] = {}
    for ln, s in aux.lines:
        role, _, users = s.partition(":")
        out[role.strip()] = (ln, [u.strip() for u in users.split(",") if u.strip()])
    return out


def yaml_blocks(text: str) -> List[Tuple[str, int, str]]:
    """Split a YAML document into top-level blocks: (name, line, body)."""
    blocks: List[Tuple[str, int, str]] = []
    cur: Optional[List[Any]] = None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            if cur is not None:
                cur[2].append(raw)
            continue
        if not raw[0].isspace() and not raw.startswith("-") and ":" in raw:
            if cur is not None:
                blocks.append((cur[0], cur[1], "\n".join(cur[2])))
            name = unquote(raw.split(":", 1)[0].strip())[0]
            cur = [name, i, [raw.split(":", 1)[1]]]
        elif cur is not None:
            cur[2].append(raw)
    if cur is not None:
        blocks.append((cur[0], cur[1], "\n".join(cur[2])))
    return blocks


def yaml_list_after(body: str, key: str) -> List[str]:
    """Collect values of `key:` in a block — flow list, scalar or following `- item` lines."""
    vals: List[str] = []
    lines = body.splitlines()
    i = 0
    rx = re.compile(r"^\s*-?\s*" + re.escape(key) + r"\s*:\s*(.*)$")
    while i < len(lines):
        m = rx.match(lines[i])
        if not m:
            i += 1
            continue
        rest = strip_comment(m.group(1)).strip()
        if rest.startswith("["):
            for p in split_flow(rest.strip("[]")):
                vals.append(unquote(p)[0])
        elif rest:
            vals.append(unquote(rest)[0])
        else:
            j = i + 1
            while j < len(lines):
                s = lines[j].strip()
                if s.startswith("- "):
                    vals.append(unquote(strip_comment(s[2:]).strip())[0])
                    j += 1
                    continue
                if not s or s.startswith("#"):
                    j += 1
                    continue
                break
            i = j
            continue
        i += 1
    return vals


def sibling_files(conf_path: Path) -> List[Tuple[Path, str]]:
    """Auxiliary files reviewed together with a main configuration."""
    d = conf_path.parent
    out: List[Tuple[Path, str]] = []
    cands = [d / "jvm.options", d / "users", d / "users_roles", d / "roles.yml",
             d / "elasticsearch.keystore", d / "opensearch.keystore"]
    for sub in ("opensearch-security", "opendistro_security", "plugins/opensearch-security/securityconfig",
                "securityconfig"):
        sd = d / sub
        cands.extend([sd / "internal_users.yml", sd / "config.yml", sd / "roles.yml"])
    jd = d / "jvm.options.d"
    if jd.is_dir():
        cands.extend(sorted(jd.glob("*.options")))
    for c in cands:
        if c.is_file():
            kind = AUX_KINDS.get(c.name, "jvm" if c.suffix == ".options" else "")
            if c.name == "roles.yml" and c.parent != d:
                kind = "os_roles"
            if kind:
                out.append((c, kind))
    return out
