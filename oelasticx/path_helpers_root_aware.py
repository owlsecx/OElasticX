from __future__ import annotations

import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)


def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)


def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)


def is_sticky(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_ISVTX)


def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)


class Entry:
    """One effective option: dotted key, scalar or list value, origin line."""

    __slots__ = ("key", "value", "line", "raw", "quoted")

    def __init__(self, key: str, value: Any, line: int, raw: str = "", quoted: bool = False) -> None:
        self.key = key
        self.value = value
        self.line = line
        self.raw = raw
        self.quoted = quoted

    def text(self) -> str:
        if isinstance(self.value, list):
            return ", ".join(str(v) for v in self.value)
        return "" if self.value is None else str(self.value)

    def __repr__(self) -> str:
        return "Entry(" + self.key + "=" + repr(self.value) + "@" + str(self.line) + ")"


def strip_comment(line: str) -> str:
    """Remove a YAML comment (# preceded by whitespace or at start) outside quotes."""
    out = []
    q: Optional[str] = None
    prev = " "
    i = 0
    while i < len(line):
        ch = line[i]
        if q:
            out.append(ch)
            if ch == "\\" and q == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                prev = "x"
                continue
            if ch == q:
                if q == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                q = None
        else:
            if ch == "#" and prev in (" ", "\t"):
                break
            if ch in ("'", '"') and prev in (" ", "\t", ":", "[", "{", ",", "-"):
                q = ch
            out.append(ch)
        prev = ch
        i += 1
    return "".join(out).rstrip()


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "0": "\0", "/": "/"}


def unquote(s: str) -> Tuple[str, bool]:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'"), True
    if len(s) >= 2 and s[0] == s[-1] == '"':
        body = s[1:-1]
        out = []
        i = 0
        while i < len(body):
            ch = body[i]
            if ch == "\\" and i + 1 < len(body):
                out.append(_ESCAPES.get(body[i + 1], body[i + 1]))
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out), True
    return s, False


def split_flow(body: str) -> List[str]:
    """Split the inside of a flow collection on top-level commas."""
    parts: List[str] = []
    depth = 0
    q: Optional[str] = None
    cur = []
    for ch in body:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in ("'", '"'):
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return [p for p in parts if p != ""]


def split_key(s: str) -> Optional[Tuple[str, str]]:
    """Split `key: value` at the first mapping colon (colon followed by space or EOL)."""
    q: Optional[str] = None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
            continue
        if ch in ("'", '"') and i == 0:
            q = ch
            continue
        if ch == ":" and (i + 1 == len(s) or s[i + 1] in (" ", "\t")):
            k = s[:i].strip()
            k, _ = unquote(k)
            if not k:
                return None
            return k, s[i + 1:].strip()
    return None


class ParseIssue:
    __slots__ = ("kind", "line", "text")

    def __init__(self, kind: str, line: int, text: str) -> None:
        self.kind = kind
        self.line = line
        self.text = text


class YamlSubset:
    """Indentation-driven parser for the YAML used in elasticsearch.yml / opensearch.yml.

    Produces a flat mapping of dotted keys → Entry while tolerating the usual
    hand-edited mistakes (tabs, stray spaces, missing values, duplicate keys).
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self.entries: Dict[str, Entry] = {}
        self.order: List[str] = []
        self.issues: List[ParseIssue] = []
        self.duplicates: List[Tuple[str, int, int]] = []
        self.sections: Set[str] = set()

    # -- storage ---------------------------------------------------
    def _put(self, key: str, value: Any, line: int, raw: str, quoted: bool = False) -> None:
        if key in self.entries:
            self.duplicates.append((key, self.entries[key].line, line))
        else:
            self.order.append(key)
        self.entries[key] = Entry(key, value, line, raw, quoted)

    def _scalar(self, v: str) -> Tuple[Any, bool]:
        v = v.strip()
        if v in ("", "~", "null", "Null", "NULL"):
            return None, False
        if v.startswith("[") and v.endswith("]"):
            items = []
            for p in split_flow(v[1:-1]):
                s, _q = unquote(p)
                items.append(s)
            return items, False
        return unquote(v)

    def _flow_map(self, prefix: str, body: str, line: int, raw: str) -> None:
        for part in split_flow(body):
            kv = split_key(part) or (split_key(part + " ") if part.endswith(":") else None)
            if not kv:
                # tolerate `{a:1}` (no space) as best effort
                if ":" in part:
                    k, _, v = part.partition(":")
                    kv = (unquote(k.strip())[0], v.strip())
                else:
                    self.issues.append(ParseIssue("flow", line, part))
                    continue
            k, v = kv
            full = prefix + "." + k if prefix else k
            if v.startswith("{") and v.endswith("}"):
                self._flow_map(full, v[1:-1], line, raw)
            else:
                val, q = self._scalar(v)
                self._put(full, val, line, raw, q)

    # -- main loop -------------------------------------------------
    def parse(self) -> "YamlSubset":
        lines = self.text.splitlines()
        stack: List[Tuple[int, str]] = []        # (indent, dotted prefix)
        pending_list: Optional[Tuple[str, int, int]] = None   # (key, indent, line)
        block: Optional[Tuple[str, int, int, List[str]]] = None
        i = 0
        while i < len(lines):
            raw = lines[i]
            ln = i + 1
            i += 1
            # block scalar continuation
            if block is not None:
                bkey, bind, bline, buf = block
                ind = len(raw) - len(raw.lstrip(" "))
                if not raw.strip() or ind > bind:
                    buf.append(raw.strip())
                    continue
                self._put(bkey, "\n".join(buf).strip(), bline, "|", True)
                block = None
            lead = raw[:len(raw) - len(raw.lstrip(" \t"))]
            if "\t" in lead:
                self.issues.append(ParseIssue("tab", ln, raw.rstrip()))
            body = strip_comment(raw.replace("\t", "    "))
            if not body.strip():
                continue
            s = body.strip()
            if s in ("---", "...") or s.startswith("%"):
                continue
            indent = len(body) - len(body.lstrip(" "))
            # list item
            if s.startswith("- ") or s == "-":
                item = s[1:].strip()
                owner = None
                if pending_list and indent >= pending_list[1]:
                    owner = pending_list[0]
                else:
                    while stack and stack[-1][0] >= indent:
                        stack.pop()
                    owner = stack[-1][1] if stack else None
                if owner is None:
                    self.issues.append(ParseIssue("orphan-list", ln, s))
                    continue
                cur = self.entries.get(owner)
                if cur is None or not isinstance(cur.value, list):
                    if cur is None:
                        self.order.append(owner)
                    self.entries[owner] = Entry(owner, [], ln, raw)
                    cur = self.entries[owner]
                if item.startswith("{") and item.endswith("}"):
                    cur.value.append(item)
                    self._flow_map(owner + "[" + str(len(cur.value) - 1) + "]", item[1:-1], ln, raw)
                else:
                    v, _q = unquote(item)
                    cur.value.append(v)
                pending_list = (owner, indent, ln)
                continue
            pending_list = None if (pending_list and indent <= pending_list[1]) else pending_list
            kv = split_key(s)
            if kv is None:
                if s.endswith(":") and len(s) > 1:
                    kv = (unquote(s[:-1].strip())[0], "")
                elif ":" in s and not s.startswith(("'", '"')):
                    # `key:value` without the mandatory space — the server rejects, we tolerate
                    k, _, v = s.partition(":")
                    self.issues.append(ParseIssue("nospace", ln, s))
                    kv = (k.strip(), v.strip())
                else:
                    self.issues.append(ParseIssue("garbage", ln, s))
                    continue
            key, val = kv
            while stack and stack[-1][0] >= indent:
                stack.pop()
            prefix = stack[-1][1] if stack else ""
            full = prefix + "." + key if prefix else key
            if val == "":
                # opens a nested mapping (or list on the following lines)
                stack.append((indent, full))
                self.sections.add(full)
                pending_list = (full, indent, ln)
                continue
            if val in ("|", ">", "|-", ">-", "|+", ">+"):
                block = (full, indent, ln, [])
                continue
            if val.startswith("{") and val.endswith("}"):
                self.sections.add(full)
                self._flow_map(full, val[1:-1], ln, raw)
                continue
            value, quoted = self._scalar(val)
            self._put(full, value, ln, raw, quoted)
        if block is not None:
            self._put(block[0], "\n".join(block[3]).strip(), block[2], "|", True)
        return self


def mask_secret(s: str) -> str:
    if CONFIG.get("show_secrets"):
        return s
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * min(12, len(s) - 4) + s[-2:]
