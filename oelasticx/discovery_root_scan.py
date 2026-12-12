from __future__ import annotations

import glob
import os
import re
from pathlib import Path
from typing import List, Optional, Set, Tuple

from .configuration import CONFIG
from .knowledge_base import MAIN_NAMES

_CONF_GLOBS: List[str] = [
    "etc/elasticsearch/elasticsearch.yml", "etc/opensearch/opensearch.yml",
    "etc/elasticsearch/*/elasticsearch.yml", "etc/opensearch/*/opensearch.yml",
    "usr/share/elasticsearch/config/elasticsearch.yml",
    "usr/share/opensearch/config/opensearch.yml",
    "opt/elasticsearch*/config/elasticsearch.yml", "opt/opensearch*/config/opensearch.yml",
    "opt/*/config/elasticsearch.yml", "opt/*/config/opensearch.yml",
    "usr/local/etc/elasticsearch/elasticsearch.yml", "usr/local/etc/opensearch/opensearch.yml",
    "opt/homebrew/etc/elasticsearch/elasticsearch.yml",
    "opt/bitnami/elasticsearch/config/elasticsearch.yml",
    "opt/bitnami/opensearch/config/opensearch.yml",
    "srv/*/elasticsearch.yml", "srv/*/config/elasticsearch.yml", "srv/*/opensearch.yml",
]


_NAME_RE = re.compile(r"^(elasticsearch|opensearch)([-_.][\w.-]*)?\.ya?ml$", re.I)


_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "usr/share", "data", "home", "root")


_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__",
                        "site-packages", "dist-packages", "doc", "man", "nodes", "indices",
                        "_state", "modules", "jdk", "lib"}


_SIGNATURE_RE = re.compile(r"^\s*(cluster\.name|node\.name|network\.host|http\.port|path\.data|"
                           r"path\.logs|discovery\.|xpack\.|plugins\.security|opendistro_security|"
                           r"cluster\.initial_master_nodes|bootstrap\.memory_lock|"
                           r"transport\.|http\.|node\.roles|cluster:|xpack:|network:|"
                           r"discovery:|path:|http:|plugins:)", re.M)


def looks_like_es_conf(p: Path) -> bool:
    try:
        if p.stat().st_size > 2 * 1024 * 1024:
            return False
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(65536)
    except OSError:
        return False
    hits = len(_SIGNATURE_RE.findall(head))
    if p.name.lower() in MAIN_NAMES:
        return True
    if hits >= 2 and _NAME_RE.match(p.name):
        return True
    return hits >= 4 and p.suffix.lower() in (".yml", ".yaml")


def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    seen: Set[str] = set()
    found: List[Path] = []

    def add(p: Path) -> None:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k in seen or not p.is_file():
            return
        seen.add(k)
        if looks_like_es_conf(p):
            found.append(p)

    for g in _CONF_GLOBS:
        for m in sorted(glob.glob(str(root / g))):
            add(Path(m))
            if len(found) >= limit:
                return found
    for sub in _WALK_DIRS:
        top = root / sub
        if not top.is_dir():
            continue
        base_depth = len(top.parts)
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            if len(Path(dirpath).parts) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if _NAME_RE.match(fn):
                    add(Path(dirpath) / fn)
                    if len(found) >= limit:
                        return found
    return found
