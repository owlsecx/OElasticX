<h1 align="center">🦉 OElasticX</h1>

<p align="center"><b>Offline Elasticsearch / OpenSearch Configuration Auditor</b><br/>
config audit · CIS / CWE / ATT&CK references · SARIF · --fail-on gate · offline self-test</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.1-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OElasticX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only configurations you own or are authorised to review. OElasticX is offline and read-only: it never connects to a cluster. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OElasticX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OElasticX reads your Elasticsearch / OpenSearch configuration **offline** and tells
you where it is dangerous. No cluster connection, no PyYAML, no network — it ships
with a tolerant, stdlib-only YAML-subset parser and a built-in knowledge base of the
security-relevant settings across Elasticsearch 6.x–8.x and OpenSearch 1.x–2.x.

Point it at an `elasticsearch.yml` (and its siblings), a whole filesystem root, or
let it discover configs on the host. It audits network exposure, disabled security,
weak/empty TLS, anonymous access, default demo passwords, risky scripting, open CORS,
discovery, `path.*` permissions, `jvm.options`, and realm / user / roles files — then
maps every finding to a **CIS-ES control group, CWE, and MITRE ATT&CK** technique.

---

## 💭 Why I built this

Auditing an Elasticsearch config usually meant either standing up a live connection to
a cluster I wasn't supposed to touch, or eyeballing a YAML file and hoping I remembered
which of the hundred security settings actually mattered this version. I wanted
something I could run against a config file on a locked-down box — or a backup, or a
mounted disk image — with nothing installed, and have it come back with "here's what's
exposed, here's why it matters, and here's the CIS / CWE / ATT&CK reference to put in the
report." PyYAML isn't always available on the hosts I land on, so the parser is my own
and stdlib-only. The SARIF output and `--fail-on` gate exist because the moment this
became useful, I wanted it in CI catching regressions before they shipped. The `--demo`
self-test is there so I can prove the engine works on a fresh machine without handing it
a real, sensitive config first.

---

## ✨ Features

- **Offline & dependency-free** — stdlib-only YAML-subset parser (nested + dotted keys,
  flow/block lists, quoting, line origin, tabs, duplicate detection).
- **Flavour-aware** — Elasticsearch / OpenSearch detection and setting aliasing.
- **Broad checks** — exposure, X-Pack / Security plugin state, TLS, anonymous access,
  default passwords, scripting / Groovy, CORS `*`, discovery, `path.*`, audit logging,
  file permissions & hygiene, and auxiliary files.
- **Auxiliary files** — `jvm.options`, file realm, `roles.yml`, `internal_users.yml`.
- **Framework mapping** — CIS-ES control groups + CWE + MITRE ATT&CK.
- **Discovery** — `--root` offline filesystem root and host `--scan`, systemd units.
- **Reports** — TXT, Markdown, JSON, CSV, and SARIF.
- **CI gates** — `--fail-on` / `--min-severity` for pipeline enforcement.
- **Self-test** — `--demo` runs the full engine on bundled sample data, no files needed.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OElasticX` from the
[v1.0 release](https://github.com/owlsecx/OElasticX/releases/tag/v1.0):

```bash
chmod +x OElasticX
./OElasticX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OElasticX.git
cd OElasticX
python3 -m oelasticx --help        # run in place
pip install .                  # or install the `OElasticX` command
```

---

## 🚀 Usage

```bash
OElasticX                              # interactive menu

# Audit one config (and its siblings)
OElasticX --conf /etc/elasticsearch/elasticsearch.yml

# Audit an offline filesystem root (e.g. a mounted image or backup)
OElasticX --root /mnt/node1

# Discover configs on this host
OElasticX --scan

# Emit SARIF for code scanning, fail the build on any high finding
OElasticX --conf elasticsearch.yml -f sarif -o es.sarif --fail-on high

# Offline self-test (no config needed)
OElasticX --demo
OElasticX --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`oelasticx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OElasticX.desktop
oelasticx/
oelasticx/__init__.py
oelasticx/__main__.py
oelasticx/ansi_colour_system.py
oelasticx/audit_orchestration_scoring.py
oelasticx/auxiliary_files.py
oelasticx/check_helpers.py
oelasticx/cli_mode.py
oelasticx/configuration.py
oelasticx/demo_self_test.py
oelasticx/discovery_root_scan.py
oelasticx/elasticsearch_opensearch_config_model.py
oelasticx/entry_point.py
oelasticx/finding_model.py
oelasticx/hardened_template.py
oelasticx/interactive_modules.py
oelasticx/knowledge_base.py
oelasticx/menu.py
oelasticx/path_helpers_root_aware.py
oelasticx/positive_controls.py
oelasticx/rendering.py
oelasticx/save_clipboard.py
oelasticx/ui_primitives.py
```

---

## 🔍 Transparency

OElasticX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OElasticX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OElasticX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
