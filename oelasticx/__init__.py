# OElasticX — Offline Elasticsearch / OpenSearch Config Auditor
# Audits elasticsearch.yml / opensearch.yml and friends for exposure,
# disabled security, weak TLS, anonymous access, risky scripting, open
# CORS, discovery and path permissions, jvm.options and realm/user files.
# Maps findings to CIS-ES control groups, CWE and MITRE ATT&CK.
# Standard library only — no PyYAML, no network.

__version__ = "1.0.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
