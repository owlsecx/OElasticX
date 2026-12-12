from __future__ import annotations

from typing import Dict, List, Tuple

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, str] = {
    "network":    "Network Exposure",
    "security":   "Security Feature / Plugin",
    "auth":       "Authentication & Anonymous Access",
    "tls":        "TLS (HTTP & Transport)",
    "scripting":  "Scripting Engine",
    "cors":       "CORS / Browser Access",
    "discovery":  "Discovery & Cluster Formation",
    "storage":    "Paths, Data & Destructive Actions",
    "audit":      "Audit Logging",
    "jvm":        "JVM Options",
    "realm":      "Users / Roles Files",
    "perms":      "File Permissions",
    "parser":     "Configuration Hygiene",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)


def _rule(rid: str, cat: str, sev: str, title: str, cis: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title, "cis": cis,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}


CIS_CONTROLS: Dict[str, str] = {
    "CIS-ES 1": "Network exposure [CIS v8 4.4 / 12.2]",
    "CIS-ES 2": "Authentication & authorization [CIS v8 5.2 / 6.1 / 6.8]",
    "CIS-ES 3": "Encryption in transit [CIS v8 3.10]",
    "CIS-ES 4": "Attack surface: scripting & browser access [CIS v8 4.8 / 16.10]",
    "CIS-ES 5": "Cluster formation [CIS v8 4.4 / 12.2]",
    "CIS-ES 6": "Data, paths & destructive operations [CIS v8 3.3 / 11.1]",
    "CIS-ES 7": "Audit logging [CIS v8 8.2 / 8.5]",
    "CIS-ES 8": "Runtime / JVM [CIS v8 4.1 / 4.8]",
    "CIS-ES 9": "Files & secrets [CIS v8 3.3 / 3.11 / 5.4]",
}


RULES: Dict[str, Dict[str, str]] = dict([
    # ── network ───────────────────────────────────────────────
    _rule("ESX-001", "network", "info", "network.host not set — node binds to loopback only", "CIS-ES 1.1", "CWE-1188",
          "", "No network.host / http.host / bind_host is configured, so the node runs in development mode bound to "
          "_local_. Safe, but the exposure is implicit.",
          "Set `network.host` explicitly (e.g. `_local_` or a single private address)."),
    _rule("ESX-002", "network", "high", "HTTP (REST) layer bound to all interfaces (0.0.0.0 / ::)", "CIS-ES 1.1",
          "CWE-1327", "T1190",
          "The REST API on port 9200 listens on every interface — the root cause of most mass Elasticsearch data-leak "
          "and ransom (\"meow\") incidents.",
          "Bind http.host to loopback or one private interface; firewall 9200/9300."),
    _rule("ESX-003", "network", "high", "HTTP layer bound to a public / _global_ address", "CIS-ES 1.1", "CWE-1327",
          "T1190",
          "A routable public address (or the `_global_` special value) is used for the REST layer, making the cluster "
          "reachable from the Internet.", "Use private addresses / VPN; restrict 9200 with host and cloud firewalls."),
    _rule("ESX-004", "network", "critical", "REST API exposed without authentication", "CIS-ES 1.2", "CWE-306", "T1190",
          "The HTTP layer is reachable beyond loopback while security (X-Pack / Security plugin) is off: anyone who "
          "can reach port 9200 can read, modify or delete every index.",
          "Enable security (xpack.security.enabled: true / Security plugin) before binding to non-loopback addresses."),
    _rule("ESX-005", "network", "critical", "Transport layer exposed without security / TLS", "CIS-ES 1.3", "CWE-306",
          "T1210",
          "Port 9300 (node-to-node) is reachable beyond loopback without transport TLS: a rogue node can join the "
          "cluster and receive shard data.",
          "Enable transport TLS with mutual authentication; bind transport.host privately."),
    _rule("ESX-006", "network", "low", "Default HTTP port 9200 on a non-loopback interface", "CIS-ES 1.4", "CWE-1188",
          "T1046", "Mass scanners sweep 9200 continuously; a non-default port only reduces noise.",
          "Optionally set http.port to a non-default value; rely on firewalls for protection."),
    _rule("ESX-010", "network", "low", "Detailed REST error messages enabled", "CIS-ES 1.5", "CWE-209", "T1592",
          "`http.detailed_errors.enabled: true` returns stack traces and internals to clients.",
          "Set `http.detailed_errors.enabled: false` on internet-facing coordinating nodes."),
    _rule("ESX-011", "network", "medium", "Transport layer bound to all interfaces", "CIS-ES 1.3", "CWE-1327", "T1210",
          "transport.host / network.host makes port 9300 listen on every interface.",
          "Bind transport to the private cluster network only."),
    # ── security feature ─────────────────────────────────────
    _rule("ESX-020", "security", "critical", "X-Pack security explicitly disabled", "CIS-ES 2.1", "CWE-306", "T1190",
          "`xpack.security.enabled: false` turns off authentication, authorization, TLS and audit logging for the "
          "whole node.", "Set `xpack.security.enabled: true` and configure built-in user passwords."),
    _rule("ESX-021", "security", "critical", "OpenSearch Security plugin disabled", "CIS-ES 2.1", "CWE-306", "T1190",
          "`plugins.security.disabled: true` removes authentication, TLS and RBAC.",
          "Remove plugins.security.disabled and configure the Security plugin."),
    _rule("ESX-022", "security", "medium", "Security not explicitly enabled — relies on version default", "CIS-ES 2.1",
          "CWE-1188", "T1190",
          "xpack.security.enabled is absent. Elasticsearch 8.x auto-configures security, but 6.x / 7.x (Basic / OSS) "
          "default to NO authentication.", "Set `xpack.security.enabled: true` explicitly."),
    _rule("ESX-023", "security", "high", "OpenSearch Security plugin not configured", "CIS-ES 2.1", "CWE-306", "T1190",
          "No plugins.security.* (or opendistro_security.*) settings were found; the cluster is either running "
          "without the plugin or with it removed.",
          "Install / configure the Security plugin (certificates, admin_dn, internal users)."),
    _rule("ESX-024", "security", "critical", "OpenSearch demo certificates accepted", "CIS-ES 3.4", "CWE-798",
          "T1552.004",
          "`plugins.security.allow_unsafe_democertificates: true` — the demo CA and node keys are public, anyone can "
          "mint admin client certificates.",
          "Generate your own CA / node / admin certificates and set the flag to false."),
    _rule("ESX-025", "security", "high", "OpenSearch demo admin certificate / node certs in use", "CIS-ES 3.4",
          "CWE-798", "T1552.004",
          "The demo `CN=kirk` admin DN or demo esnode.pem / kirk.pem files are referenced. Their private keys ship "
          "with every OpenSearch download.", "Replace demo certificates and admin_dn with your own PKI."),
    _rule("ESX-026", "security", "medium", "Security index auto-initialised with default config", "CIS-ES 2.2",
          "CWE-1188", "T1078.001",
          "`plugins.security.allow_default_init_securityindex: true` bootstraps the demo internal users (admin/admin "
          "...).", "Initialise the security index with securityadmin.sh and your own config."),
    _rule("ESX-027", "security", "high", "Security configuration modifiable over REST", "CIS-ES 2.2", "CWE-269",
          "T1098",
          "`plugins.security.unsupported.restapi.allow_securityconfig_modification: true` lets REST users rewrite the "
          "security configuration.", "Disable the unsupported flag; manage security config via securityadmin."),
    # ── auth ─────────────────────────────────────────────────
    _rule("ESX-030", "auth", "critical", "Anonymous users granted superuser / admin role", "CIS-ES 2.3", "CWE-284",
          "T1078", "Anonymous access maps unauthenticated requests to a privileged role.",
          "Remove xpack.security.authc.anonymous.roles or map it to a read-only role."),
    _rule("ESX-031", "auth", "high", "Anonymous access enabled", "CIS-ES 2.3", "CWE-287", "T1078",
          "Requests without credentials are accepted and given the configured anonymous roles.",
          "Remove xpack.security.authc.anonymous.* unless strictly required."),
    _rule("ESX-033", "auth", "high", "OpenSearch anonymous authentication enabled", "CIS-ES 2.3", "CWE-287", "T1078",
          "`anonymous_auth_enabled: true` in the Security plugin config.yml.", "Set anonymous_auth_enabled: false."),
    _rule("ESX-034", "auth", "high", "Default / placeholder password configured", "CIS-ES 2.4", "CWE-1393", "T1078.001",
          "A well-known password (changeme, elastic, admin, password ...) appears in the configuration or "
          "environment.", "Set strong unique passwords via the keystore / elasticsearch-reset-password."),
    _rule("ESX-035", "auth", "high", "Plaintext credential in configuration file", "CIS-ES 9.2", "CWE-256", "T1552.001",
          "A password / secret is stored in clear text in the YAML instead of the secure keystore.",
          "Move it into elasticsearch-keystore / opensearch-keystore (*.secure_password)."),
    _rule("ESX-036", "auth", "critical", "OpenSearch demo user hash (default password)", "CIS-ES 2.4", "CWE-1392",
          "T1078.001",
          "internal_users.yml contains the shipped demo bcrypt hash — the password equals the user name (admin/admin, "
          "kibanaserver/kibanaserver ...).", "Generate new hashes with hash.sh and run securityadmin.sh."),
    _rule("ESX-037", "auth", "medium", "LDAP / AD realm uses plaintext ldap://", "CIS-ES 3.3", "CWE-319", "T1040",
          "Bind credentials and user passwords cross the network unencrypted.",
          "Use ldaps:// (or StartTLS) and configure ssl.certificate_authorities."),
    _rule("ESX-038", "auth", "high", "Realm TLS verification disabled", "CIS-ES 3.3", "CWE-295", "T1557",
          "An LDAP / SAML / OIDC realm sets ssl.verification_mode: none.",
          "Use ssl.verification_mode: full with a trusted CA."),
    _rule("ESX-039", "auth", "medium", "Weak password hashing or credential cache", "CIS-ES 2.5", "CWE-916",
          "T1110.002",
          "password_hashing.algorithm / realm cache.hash_algo is weak (noop, low bcrypt cost, low PBKDF2 iterations).",
          "Use bcrypt (cost >= 10) or pbkdf2_stretch (>= 10000) and a salted cache hash."),
    # ── tls ──────────────────────────────────────────────────
    _rule("ESX-041", "tls", "high", "HTTP layer TLS disabled", "CIS-ES 3.1", "CWE-319", "T1040",
          "REST traffic — including Basic-auth credentials and documents — is plaintext.",
          "Enable xpack.security.http.ssl.enabled / plugins.security.ssl.http.enabled."),
    _rule("ESX-042", "tls", "high", "Transport layer TLS disabled", "CIS-ES 3.2", "CWE-319", "T1557",
          "Node-to-node traffic is unencrypted and unauthenticated.",
          "Enable xpack.security.transport.ssl with certificates for every node."),
    _rule("ESX-043", "tls", "high", "TLS certificate verification disabled", "CIS-ES 3.2", "CWE-295", "T1557",
          "ssl.verification_mode: none accepts any peer certificate (trivial MITM / rogue node).",
          "Use verification_mode: full (or certificate on transport with a private CA)."),
    _rule("ESX-044", "tls", "medium", "Legacy TLS / SSL protocol versions allowed", "CIS-ES 3.5", "CWE-327", "T1557",
          "supported_protocols / enabled_protocols include SSLv3, TLSv1 or TLSv1.1.", "Restrict to TLSv1.3, TLSv1.2."),
    _rule("ESX-045", "tls", "medium", "Transport client authentication disabled", "CIS-ES 3.2", "CWE-287", "T1210",
          "transport.ssl.client_authentication: none — peers are not required to present a cert.",
          "Use client_authentication: required on the transport layer."),
    _rule("ESX-046", "tls", "high", "TLS key / keystore password in plaintext", "CIS-ES 9.2", "CWE-256", "T1552.001",
          "ssl.keystore.password / key_passphrase / truststore.password is set in clear text.",
          "Use the *.secure_password / secure_key_passphrase keystore settings."),
    _rule("ESX-047", "tls", "medium", "Transport hostname verification disabled", "CIS-ES 3.2", "CWE-297", "T1557",
          "plugins.security.ssl.transport.enforce_hostname_verification: false.",
          "Enable hostname verification with SAN entries for every node."),
    _rule("ESX-048", "tls", "medium", "Weak TLS cipher suites configured", "CIS-ES 3.5", "CWE-327", "T1557",
          "cipher_suites include NULL / EXPORT / RC4 / DES / 3DES / anon suites.",
          "Use modern AEAD suites only (TLS_AES_*, ECDHE-*-GCM / CHACHA20)."),
    _rule("ESX-050", "tls", "medium", "Private key / keystore file readable by others", "CIS-ES 9.3", "CWE-732",
          "T1552.004", "A referenced TLS key, PKCS#12 or JKS store is group/world-readable.",
          "chmod 600 (or 640 group elasticsearch) and keep ownership with the service user."),
    # ── scripting ────────────────────────────────────────────
    _rule("ESX-052", "scripting", "critical", "Dynamic scripting enabled (CVE-2014-3120)", "CIS-ES 4.1", "CWE-94",
          "T1059",
          "`script.disable_dynamic: false` on Elasticsearch 1.x allows arbitrary MVEL code execution through search "
          "requests.", "Upgrade; never enable dynamic scripting on legacy versions."),
    _rule("ESX-053", "scripting", "critical", "Groovy scripting / sandbox enabled (CVE-2015-1427)", "CIS-ES 4.1",
          "CWE-94", "T1059",
          "script.groovy.sandbox.enabled or script.engine.groovy.* exposes the Groovy sandbox escape used for remote "
          "code execution.", "Remove Groovy settings; upgrade to a Painless-only release."),
    _rule("ESX-054", "scripting", "high", "Legacy inline / stored scripting switched on", "CIS-ES 4.1", "CWE-94",
          "T1059",
          "script.inline / script.stored / script.indexed: true|on (ES 2.x – 5.x) enable scripts for every language "
          "and context.", "Remove the legacy keys and use script.allowed_types / allowed_contexts."),
    _rule("ESX-056", "scripting", "medium", "script.allowed_types too broad", "CIS-ES 4.2", "CWE-749", "T1059",
          "Inline scripts are allowed — any client with search rights can submit code.",
          "Set `script.allowed_types: stored` (or `none`) where possible."),
    _rule("ESX-057", "scripting", "low", "script.allowed_types / allowed_contexts not restricted", "CIS-ES 4.2",
          "CWE-1188", "T1059",
          "No scripting restrictions are configured: both inline and stored Painless scripts are allowed in every "
          "context.", "Restrict script.allowed_types and script.allowed_contexts to what you use."),
    _rule("ESX-058", "scripting", "medium", "Painless regular expressions fully enabled", "CIS-ES 4.2", "CWE-1333",
          "T1499", "`script.painless.regex.enabled: true` removes the regex complexity limiter (ReDoS).",
          "Use the default `limited` mode."),
    # ── cors ─────────────────────────────────────────────────
    _rule("ESX-060", "cors", "high", "CORS allows any origin (*)", "CIS-ES 4.3", "CWE-942", "T1189",
          "http.cors.allow-origin \"*\" lets any website drive the REST API from a visitor's browser (drive-by data "
          "theft from intranet clusters).", "Disable CORS or list explicit trusted origins."),
    _rule("ESX-061", "cors", "critical", "CORS wildcard origin with credentials", "CIS-ES 4.3", "CWE-942", "T1189",
          "Wildcard / regex origin combined with allow-credentials: true lets any site make authenticated "
          "cross-origin requests with the user's session.",
          "Never combine credentials with wildcard or broad regex origins."),
    _rule("ESX-062", "cors", "high", "CORS origin regex matches everything", "CIS-ES 4.3", "CWE-942", "T1189",
          "A /regex/ origin such as /.*/ or /https?:\\/\\/.*/ effectively allows any origin.",
          "Anchor the regex to your exact domains (e.g. /https:\\/\\/kibana\\.corp\\.example$/)."),
    _rule("ESX-064", "cors", "high", "JSONP enabled", "CIS-ES 4.3", "CWE-346", "T1189",
          "`http.jsonp.enable: true` (ES 1.x) bypasses the same-origin policy.", "Disable JSONP."),
    # ── discovery ────────────────────────────────────────────
    _rule("ESX-070", "discovery", "high", "Multicast discovery enabled", "CIS-ES 5.1", "CWE-1327", "T1210",
          "discovery.zen.ping.multicast.enabled lets any host on the segment discover and join the cluster.",
          "Use unicast seed hosts only."),
    _rule("ESX-071", "discovery", "medium", "Seed hosts / unicast list include public addresses", "CIS-ES 5.2",
          "CWE-1327", "T1210", "Cluster formation traffic is sent to routable public addresses.",
          "Form clusters over private networks / VPN only."),
    _rule("ESX-072", "discovery", "low", "Default cluster.name", "CIS-ES 5.3", "CWE-1188", "T1210",
          "cluster.name is unset or `elasticsearch` / `opensearch`; stray nodes with defaults can join an unprotected "
          "cluster.", "Set a unique cluster.name (defence in depth — TLS is the real control)."),
    # ── storage ──────────────────────────────────────────────
    _rule("ESX-080", "storage", "high", "Data / log / repo path is world-writable", "CIS-ES 6.1", "CWE-732",
          "T1565.001", "Any local user can tamper with index files, logs or snapshots.",
          "chown -R elasticsearch: <path> && chmod 750 <path>."),
    _rule("ESX-081", "storage", "medium", "Data / log path inside a temporary directory", "CIS-ES 6.2", "CWE-377",
          "T1485", "path.data / path.logs under /tmp or /dev/shm is cleared on reboot and shared with every user.",
          "Use /var/lib/elasticsearch and /var/log/elasticsearch."),
    _rule("ESX-082", "storage", "medium", "Data / log path world-readable", "CIS-ES 6.1", "CWE-732", "T1005",
          "Index segments and logs (which can contain documents / queries) are readable by all users.",
          "chmod 750 and restrict ownership to the service account."),
    _rule("ESX-083", "storage", "medium", "path.repo too broad", "CIS-ES 6.3", "CWE-22", "T1005",
          "Snapshot repositories may be registered under /, /tmp, /home or another broad tree, allowing a "
          "snapshot-admin to read/write arbitrary files.", "Point path.repo to a dedicated snapshot mount only."),
    _rule("ESX-085", "storage", "medium", "Wildcard / _all index deletion allowed", "CIS-ES 6.4", "CWE-1188", "T1485",
          "`action.destructive_requires_name: false` lets DELETE /* or /_all wipe every index (classic ransom "
          "pattern).", "Set `action.destructive_requires_name: true`."),
    # ── audit ────────────────────────────────────────────────
    _rule("ESX-100", "audit", "medium", "Security audit logging not enabled", "CIS-ES 7.1", "CWE-778", "T1562.002",
          "xpack.security.audit.enabled is not true — authentication failures and privilege use are not recorded.",
          "Set `xpack.security.audit.enabled: true` (requires a suitable licence)."),
    _rule("ESX-101", "audit", "medium", "OpenSearch audit log not configured", "CIS-ES 7.1", "CWE-778", "T1562.002",
          "plugins.security.audit.type is not set.",
          "Set plugins.security.audit.type: internal_opensearch (or log4j / webhook)."),
    _rule("ESX-103", "audit", "low", "Audit logs include request bodies", "CIS-ES 7.3", "CWE-532", "T1552",
          "emit_request_body / log_request_body copies documents and credentials into logs.",
          "Disable request-body logging or protect audit logs accordingly."),
    # ── jvm ──────────────────────────────────────────────────
    _rule("ESX-110", "jvm", "critical", "JDWP remote debugging agent enabled", "CIS-ES 8.1", "CWE-489", "T1203",
          "-agentlib:jdwp / -Xrunjdwp opens a debugger port that allows remote code execution.",
          "Remove the JDWP agent from jvm.options / ES_JAVA_OPTS."),
    _rule("ESX-111", "jvm", "critical", "JMX remote access without authentication", "CIS-ES 8.2", "CWE-306", "T1210",
          "com.sun.management.jmxremote.authenticate=false — any reachable client can invoke MBeans (RCE via MLet).",
          "Disable remote JMX or require authentication and SSL."),
    _rule("ESX-112", "jvm", "high", "JMX remote access without SSL", "CIS-ES 8.2", "CWE-319", "T1040",
          "com.sun.management.jmxremote.ssl=false sends JMX credentials in clear text.",
          "Enable JMX SSL or bind JMX to localhost."),
    _rule("ESX-113", "jvm", "high", "es.allow_insecure_settings enabled", "CIS-ES 8.3", "CWE-256", "T1552.001",
          "-Des.allow_insecure_settings=true allows secure settings (passwords) in plain YAML.",
          "Remove the flag; store secrets in the keystore."),
    _rule("ESX-114", "jvm", "medium", "Heap dumps written to a shared temporary directory", "CIS-ES 8.4", "CWE-377",
          "T1005", "-XX:HeapDumpPath points to /tmp or similar; heap dumps contain documents, passwords and keys.",
          "Write heap dumps to a private directory (the data path default)."),
    _rule("ESX-115", "jvm", "low", "Initial and maximum heap differ", "CIS-ES 8.5", "CWE-400", "T1499",
          "-Xms and -Xmx differ, causing heap resizes and GC pauses (bootstrap check failure).",
          "Set -Xms equal to -Xmx."),
    _rule("ESX-117", "jvm", "low", "Log4Shell lookup mitigation not set", "CIS-ES 8.6", "CWE-917", "T1190",
          "-Dlog4j2.formatMsgNoLookups=true is absent. Relevant for Elasticsearch 5.0 – 7.16.1 / OpenSearch 1.0 – "
          "1.2.1 (CVE-2021-44228 / 45046).", "Upgrade, or add -Dlog4j2.formatMsgNoLookups=true as defence in depth."),
    # ── realm files ──────────────────────────────────────────
    _rule("ESX-090", "realm", "high", "File-realm user with empty or non-hashed password", "CIS-ES 2.4", "CWE-521",
          "T1078", "A line in the `users` file has an empty hash or a value that is not a bcrypt / PBKDF2 hash.",
          "Recreate the user with elasticsearch-users useradd."),
    _rule("ESX-091", "realm", "medium", "superuser role assigned to many users", "CIS-ES 2.6", "CWE-250", "T1078",
          "users_roles grants superuser to more than two principals.",
          "Apply least privilege; create task-specific roles."),
    _rule("ESX-092", "realm", "high", "Custom role equivalent to superuser", "CIS-ES 2.6", "CWE-250", "T1098",
          "A role grants cluster `all` and `all` privileges on `*` indices.",
          "Narrow cluster privileges and index patterns."),
    _rule("ESX-093", "realm", "high", "Role allows run_as any user", "CIS-ES 2.6", "CWE-269", "T1134",
          "run_as: [\"*\"] lets holders impersonate every user including superusers.",
          "List explicit impersonation targets."),
    _rule("ESX-094", "realm", "medium", "Well-known user name in file / internal realm", "CIS-ES 2.4", "CWE-1392",
          "T1110.001", "Accounts named admin / elastic / test / demo / kibana are prime brute-force targets.",
          "Rename or disable generic accounts; enforce strong passwords."),
    # ── perms ────────────────────────────────────────────────
    _rule("ESX-120", "perms", "high", "Configuration file is world-writable", "CIS-ES 9.1", "CWE-732", "T1222.002",
          "Any local user can rewrite the node configuration (e.g. disable security).",
          "chmod 660 and chown root:elasticsearch."),
    _rule("ESX-121", "perms", "high", "Configuration with secrets is world-readable", "CIS-ES 9.1", "CWE-732",
          "T1552.001", "The file contains passwords and is readable by all local users.",
          "chmod 640 and move secrets into the keystore."),
    _rule("ESX-122", "perms", "medium", "Configuration file is group-writable", "CIS-ES 9.1", "CWE-732", "T1222.002",
          "Members of the owning group can modify the configuration.",
          "chmod 640 (or 660 only for the elasticsearch group)."),
    _rule("ESX-123", "perms", "medium", "Secure keystore / realm file readable by others", "CIS-ES 9.3", "CWE-732",
          "T1552.001", "elasticsearch.keystore, users or internal_users.yml is world-readable.",
          "chmod 660 / 640 and restrict to the service group."),
    # ── parser hygiene ───────────────────────────────────────
    _rule("ESX-140", "parser", "low", "Tabs used for indentation", "", "CWE-1284", "",
          "YAML forbids tabs for indentation; Elasticsearch will fail to start or misread nesting.",
          "Indent with spaces only."),
    _rule("ESX-141", "parser", "low", "Unknown / misspelt security-relevant setting", "", "CWE-1284", "",
          "A key in a security namespace is not recognised and may be silently ignored (Elasticsearch rejects unknown "
          "settings at start-up, OpenSearch plugins may not).", "Fix the spelling — see the suggestion."),
    _rule("ESX-142", "parser", "low", "Duplicate setting", "", "CWE-1284", "",
          "The same setting is defined twice; YAML loaders reject or keep only one value.",
          "Keep a single definition."),
    _rule("ESX-143", "parser", "low", "Unparseable lines", "", "CWE-1284", "",
          "Some lines could not be parsed as YAML key/value pairs.",
          "Check the YAML syntax (a space is required after ':')."),
    _rule("ESX-144", "parser", "info", "Audit summary", "", "", "", "Parsed configuration summary.", "—"),
    _rule("ESX-145", "parser", "info", "Internal check error", "", "", "",
          "A check raised an unexpected exception; results may be incomplete.", "—"),
    _rule("ESX-146", "parser", "low", "Invalid value for setting", "", "CWE-1284", "",
          "The value is not one of the accepted options for this setting.", "Use one of the documented values."),
    # ── positive controls ────────────────────────────────────
    _rule("ESX-200", "security", "pass", "Security feature enabled", "CIS-ES 2.1", "", "",
          "X-Pack security / the Security plugin is active.", "—"),
    _rule("ESX-201", "network", "pass", "HTTP bound to loopback / private network", "CIS-ES 1.1", "", "",
          "The REST layer is not bound to a wildcard or public address.", "—"),
    _rule("ESX-202", "tls", "pass", "HTTP TLS enabled", "CIS-ES 3.1", "", "", "REST traffic is encrypted.", "—"),
    _rule("ESX-203", "tls", "pass", "Transport TLS enabled", "CIS-ES 3.2", "", "",
          "Node-to-node traffic is encrypted and authenticated.", "—"),
    _rule("ESX-204", "audit", "pass", "Audit logging enabled", "CIS-ES 7.1", "", "",
          "Security audit events are recorded.", "—"),
    _rule("ESX-205", "scripting", "pass", "Scripting restricted", "CIS-ES 4.2", "", "",
          "script.allowed_types limits script sources.", "—"),
    _rule("ESX-206", "cors", "pass", "CORS disabled or limited to explicit origins", "CIS-ES 4.3", "", "",
          "No wildcard cross-origin access.", "—"),
    _rule("ESX-207", "storage", "pass", "Destructive wildcard actions require explicit names", "CIS-ES 6.4", "", "",
          "action.destructive_requires_name is true.", "—"),
])
