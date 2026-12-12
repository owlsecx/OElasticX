from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Set, Tuple

KNOWN_KEYS: Set[str] = set("""
cluster.name node.name node.roles node.master node.data node.ingest node.ml
path.data path.logs path.repo path.home path.conf path.shared_data
network.host network.bind_host network.publish_host network.tcp.keep_alive
http.host http.bind_host http.publish_host http.port http.max_content_length
http.compression http.detailed_errors.enabled http.max_initial_line_length
http.max_header_size http.cors.enabled http.cors.allow-origin http.cors.allow-credentials
http.cors.allow-methods http.cors.allow-headers http.cors.max-age http.jsonp.enable
http.type http.type.default http.pipelining.max_events http.read_timeout
transport.host transport.bind_host transport.publish_host transport.port transport.tcp.port
transport.compress transport.type transport.ping_schedule
discovery.type discovery.seed_hosts discovery.seed_providers discovery.zen.ping.unicast.hosts
discovery.zen.minimum_master_nodes discovery.zen.ping.multicast.enabled
discovery.zen.ping_timeout discovery.zen.fd.ping_timeout discovery.zen.hosts_provider
cluster.initial_master_nodes cluster.initial_cluster_manager_nodes
action.destructive_requires_name action.auto_create_index
cluster.routing.allocation.disk.threshold_enabled
script.allowed_types script.allowed_contexts script.painless.regex.enabled
script.painless.regex.limit-factor script.max_compilations_rate script.cache.max_size
script.inline script.stored script.indexed script.file script.disable_dynamic
script.groovy.sandbox.enabled script.max_size_in_bytes script.context
bootstrap.memory_lock bootstrap.system_call_filter bootstrap.password
xpack.security.enabled xpack.security.enrollment.enabled xpack.security.autoconfiguration.enabled
xpack.security.audit.enabled xpack.security.audit.outputs
xpack.security.audit.logfile.events.include xpack.security.audit.logfile.events.exclude
xpack.security.audit.logfile.events.emit_request_body xpack.security.audit.logfile.emit_node_name
xpack.security.audit.logfile.emit_node_host_address xpack.security.audit.logfile.emit_node_id
xpack.security.authc.anonymous.username xpack.security.authc.anonymous.roles
xpack.security.authc.anonymous.authz_exception
xpack.security.authc.api_key.enabled xpack.security.authc.token.enabled
xpack.security.authc.password_hashing.algorithm xpack.security.authc.accept_default_password
xpack.security.authc.run_as.enabled xpack.security.fips_mode.enabled
xpack.security.transport.filter.enabled xpack.security.transport.filter.allow
xpack.security.transport.filter.deny xpack.security.http.filter.enabled
xpack.security.http.filter.allow xpack.security.http.filter.deny
xpack.security.dls_fls.enabled xpack.security.operator_privileges.enabled
plugins.security.disabled plugins.security.allow_unsafe_democertificates
plugins.security.allow_default_init_securityindex plugins.security.authcz.admin_dn
plugins.security.nodes_dn plugins.security.audit.type plugins.security.enable_snapshot_restore_privilege
plugins.security.check_snapshot_restore_write_privileges plugins.security.restapi.roles_enabled
plugins.security.system_indices.enabled plugins.security.system_indices.indices
plugins.security.unsupported.restapi.allow_securityconfig_modification
plugins.security.audit.config.disabled_rest_categories
plugins.security.audit.config.disabled_transport_categories
plugins.security.audit.config.log_request_body plugins.security.audit.config.enable_rest
plugins.security.audit.config.enable_transport
""".split())


_SSL_LEAVES = ("enabled verification_mode client_authentication supported_protocols cipher_suites key "
               "certificate certificate_authorities key_passphrase secure_key_passphrase keystore.path "
               "keystore.password keystore.secure_password keystore.type truststore.path "
               "truststore.password truststore.secure_password truststore.type").split()


_OS_SSL_LEAVES = ("enabled pemcert_filepath pemkey_filepath pemkey_password pemtrustedcas_filepath "
                  "clientauth_mode enabled_protocols enabled_ciphers keystore_filepath keystore_password "
                  "truststore_filepath truststore_password enforce_hostname_verification "
                  "resolve_hostname").split()


for _layer in ("http", "transport"):
    KNOWN_KEYS.update("xpack.security." + _layer + ".ssl." + x for x in _SSL_LEAVES)
    KNOWN_KEYS.update("plugins.security.ssl." + _layer + "." + x for x in _OS_SSL_LEAVES)


_CHECKED_PREFIXES: Tuple[str, ...] = (
    "xpack.security.", "plugins.security.", "network.", "http.", "transport.",
    "discovery.", "script.", "action.destructive", "bootstrap.",
)


_FREEFORM_PREFIXES: Tuple[str, ...] = (
    "xpack.security.authc.realms.", "xpack.security.authc.saml", "xpack.security.authc.oidc",
    "transport.profiles.", "plugins.security.audit.config.", "plugins.security.ssl.http.",
    "plugins.security.ssl.transport.", "plugins.security.authcz.", "plugins.security.restapi.",
    "plugins.security.system_indices.", "plugins.security.cache.", "plugins.security.compliance.",
    "xpack.security.http.ssl.", "xpack.security.transport.ssl.", "script.context.",
    "http.cors.", "transport.compress", "http.tcp.", "transport.tcp.", "network.tcp.",
    "discovery.ec2.", "discovery.gce.", "discovery.azure.", "xpack.security.audit.",
    "xpack.security.authc.", "xpack.security.authz.", "plugins.security.unsupported.",
    "http.netty.", "transport.netty.", "http.max_", "http.reset_cookies",
)


SECRET_RE = re.compile(r"(password|passphrase|passwd|secret|token|api_key|bind_password)$", re.I)


_DEFAULT_PASSWORDS: Set[str] = {
    "changeme", "elastic", "admin", "password", "opensearch", "elasticsearch", "kibana",
    "kibanaserver", "logstash", "secret", "123456", "12345678", "letmein", "test",
    "p@ssw0rd", "passw0rd", "admin123", "welcome", "default", "demo",
}


_GENERIC_USERS: Set[str] = {"admin", "elastic", "test", "demo", "kibana", "guest", "user",
                            "root", "administrator", "readall", "snapshotrestore", "logstash"}


DEMO_HASHES: Dict[str, str] = {
    "$2a$12$VcCDgh2NDk07JGN0rjGbM.Ad41qVR/YFJcgHp0UGns5JDy": "admin",
    "$2a$12$4AcgAt3xwOWadA5s5blL6ev39OXDNhmOesEoo33eZtrq2N0": "kibanaserver",
    "$2a$12$JJSXNfTowz7Uu5ttXfeYpeYE0arACvcwlPBStB1F.MI7f0U": "kibanaro",
    "$2a$12$u1ShR4l4uBS3Uv59Pa2y5.1uQuZBrZtmNfqB3iM/.jL0Xo": "logstash",
    "$2a$12$ae4ycwzwvLtZxwZ82RmiEunBbIPiAmGZduBAjKN0TXdwQF": "readall",
    "$2y$12$DpwmetHKwgYnorbgdvORCenv4NAK8cPUg8AI6pxLCuWf/A": "snapshotrestore",
}


_DEMO_CERT_RE = re.compile(r"(^|/)(esnode(-key)?\.pem|kirk(-key)?\.pem|root-ca\.pem|"
                           r"node-0\.example\.com|spock(-key)?\.pem)$", re.I)


_DEMO_ADMIN_DN_RE = re.compile(r"CN\s*=\s*(kirk|spock)\b", re.I)


_TRUE  = {"true", "yes", "on", "1", "enabled", "y"}


_FALSE = {"false", "no", "off", "0", "disabled", "n"}


_WILDCARD_BINDS: Set[str] = {"0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0", "[::]", "::0", "0"}


_LOOPBACK_RE = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|localhost|0:0:0:0:0:0:0:1|_local_|"
                          r"_local:ipv[46]_|_lo\d*_|_lo\d*:ipv[46]_)$", re.I)


_PRIVATE_RE = re.compile(r"^(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"
                         r"|169\.254\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+"
                         r"|f[cd][0-9a-f]{2}:.*|fe80:.*|_site_|_site:ipv[46]_)$", re.I)


_GLOBAL_RE = re.compile(r"^_global(:ipv[46])?_$", re.I)


_IFACE_RE = re.compile(r"^_[A-Za-z0-9.\-]+(:ipv[46])?_$")


_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")


_BROAD_REPO_DIRS: Set[str] = {"/", "/tmp", "/var", "/home", "/root", "/etc", "/usr", "/opt",
                              "/mnt", "/srv", "/var/tmp", "/dev/shm", "/data"}


_LEGACY_TLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls1", "tls1.0", "tls1.1"}


_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|RC4|_DES_|DES_CBC|3DES|DES-CBC3|anon|_MD5$|ADH|AECDH)", re.I)


MAIN_NAMES: Set[str] = {"elasticsearch.yml", "opensearch.yml", "elasticsearch.yaml", "opensearch.yaml"}


AUX_KINDS: Dict[str, str] = {
    "jvm.options": "jvm", "users": "users", "users_roles": "users_roles",
    "roles.yml": "roles", "internal_users.yml": "internal_users",
    "config.yml": "secconfig",
    "elasticsearch.keystore": "keystore", "opensearch.keystore": "keystore",
}


def file_kind(p: Path) -> str:
    """Classify a path: main | jvm | users | users_roles | roles | internal_users | ... """
    n = p.name.lower()
    if n in MAIN_NAMES:
        return "main"
    if n in AUX_KINDS:
        return AUX_KINDS[n]
    if n.endswith(".options") and p.parent.name == "jvm.options.d":
        return "jvm"
    if n.endswith((".yml", ".yaml")):
        return "main"
    return "main"
