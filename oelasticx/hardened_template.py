from __future__ import annotations

HARDENED_TEMPLATE = """# ── OElasticX hardened baseline (Elasticsearch 8.x) ──
cluster.name: prod-logs-eu1               # unique, non-default
node.name: ${HOSTNAME}
path.data: /var/lib/elasticsearch         # chmod 750, owner elasticsearch
path.logs: /var/log/elasticsearch         # chmod 750
path.repo: ["/mnt/es-snapshots"]          # dedicated snapshot mount only
network.host: 10.0.0.12                   # private cluster interface
http.host: [_local_, 10.0.0.12]           # never 0.0.0.0 / _global_
http.port: 9200
transport.port: 9300
discovery.seed_hosts: ["10.0.0.12", "10.0.0.13", "10.0.0.14"]
# cluster.initial_master_nodes: remove after first bootstrap

xpack.security.enabled: true
xpack.security.enrollment.enabled: false
xpack.security.http.ssl:
  enabled: true
  keystore.path: certs/http.p12           # password → elasticsearch-keystore
  supported_protocols: [TLSv1.3, TLSv1.2]
xpack.security.transport.ssl:
  enabled: true
  verification_mode: full
  client_authentication: required
  keystore.path: certs/transport.p12
  truststore.path: certs/transport.p12
xpack.security.audit.enabled: true
xpack.security.audit.logfile.events.include: [authentication_failed, access_denied,
  tampered_request, connection_denied, run_as_denied, anonymous_access_denied,
  security_config_change]

script.allowed_types: stored              # or none
script.allowed_contexts: score, update
action.destructive_requires_name: true
http.cors.enabled: false

# jvm.options.d/heap.options : -Xms4g / -Xmx4g (equal, <= 31g)
# Never: -agentlib:jdwp, jmxremote.authenticate=false, -Des.allow_insecure_settings=true
# systemd: User=elasticsearch NoNewPrivileges=yes ProtectSystem=full PrivateTmp=yes
"""
