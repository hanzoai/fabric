# hanzo.ai/fabric

Canonical zero-trust (OpenZiti / `hanzozt`) fabric dialer for Hanzo Go services (`cloud`, `ingress`, `egress`, `o11y`, `visor`, `enso`, `zen`).

## Features

- **Single lazily-authenticated process context (`Context()`):** Authenticates via OIDC stateless sessions (`edge-oidc`) before caching — failed pre-boot calls never poison the singleton.
- **Bounded single-retry session recovery (`DialContext()`):** Atomic compare-and-reset on stale/expired sessions (`invalid session` / `UNAUTHORIZED`), safe under concurrent dial storms.
- **Strict PQ-only TLS 1.3 (`NewPQTLSConfig()`, `EnforcePQTLS()`):** Every fabric TLS client config pins `MinVersion == MaxVersion == tls.VersionTLS13`, disables `InsecureSkipVerify`, and restricts key exchange to `[tls.MLKEM1024, tls.X25519MLKEM768]` (zero TLS 1.2 or classical-only curves).
- **Dual-trust root CA pool (`SystemCertPool()`):** Always trusts BOTH OS public root CAs (Google Trust Services, Mozilla, Let's Encrypt — even when `SSL_CERT_DIR` / `SSL_CERT_FILE` points at a custom directory) AND optional Hanzo Pure-PQ mesh CAs (`HANZO_PQ_TLS_CA`, `HANZO_ZAP_TLS_CA`, `/etc/ssl/hanzo-pq-ca`, `/etc/hanzo/pq-zap-tls/ca.crt`).
- **Zero-DNS URL & transport helpers:** `ServiceName`, `NormalizeURL`, `ParseLogicalService`, `HTTPClient`, `HTTPTransport`, `PreparePubSubURL` (NATS/PubSub `CustomDialer` compatible with zero `nats.go` dependency).

## Configuration

| Environment Variable | Default | Purpose |
|---|---|---|
| `ZT_CONTROLLER_URL` | `https://zt-api.hanzo.ai` | OpenZiti controller base URL |
| `IAM_CLIENT_ID` / `IAM_CLIENT_SECRET` | — | Hanzo IAM machine credentials (`openid` scope) |
| `IAM_URL` / `IAM_TOKEN_URL` | `https://hanzo.id/v1/iam/oauth/token` | IAM OAuth2 token endpoint |
| `HANZO_PQ_TLS_CA` / `HANZO_ZAP_TLS_CA` | `/etc/hanzo/pq-zap-tls/ca.crt` | Optional Pure-PQ mesh root CA file |
| `HANZO_PQ_CA_DIR` | `/etc/ssl/hanzo-pq-ca` | Optional directory of custom PQ CA PEM files |
