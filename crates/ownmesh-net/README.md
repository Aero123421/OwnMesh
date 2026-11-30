# ownmesh-net

Edge-resilience primitives shared by `ownmeshd` and the CLI:

- `clock`: `CalibratedClock`, a monotonic (`Instant`-anchored) estimate of
  control-plane time fed by HTTP `Date`, `server_time_ms`, or `pong.t` samples
  whose round trip is under 2 s. Deadlines are checked against server time, so
  a host clock that is minutes off still validates expiry correctly.
- `proxy`: `ProxyConfig` resolution (`explicit -> HTTPS_PROXY -> ALL_PROXY`)
  with `NO_PROXY` domain and CIDR exclusions, an HTTP `CONNECT` tunnel, and
  credential redaction in `Debug`. A `407` maps to `OWNMESH_E_PROXY_AUTH`.
- `tls`: additive enterprise CA bundle loading (`network.ca_bundle_path`,
  `OWNMESH_CA_BUNDLE`, `SSL_CERT_FILE`) on top of the platform roots.

The crate forbids `unsafe` and adds no new third-party dependencies.
