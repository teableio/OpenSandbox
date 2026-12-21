# OpenSandbox Ingress

Documentation: [docs/architecture/network/ingress.md](../../docs/architecture/network/ingress.md)

Set `INGRESS_FILE_DOWNLOADS_PER_PATH` to a positive integer to limit simultaneous
`GET /v1/files/content?path=...` streams per sandbox and file on port 18923.
Each replica counts range requests separately and returns HTTP 429 with
`Retry-After: 5` when full. The default is unlimited (0).

With metrics enabled, `ingress.memory.socket.bytes` reports the socket memory
charged to the gateway's cgroup on Linux cgroup v2. Set `INGRESS_POD_NAME` to
the Pod name to distinguish replicas.

