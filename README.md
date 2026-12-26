# ops-probe

Small authenticated egress-verification service. `GET /health` is public;
`POST /probe` needs `Authorization: Bearer $PROBE_SECRET` and only accepts
allowlisted targets through allowlisted proxy hosts.
