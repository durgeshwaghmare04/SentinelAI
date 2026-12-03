# Setup
See README.md "Installation". Troubleshooting:
- `JWT_SECRET is not set` -> create `.env` from `.env.example`.
- Alerts never appear -> train models first (Dataset / Demo Mode page) and check `PYTHON_BIN` in `.env`.
- `better-sqlite3` build errors -> use Node 18/20 LTS.
- Threat intel shows "unavailable" -> machine has no outbound access to ip-api.com (free tier is HTTP-only, 45 req/min).
