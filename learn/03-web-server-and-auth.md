# Web Servers, Routes, and Login

## 1. The idea in 3 lines
The web layer turns HTTP requests into calls to Clarix services.  
Login maps a bearer token to a configured name and role.  
The stdlib and FastAPI adapters share the same route logic.

## 2. How it is built
- `clarix/__main__.py:main`: command-line entry; selects `fastapi` or `stdlib`.
- `clarix/config.py:Settings.from_env` and `validate`: environment configuration and safety validation.
- `clarix/web/routes.py:ROUTES`: method, path, handler, and allowed roles for each endpoint.
- `clarix/web/core.py:Route`, `_resolve`, `authenticate`, `RateLimiter`, `FailedLoginLimiter`, `Dispatcher.__call__`: path matching, auth, rate limits, and JSON errors.
- `clarix/web/asgi.py:create_fastapi_app`: FastAPI adapter and security middleware.
- `clarix/web/stdlib_server.py:make_server`, `build_request`: built-in HTTP server adapter and static frontend serving.
- `clarix/web/static_files.py:SECURITY_HEADERS`: common headers and frontend root/path resolution.

## 3. Step-by-step workflow
1. Run from `clarix-backend` with the package installed: `python -m clarix --server stdlib` starts the dependency-light server; `python -m clarix` selects FastAPI by default. `__main__.py` says to install `requirements.txt` if FastAPI/uvicorn is missing, or select stdlib.
2. `Settings.from_env` reads environment and optional `.env` values. Defaults include host `127.0.0.1`, port `8000`, Ollama `http://127.0.0.1:11434`, approval timeout `300` seconds, upload cap `20` MiB, JSON cap `1` MiB, and API rate limit `60` per minute.
3. Token configuration: `CLARIX_API_TOKEN` creates an operator identity; `CLARIX_OPERATOR_TOKENS`, `CLARIX_ADMIN_TOKENS`, and `CLARIX_VIEWER_TOKENS` accept comma-separated `name:token` entries. Tokens must be at least 16 characters. Duplicate tokens and roles outside admin/operator/viewer are rejected. Exact parsing is in `Settings.from_env`.
4. With no tokens configured, `authenticate` permits local development mode and assigns an admin role. The app logs a warning in `Context.__init__`; this mode should not be exposed beyond loopback.
5. With authentication enabled, the client sends `Authorization: Bearer <token>`. `authenticate` compares the supplied token against configured tokens and assigns its configured role. It does not use a username supplied by the browser.
6. `ROUTES` gives read operations all three roles by default. Chat, analysis, upload, benchmark, address probe, tool execution, and approval resolution are limited to admin/operator where specified. Policy changes, tool permission changes, and Slack admin operations are admin-only.
7. `/api/session` returns `{role, name}` for an authenticated request. `/health` is public. The API returns errors shaped like `{"error":{"code":"...","message":"..."}}`; unhandled exceptions become a generic HTTP 500 response in `Dispatcher.__call__`.
8. The default route rate limit is 60/minute per client/operator. Failed login tracking on `/api/session` keeps failures for a 600-second window; after the configured maximum (default five) it locks that client address for 300 seconds and returns 429. The setting name `CLARIX_FAILED_LOGIN_LIMIT_PER_MIN` is slightly misleading: this limiter applies the configured count over a 600-second window. It audits failures without including the token.
9. Adapters cap request bodies: multipart by configured upload size, other requests by JSON size. Frontend files are served from the same origin. API responses use `Cache-Control: no-store`; shared security headers are in `static_files.py`. CSP allows same-origin scripts/styles/connections, disallows objects and framing, and blocks external hosts. CORS origins are configured as explicit localhost development origins by default; code does not use wildcard origins.
10. Basic run commands (after dependencies/environment are prepared):
   - `cd clarix-backend`
   - `python -m clarix --server stdlib`
   - Open `http://127.0.0.1:8000/login.html`.

## 4. A flow diagram in ASCII
```text
HTTP request -> adapter -> Request -> Dispatcher -> match route
                                            -> authenticate + role
                                            -> rate limit -> service
                                            -> JSON/error + security headers
```

## 5. A worked example with real values
For `GET /api/session`, the route is matched in `web/routes.py`. With tokens configured, no bearer header causes HTTP 401 with code `unauthorized`; a configured viewer token can receive `{role: "viewer", name: <configured name>}`. Five failed attempts within the 600-second window trigger the default 300-second lockout; the sixth attempt receives HTTP 429 `rate_limited`. These defaults are from `config.py` and `FailedLoginLimiter`.

## 6. Why it was designed this way
The code comments in `web/asgi.py` say the adapter owns no business logic and funnels routes into the framework-neutral dispatcher. `stdlib_server.py` describes its server as zero-dependency and says it uses the same route table. Config validation requires the Clarix server host to be loopback unless `CLARIX_ALLOW_NON_LOOPBACK=1`; the Ollama URL must always be loopback.

## 7. Limits and weak points
The standard library server is described as a development fallback, not a production server. Rate limits and lockouts are in memory, so restarting the process clears them. The default environment has no tokens until configured, which activates dev mode. Local HTTP is not encrypted; do not expose it on an untrusted network. CORS is not authentication. Security headers do not replace correct endpoint authorization.

## 8. How it is tested
`tests/test_api.py:AuthMode.test_requires_token_except_health`, `RoleMode.test_session_returns_identity_and_role`, `.test_viewer_is_read_only_and_admin_controls_are_protected`, `FailedLogin.test_failed_session_logins_are_rate_limited_and_audited_without_token`, `FailedLoginOverHttp.test_lockout_applies_over_real_http_and_uses_loopback_client_address`, `RateLimit.test_chat_is_rate_limited`, `DevMode.test_api_responses_have_security_headers_and_no_store`, and `test_frontend_and_security_headers_are_served_same_origin` cover these areas. `tests/test_config.py` covers settings parsing/validation.

## 9. Five viva questions
1. **What is the token’s role?** It maps a request to a configured name and role.
2. **What differs between the two servers?** Their HTTP adapters; they share routes and dispatcher.
3. **What does 401 mean here?** Missing or invalid bearer credential.
4. **What does the login lockout key use?** The client address, not the submitted token.
5. **Is loopback HTTP safe to expose on a LAN?** No; it is local plain HTTP, and configuration rejects non-loopback by default.

### Check yourself
- Explain the difference between 401, 403, and 429.
- Name the three configured roles and which role can change policies.
- Trace a request from adapter to handler.
