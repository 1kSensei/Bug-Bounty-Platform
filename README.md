# Bug Bounty Platform

A full vulnerability-disclosure platform: researchers submit reports
against company bounty programs, reports get a server-computed CVSS
v3.1 score, and move through a real triage lifecycle
(`submitted → triaged → accepted → resolved`/`rejected`) enforced by
role-based access control.

Built from the **Advanced** tier of
[CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects)
(`PROJECTS/advanced/bug-bounty-platform`).

> **A note on this build.** The original spec targets FastAPI +
> PostgreSQL + SQLAlchemy + React, run via Docker Compose and `uv`/`pnpm`.
> This environment has no package-registry or Docker access, so the
> backend here is **zero third-party dependencies** — stdlib `sqlite3`
> instead of async PostgreSQL, hand-rolled JWT (HS256) instead of
> PyJWT, `hashlib.scrypt` instead of Argon2id, and a stdlib
> `http.server` instead of FastAPI/uvicorn. The frontend is a single
> dependency-free HTML file (vanilla JS, `fetch`) instead of a
> Vite/React build — same UI shape (auth, program creation, report
> submission, lifecycle actions), no `npm install` required. See
> "What's simplified" below for the full list and why each swap
> preserves the original's behavior and security properties.

## Why this one

This is the second Advanced-tier project built in this environment —
picked instead of Encrypted P2P Chat (a real-time networked app that
doesn't fit the "one process, no npm/Docker" constraint here as
cleanly) and reusing the same "adapt the stack, keep the architecture"
approach as the first (API Rate Limiter). Of the three complete
Advanced projects, this one has the richest *business logic* — real
RBAC, a lifecycle state machine, and an actual scoring algorithm — as
opposed to being primarily a networking or infrastructure exercise.

## Architecture

```
backend/src/
├── server.py                  stdlib http.server adapter (the uvicorn/FastAPI stand-in)
└── app/
    ├── config.py                Settings (dataclass; .from_env())
    ├── errors.py                 AppError hierarchy -> HTTP status mapping
    ├── cvss.py                    CVSS v3.1 Base Score calculator (official FIRST.org formula)
    ├── core/
    │   ├── base.py                  UUIDMixin (hand-rolled UUIDv7), TimestampMixin
    │   ├── database.py               SQLite session manager (schema, transactions)
    │   ├── security.py               JWT (HS256) + scrypt password hashing
    │   ├── http.py                    Request/Response/Router — framework-agnostic
    │   └── dependencies.py            get_current_user, require_role (auth "Depends()")
    ├── user/       models.py, repository.py, schemas.py, routes.py
    ├── program/    models.py, repository.py, routes.py
    └── report/     models.py (+ lifecycle state machine), repository.py, routes.py
frontend/
└── index.html                  Single-file vanilla JS SPA (auth, programs, reports)
examples/
└── demo.py                      Full lifecycle walkthrough over a real HTTP server
backend/tests/                 57 tests: unit + real end-to-end HTTP
```

Every module pair (`models.py` / `repository.py` / `routes.py`) mirrors
the spec's per-domain structure exactly — `user/`, `program/`, `report/`
each own their model, their SQL, and their endpoints, and nothing
outside a domain's `repository.py` writes SQL for that domain's table.

## Request flow

```
HTTP request
   │
   ▼
server.py (stdlib http.server)
   │  parses method/path/JSON body into a core.http.Request
   ▼
core.http.Router.match(method, path)
   │  regex-based path matching, e.g. /api/reports/{id}
   ▼
<domain>/routes.py handler(request)
   │  core.dependencies.get_current_user()  -- JWT verify + token_version check
   │  core.dependencies.require_role(...)    -- RBAC
   │  <domain>/schemas.py validate_*()        -- input validation
   ▼
<domain>/repository.py
   │  the only code that touches SQL for this domain
   ▼
SQLite
```

An `AppError` raised anywhere in that chain (`ValidationError`,
`NotFoundError`, `ConflictError`, `AuthenticationError`,
`AuthorizationError`) is caught once, in `server.py`, and turned into
the right HTTP status + JSON body — no handler ever touches an HTTP
status code directly.

## CVSS scoring

`app/cvss.py` implements the actual CVSS v3.1 Base Score equations
from the FIRST.org specification — Impact and Exploitability
sub-scores, the scope-dependent combination formula, and the spec's
own integer-arithmetic round-up function (which disagrees with naive
`round(x, 1)` at certain boundary values, on purpose). It's exercised
against the canonical reference vector cited across the industry —
`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` scores exactly **9.8 Critical**,
matching the official calculator — plus the scope-changed maximum
(**10.0**) and the zero-impact floor (**0.0 None**).

Scoring happens server-side, from the metric vector a researcher
submits — the client never sends a raw score, so a report can't
self-report an inflated severity.

## Report lifecycle

```
submitted ──▶ triaged ──▶ accepted ──▶ resolved
    │             │
    └─────────────┴──▶ rejected   (terminal, from either state)
```

`report/models.py`'s `ALLOWED_TRANSITIONS` dict is the single source
of truth — `PATCH /api/reports/{id}` checks the requested transition
against it before writing anything, so `resolved → triaged` or
`submitted → resolved` (skipping triage) are rejected with `422`
before touching the database, not caught after the fact.

## RBAC

Three roles — `user` (researcher), `company`, `admin` — enforced at
two points: `require_role(...)` for role-gated actions (only
`company`/`admin` can create a program), and per-resource ownership
checks inside `report/routes.py` (`_can_view`, `_can_triage`) — a
researcher sees their own reports, a company sees reports against
*their* programs, an admin sees everything.

## Auth

Access tokens (15 min) and refresh tokens (7 days) both carry a
`token_version` claim, checked against the user's current
`token_version` in the database on every request. Bumping that column
(`POST /api/auth/logout-everywhere`, or on a password change in a
real deployment) invalidates every outstanding token instantly, with
no server-side token blocklist to maintain — `examples/demo.py`
section 7 demonstrates this: an access token that hasn't expired is
still rejected the moment `token_version` no longer matches.

## Running it

No installation needed — everything below is stdlib Python:

```bash
# 57 tests: CVSS reference vectors, JWT/password crypto, the lifecycle
# state machine, repository persistence, and full end-to-end HTTP flows
just test
# or: cd backend && PYTHONPATH=src python3 -m unittest discover -s tests

# Narrated walkthrough: register 3 roles, create a program, submit a
# CVSS-scored report, watch RBAC and the lifecycle guardrails actually
# reject the moves they're supposed to, walk it to resolved, then
# revoke a token and confirm it's rejected mid-lifetime
just demo
# or: python3 examples/demo.py

# Real API server on http://127.0.0.1:8420
just up
# or: cd backend/src && python3 server.py

# In a browser, with the server running: open frontend/index.html
```

Example API session, matching the spec's documented endpoint list:

```bash
curl -X POST http://127.0.0.1:8420/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@researcher.io","username":"alice","password":"supersecret1","role":"user"}'
# -> 201, { user, access_token, refresh_token }

curl http://127.0.0.1:8420/api/reports \
  -H "Authorization: Bearer <access_token>"
```

## What's simplified from the original spec

| Original                     | Here                           | Why the substitution is safe |
|-------------------------------|----------------------------------|-------------------------------|
| PostgreSQL 18 + asyncpg        | SQLite (stdlib `sqlite3`)          | Same repository-pattern boundary; only `*/repository.py` would change to port back |
| SQLAlchemy 2.0 async ORM       | Plain dataclasses + hand-written SQL | Repository methods return the same model objects either way |
| PyJWT                           | Hand-rolled HS256 (`hmac`+`hashlib`) | Identical algorithm, verified against tamper/expiry/wrong-secret in tests |
| Argon2id (pwdlib)               | `hashlib.scrypt`                     | Both are memory-hard KDFs with per-password salts; same threat model |
| FastAPI + uvicorn/Gunicorn      | stdlib `http.server` + a small Router | Route handlers are plain `(Request) -> Response` functions, framework-agnostic by construction |
| Pydantic v2 schemas             | Manual `validate_*()` functions      | Same contract: clean dict or a `ValidationError` naming the bad field |
| React + TypeScript + Vite        | Single-file vanilla JS (`fetch`)      | Same screens (auth, programs, reports, lifecycle actions), no build step |
| Docker Compose + Nginx           | Direct `python3 server.py`             | Nothing here needs a reverse proxy or container at this scale |

Nothing above changes the *behavior* being demonstrated — RBAC, the
lifecycle state machine, CVSS scoring, and instant token revocation
all work exactly as specified, and are covered by tests that exercise
them over a real HTTP server rather than by calling internal functions
directly.
