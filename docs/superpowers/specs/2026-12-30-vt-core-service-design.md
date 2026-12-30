# SQLite and Request Service Design

## Intent

Add the persistence and orchestration layer after the `vt-py` adapter. SQLite
is the source of truth for request/analysis state, active-analysis
deduplication, report cache, consent, and API quota reservations. The async
service coordinates this state with the existing `VTClient`.

## Goals

- Implement the MVP SQLite schema and repositories in `database.py`.
- Enforce foreign keys, transactional request/link creation, valid analysis
  state transitions, and one active analysis per `(algorithm, digest)`.
- Add a service API for hash-based scan/report requests, active-analysis
  deduplication, fresh-cache reads, and due-analysis polling.
- Make consent checks and minute/day quota reservation atomic and persistent
  immediately before every outbound API attempt.
- Persist bounded retry and polling schedules, safe error codes, and normalized
  report cache data without retaining raw API responses.
- Test database concurrency and service behavior without live VirusTotal
  requests or API credentials.

## Non-goals

- CLI commands or JSON Envelope serialization.
- Local-file ingestion, file copying, request directories, and atomic
  `manifest.json` updates.
- Upload submission or upload recovery. The existing adapter supports upload,
  but safe service-level upload requires the not-yet-built file storage and
  confirmation flow.
- Background daemon, cross-process polling scheduler, PostgreSQL, or V2
  behavior.

## Approaches

1. **Selected — standard-library SQLite repositories and async service.**
   Use `sqlite3` with short, synchronous transactions and `BEGIN IMMEDIATE`
   for contested writes. Keep API calls async through the existing `VTClient`;
   use its async request gate to reserve quota before each HTTP attempt. This
   adds no dependency and meets the single-process CLI model while SQLite
   serializes competing writers across processes.
2. **Use an async SQLite package throughout.** This avoids blocking the event
   loop during DB calls, but adds a runtime dependency and does not remove
   SQLite's writer serialization. The expected transactions are short, so this
   is unnecessary for this milestone.
3. **Implement CLI and file storage in the same vertical slice.** This would
   produce a broader user-facing workflow but expands the requested database
   and service milestone and couples it to file security, manifest atomicity,
   and output-schema work. Defer those layers.

## Architecture

```text
async RequestService
  |-- SQLiteStore (short transactions)
  |     |-- requests / files / hashes / file_hashes
  |     |-- analyses / request_analyses / cache
  |     |-- rate_limit_windows / settings
  |     `-- RequestGate: consent + atomic quota reservation
  `-- VTClient (existing async adapter)
        `-- each outbound attempt invokes RequestGate
```

### SQLiteStore (`src/virustotal_core/database.py`)

- Initialize a schema version with `PRAGMA user_version`; reject a database
  created by a newer unsupported schema.
- Enable foreign keys and a bounded busy timeout on every connection. Use a
  fresh connection per transaction so separate service instances/processes do
  not share mutable connection state.
- Create the tables and columns in REQUIREMENTS.md 3.8, including the
  unique partial index on `analyses(hash_id)` for `queued`/`in_progress`.
- Validate `(algorithm, lowercase_digest)` and enforce
  `UNIQUE(algorithm,digest)`.
- Provide focused repository operations for creating requests, resolving or
  creating analyses, linking requests, state transitions, cache access, and
  consent/quota. Request creation and all corresponding analysis links are one
  transaction. An integrity conflict on the active-analysis index is resolved
  by selecting and linking the winning active row in the same retryable
  operation.
- Aggregate request status from its linked analyses using FR-049.
- Store timestamps as UTC ISO-8601 strings ending in `Z`. Persist only the
  normalized report JSON; never persist raw API payloads, keys, or upload URLs.

### RequestService (`src/virustotal_core/service.py`)

- Expose async `scan_hashes(hashes)` and `report_hash(hash, refresh=False)`
  operations. They create one request, normalize and deduplicate input hashes,
  then resolve fresh cache, an existing active analysis, or a new analysis.
- A fresh cache hit completes a local analysis without a network request.
  `refresh=True` bypasses cache. A lookup 404 is a successful completed
  analysis with `report_found=false`; it is not a service error.
- Use an injected `VTClient` factory so tests supply a fake client and the
  production service supplies a client configured with this store's request
  gate.
- Expose `process_due()` for persisted analyses with a VirusTotal analysis ID and
  due `next_poll_at`, and recover due lookup/refresh retries without a
  VirusTotal analysis ID. `in_progress` schedules the next poll using
  `POLLING_INTERVAL`; `completed` is not final until the corresponding report
  retrieval succeeds. Terminal states cannot transition again.
- Return a `RequestResult` containing the request, linked analyses, optional
  normalized report, `report_found`, cache status, and safe error code/message.
  Invalid hash input is rejected before creating a request. If a refresh fails
  and a stale report exists, return that report marked stale together with the
  fetch error; never update the cache on failure.
- Do not sleep or retry in a tight loop. For transient network/timeout, 408,
  429, and 5xx failures, persist the next attempt using FR-060–061 (at most
  four total attempts, exponential jitter, and `Retry-After`). Permanent
  errors and exhausted attempts persist `failed` plus a safe error code.
- If consent is absent or quota is exhausted, the request remains queued and
  no HTTP request is sent. Quota denial stores the next allowed time.

### RequestGate and quota

- `before_request()` checks persisted public-sharing consent and reserves one
  quota unit in a single `BEGIN IMMEDIATE` transaction. Denial raises a typed
  safe exception before the adapter opens a socket.
- Enforce configurable defaults of four requests per rolling 60-second
  window and 500 requests per UTC day. Every attempt, including retry and
  polling, consumes one reservation. Determine the next eligible time from
  persisted window rows; retain only the current and previous UTC day windows.
- Consent defaults to false and is installation-wide. Provide explicit
  methods to accept and revoke it; never store the API key.

## State and transaction invariants

- At most one `queued` or `in_progress` analysis exists per unique hash.
- Request creation, analysis creation/deduplication, and request-analysis
  linking are atomic; duplicate request links are ignored by the composite
  primary key.
- Allowed analysis transitions are `queued -> in_progress`,
  `in_progress -> queued|completed|failed`; terminal states are immutable.
- Quota reservation is committed before the HTTP request and is not refunded
  if the request later fails.
- A cache entry is replaced only after a successful, normalized report; misses,
  pending results, and errors preserve the previous entry.

## Validation

- Unit tests use temporary SQLite files and a fake clock/random source.
- Repository tests verify schema constraints, rollback on failure, foreign
  keys, transitions, status aggregation, and active-analysis uniqueness when
  two independent connections race.
- Gate tests verify consent denial sends no request and concurrent reservations
  never exceed either quota.
- Service tests cover request/link creation, case-normalized hash dedup,
  cache hit/refresh, lookup 404, active-analysis reuse, transient retry timing,
  exhausted/permanent failures, in-progress polling, and report retrieval
  before completion.
- Run all tests with the existing `unittest` runner; no live VirusTotal access.
