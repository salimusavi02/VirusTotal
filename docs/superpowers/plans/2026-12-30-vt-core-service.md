# SQLite and Request Service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add persistent SQLite state and an async request service for hash lookup, deduplication, quota-gated API attempts, and polling.

**Architecture:** `database.py` owns SQLite schema and short `BEGIN IMMEDIATE` transactions. `service.py` coordinates cache, request/analysis state, and the existing async `VTClient`; a persisted request gate checks consent and reserves quota before every HTTP attempt.

**Tech Stack:** Python 3.11+, standard-library `sqlite3` and `unittest`, existing `vt-py` adapter.

**Spec:** `docs/superpowers/specs/2026-12-30-vt-core-service-design.md`; `REQUIREMENTS.md` 1.6, especially FR-010–019, FR-040–069, and SQLite schema 3.8.

## Global Constraints

- Minimum supported Python version is `3.11` (NFR-014).
- Use SQLite as the source of truth; enable foreign keys and use transactions for important writes (NFR-005).
- Use only standard-library SQLite; do not add an async database dependency.
- Store timestamps as UTC ISO-8601 strings ending in `Z` (FR-035).
- Use at most four total attempts and schedule retries using the specified `Retry-After`/backoff policy (FR-060–061).
- Enforce defaults of four API attempts per rolling 60 seconds and 500 per UTC day (FR-063); each attempt, including retry and poll, consumes one reservation.
- Consent defaults to false; no API request may be sent without persisted consent (FR-067).
- Persist only normalized reports; never persist raw API payloads, API keys, or signed upload URLs (FR-030, NFR-002–003).
- Keep CLI, local-file ingestion/storage, request manifests, and upload orchestration out of this plan.
- Make no live VirusTotal requests in tests.

## Review Focus

- **Concurrent active-analysis creation:** a second independent connection must reuse the single active analysis; pin with a two-connection race test.
- **Quota at UTC boundaries:** minute/day reservations must be serialized and the rolling 60-second window must not permit a boundary burst; pin both limits and reset times.
- **Consent denial:** persisted false consent must reject the gate before any fake client request; pin the unchanged request count.
- **Cache refresh/failure:** refresh bypasses fresh cache, and errors do not replace the previous normalized report; pin stale fallback behavior.
- **Restarted polling:** due work survives closing/reopening the store and is not polled before `next_poll_at`; pin both cases.

---

### File Structure

- Create `src/virustotal_core/database.py` for schema initialization, typed persistence records, repositories, transitions, cache, settings, and atomic quota reservation.
- Create `src/virustotal_core/service.py` for request orchestration, injected async `VTClient` creation, retry scheduling, and due polling.
- Modify `src/virustotal_core/__init__.py` to export the stable service and gate types.
- Create `tests/test_database.py` for SQLite constraints, transactions, concurrency, cache, and quota.
- Create `tests/test_service.py` for mocked service operations and polling.
- Modify the existing plan to link this plan; do not modify the adapter contract unless a test demonstrates a necessary adapter change.

### Task 1: Creating the SQLite schema and typed records

**Files:**
- Create: `src/virustotal_core/database.py`
- Test: `tests/test_database.py`

**Interfaces:**
- Produces `SQLiteStore(path: Path)`, `SQLiteStore.initialize() -> None`, and immutable records `HashIdentity(algorithm: str, digest: str)`, `RequestRecord`, `AnalysisRecord`, and `CacheRecord`.
- `initialize()` creates the tables and columns in REQUIREMENTS.md 3.8, sets `PRAGMA user_version = 1`, and rejects a database version greater than `1`.
- `initialize()` creates a missing parent directory for the configured database path.
- Each opened connection enables `PRAGMA foreign_keys = ON` and a bounded `busy_timeout`; connections are not shared across transactions.
- `HashIdentity` accepts only supported algorithms and matching lowercase hexadecimal digests; service inputs are normalized before constructing it. `RequestRecord` carries local ID, type/status, and UTC timestamps; `AnalysisRecord` carries local ID, hash, operation/status, optional VirusTotal ID, attempts, next poll time, and safe error fields; `CacheRecord` carries the normalized report and fetched/expiry times.

- [ ] **Step 1: Write failing schema tests**

  Add `test_initialize_creates_all_required_tables`,
  `test_foreign_keys_are_enabled_for_each_connection`,
  `test_hash_identity_requires_supported_algorithm_and_lowercase_hex`,
  and `test_newer_schema_version_is_rejected`.

- [ ] **Step 2: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: FAIL because `SQLiteStore` and its records do not exist.

- [ ] **Step 3: Implement schema initialization**

  Create `requests`, `files`, `hashes`, `file_hashes`, `analyses`,
  `request_analyses`, `cache`, `rate_limit_windows`, and `settings`, using
  the columns and foreign keys in REQUIREMENTS.md 3.8. Add validated
  `HashIdentity` and typed immutable records; do not add a migration framework.

- [ ] **Step 4: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: schema, pragma, identity validation, and schema-version tests pass.

### Task 2: Enforcing atomic request creation and analysis state

**Files:**
- Modify: `src/virustotal_core/database.py`
- Test: `tests/test_database.py`

**Interfaces:**
- `SQLiteStore.create_request(request_type: str, hashes: Sequence[HashIdentity], operation: str, *, now: datetime) -> RequestRecord`
- `SQLiteStore.get_request(request_id: int) -> RequestRecord | None`
- `SQLiteStore.get_request_analyses(request_id: int) -> list[AnalysisRecord]`
- `SQLiteStore.transition_analysis(analysis_id: int, status: str, *, now: datetime, vt_analysis_id: str | None = None, attempt_count: int | None = None, next_poll_at: datetime | None = None, error_code: str | None = None, error_message: str | None = None) -> AnalysisRecord`
- `create_request()` validates every hash before opening a transaction and creates one queued analysis/link per unique hash in the same transaction; new analyses start due at `next_poll_at=now`.

- [ ] **Step 1: Write failing transaction and state tests**

  Add `test_request_and_hash_links_are_created_atomically`,
  `test_duplicate_hashes_in_request_create_one_analysis_link`,
  `test_concurrent_requests_reuse_one_active_analysis`,
  `test_analysis_state_transitions_reject_terminal_changes`, and
  `test_request_status_aggregates_linked_analysis_states`,
  `test_local_ids_have_required_display_format`.

  Assert the active partial unique index covers only `queued` and
  `in_progress`, requests link to the winning active analysis, and a failed
  transaction leaves no partial request or links.

- [ ] **Step 2: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: FAIL because request/repository operations and the active index are missing.

- [ ] **Step 3: Implement atomic request, deduplication, and state operations**

  Use `BEGIN IMMEDIATE` for request/hash/analysis/link writes. Enforce
  `UNIQUE(algorithm,digest)`, the active-analysis partial unique index, and
  valid transitions from FR-047. Aggregate request status using FR-049.

- [ ] **Step 4: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: transaction rollback, deduplication race, transition, and request
  aggregation tests pass using independent SQLite connections.

### Task 3: Adding normalized cache and the persistent request gate

**Files:**
- Modify: `src/virustotal_core/database.py`
- Modify: `src/virustotal_core/__init__.py`
- Test: `tests/test_database.py`

**Interfaces:**
- `SQLiteStore.set_public_sharing_consent(accepted: bool, *, now: datetime) -> None`
- `SQLiteStore.get_cached_report(hash_value: HashIdentity, *, now: datetime) -> tuple[NormalizedReport | None, str]`, where status is `fresh`, `stale`, or `miss`.
- `SQLiteStore.cache_report(report: NormalizedReport, *, now: datetime, ttl_seconds: int) -> None`; atomically cache the normalized report for each valid hash alias.
- `SQLiteRequestGate(store: SQLiteStore, *, requests_per_minute: int = 4, requests_per_day: int = 500, clock: Callable[[], datetime] = ...)` implements `RequestGate.before_request() -> None`.
- `SQLiteRequestGate.set_consent(accepted: bool) -> None` persists the explicit user choice.
- Gate denials are typed safe exceptions: `ConsentRequiredError` and `RateLimitExceededError(retry_at: datetime)`.
- When a minute limit is full, `retry_at` is the earliest expiring per-second bucket that makes another reservation legal; when the daily limit is full, it is the next UTC midnight. If both limits block, use the later time.

- [ ] **Step 1: Write failing cache, consent, and quota tests**

  Add `test_cache_distinguishes_fresh_stale_and_missing`,
  `test_cache_updates_all_report_hash_aliases_atomically`,
  `test_request_gate_denies_without_consent`,
  `test_request_gate_enforces_rolling_minute_limit`,
  `test_request_gate_enforces_utc_daily_limit`, and
  `test_concurrent_gate_reservations_cannot_exceed_limits`.

- [ ] **Step 2: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: FAIL because cache persistence and gate reservation are missing.

- [ ] **Step 3: Implement cache and atomic quota reservation**

  Store only serialized `NormalizedReport` values. Under `BEGIN IMMEDIATE`,
  check persisted consent and reserve both rolling-60-second and UTC-day
  counters before returning from `before_request()`. A denial commits no
  reservation. Store minute usage in per-second UTC buckets so the rolling
  60-second sum is exact; store daily usage by UTC date. Raise a safe typed
  exception; never silently permit the request. Delete minute buckets older
  than 60 seconds and daily buckets older than two UTC days.

- [ ] **Step 4: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v`

  Expected: cache behavior, no-consent denial, exact limits, and concurrent
  reservations pass with an injected clock.

### Task 4: Implementing hash request and report service operations

**Files:**
- Create: `src/virustotal_core/service.py`
- Modify: `src/virustotal_core/__init__.py`
- Test: `tests/test_service.py`

**Interfaces:**
- `RequestService(store: SQLiteStore, client_factory: Callable[[RequestGate], VTClient], *, clock: Callable[[], datetime] = ..., jitter: Callable[[float, float], float] = ..., config: ServiceConfig | None = None)`
- `await RequestService.scan_hashes(hashes: Sequence[str]) -> RequestResult`
- `await RequestService.report_hash(hash_value: str, *, refresh: bool = False) -> RequestResult`
- `await RequestService.process_due() -> list[RequestResult]` retries due lookup/refresh operations without a VirusTotal analysis ID and polls due remote analyses with an ID.
- `RequestResult(request: RequestRecord, analyses: tuple[AnalysisRecord, ...], report: NormalizedReport | None, report_found: bool | None, cache_status: CacheStatus | None, error_code: str | None, error_message: str | None, retryable: bool)`.
- Define `CacheStatus = Literal["fresh", "stale", "miss"]`; `InvalidHashError` exposes only safe code `invalid_hash` and is raised before a request is created.
- `ServiceConfig` is an immutable dataclass with `cache_ttl=21600`,
  `requests_per_minute=4`, `requests_per_day=500`, `retry_count=4`,
  `retry_base_interval=15`, `retry_max_interval=300`, and
  `polling_interval=20`; inject clock and jitter source for deterministic tests.

- [ ] **Step 1: Write failing service tests**

  Add `test_scan_hashes_creates_one_request_and_looks_up_each_unique_hash`,
  `test_fresh_cache_hit_makes_no_client_request`,
  `test_refresh_bypasses_fresh_cache`,
  `test_stale_cache_is_returned_only_after_refresh_failure`,
  `test_active_analysis_is_linked_without_duplicate_api_call`,
  `test_lookup_404_completes_with_report_found_false`,
  `test_no_consent_leaves_analysis_queued_without_api_call`, and
  `test_invalid_hashes_are_rejected_before_request_creation`.

- [ ] **Step 2: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_service.py -v`

  Expected: FAIL because `RequestService` and `RequestResult` do not exist.

- [ ] **Step 3: Implement hash service operations**

  Normalize algorithm/digest from supported hash lengths, validate all inputs
  before creating a request, and use the store's atomic create/deduplicate
  operation. Inject the client factory and use a persisted request gate built
  from the same `ServiceConfig`. Immediately process newly created due work.
  Treat ordinary lookup 404 as completed with `report_found=false`; cache only
  a successful normalized report. Return stale cached data only with its
  explicit stale cache status and the fetch error. Keep file input and upload
  out of scope.

- [ ] **Step 4: Run the focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_service.py -v`

  Expected: all request/cache/dedup/404/consent tests pass with a fake client.

### Task 5: Persisting retry schedules and due-analysis polling

**Files:**
- Modify: `src/virustotal_core/database.py`
- Modify: `src/virustotal_core/service.py`
- Test: `tests/test_database.py`
- Test: `tests/test_service.py`

**Interfaces:**
- `SQLiteStore.list_due_analyses(*, now: datetime) -> list[AnalysisRecord]`
- `SQLiteStore.schedule_retry(analysis_id: int, *, now: datetime, next_attempt_at: datetime, attempt_count: int, error_code: str, error_message: str) -> AnalysisRecord`
- `await RequestService.process_due() -> list[RequestResult]`
- Retry timing and polling interval are configurable through `ServiceConfig`; defaults are four total attempts, 15-second base, 300-second cap, and 20-second polling interval.
- `list_due_analyses()` selects all nonterminal analyses with `next_poll_at <= now`. `process_due()` uses `vt_analysis_id` to distinguish a lookup/refresh retry from remote analysis polling; completed upload-report retrieval uses its persisted SHA-256 identity.

- [ ] **Step 1: Write failing retry and polling tests**

  Add `test_transient_lookup_error_persists_retry_time`,
  `test_due_lookup_retry_is_recovered_after_store_reopen`,
  `test_retry_after_is_respected_with_minimum_delay`,
  `test_permanent_error_fails_without_retry`,
  `test_retry_exhaustion_fails_analysis`,
  `test_process_due_skips_not_yet_due_analysis`,
  `test_poll_in_progress_persists_next_poll`,
  `test_poll_completion_fetches_report_before_completing`,
  `test_report_not_ready_404_is_retried`, and
  `test_due_analysis_survives_store_reopen`.

  Use injected clock/jitter and a fake `VTClient`; assert no sleeps and no
  outbound call when quota or consent denies the gate.

- [ ] **Step 2: Run focused tests**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_database.py -v; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; $env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -p test_service.py -v`

  Expected: FAIL because persisted retry scheduling and polling are missing.

- [ ] **Step 3: Implement retry scheduling and polling**

  Persist attempt counts and `next_poll_at`; process due work with or without a
  VirusTotal analysis ID. Use `Retry-After` for 429 with minimum 15 seconds,
  otherwise exponential backoff with jitter capped at
  300 seconds. A successful `in_progress` poll schedules the next poll after
  20 seconds and resets the operation retry counter. A completed remote
  analysis is local `completed` only after `get_file_report` succeeds.

- [ ] **Step 4: Run the complete test suite**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -v`

  Expected: all existing adapter tests and new database/service tests pass;
  no test contacts VirusTotal.

- [ ] **Step 5: Verify package imports**

  Run: `.\venv\Scripts\python.exe -c "from virustotal_core import RequestService, SQLiteStore; print(RequestService.__name__, SQLiteStore.__name__)"`

  Expected: prints `RequestService SQLiteStore`.

- [ ] **Step 6: Commit the service milestone**

  ```powershell
  git add -- src/virustotal_core/database.py src/virustotal_core/service.py src/virustotal_core/__init__.py tests/test_database.py tests/test_service.py
  git commit -m "add SQLite request service" -m "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"
  ```
