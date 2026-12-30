# vt-py Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the installable async VirusTotal API adapter requested for VirusTotal Core, with safe upload routing and typed results ready for the service layer.

**Architecture:** `vt_client.py` wraps `vt-py==0.22.0` async endpoint calls and uses `aiohttp` without credentials only for the final transfer to a signed upload URL. It returns typed normalized data and safe errors; the caller-provided request gate handles consent and SQLite quota, while request state, deduplication, retry scheduling, storage, and the JSON Envelope remain in separate layers.

**Tech Stack:** Python 3.11+, `vt-py==0.22.0`, `aiohttp`, standard-library `unittest`.

**Spec:** `docs/superpowers/specs/2026-12-30-vt-py-client-design.md`; `REQUIREMENTS.md` 1.6.

## Global Constraints

- Minimum supported Python version is `3.11` (NFR-014).
- Use official `vt-py==0.22.0` for VirusTotal API endpoints.
- Read the API key only from `VT_API_KEY`; send it only as `X-Apikey` to VirusTotal API v3; never log or echo it (FR-016, FR-062).
- Do not send the API key to a one-time upload host; the final signed-URL transfer has no API-key header (FR-024, NFR-002).
- Interpret the direct-upload threshold `32 MB` as `32,000,000` bytes; the default local maximum is `104857600` bytes (FR-004, FR-024).
- Every outbound HTTP attempt, including retry and upload transfer, must pass the injected request gate so the service can check consent and atomically reserve quota (FR-014, FR-063, FR-067).
- Lookup, refresh, and poll use at most four total attempts with the specified transient-error/backoff/`Retry-After` policy (FR-060–061); retry scheduling and persistence belong to the service, not this adapter.
- Upload is not automatically repeated after request transmission starts; ambiguous outcomes map to `upload_result_unknown` (FR-068–069).
- Do not persist or log raw VirusTotal responses, file contents, API keys, or signed upload URLs (FR-030, NFR-002–003).
- Analysis status values are `queued`, `in_progress`, `completed`, and `failed`; an upload is not locally completed until polling and report retrieval finish (FR-017, FR-047–048).
- Multi-file Request directories, SQLite state/deduplication, cache, atomic manifest updates, and the FR-073 Envelope are integration responsibilities outside this adapter.
- Leave the existing untracked `requirements.txt` and `.gitignore` untouched.

## Review Focus

- **Exactly 32,000,000 bytes:** route through `POST /files`; one byte above uses the signed upload flow. Test both sides of the boundary without a live API.
- **Lookup 404 versus post-upload report 404:** ordinary lookup returns no report; the post-upload retrieval exposes a retryable API condition to the service. Test the two methods separately.
- **429 `Retry-After`:** parse seconds and HTTP-date values; invalid/missing values remain absent for the service's fallback policy. Verify response body and secrets do not appear in error text.
- **Unknown/malformed API response:** unknown analysis status or malformed JSON becomes a safe `api_error`, never a success-shaped fallback or raw-body exception; missing report counts remain `null`, not zero.
- **Signed upload host:** only the VirusTotal API request carries `X-Apikey`; the signed host receives none, and the URL is redacted from representations/errors.

---

### File Structure

- Create `pyproject.toml` for package `virustotal-core` version `0.1.0`, Python floor, and direct runtime dependencies.
- Create `src/virustotal_core/__init__.py` to export the adapter's public types.
- Create `src/virustotal_core/models.py` for normalized report/analysis DTOs, upload target, request-gate protocol, and safe exceptions.
- Create `src/virustotal_core/vt_client.py` for the async `vt-py` adapter and signed-host transfer.
- Create `tests/test_vt_client.py` with local mock HTTP servers and `unittest.IsolatedAsyncioTestCase`.

### Task 1: Creating the installable async vt-py adapter

**Files:**
- Create: `pyproject.toml`
- Create: `src/virustotal_core/__init__.py`
- Create: `src/virustotal_core/models.py`
- Create: `src/virustotal_core/vt_client.py`
- Test: `tests/test_vt_client.py`

**Interfaces:**
- Consumes: `vt-py==0.22.0`, `aiohttp`, and the approved design document.
- Produces:
  - `RequestGate.before_request() -> None` as an async protocol called immediately before every outbound HTTP request.
  - `ClientFactory = Callable[..., vt.Client]`, used to inject a local API host in tests.
  - `VTClient.from_env(*, request_gate: RequestGate, client_factory: ClientFactory = vt.Client) -> VTClient`; missing `VT_API_KEY` raises a safe `MissingAPIKeyError`.
  - Async context management for `VTClient`; create and close `vt.Client` and `aiohttp.ClientSession` within the active event loop.
  - `VTClient.lookup_file(hash_value: str) -> NormalizedReport | None`.
  - `VTClient.submit_file(file: BinaryIO, *, size_bytes: int) -> AnalysisStatus`; use direct multipart `/files` at or below 32,000,000 bytes, otherwise obtain a signed target through `vt-py` and send the body with credential-free `aiohttp`.
  - `VTClient.get_analysis(vt_analysis_id: str) -> AnalysisStatus`.
  - `VTClient.get_file_report(sha256: str) -> NormalizedReport`; unlike ordinary lookup, a 404 is an API condition for the service to interpret.
  - `VTAPIError` containing HTTP status, safe API error code, and parsed optional `Retry-After` seconds; `UploadResultUnknownError` represents an ambiguous upload result. Their string forms must exclude raw bodies, API keys, and signed URLs.
  - `NormalizedReport` fields matching FR-031–035 and `AnalysisStatus(vt_analysis_id: str, status: AnalysisState)` using only the required local state names.

- [x] **Step 1: Write focused failing tests**

  Add tests named `test_missing_env_key_is_safe`,
  `test_lookup_404_returns_none`,
  `test_report_404_remains_an_api_error`,
  `test_analysis_statuses_are_mapped_and_unknown_status_fails`,
  `test_report_normalization_preserves_nulls_and_verdict`,
  `test_retry_after_seconds_http_date_and_invalid_value`,
  `test_malformed_response_is_a_safe_api_error`,
  `test_upload_uses_direct_endpoint_at_threshold`,
  `test_upload_uses_signed_endpoint_above_threshold_without_api_key`,
  `test_request_gate_runs_before_each_http_attempt`,
  `test_ambiguous_upload_is_not_retried`, and
  `test_sensitive_values_are_redacted_from_errors_and_repr`.

  Use local mock servers only. Assert exact endpoint selection, the API key on
  API-base requests and its absence from signed-host requests, the request-gate
  call count, safe error strings, and no repeated upload POST after an
  ambiguous transport failure.

  Pin these outcomes: ordinary lookup 404 is `None`, report-retrieval 404
  retains status 404, API `in-progress` becomes `in_progress`, unknown status
  and malformed JSON raise safe `api_error`s, absent statistics remain `None`,
  verdicts follow FR-033 (`malicious`, then `suspicious`, then `clean`, else
  `unknown`), numeric/date `Retry-After` values parse while invalid values
  return `None`, exactly 32,000,000 bytes uses `/files`, larger input uses
  `/files/upload_url` then the signed target, and a denied request gate makes
  no HTTP request.

- [x] **Step 2: Run the tests to confirm the missing implementation fails**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -v`

  Expected: FAIL because `virustotal_core` and the adapter interfaces do not
  exist yet; no test may pass by contacting VirusTotal.

- [x] **Step 3: Implement the package and adapter**

  Add setuptools package metadata with name `virustotal-core`, version
  `0.1.0`, `requires-python = ">=3.11"`, pin `vt-py==0.22.0`, and declare
  `aiohttp>=3.9,<4` as a direct dependency. Implement the
  exact interfaces above. Use `vt.Client.get_async`/`post_async` so status and
  headers remain available for retry metadata; isolate the tested multipart
  typing accommodation in one helper. Use no retry loop in the adapter.

- [x] **Step 4: Run the focused suite**

  Run: `$env:PYTHONPATH='src'; .\venv\Scripts\python.exe -m unittest discover -s tests -v`

  Expected: all tests pass, including the boundary, 404 distinction, status
  validation, gate, credential-isolation, and upload-ambiguity cases.

- [x] **Step 5: Verify the package installs and imports**

  Run: `.\venv\Scripts\python.exe -m pip install -e . --no-deps`

  Then run: `.\venv\Scripts\python.exe -c "from virustotal_core import VTClient; print(VTClient.__name__)"`

  Expected: editable installation succeeds and prints `VTClient`.

- [x] **Step 6: Commit the task**

  ```powershell
  git add -- pyproject.toml src/virustotal_core tests/test_vt_client.py
  git commit -m "add async VirusTotal client adapter" -m "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"
  ```

### Integration boundary after this task

- The service creates one Request for a multi-file command, stores each file
  under `storage/requests/REQ-xxxxxx/`, and atomically updates the manifest.
- SQLite transactions enforce `(algorithm, lowercase_digest)` deduplication,
  active-analysis uniqueness, request links, state transitions, cache, and the
  global rate-limit windows. The request gate composes persisted consent and
  quota checks and is passed into `VTClient`.
- The service owns retry/backoff/poll scheduling and maps adapter errors to
  FR-060–069 outcomes. It calls `lookup_file` for ordinary lookup/refresh and
  only completes an upload Analysis after `get_analysis` is completed and
  `get_file_report` succeeds.
- The output layer serializes the normalized report into the FR-073 Envelope
  and validates it against Draft 2020-12 JSON Schema; no raw API object crosses
  the adapter boundary.

The next milestone, SQLite persistence and request orchestration, is tracked in
[`2026-12-30-vt-core-service.md`](./2026-12-30-vt-core-service.md).
