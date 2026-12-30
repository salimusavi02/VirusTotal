# VirusTotal Core: vt-py Client Design

## Intent

Define a safe, reusable async adapter for VirusTotal Core, using the pinned
official `vt-py==0.22.0` client for VirusTotal API endpoints. The adapter serves
the application services; it does not own request persistence or CLI output.

## Goals

- Implement file lookup, refresh lookup, upload submission, analysis polling,
  and post-completion file-report retrieval through the official client.
- Honor FR-024's 32 MB (32,000,000-byte) direct-upload threshold and never send
  the API key to a one-time upload host.
- Preserve HTTP status and `Retry-After` for the application retry policy while
  ensuring raw API responses are never persisted or logged.
- Keep multi-file requests, SQLite state, deduplication, quota accounting,
  consent, cache, manifest updates, and JSON Envelope compatible with
  `REQUIREMENTS.md` 1.6.

## Non-goals

- Implement the whole CLI, SQLite schema, request/file storage, or scheduler in
  `vt_client.py`.
- Persist raw VirusTotal responses, API keys, or signed upload URLs.
- Retry an upload after body transmission has started.
- Share one synchronous `vt.Client` across threads or event loops.

## Constraints and verified library behavior

- The workspace pins `vt-py==0.22.0`, and the local environment imports that
  exact version.
- Its `scan_file_async` always requests `/files/upload_url` and sends the file
  through the same session. That session carries a default `X-Apikey` header;
  therefore this helper is unsuitable for both the required small-file
  `/files` route and the no-key-to-signed-host rule.
- The public `post_async` method successfully sent `aiohttp.FormData` to a
  local mock `/files` endpoint. Its declared `data` type is narrower than this
  runtime behavior; isolate that typing accommodation in one small helper.
- Interpret the requirements' `32 MB` threshold as decimal 32,000,000 bytes;
  the separate local file limit is explicitly 100 MiB.
- The synchronous API uses `run_until_complete`; use async methods and keep
  each client/session within one event loop. Do not promise thread safety
  across loops.
- Use `aiohttp` only for the final transfer to a one-time signed upload URL.
  That request carries no VirusTotal API key. This is the narrow exception
  selected to preserve FR-024's credential-isolation requirement.

## Approaches

1. **Selected — vt-py for VirusTotal endpoints, aiohttp for signed transfer.**
   Use `vt.Client` for lookup, analysis, `/files`, and `/files/upload_url`.
   Transfer the large-file body to the returned URL with a separate
   credential-free `aiohttp` request. This retains the official client for
   VirusTotal API operations and meets the security/endpoint requirements.
2. **Patch/fork vt-py.** Add safe upload routing and host-specific credential
   handling to a maintained fork. This keeps transfer code under a vt-py
   variant but adds dependency maintenance and drift from the official release.

## Architecture

```text
vtcore.cli
    |
    v
vtcore.service ------------- vtcore.output
  |  request lifecycle         | normalized report + Envelope
  |  dedup/state/retry
  |  consent + rate-limit gate
  +-----------+----------------------+
              |                      |
              v                      v
        vtcore.vt_client        vtcore.storage
        vt-py API adapter       SQLite + atomic manifest/files
          |        |
          |        +-- aiohttp, no key, signed upload host only
          v
      VirusTotal API v3
```

Keep the initial package small and split by responsibility:

```text
src/virustotal_core/
  __init__.py
  vt_client.py       # async vt-py adapter; no database or CLI dependencies
  models.py          # local report/analysis DTOs and safe error types
  service.py         # request orchestration, state machine, dedup, retries
  database.py        # SQLite schema, repositories, quota and consent settings
  storage.py         # per-request files and atomic manifest.json
  output.py          # normalization and FR-073 Envelope serialization
  cli.py
  schemas/
    envelope.schema.json
```

## Adapter contract

`vt_client.py` exposes an async context-managed client with endpoint-sized
methods:

- `lookup_file(hash_value) -> NormalizedReport | None`: `GET /files/{hash}`;
  404 means no report, not an exception.
- `submit_small_file(file) -> SubmittedAnalysis`: multipart `POST /files` for
  sizes through 32,000,000 bytes.
- `get_large_upload_target() -> RedactedUploadTarget`: `GET
  /files/upload_url`; the URL stays in memory and its representation is
  redacted.
- `submit_large_file(target, file) -> SubmittedAnalysis`: credential-free POST
  to the signed target; no automatic retry after body transmission begins.
- `get_analysis(analysis_id) -> AnalysisStatus`: `GET /analyses/{id}`.
- `get_file_report(sha256) -> NormalizedReport`: `GET /files/{sha256}` after
  successful polling.

Every `vt.Client` request uses its async low-level methods so the adapter can
capture response status and headers before parsing. Convert non-success
responses into a safe local exception containing status, API error code, and
parsed `Retry-After`; never include the API key, signed URL, or raw response
body in its string representation. Normalize only the attributes used by
FR-031–035 and discard the raw object.

The service owns retry scheduling and persistence: each HTTP attempt first
checks stored consent and atomically reserves SQLite quota. It persists
`attempt_count` and `next_poll_at` after each decision, applies FR-060–061, and
uses the captured `Retry-After`. Polling states map `queued` and
`in-progress` to the local state names; `completed` requires the subsequent
file lookup before completing the local Analysis. Upload handling follows
FR-068–069 and never blindly resends an ambiguous body.

## Integration with REQUIREMENTS.md 1.6

- **FR-010–019:** `service.py` calls lookup for both input hashes and locally
  calculated SHA-256; it distinguishes lookup 404 from API failure and only
  completes an uploaded Analysis after report retrieval.
- **FR-020–024:** upload preview/confirmation and stored-file SHA-256
  revalidation stay in the service/storage layer. The adapter selects `/files`
  through 32,000,000 bytes and the signed URL flow above it.
- **FR-030–035, FR-073:** adapter output is normalized; `output.py` builds and
  validates the fixed Envelope. Raw API objects never reach persistence.
- **FR-040–053:** SQLite repositories create request/file/hash/analysis links,
  enforce the active-analysis partial unique index inside a transaction, and
  preserve the specified state transitions. `storage.py` creates
  `storage/requests/REQ-xxxxxx/` and atomically replaces `manifest.json`.
- **FR-060–069:** each outbound HTTP attempt is guarded by persisted consent and
  atomic quota reservation. Retry delay, polling, error mapping, and ambiguous
  upload recovery are persisted by `service.py`, not hidden inside vt-py.
- **FR-070–074:** `cli.py` calls the service and renders the same Envelope as
  JSON or human-readable output with the specified exit codes.

## Validation before implementation is accepted

- Unit tests mock `vt.Client` to verify endpoint paths, 404 handling, analysis
  status mapping, and response/error sanitization.
- A local HTTP test verifies direct multipart upload uses `/files` and the
  signed-host request has no `X-Apikey`.
- Service tests verify consent denial prevents network access, quota is
  reserved per HTTP attempt, retries persist their timing, and ambiguous
  uploads are not repeated.
- Validate the emitted Envelope against the Draft 2020-12 schema and verify
  manifest replacement is atomic.
