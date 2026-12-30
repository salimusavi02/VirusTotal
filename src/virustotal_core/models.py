from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Protocol


class AnalysisState(str, Enum):
    QUEUED = "queued"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class AnalysisStatus:
    vt_analysis_id: str
    status: AnalysisState


@dataclass(frozen=True)
class ReportFile:
    name: str | None
    size_bytes: int | None
    mime_type: str | None


@dataclass(frozen=True)
class NormalizedReport:
    hashes: Mapping[str, str | None]
    file: ReportFile
    analysis_status: str | None
    statistics: Mapping[str, int | None] | None
    verdict: str
    schema_version: str = "1.0"


class RequestGate(Protocol):
    async def before_request(self) -> None: ...


@dataclass(frozen=True)
class UploadTarget:
    url: str

    def __repr__(self) -> str:
        return "UploadTarget(url='<redacted>')"

    def __str__(self) -> str:
        return "<redacted signed upload URL>"


RedactedUploadTarget = UploadTarget


class VTAPIError(Exception):
    def __init__(
        self,
        status: int | None,
        api_code: str = "api_error",
        retry_after: int | None = None,
    ) -> None:
        self.status = status
        safe_codes = {
            "api_error",
            "missing_api_key",
            "QuotaExceededError",
            "NotFoundError",
            "AuthenticationRequiredError",
            "ForbiddenError",
            "InvalidArgumentError",
            "SourceNotFoundError",
            "FileNotFoundError",
            "UnselectiveUploadError",
            "UnsupportedContentTypeError",
            "UploadNotAvailableError",
            "TooManyRequestsError",
            "UserLimitExceededError",
            "RequestTimeoutError",
            "ServerError",
            "ServiceUnavailableError",
            "TransientServerError",
        }
        self.api_code = (
            api_code
            if isinstance(api_code, str) and api_code in safe_codes
            else "api_error"
        )
        self.retry_after = retry_after
        self.status_code = status
        self.retry_after_seconds = retry_after
        super().__init__(self._safe_message())

    def _safe_message(self) -> str:
        status = self.status if self.status is not None else "unknown"
        retry = f", retry_after={self.retry_after}" if self.retry_after is not None else ""
        return f"api_error(status={status}, code={self.api_code}{retry})"

    def __repr__(self) -> str:
        return f"VTAPIError(status={self.status!r}, api_code={self.api_code!r}, retry_after={self.retry_after!r})"


class MissingAPIKeyError(VTAPIError):
    def __init__(self) -> None:
        super().__init__(status=None, api_code="missing_api_key")


class UploadResultUnknownError(Exception):
    def __init__(self) -> None:
        super().__init__("upload_result_unknown")
