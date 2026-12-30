from __future__ import annotations

import math
import os
import re
from email.utils import parsedate_to_datetime
from typing import BinaryIO, Callable

import aiohttp
import vt

from .models import (
    AnalysisState,
    AnalysisStatus,
    MissingAPIKeyError,
    NormalizedReport,
    ReportFile,
    RequestGate,
    UploadResultUnknownError,
    VTAPIError,
)


DIRECT_UPLOAD_LIMIT = 32_000_000
PUBLIC_API_HOST = "https://www.virustotal.com"
ClientFactory = Callable[..., vt.Client]


class VTClient:
    def __init__(
        self,
        api_key: str,
        request_gate: RequestGate,
        client_factory: ClientFactory = vt.Client,
    ) -> None:
        self._api_key = api_key
        self._request_gate = request_gate
        self._client = client_factory(api_key, host=PUBLIC_API_HOST)
        self._signed_session: aiohttp.ClientSession | None = None

    @classmethod
    def from_env(
        cls,
        *,
        request_gate: RequestGate,
        client_factory: ClientFactory = vt.Client,
    ) -> "VTClient":
        api_key = os.environ.get("VT_API_KEY")
        if not api_key:
            raise MissingAPIKeyError()
        return cls(api_key, request_gate, client_factory)

    async def __aenter__(self) -> "VTClient":
        if self._signed_session is None:
            self._signed_session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def close(self) -> None:
        if self._signed_session is not None:
            await self._signed_session.close()
            self._signed_session = None
        close_async = getattr(self._client, "close_async", None)
        if close_async is not None:
            await close_async()

    async def _before_request(self) -> None:
        await self._request_gate.before_request()

    async def _read_json(self, response) -> dict:
        try:
            payload = await response.json_async()
        except Exception as exc:
            raise VTAPIError(
                status=getattr(response, "status", None),
                api_code="api_error",
            ) from exc
        if not isinstance(payload, dict):
            raise VTAPIError(status=getattr(response, "status", None), api_code="api_error")
        return payload

    @staticmethod
    def _retry_after(response) -> int | None:
        value = response.headers.get("Retry-After")
        if value is None:
            return None
        value = value.strip()
        try:
            seconds = int(value)
            return seconds if seconds >= 0 else None
        except (TypeError, ValueError):
            pass
        try:
            date = parsedate_to_datetime(value)
            if date is None:
                return None
            import datetime

            if date.tzinfo is None:
                date = date.replace(tzinfo=datetime.timezone.utc)
            now = datetime.datetime.now(datetime.timezone.utc)
            return max(0, math.ceil((date - now).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None

    async def _raise_for_response(self, response) -> dict:
        status = getattr(response, "status", None)
        if status is None or status >= 400:
            payload = await self._read_json(response)
            error = payload.get("error")
            code = error.get("code") if isinstance(error, dict) and isinstance(error.get("code"), str) else "api_error"
            raise VTAPIError(status=status, api_code=code, retry_after=self._retry_after(response))
        return await self._read_json(response)

    async def lookup_file(self, hash_value: str) -> NormalizedReport | None:
        await self._before_request()
        try:
            response = await self._client.get_async("/files/{}", hash_value)
        except (aiohttp.ClientError, TimeoutError, OSError):
            raise VTAPIError(status=None, api_code="api_error")
        status = getattr(response, "status", None)
        if status == 404:
            return None
        payload = await self._raise_for_response(response)
        return self._normalize_report(payload)

    async def get_file_report(self, sha256: str) -> NormalizedReport:
        await self._before_request()
        try:
            response = await self._client.get_async("/files/{}", sha256)
        except (aiohttp.ClientError, TimeoutError, OSError):
            raise VTAPIError(status=None, api_code="api_error")
        payload = await self._raise_for_response(response)
        return self._normalize_report(payload)

    async def get_analysis(self, vt_analysis_id: str) -> AnalysisStatus:
        await self._before_request()
        try:
            response = await self._client.get_async("/analyses/{}", vt_analysis_id)
        except (aiohttp.ClientError, TimeoutError, OSError):
            raise VTAPIError(status=None, api_code="api_error")
        payload = await self._raise_for_response(response)
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        remote_status = attributes.get("status") if isinstance(attributes, dict) else None
        mapping = {
            "queued": AnalysisState.QUEUED,
            "in-progress": AnalysisState.IN_PROGRESS,
            "completed": AnalysisState.COMPLETED,
            "failed": AnalysisState.FAILED,
        }
        local_status = mapping.get(remote_status)
        if local_status is None:
            raise VTAPIError(status=getattr(response, "status", None), api_code="api_error")
        return AnalysisStatus(vt_analysis_id=vt_analysis_id, status=local_status)

    def _normalize_report(self, payload: dict) -> NormalizedReport:
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            raise VTAPIError(status=None, api_code="api_error")

        hash_formats = {
            "md5": re.compile(r"^[0-9a-f]{32}$"),
            "sha1": re.compile(r"^[0-9a-f]{40}$"),
            "sha256": re.compile(r"^[0-9a-f]{64}$"),
        }
        hashes: dict[str, str | None] = {}
        for key, pattern in hash_formats.items():
            value = attributes.get(key)
            if value is None:
                hashes[key] = None
            elif isinstance(value, str) and pattern.fullmatch(value):
                hashes[key] = value
            else:
                raise VTAPIError(status=None, api_code="api_error")

        size = attributes.get("size")
        if size is not None:
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise VTAPIError(status=None, api_code="api_error")

        name = attributes.get("meaningful_name")
        if name is None:
            name = attributes.get("name")
        if name is not None and not isinstance(name, str):
            raise VTAPIError(status=None, api_code="api_error")

        mime_type = attributes.get("mime_type")
        if mime_type is None:
            mime_type = attributes.get("type_description")
        if mime_type is not None and not isinstance(mime_type, str):
            raise VTAPIError(status=None, api_code="api_error")

        report_file = ReportFile(
            name=name,
            size_bytes=size,
            mime_type=mime_type,
        )

        raw_stats = attributes.get("last_analysis_stats")
        if raw_stats is None:
            raw_stats = attributes.get("statistics")
        statistics = {}
        for key in ("malicious", "suspicious", "harmless", "undetected"):
            value = raw_stats.get(key) if isinstance(raw_stats, dict) else None
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                statistics[key] = value
            else:
                statistics[key] = None

        malicious = statistics["malicious"]
        suspicious = statistics["suspicious"]
        if isinstance(malicious, int) and malicious > 0:
            verdict = "malicious"
        elif isinstance(suspicious, int) and suspicious > 0:
            verdict = "suspicious"
        elif isinstance(malicious, int) and isinstance(suspicious, int) and malicious == 0 and suspicious == 0:
            verdict = "clean"
        else:
            verdict = "unknown"

        status = attributes.get("last_analysis_status")
        if status is None:
            status = attributes.get("analysis_status")
        if status not in (None, "queued", "in-progress", "completed", "failed"):
            raise VTAPIError(status=None, api_code="api_error")
        if status == "in-progress":
            status = "in_progress"

        return NormalizedReport(
            hashes=hashes,
            file=report_file,
            analysis_status=status,
            statistics=statistics,
            verdict=verdict,
        )

    async def submit_file(self, file: BinaryIO, *, size_bytes: int) -> AnalysisStatus:
        if size_bytes <= DIRECT_UPLOAD_LIMIT:
            await self._before_request()
            try:
                import aiohttp as aiohttp_module
                form = aiohttp_module.FormData()
                form.add_field("file", file, filename="upload.bin")
                response = await self._client.post_async("/files", data=form)
            except (aiohttp.ClientError, TimeoutError, OSError):
                raise UploadResultUnknownError()
            status = getattr(response, "status", None)
            if status in (408, 429) or (isinstance(status, int) and status >= 500):
                raise UploadResultUnknownError()
            payload = await self._raise_for_response(response)
            return self._submission_status(payload)
        return await self._submit_large_file(file)

    def _submission_status(self, payload: dict) -> AnalysisStatus:
        data = payload.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("id"), str):
            raise VTAPIError(status=None, api_code="api_error")
        attributes = data.get("attributes")
        remote_status = attributes.get("status") if isinstance(attributes, dict) else None
        if remote_status == "queued":
            return AnalysisStatus(vt_analysis_id=data["id"], status=AnalysisState.QUEUED)
        raise VTAPIError(status=None, api_code="api_error")

    async def _submit_large_file(self, file: BinaryIO) -> AnalysisStatus:
        await self._before_request()
        try:
            response = await self._client.get_async("/files/upload_url")
        except (aiohttp.ClientError, TimeoutError, OSError):
            raise VTAPIError(status=None, api_code="api_error")
        payload = await self._raise_for_response(response)
        signed_url = payload.get("data")
        if not isinstance(signed_url, str) or not signed_url:
            raise VTAPIError(status=None, api_code="api_error")

        if self._signed_session is None:
            self._signed_session = aiohttp.ClientSession()
        await self._before_request()
        try:
            async with self._signed_session.post(signed_url, data=file, allow_redirects=False) as transfer:
                if transfer.status >= 400:
                    if transfer.status in (408, 429) or transfer.status >= 500:
                        raise UploadResultUnknownError()
                    raise VTAPIError(status=transfer.status, api_code="api_error")
                try:
                    payload = await transfer.json()
                except Exception as exc:
                    raise VTAPIError(status=transfer.status, api_code="api_error") from None
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise UploadResultUnknownError() from None
        if not isinstance(payload, dict):
            raise VTAPIError(status=None, api_code="api_error")
        return self._submission_status(payload)
