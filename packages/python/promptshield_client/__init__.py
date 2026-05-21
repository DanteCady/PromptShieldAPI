"""Official PromptShield Python client (minimal)."""

from __future__ import annotations

from typing import Any, Optional

import httpx


class PromptShieldClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def scan(self, prompt: str, **kwargs: Any) -> dict[str, Any]:
        payload = {"prompt": prompt, **kwargs}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(
                f"{self.base_url}/v1/scan",
                json=payload,
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    def scan_output(self, prompt: str, **kwargs: Any) -> dict[str, Any]:
        payload = {"prompt": prompt, **kwargs}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(
                f"{self.base_url}/v1/scan/output",
                json=payload,
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    def scan_batch(self, prompts: list[str], **kwargs: Any) -> dict[str, Any]:
        payload = {"prompts": prompts, **kwargs}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(
                f"{self.base_url}/v1/scan/batch",
                json=payload,
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    def should_block(self, result: dict[str, Any]) -> bool:
        return result.get("decision") == "block"
