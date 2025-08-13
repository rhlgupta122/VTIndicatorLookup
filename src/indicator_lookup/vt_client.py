from __future__ import annotations

import base64
import time
import hashlib
from typing import Any, Dict

import requests

from .indicators import IndicatorType


class VirusTotalError(RuntimeError):
	def __init__(self, status_code: int, message: str) -> None:
		super().__init__(f"VirusTotal error {status_code}: {message}")
		self.status_code = status_code
		self.message = message


class VirusTotalNotFoundError(VirusTotalError):
	def __init__(self, message: str) -> None:
		super().__init__(404, message)


class VirusTotalClient:
	BASE_URL = "https://www.virustotal.com/api/v3"

	def __init__(self, api_key: str) -> None:
		self._session = requests.Session()
		self._session.headers.update({
			"x-apikey": api_key,
			"accept": "application/json",
		})

	def _get(self, path: str) -> Dict[str, Any]:
		url = f"{self.BASE_URL}{path}"
		resp = self._session.get(url, timeout=30)
		if resp.status_code == 404:
			raise VirusTotalNotFoundError(resp.text)
		if resp.status_code >= 400:
			raise VirusTotalError(resp.status_code, resp.text)
		return resp.json()

	def _post(self, path: str, data: Dict[str, Any]) -> Dict[str, Any]:
		url = f"{self.BASE_URL}{path}"
		resp = self._session.post(url, data=data, timeout=30)
		if resp.status_code == 404:
			raise VirusTotalNotFoundError(resp.text)
		if resp.status_code >= 400:
			raise VirusTotalError(resp.status_code, resp.text)
		return resp.json()

	def _post_multipart(self, path: str, files: Dict[str, Any]) -> Dict[str, Any]:
		url = f"{self.BASE_URL}{path}"
		resp = self._session.post(url, files=files, timeout=300)
		if resp.status_code == 404:
			raise VirusTotalNotFoundError(resp.text)
		if resp.status_code >= 400:
			raise VirusTotalError(resp.status_code, resp.text)
		return resp.json()

	@staticmethod
	def _encode_url_id(url: str) -> str:
		# VT URL ID is urlsafe base64 of the URL without '=' padding
		encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
		return encoded.rstrip("=")

	def fetch(self, indicator: str, indicator_type: IndicatorType) -> Dict[str, Any]:
		if indicator_type in {IndicatorType.SHA256, IndicatorType.SHA1, IndicatorType.MD5}:
			# For file hashes, do not auto-submit. Surface not-found to caller.
			return self._get(f"/files/{indicator}")
		if indicator_type is IndicatorType.URL:
			url_id = self._encode_url_id(indicator)
			try:
				return self._get(f"/urls/{url_id}")
			except VirusTotalNotFoundError:
				# Submit URL for analysis and wait, then fetch URL object
				analysis = self._post("/urls", {"url": indicator})
				analysis_id = analysis.get("data", {}).get("id", "")
				if analysis_id:
					self._wait_for_analysis(analysis_id)
				# Attempt to fetch URL object again
				return self._get(f"/urls/{url_id}")
		if indicator_type is IndicatorType.DOMAIN:
			return self._get(f"/domains/{indicator}")
		if indicator_type is IndicatorType.IP:
			return self._get(f"/ip_addresses/{indicator}")
		raise ValueError(f"Unsupported indicator type: {indicator_type}")

	def _wait_for_analysis(self, analysis_id: str, timeout_seconds: int = 120, poll_seconds: float = 2.0) -> None:
		"""Poll the analysis endpoint until completed or timeout."""
		deadline = time.time() + timeout_seconds
		while True:
			resp = self._get(f"/analyses/{analysis_id}")
			status = resp.get("data", {}).get("attributes", {}).get("status")
			if status == "completed":
				return
			if time.time() >= deadline:
				return
			time.sleep(poll_seconds)

	def upload_file(self, file_name: str, file_bytes: bytes) -> Dict[str, Any]:
		"""Upload a file for analysis, wait for completion, then return the file object by SHA256."""
		sha256 = hashlib.sha256(file_bytes).hexdigest()
		analysis = self._post_multipart("/files", {"file": (file_name, file_bytes)})
		analysis_id = analysis.get("data", {}).get("id", "")
		if analysis_id:
			self._wait_for_analysis(analysis_id)
		# Try to fetch file object by sha256
		try:
			return self._get(f"/files/{sha256}")
		except VirusTotalError:
			# Fallback to returning the analysis object
			return analysis

	@staticmethod
	def extract_detection_prevalence(response: Dict[str, Any]) -> str:
		"""Return 'malicious+suspicious/total' if last_analysis_stats is available, else 'N/A'."""
		try:
			attrs = response["data"]["attributes"]
			stats: Dict[str, int] = attrs.get("last_analysis_stats", {})  # type: ignore[assignment]
			mal = int(stats.get("malicious", 0))
			susp = int(stats.get("suspicious", 0))
			undetected = int(stats.get("undetected", 0))
			harmless = int(stats.get("harmless", 0))
			timeout = int(stats.get("timeout", 0))
			total = mal + susp + undetected + harmless + timeout
			return f"{mal + susp}/{total}" if total > 0 else "N/A"
		except Exception:
			return "N/A"
