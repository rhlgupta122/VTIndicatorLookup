from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from urllib.parse import urlparse


class IndicatorType(str, Enum):
	SHA256 = "sha256"
	SHA1 = "sha1"
	MD5 = "md5"
	URL = "url"
	DOMAIN = "domain"
	IP = "ip"


@dataclass(frozen=True)
class ClassifiedIndicator:
	value: str
	type: IndicatorType


_MD5_RE = re.compile(r"^[A-Fa-f0-9]{32}$")
_SHA1_RE = re.compile(r"^[A-Fa-f0-9]{40}$")
_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
_DOMAIN_RE = re.compile(
	r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\.?$"
)


def _looks_like_url(text: str) -> bool:
	parsed = urlparse(text)
	if parsed.scheme in {"http", "https"} and bool(parsed.netloc):
		return True
	# Heuristic: treat 'www.example.com/...' as URL
	return text.lower().startswith("www.") and "/" in text


def classify_indicator(text: str) -> Optional[ClassifiedIndicator]:
	"""Classify a single indicator string into a supported type.

	Returns None if the value does not match any supported indicator pattern.
	"""

	value = text.strip()
	if not value:
		return None

	if _SHA256_RE.fullmatch(value):
		return ClassifiedIndicator(value=value, type=IndicatorType.SHA256)
	if _SHA1_RE.fullmatch(value):
		return ClassifiedIndicator(value=value, type=IndicatorType.SHA1)
	if _MD5_RE.fullmatch(value):
		return ClassifiedIndicator(value=value, type=IndicatorType.MD5)

	# IP (IPv4/IPv6)
	try:
		ipaddress.ip_address(value)
		return ClassifiedIndicator(value=value, type=IndicatorType.IP)
	except ValueError:
		pass

	# URL vs domain
	if _looks_like_url(value):
		return ClassifiedIndicator(value=value, type=IndicatorType.URL)
	if _DOMAIN_RE.fullmatch(value):
		return ClassifiedIndicator(value=value, type=IndicatorType.DOMAIN)

	return None
