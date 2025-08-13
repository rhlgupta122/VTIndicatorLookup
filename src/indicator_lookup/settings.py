from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Final

from dotenv import load_dotenv
from pydantic import BaseModel, ValidationError


class Settings(BaseModel):
	"""Application settings validated by Pydantic.

	Attributes:
		vt_api_key: VirusTotal API key string.
	"""

	vt_api_key: str


def load_settings() -> Settings:
	"""Load settings from environment variables (optionally `.env`).

	Returns:
		Settings: Validated settings.

	Raises:
		ValueError: If required environment variables are missing or invalid.
	"""

	# Load from .env if present
	load_dotenv()
	api_key: Final[str | None] = os.getenv("VT_API_KEY")
	if not api_key:
		raise ValueError(
			"Missing VT_API_KEY. Set the environment variable or define it in a .env file in the project root."
		)
	try:
		return Settings(vt_api_key=api_key)
	except ValidationError as exc:
		raise ValueError(f"Invalid settings: {exc}") from exc
