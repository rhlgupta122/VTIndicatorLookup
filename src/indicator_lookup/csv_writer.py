from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set


def _ensure_parent_dir(path: Path) -> None:
	path.parent.mkdir(parents=True, exist_ok=True)


def write_basic(rows: Iterable[Dict[str, str]], output_path: Path) -> None:
	_ensure_parent_dir(output_path)
	with output_path.open("w", newline="", encoding="utf-8") as f:
		writer = csv.DictWriter(f, fieldnames=["indicator", "type", "detection_prevalence"], extrasaction="ignore")
		writer.writeheader()
		for row in rows:
			writer.writerow(row)


def _flatten(prefix: str, value: Any, out: Dict[str, Any]) -> None:
	if isinstance(value, dict):
		for k, v in value.items():
			key = f"{prefix}.{k}" if prefix else str(k)
			__flatten(key, v, out)
	elif isinstance(value, list):
		for idx, item in enumerate(value):
			key = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
			__flatten(key, item, out)
	else:
		out[prefix] = value


# helper indirection to keep mypy/ruff happy for recursion name
__flatten = _flatten


def write_advanced(rows: Iterable[Dict[str, Any]], output_path: Path) -> None:
	# First pass: collect all keys across flattened rows
	flattened_rows: List[Dict[str, Any]] = []
	all_keys: Set[str] = set()
	for row in rows:
		data_obj: Dict[str, Any] = row.get("data", {})  # type: ignore[assignment]
		flat: Dict[str, Any] = {}
		__flatten("", data_obj, flat)
		# Inject prevalence counts (from last_analysis_stats) near the front
		stats = _extract_last_analysis_stats(data_obj)
		flat["indicator"] = row.get("indicator", "")
		flat["type"] = row.get("type", "")
		flat["prevalence_malicious"] = stats.get("malicious", 0)
		flat["prevalence_suspicious"] = stats.get("suspicious", 0)
		flat["prevalence_undetected"] = stats.get("undetected", 0)
		flat["prevalence_harmless"] = stats.get("harmless", 0)
		flat["prevalence_timeout"] = stats.get("timeout", 0)
		total = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless", "timeout"))
		flat["prevalence_total"] = total
		flattened_rows.append(flat)
		all_keys.update(flat.keys())

	# Ensure indicator/type and prevalence columns are first
	prefix = [
		"indicator",
		"type",
		"prevalence_malicious",
		"prevalence_suspicious",
		"prevalence_undetected",
		"prevalence_harmless",
		"prevalence_timeout",
		"prevalence_total",
	]
	ordered = prefix + sorted(k for k in all_keys if k not in set(prefix))

	_ensure_parent_dir(output_path)
	with output_path.open("w", newline="", encoding="utf-8") as f:
		writer = csv.DictWriter(f, fieldnames=ordered, extrasaction="ignore")
		writer.writeheader()
		for flat in flattened_rows:
			writer.writerow(flat)


def _extract_last_analysis_stats(data_obj: Dict[str, Any]) -> Dict[str, int]:
	try:
		attrs = data_obj.get("attributes", {})
		stats = attrs.get("last_analysis_stats", {})
		return {
			"malicious": int(stats.get("malicious", 0)),
			"suspicious": int(stats.get("suspicious", 0)),
			"undetected": int(stats.get("undetected", 0)),
			"harmless": int(stats.get("harmless", 0)),
			"timeout": int(stats.get("timeout", 0)),
		}
	except Exception:
		return {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0, "timeout": 0}
