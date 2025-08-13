from __future__ import annotations

import argparse
import platform
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from .csv_writer import write_advanced, write_basic
from .indicators import ClassifiedIndicator, classify_indicator
from .settings import load_settings
from .test_cases import TEST_CASES
from .vt_client import VirusTotalClient


OUTPUT_DIR = Path("output/tests")


def _timestamp_host_prefix() -> str:
	stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
	host = platform.node() or "host"
	return f"{stamp}_{host}"


def _classify_all(values: Iterable[str]) -> Tuple[List[ClassifiedIndicator], List[str]]:
	classified: List[ClassifiedIndicator] = []
	unknowns: List[str] = []
	for v in values:
		c = classify_indicator(v)
		if c is None:
			unknowns.append(v)
		else:
			classified.append(c)
	return classified, unknowns


def _run_case(client: VirusTotalClient, case_name: str, indicators: List[str], mode: str) -> Path:
	classified, unknowns = _classify_all(indicators)
	rows_basic: List[Dict[str, str]] = []
	rows_advanced: List[Dict[str, Any]] = []

	for c in classified:
		try:
			resp = client.fetch(c.value, c.type)
			if mode == "basic":
				prev = client.extract_detection_prevalence(resp)
				rows_basic.append({
					"indicator": c.value,
					"type": c.type.value,
					"detection_prevalence": prev,
				})
			else:
				rows_advanced.append({
					"indicator": c.value,
					"type": c.type.value,
					"data": resp.get("data", resp),
				})
		except Exception as exc:
			if mode == "basic":
				rows_basic.append({
					"indicator": c.value,
					"type": c.type.value,
					"detection_prevalence": f"ERROR: {exc}",
				})
			else:
				rows_advanced.append({
					"indicator": c.value,
					"type": c.type.value,
					"data": {"error": str(exc)},
				})

	prefix = _timestamp_host_prefix()
	file = OUTPUT_DIR / f"{prefix}_{case_name}_{mode}.csv"
	if mode == "basic":
		write_basic(rows_basic, file)
	else:
		write_advanced(rows_advanced, file)

	if unknowns:
		print(f"[WARN] Case '{case_name}' skipped unknown indicators: {', '.join(unknowns)}")
	print(f"[OK] Case '{case_name}' ({mode}) -> {file}")
	return file


def _parse_args() -> argparse.Namespace:
	parser = argparse.ArgumentParser(
		description=(
			"Run predefined indicator test cases and export results to CSV (requires VT_API_KEY)."
		)
	)
	parser.add_argument(
		"--mode",
		choices=["basic", "advanced", "both"],
		default="basic",
		help="CSV output mode",
	)
	parser.add_argument(
		"--cases",
		nargs="*",
		help="Specific case names to run (default: all)",
	)
	return parser.parse_args()


def main() -> None:
	args = _parse_args()
	settings = load_settings()
	client = VirusTotalClient(api_key=settings.vt_api_key)

	selected = list(TEST_CASES.keys()) if not args.cases else args.cases
	missing = [c for c in selected if c not in TEST_CASES]
	if missing:
		raise SystemExit(f"Unknown case(s): {', '.join(missing)}\nAvailable: {', '.join(TEST_CASES.keys())}")

	OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

	for case in selected:
		values = TEST_CASES[case]
		if args.mode in {"basic", "both"}:
			_run_case(client, case, values, mode="basic")
		if args.mode in {"advanced", "both"}:
			_run_case(client, case, values, mode="advanced")

	print("Done.")


if __name__ == "__main__":
	main()


