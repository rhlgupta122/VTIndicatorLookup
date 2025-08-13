from __future__ import annotations

import platform
import threading
from datetime import datetime
from pathlib import Path
from tkinter import BOTH, END, DISABLED, NORMAL, ttk, messagebox, Text, StringVar, filedialog
import csv
import tkinter as tk
from typing import Any, Dict, List

from .csv_writer import write_advanced, write_basic
from .indicators import ClassifiedIndicator, IndicatorType, classify_indicator
from .settings import load_settings
from .vt_client import VirusTotalClient, VirusTotalNotFoundError
import zipfile
import io


OUTPUT_DIR = Path("output")


def _timestamp_host_filename() -> str:
	stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
	host = platform.node() or "host"
	return f"{stamp}_{host}.csv"


def _parse_inputs(raw: str) -> List[str]:
	values = [v.strip() for v in raw.split(",")]
	return [v for v in values if v]


class App(tk.Tk):
	def __init__(self) -> None:
		super().__init__()
		self.title("Indicator Lookup")
		self.geometry("720x480")

		self.mode_var = StringVar(value="basic")

		# Input label
		label = ttk.Label(self, text="Enter comma-separated indicators (hash, URL, domain, IP):")
		label.pack(padx=10, pady=(10, 0), anchor="w")

		# Text input
		self.text = Text(self, height=8, wrap="word")
		self.text.pack(fill=BOTH, expand=False, padx=10, pady=10)

		# Mode selection
		mode_frame = ttk.Frame(self)
		mode_frame.pack(padx=10, pady=5, anchor="w")
		basic_rb = ttk.Radiobutton(mode_frame, text="Basic", variable=self.mode_var, value="basic")
		adv_rb = ttk.Radiobutton(mode_frame, text="Advanced", variable=self.mode_var, value="advanced")
		basic_rb.pack(side="left", padx=(0, 10))
		adv_rb.pack(side="left")

		# Submit button
		self.submit_btn = ttk.Button(self, text="Submit Indicators", command=self.on_submit)
		self.submit_btn.pack(pady=10)

		# File submit button
		self.file_btn = ttk.Button(self, text="Submit File...", command=self.on_submit_file)
		self.file_btn.pack(pady=0)

		# CSV submit button
		self.csv_btn = ttk.Button(self, text="Submit CSV...", command=self.on_submit_csv)
		self.csv_btn.pack(pady=0)


		# Output table with scrollbars
		output_frame = ttk.Frame(self)
		output_frame.pack(fill=BOTH, expand=True, padx=10, pady=(10, 10))
		sx = ttk.Scrollbar(output_frame, orient="horizontal")
		sy = ttk.Scrollbar(output_frame, orient="vertical")
		self.output_tree = ttk.Treeview(output_frame, show="headings", xscrollcommand=sx.set, yscrollcommand=sy.set)
		sx.config(command=self.output_tree.xview)
		sy.config(command=self.output_tree.yview)
		self.output_tree.grid(row=0, column=0, sticky="nsew")
		sy.grid(row=0, column=1, sticky="ns")
		sx.grid(row=1, column=0, sticky="ew")
		output_frame.rowconfigure(0, weight=1)
		output_frame.columnconfigure(0, weight=1)

		# Status label
		self.status = ttk.Label(self, text="")
		self.status.pack(padx=10, pady=(0, 10), anchor="w")

		# Initialize with empty columns
		self._setup_tree(["indicator", "type", "detection_prevalence"])

	def on_submit(self) -> None:
		self.submit_btn.config(state=DISABLED)
		self.status.config(text="Processing...")
		self.after(50, self._run_in_thread)

	def _run_in_thread(self) -> None:
		threading.Thread(target=self._process, daemon=True).start()

	def _run_file_in_thread(self, path: str) -> None:
		threading.Thread(target=lambda: self._process_file(path), daemon=True).start()

	def _run_csv_in_thread(self, path: str) -> None:
		threading.Thread(target=lambda: self._process_csv(path), daemon=True).start()

	def _process(self) -> None:
		try:
			settings = load_settings()
		except Exception as exc:
			self._finish_with_error(str(exc))
			return

		client = VirusTotalClient(api_key=settings.vt_api_key)

		raw = self.text.get("1.0", END)
		inputs = _parse_inputs(raw)
		if not inputs:
			self._finish_with_error("Please enter at least one indicator.")
			return

		classified: List[ClassifiedIndicator] = []
		unknowns: List[str] = []
		for value in inputs:
			c = classify_indicator(value)
			if c is None:
				unknowns.append(value)
			else:
				classified.append(c)

		mode = self.mode_var.get()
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
					rows_advanced.append(self._build_advanced_row(c.value, c.type.value, resp))
			except VirusTotalNotFoundError:
				label = "FILE_NOT_FOUND" if c.type in {IndicatorType.SHA256, IndicatorType.SHA1, IndicatorType.MD5} else "NOT_FOUND"
				if mode == "basic":
					rows_basic.append({
						"indicator": c.value,
						"type": c.type.value,
						"detection_prevalence": label,
					})
				else:
					rows_advanced.append(self._build_advanced_row(c.value, c.type.value, {"data": {"attributes": {"last_analysis_stats": {}}}}))
			except Exception as exc:
				# Include an error row for visibility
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

		filename = _timestamp_host_filename()
		output_path = OUTPUT_DIR / filename
		try:
			if mode == "basic":
				write_basic(rows_basic, output_path)
			else:
				write_advanced(rows_advanced, output_path)
		except Exception as exc:
			self._finish_with_error(f"Failed to write CSV: {exc}")
			return

		msg = f"Saved results to: {output_path}"
		if unknowns:
			msg += f"\nSkipped unknown indicators: {', '.join(unknowns)}"
		# Update table view
		if mode == "basic":
			self._display_basic_rows(rows_basic)
		else:
			self._display_advanced_rows(rows_advanced)
		self._finish_success(msg)

	def on_submit_file(self) -> None:
		path = filedialog.askopenfilename(title="Select file to submit to VirusTotal")
		if not path:
			return
		self.submit_btn.config(state=DISABLED)
		self.file_btn.config(state=DISABLED)
		self.csv_btn.config(state=DISABLED)
		self.status.config(text=f"Submitting file: {path}")
		self.after(50, lambda: self._run_file_in_thread(path))

	def _process_file(self, path: str) -> None:
		try:
			settings = load_settings()
		except Exception as exc:
			self._finish_with_error(str(exc))
			return

		client = VirusTotalClient(api_key=settings.vt_api_key)

		try:
			p = Path(path)
			files_to_submit: list[tuple[str, bytes]] = []
			if zipfile.is_zipfile(p):
				with zipfile.ZipFile(p, 'r') as zf:
					# Try without password first, then with 'infected'
					pw_list = [None, b'infected']
					for name in zf.namelist():
						for pw in pw_list:
							try:
								data = zf.read(name, pwd=pw)
								files_to_submit.append((name, data))
								break
							except RuntimeError:
								continue
						else:
							# None of the passwords worked for this entry
							self._finish_with_error(f"Failed to extract '{name}' from ZIP (wrong/unknown password)")
							return
			else:
				files_to_submit.append((p.name, p.read_bytes()))

			mode = self.mode_var.get()
			rows_basic: List[Dict[str, str]] = []
			rows_advanced: List[Dict[str, Any]] = []
			for fname, data in files_to_submit:
				try:
					resp = client.upload_file(fname, data)
					if mode == "basic":
						prev = client.extract_detection_prevalence(resp)
						rows_basic.append({
							"indicator": fname,
							"type": "file",
							"detection_prevalence": prev,
						})
					else:
						rows_advanced.append(self._build_advanced_row(fname, "file", resp))
				except Exception as exc:
					if mode == "basic":
						rows_basic.append({
							"indicator": fname,
							"type": "file",
							"detection_prevalence": f"ERROR: {exc}",
						})
					else:
						rows_advanced.append(self._build_advanced_row(fname, "file", {"data": {"attributes": {"last_analysis_stats": {}}}}))

			filename = _timestamp_host_filename()
			output_path = OUTPUT_DIR / filename
			try:
				if mode == "basic":
					write_basic(rows_basic, output_path)
				else:
					write_advanced(rows_advanced, output_path)
			except Exception as exc:
				self._finish_with_error(f"Failed to write CSV: {exc}")
				return

			# Update table view
			if mode == "basic":
				self._display_basic_rows(rows_basic)
			else:
				self._display_advanced_rows(rows_advanced)
			self._finish_success(f"Submitted file(s). Saved results to: {output_path}")
		except Exception as exc:
			self._finish_with_error(str(exc))

	def on_submit_csv(self) -> None:
		path = filedialog.askopenfilename(title="Select CSV with indicators", filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
		if not path:
			return
		self.submit_btn.config(state=DISABLED)
		self.file_btn.config(state=DISABLED)
		self.csv_btn.config(state=DISABLED)
		self.status.config(text=f"Submitting indicators from CSV: {path}")
		self.after(50, lambda: self._run_csv_in_thread(path))

	def _process_csv(self, path: str) -> None:
		try:
			settings = load_settings()
		except Exception as exc:
			self._finish_with_error(str(exc))
			return

		client = VirusTotalClient(api_key=settings.vt_api_key)

		# Read indicators from CSV
		indicators: List[str] = []
		try:
			with open(path, newline="", encoding="utf-8") as f:
				reader = csv.reader(f)
				head = next(reader, None)
				if head is None:
					raise ValueError("Empty CSV")
				# If header includes 'indicator' or 'value', use that column; else use first column
				use_idx = 0
				for idx, name in enumerate(head):
					if str(name).strip().lower() in {"indicator", "value"}:
						use_idx = idx
						break
				if head:
					for row in reader:
						if not row:
							continue
						val = str(row[use_idx]).strip()
						if val:
							indicators.append(val)
		except Exception:
			self._finish_with_error("Failed to read CSV; ensure it has an 'indicator' column or values in the first column.")
			return

		# Reuse indicator processing flow
		raw = ",".join(indicators)
		self.text.delete("1.0", END)
		self.text.insert("1.0", raw)
		self._process()

	def _setup_tree(self, columns: List[str]) -> None:
		# Reset columns and headings
		for col in self.output_tree["columns"]:
			self.output_tree.heading(col, text="")
			self.output_tree.column(col, width=0)
		self.output_tree["columns"] = columns
		for col in columns:
			self.output_tree.heading(col, text=col)
			self.output_tree.column(col, width=140, anchor="w", stretch=True)

	def _clear_tree(self) -> None:
		for item in self.output_tree.get_children():
			self.output_tree.delete(item)

	def _display_basic_rows(self, rows: List[Dict[str, str]]) -> None:
		columns = ["indicator", "type", "detection_prevalence"]
		self._setup_tree(columns)
		self._clear_tree()
		for row in rows:
			values = [row.get(col, "") for col in columns]
			self.output_tree.insert("", "end", values=values)

	def _build_advanced_row(self, indicator: str, itype: str, resp: Dict[str, Any]) -> Dict[str, Any]:
		attrs = resp.get("data", {}).get("attributes", {}) if isinstance(resp, dict) else {}
		stats: Dict[str, int] = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
		return {
			"indicator": indicator,
			"type": itype,
			"prevalence_malicious": int(stats.get("malicious", 0) or 0),
			"prevalence_suspicious": int(stats.get("suspicious", 0) or 0),
			"prevalence_undetected": int(stats.get("undetected", 0) or 0),
			"prevalence_harmless": int(stats.get("harmless", 0) or 0),
			"prevalence_timeout": int(stats.get("timeout", 0) or 0),
			"prevalence_total": int(stats.get("malicious", 0) or 0)
				+ int(stats.get("suspicious", 0) or 0)
				+ int(stats.get("undetected", 0) or 0)
				+ int(stats.get("harmless", 0) or 0)
				+ int(stats.get("timeout", 0) or 0),
			"data": resp.get("data", resp),
		}

	def _display_advanced_rows(self, rows: List[Dict[str, Any]]) -> None:
		columns = [
			"indicator",
			"type",
			"prevalence_malicious",
			"prevalence_suspicious",
			"prevalence_undetected",
			"prevalence_harmless",
			"prevalence_timeout",
			"prevalence_total",
		]
		self._setup_tree(columns)
		self._clear_tree()
		for row in rows:
			values = [str(row.get(col, "")) for col in columns]
			self.output_tree.insert("", "end", values=values)

	def _finish_with_error(self, message: str) -> None:
		self.after(0, lambda: self._finish(message, error=True))

	def _finish_success(self, message: str) -> None:
		self.after(0, lambda: self._finish(message, error=False))

	def _finish(self, message: str, error: bool) -> None:
		self.submit_btn.config(state=NORMAL)
		self.status.config(text="")
		if error:
			messagebox.showerror("Indicator Lookup", message)
		else:
			messagebox.showinfo("Indicator Lookup", message)


def main() -> None:
	app = App()
	app.mainloop()


if __name__ == "__main__":
	main()
