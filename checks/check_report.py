#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
LazyAWS - Report Builder (Excel)

- Reads RawData/*.json produced by other modules (S3/IAM/Lambda/EC2/Exposure/etc.)
- Builds one Excel file (Reports/LazyAWS_Report.xlsx) with separate sheets
- Status column shows severity (Critical/High/Medium/Low/OK/N/A)
- CLI request/response pulled from Aux.api_trace (or synthesized)
"""

from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aws_common import redact_data

# prefer package-relative import
try:
    from .report_severity import infer_check_code, severity_for, get_outcome, strip_ansi
except ImportError:
    from report_severity import infer_check_code, severity_for, get_outcome, strip_ansi  # type: ignore

# -------------------- utils --------------------

def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def ensure_dirs():
    Path("Reports").mkdir(parents=True, exist_ok=True)
    Path("RawData").mkdir(parents=True, exist_ok=True)

def load_json_files() -> List[Tuple[str, Dict[str, Any]]]:
    files = sorted(glob.glob("RawData/*.json"))
    out: List[Tuple[str, Dict[str, Any]]] = []
    for p in files:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object")
            if str(get_meta(data).get("Service", "")).lower() != "report":
                out.append((p, redact_data(data)))
        except (OSError, ValueError) as exc:
            out.append((p, {"Meta": {"Service": "Coverage", "Target": Path(p).name},
                "Findings": [{"Check": "REPORT-ERR Unreadable source artifact", "StatusPlain": "UNKNOWN",
                              "Details": str(exc), "Recommendation": "Regenerate the source artifact."}]}))
    return out

def get_findings(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    # try common keys first
    for key in ("Findings", "findings", "Rows", "rows", "Checks", "checks"):
        v = doc.get(key)
        if isinstance(v, list):
            return v
    # nested under Report/Data
    for key in ("Report", "Data", "data"):
        v = doc.get(key)
        if isinstance(v, dict):
            for k2 in ("Findings", "findings", "Rows", "rows", "Checks", "checks"):
                v2 = v.get(k2)
                if isinstance(v2, list):
                    return v2
    return []

def get_meta(doc: Dict[str, Any]) -> Dict[str, Any]:
    for key in ("meta", "Meta"):
        v = doc.get(key)
        if isinstance(v, dict):
            return v
    return {}

def group_by_service(items: List[Tuple[str, Dict[str, Any]]]) -> Dict[str, List[Tuple[str, Dict[str, Any]]]]:
    groups: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    for path, data in items:
        svc = get_meta(data).get("Service") or infer_service_from_filename(path)
        groups.setdefault(str(svc), []).append((path, data))
    return groups

def infer_service_from_filename(path: str) -> str:
    name = Path(path).name.lower()
    if name.startswith("s3_"): return "S3"
    if name.startswith("iam_"): return "IAM"
    if name.startswith("lambda_"): return "Lambda"
    if name.startswith("ec2_"): return "EC2"
    if name.startswith("exposure_"): return "Exposure"
    return "Unknown"

def extract_api_list_from_check(check_text: str) -> List[str]:
    if not check_text:
        return []
    api_line = None
    for line in str(check_text).splitlines():
        if line.strip().startswith("API:"):
            api_line = line
    if not api_line:
        return []
    raw = api_line.split("API:", 1)[1].strip()
    if not raw or raw.upper() == "N/A":
        return []
    toks = [t.strip() for t in raw.split("/") if t.strip()]
    norm = []
    for t in toks:
        t = re.sub(r"\s+", "", t)
        if ":" in t:
            svc, op = t.split(":", 1)
            op = re.sub(r"\(.*?\)", "", op)
            norm.append(f"{svc}:{op}".lower())
        else:
            t = re.sub(r"\(.*?\)", "", t)
            norm.append(t.lower())
    return norm

def api_trace_from_json(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    for key in ("api_trace", "ApiTrace", "CliTrace"):
        if isinstance(doc.get(key), list):
            return doc[key]  # type: ignore
    aux = doc.get("aux", {}) or doc.get("Aux", {}) or {}
    for key in ("api_trace", "ApiTrace", "CliTrace"):
        if isinstance(aux.get(key), list):
            return aux[key]  # type: ignore
    return []

def to_kebab(op_name: str) -> str:
    s = re.sub(r'(?<!^)(?=[A-Z])', '-', op_name).lower()
    return s.replace('--', '-')

def render_cli_from_trace_item(item: Dict[str, Any]) -> Tuple[str, str]:
    """
    Return (cli_request, cli_response) strings for a trace item.
    Prefer human-ready 'aws_cli'/'aws_cli_output' if present.
    Also support 'request_str'/'response_str' overrides.
    Else synthesize from service/operation/request.
    """
    item = redact_data(item)
    if item.get("cli_request") or item.get("cli_response"):
        return (
            strip_ansi(str(item.get("cli_request", "")).strip()),
            strip_ansi(str(item.get("cli_response", "")).strip()),
        )
    # explicit text fields first
    if item.get("request_str") or item.get("response_str"):
        return (
            strip_ansi(str(item.get("request_str", "")).strip()),
            strip_ansi(str(item.get("response_str", "")).strip()),
        )
    # preformatted aws_cli if present
    if item.get("aws_cli") or item.get("aws_cli_output"):
        return (
            strip_ansi(str(item.get("aws_cli", "")).strip()),
            strip_ansi(str(item.get("aws_cli_output", "")).strip()),
        )

    service = str(item.get("service", "")).lower()
    operation = str(item.get("operation", "")).strip()
    params = item.get("request", {}) or item.get("params", {}) or {}

    if service and operation:
        op_kebab = to_kebab(operation)
        req = f"aws {service} {op_kebab} --cli-input-json '{json.dumps(params, separators=(',',':'))}'"
    else:
        req = json.dumps(params)

    resp = item.get("response")
    if resp is None:
        out = ""
    else:
        out = json.dumps(resp, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(out) > 4000:
            out = out[:4000] + "... [truncated]"
    return (req, out)

def filter_trace_by_api(check_text: str, api_trace: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    wanted = set(extract_api_list_from_check(check_text))
    if not wanted:
        return []
    out = []
    for it in api_trace:
        svc = str(it.get("service", "")).lower()
        op = str(it.get("operation", ""))
        if any(fnmatchcase(f"{svc}:{op}".lower(), pattern) for pattern in wanted):
            out.append(it)
    return out

def join_multiline(items: List[str], limit: int = 10) -> str:
    if not items:
        return ""
    sliced = items[:limit]
    text = "\n\n".join(sliced)
    if len(items) > limit:
        text += f"\n\n... {len(items)-limit} more ..."
    return text

SEV_COLORS = {
    "Critical": "FF3D3D","High":"FF9900","Medium":"FFC000","Low":"92D050","OK":"A9D08E","N/A":"D0CECE","Unknown":"D0CECE",
}

def style_sheet(ws):
    ws.freeze_panes = "A2"
    hdr_font = Font(bold=True)
    for cell in ws[1]:
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    widths = {
        1: 32, 2: 16, 3: 16, 4: 24, 5: 45, 6: 12,
        7: 60, 8: 50, 9: 60, 10: 60, 11: 18,
    }
    for col, w in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = w

def apply_severity_fill(cell, severity: str):
    color = SEV_COLORS.get(severity)
    if color:
        cell.fill = PatternFill(start_color=color, end_color=color, fill_type="solid")
    cell.alignment = Alignment(wrap_text=True, vertical="top")

# -------------------- sheet builder --------------------

def build_sheet(wb: Workbook, title: str, docs: List[Tuple[str, Dict[str, Any]]]) -> int:
    ws = wb.create_sheet(title)
    ws.append([
        "Resource", "Region", "Profile", "Time (UTC)", "Check", "Status",
        "Details", "Recommendation", "CLI request(s)", "CLI response(s)",
        "Account",
    ])
    style_sheet(ws)
    rows_written = 0
    completed_checks = 0

    for _, doc in docs:
        doc = redact_data(doc)
        meta = get_meta(doc)
        findings = get_findings(doc)
        trace = api_trace_from_json(doc)
        if not isinstance(findings, list):
            continue

        for f in findings:
            outcome = get_outcome(f)  # normalized OK/WARN/BAD/N/A
            if outcome in ("OK", "WARN", "BAD"):
                completed_checks += 1
            if outcome in ("OK","N/A","INFO",""):
                continue  # show only failed/problematic

            check_text = f.get("Check", "") or f.get("check", "")
            code = infer_check_code(check_text)
            severity = severity_for(code, f)

            filtered = filter_trace_by_api(check_text, trace)
            reqs, ress = [], []
            for it in filtered:
                r_cli, r_out = render_cli_from_trace_item(it)
                if r_cli: reqs.append(r_cli)
                if r_out: ress.append(r_out)

            ws.append([
                meta.get("Target", ""),
                meta.get("Region", ""),
                meta.get("Profile", ""),
                meta.get("TimeUTC", ""),
                check_text,
                severity,
                strip_ansi(f.get("Details", "") or f.get("details","")),
                strip_ansi(f.get("Recommendation", "") or f.get("recommendation","")),
                join_multiline(reqs, 8),
                join_multiline(ress, 8),
                meta.get("AccountId", "unknown"),
            ])
            apply_severity_fill(ws.cell(row=ws.max_row, column=6), severity)
            for c in range(1, 12):
                cell = ws.cell(row=ws.max_row, column=c)
                if isinstance(cell.value, str):
                    cell.data_type = "s"
                cell.alignment = Alignment(wrap_text=True, vertical="top")
            rows_written += 1

    if rows_written == 0:
        status = "OK" if completed_checks else "Unknown"
        ws.append(["(no failed findings in completed checks)" if completed_checks else "(no completed checks in source data)",
                   "", "", "", "", status, "", "", "", "", ""])
        apply_severity_fill(ws.cell(row=ws.max_row, column=6), status)
    return rows_written

def build_summary_sheet(wb: Workbook, message: str):
    ws = wb.create_sheet("Summary")
    ws.append(["Status", "Details"])
    ws.append(["Unknown", message])
    ws.column_dimensions["A"].width = 16
    ws.column_dimensions["B"].width = 80
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    apply_severity_fill(ws.cell(row=2, column=1), "Unknown")
    ws.cell(row=2, column=2).alignment = Alignment(wrap_text=True, vertical="top")

# -------------------- main/report --------------------

def analyze(args):
    ensure_dirs()
    out_path = getattr(args, "out", None) or "Reports/LazyAWS_Report.xlsx"
    items = load_json_files()
    groups = group_by_service(items)

    wb = Workbook()
    wb.remove(wb.active)

    order = ["S3","IAM","Lambda","EC2","Exposure","Unknown"]
    counts = {}

    if not items:
        build_summary_sheet(wb, "No RawData JSON artifacts found. Run one or more checks before building a findings report.")
    else:
        for svc in order:
            docs = groups.get(svc, [])
            if not docs:
                continue
            rows = build_sheet(wb, svc, docs)
            counts[svc] = {"files": len(docs), "rows": rows}
        # any other services not in order
        for svc, docs in groups.items():
            if svc in order or not docs:
                continue
            rows = build_sheet(wb, svc, docs)
            counts[svc] = {"files": len(docs), "rows": rows}

        if not wb.sheetnames:
            build_summary_sheet(wb, "RawData files were present, but no readable LazyAWS findings were found.")

    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)
    for svc, st in counts.items():
        print(f"[{svc}] files={st['files']} rows={st['rows']}")
    print(f"[+] Saved Excel report to: {out_path}")

    meta = {"Service":"Report","Target":"Excel","Region":"—","Profile":getattr(args,"profile",None) or "default","TimeUTC":iso_now()}
    findings = [{"Check":"REPORT-001 Build Excel\nScope: Local\nAPI: N/A","Status":"OK","StatusPlain":"OK","Details":f"Saved to {Path(out_path).name}","Recommendation":"N/A"}]
    aux = {"output": out_path, "counts": counts}
    return meta, findings, aux

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="LazyAWS - Build Excel Report from RawData/")
    ap.add_argument("--out", default="Reports/LazyAWS_Report.xlsx", help="Output XLSX path")
    ap.add_argument("--profile", default=None, help="(for header only)")
    ap.add_argument("--region", default=None, help="(unused; header only)")
    args = ap.parse_args()
    from aws_common import run_check
    run_check(analyze, args)
