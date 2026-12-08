#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Common helpers for LazyAWS modules:
- get_session(profile, region)
- get_traced_client(session, service, api_trace, profile, region)
- run_check(analyze_fn, args) -> prints table, saves RawData JSON (one-per-target)
- push_trace(trace, service, operation, cli_request, response)  # лишаю для сумісності
- легкий рендер таблиць з автопереносом
"""

from __future__ import annotations

import os
import re
import json
import textwrap
import shutil
import hashlib
import shlex
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Callable

import boto3
from botocore.config import Config
from botocore.paginate import Paginator
from botocore.exceptions import BotoCoreError, ClientError

AWS_READ_ERRORS = (BotoCoreError, ClientError)

# ------------------------------ UI constants ------------------------------

RESET = "\033[0m"
OK   = "\033[32m✓\033[0m"   # green
WARN = "\033[33m!\033[0m"   # yellow
BAD  = "\033[31m✗\033[0m"   # red
NA   = "\033[90m—\033[0m"   # gray

ANSI_RE = re.compile(r"\x1B\[[0-9;]*[mK]")

RAW_DIR = Path("RawData")
RAW_DIR.mkdir(exist_ok=True)

def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except Exception:
        return default

DEFAULT_CLIENT_CONFIG = Config(
    connect_timeout=_env_int("LAZYAWS_CONNECT_TIMEOUT", 10),
    read_timeout=_env_int("LAZYAWS_READ_TIMEOUT", 30),
    retries={
        "max_attempts": _env_int("LAZYAWS_MAX_ATTEMPTS", 2),
        "mode": os.environ.get("LAZYAWS_RETRY_MODE", "standard"),
    },
)

# ------------------------------ Helpers ------------------------------

def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def strip_ansi(s: str) -> str:
    if not isinstance(s, str):
        return s
    return ANSI_RE.sub("", s)

def sanitize_target(val: Optional[str]) -> str:
    if not val:
        return "none"
    s = str(val)
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", s)
    s = s.strip("-._")
    return s or "none"

def safe_json_dumps(obj: Any) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, indent=2, default=str)
    except Exception:
        return json.dumps(str(obj), ensure_ascii=False, indent=2)

def get_session(profile: Optional[str] = None, region: Optional[str] = None):
    """Return a boto3.Session honoring the profile."""
    if profile:
        return boto3.Session(profile_name=profile, region_name=region)
    return boto3.Session(region_name=region)


def get_account_id(session, api_trace: list, profile=None):
    try:
        return get_traced_client(session, "sts", api_trace, profile).get_caller_identity().get("Account")
    except (BotoCoreError, ClientError):
        return None


def is_missing(exc, *codes):
    return isinstance(exc, ClientError) and exc.response.get("Error", {}).get("Code") in codes


_SENSITIVE_KEY = re.compile(r"secret|password|token|private.?key|access.?key|authorization|credential", re.I)


def redact_data(value, key=""):
    """Keep evidence metadata while removing credentials and executable payloads."""
    if key.lower() == "variables" and isinstance(value, dict):
        return {name: "[REDACTED]" for name in value}
    if _SENSITIVE_KEY.search(key) or key.lower() == "userdata":
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact_data(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_data(v) for v in value]
    if isinstance(value, str):
        if key in ("cli_response", "response_str", "aws_cli_output"):
            try:
                return safe_json_dumps(redact_data(json.loads(value)))
            except (ValueError, TypeError):
                pass
        if "X-Amz-Signature=" in value or "X-Amz-Security-Token=" in value:
            return "[REDACTED signed URL]"
        value = re.sub(r"(?:AKIA|ASIA)[A-Z0-9]{16}", "[REDACTED]", value)
        value = re.sub(r"-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----",
                       "[REDACTED private key]", value, flags=re.S)
    return value

# ---------- CLI helpers for tracing ----------

_CAMEL_BOUNDARY = re.compile(r"(?<!^)(?=[A-Z])")

def camel_to_kebab(s: str) -> str:
    # "InstanceIds" -> "instance-ids"; "MaxItems" -> "max-items"
    if not s:
        return ""
    # якщо є підкреслення — це вже snake_case
    if "_" in s:
        return s.replace("_", "-").lower()
    parts = _CAMEL_BOUNDARY.split(s)
    return "-".join(p.lower() for p in parts if p)

def _format_cli_args(kwargs: Dict[str, Any]) -> str:
    parts = []
    for k, v in (kwargs or {}).items():
        flag = "--" + camel_to_kebab(k)
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            sv = " ".join(str(x) for x in v)
            parts.append(f"{flag} {sv}")
        elif isinstance(v, (dict,)):
            parts.append(f"{flag} '{json.dumps(v, ensure_ascii=False)}'")
        else:
            parts.append(f"{flag} {v}")
    return " ".join(parts)

def push_trace(trace_list: list, service: str, operation: str, request_cli: str, response: Any):
    """
    Append CLI-like request/response to a shared trace list.
    - response may be dict/list/str; we stringify safely.
    """
    response = redact_data(response)
    try:
        if not isinstance(response, str):
            resp_str = json.dumps(response, ensure_ascii=False, indent=2, default=str)
        else:
            resp_str = response
    except Exception:
        resp_str = str(response)

    trace_list.append({
        "service": service,
        "operation": operation,
        "api": f"{service}:{operation}",
        "cli_request": redact_data(request_cli),
        "cli_response": resp_str,
    })

class _TracedClientProxy:
    """
    Wraps a boto3 client; any method call is logged as CLI-like into api_trace.
    """
    def __init__(self, client, service: str, api_trace: list, profile: Optional[str], region: Optional[str]):
        self._client = client
        self._service = service
        self._trace = api_trace
        self._profile = profile or "default"
        self._region = region

    def __getattr__(self, name: str) -> Callable[..., Any]:
        orig = getattr(self._client, name)
        if not callable(orig):
            return orig

        operations = self._client.meta.method_to_api_mapping
        if name not in operations:
            return orig
        op_api = operations[name]
        op_cli = name.replace("_", "-")

        def wrapper(*args, **kwargs):
            # args (positional) рідко використовуються; намагаємось логувати kwargs
            cli_args = "--cli-input-json " + shlex.quote(json.dumps(redact_data(kwargs), default=str))
            region_part = f" --region {self._region}" if self._region else ""
            cmd = f"aws {self._service} {op_cli} {cli_args}{region_part} --profile {shlex.quote(self._profile)}".strip()
            try:
                resp = orig(*args, **kwargs)
                push_trace(self._trace, self._service, op_api, cmd, resp)
                return resp
            except Exception as e:
                push_trace(self._trace, self._service, op_api, cmd, f"ERROR: {e}")
                self._trace[-1]["error"] = True
                self._trace[-1]["error_code"] = (e.response.get("Error", {}).get("Code")
                                                if isinstance(e, ClientError) else type(e).__name__)
                raise
        return wrapper

    def get_paginator(self, operation_name):
        original = self._client.get_paginator(operation_name)
        # Reuse botocore's pagination model with the traced API method for every page.
        return Paginator(getattr(self, operation_name), original._pagination_cfg, original._model)

def get_traced_client(session, service: str, api_trace: list, profile: Optional[str] = None, region: Optional[str] = None):
    client_kwargs = {"config": DEFAULT_CLIENT_CONFIG}
    if region:
        client_kwargs["region_name"] = region
    client = session.client(service, **client_kwargs)
    return _TracedClientProxy(client, service, api_trace,
                              profile or session.profile_name, region or client.meta.region_name)

# ------------------------------ ASCII table ------------------------------

def _term_width(default: int = 120) -> int:
    try:
        return shutil.get_terminal_size(fallback=(default, 24)).columns
    except Exception:
        return default

def _wrap(text: str, width: int) -> List[str]:
    if text is None:
        text = ""
    lines = []
    for para in str(text).splitlines() or [""]:
        wrapped = textwrap.wrap(para, width=width, break_long_words=False, replace_whitespace=False) or [""]
        lines.extend(wrapped)
    return lines

def _render_table(rows: List[Dict[str, str]]) -> str:
    if not rows:
        return ""

    total = _term_width()
    status_w  = 6
    remain = max(total - (status_w + 2*3 + 4*2 + 5), 70)
    check_w = max(int(remain * 0.38), 34)
    details_w = max(int(remain * 0.31), 18)
    reco_w = max(remain - check_w - details_w, 18)

    header = ["Check", "Status", "Details", "Recommendation"]

    lines_out: List[str] = []
    sep = "+" + "-"*(check_w+2) + "+" + "-"*(status_w+2) + "+" + "-"*(details_w+2) + "+" + "-"*(reco_w+2) + "+"

    def fmt_row(c: str, s: str, d: str, r: str) -> List[str]:
        cw = _wrap(c, check_w)
        dw = _wrap(d, details_w)
        rw = _wrap(r, reco_w)
        sw = _wrap(s, status_w)
        max_h = max(len(cw), len(dw), len(rw), len(sw))
        out = []
        for i in range(max_h):
            ci = cw[i] if i < len(cw) else ""
            si = sw[i] if i < len(sw) else ""
            di = dw[i] if i < len(dw) else ""
            ri = rw[i] if i < len(rw) else ""
            out.append(f"| {ci:<{check_w}} | {si:<{status_w}} | {di:<{details_w}} | {ri:<{reco_w}} |")
        return out

    lines_out.append(sep)
    lines_out.extend(fmt_row(*header))
    lines_out.append(sep)

    for r in rows:
        lines_out.extend(fmt_row(r.get("Check",""), r.get("Status",""), r.get("Details",""), r.get("Recommendation","")))
        lines_out.append(sep)

    return "\n".join(lines_out)

# ------------------------------ run_check ------------------------------

def _status_plain(f: Dict[str, Any]) -> str:
    if "StatusPlain" in f and isinstance(f["StatusPlain"], str):
        return f["StatusPlain"].upper()
    icon = strip_ansi(f.get("Status", ""))
    if icon.upper() in ("OK", "WARN", "BAD", "NA", "UNKNOWN"):
        return icon.upper()
    icon_map = { "✓": "OK", "!": "WARN", "✗": "BAD", "—": "NA", "-": "NA" }
    for ch, val in icon_map.items():
        if ch in icon:
            return val
    return "UNKNOWN"

def _header_meta(meta: Dict[str, Any]) -> str:
    svc = meta.get("Service", "Unknown")
    tgt = meta.get("Target", "(none)")
    region = meta.get("Region", "—")
    profile = meta.get("Profile", "default")
    when = meta.get("TimeUTC") or iso_now()
    return (f"# AWS Security Review\n"
            f"Service: {svc} | Target: {tgt} | Region: {region} | Profile: {profile} | Time(UTC): {when}\n")

def _save_record(service: str, target: str, record: Dict[str, Any]) -> Path:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    safe_service = sanitize_target(service).lower()
    safe_target  = sanitize_target(target)
    meta = record.get("Meta") or record.get("meta") or {}
    if safe_service == "report":
        fname = f"{safe_service}_excel.json"
    else:
        identity = [service, meta.get("AccountId"), meta.get("Profile"), meta.get("Region"), target]
        if not meta.get("AccountId"):
            identity.append(uuid.uuid4().hex)
        digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:16]
        account = sanitize_target(meta.get("AccountId") or "unknown")
        region = sanitize_target(meta.get("Region") or "global")
        fname = f"{safe_service}_{account}_{region}_{safe_target[:80]}_{digest}.json"
    out = RAW_DIR / fname
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=RAW_DIR, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(safe_json_dumps(redact_data(record)))
        os.replace(temporary, out)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    return out

def run_check(fn, args):
    meta, findings, aux = fn(args)

    if not isinstance(findings, list):
        findings = []
    findings = [dict(f, StatusPlain=_status_plain(f)) for f in findings]
    api_trace = aux.get("api_trace", []) if isinstance(aux, dict) else []
    expected_absence = {
        "GetFunctionUrlConfig": {"ResourceNotFoundException"},
        "GetPolicy": {"ResourceNotFoundException"},
        "GetFunctionEventInvokeConfig": {"ResourceNotFoundException"},
        "GetLayerVersionPolicy": {"ResourceNotFoundException"},
        "GetBucketPolicy": {"NoSuchBucketPolicy"},
        "GetBucketPolicyStatus": {"NoSuchBucketPolicy"},
        "GetBucketWebsite": {"NoSuchWebsiteConfiguration"},
        "GetBucketCors": {"NoSuchCORSConfiguration"},
        "GetBucketReplication": {"ReplicationConfigurationNotFoundError"},
        "GetBucketLifecycleConfiguration": {"NoSuchLifecycleConfiguration"},
        "GetBucketOwnershipControls": {"OwnershipControlsNotFoundError"},
        "GetBucketEncryption": {"ServerSideEncryptionConfigurationNotFoundError"},
        "GetPublicAccessBlock": {"NoSuchPublicAccessBlockConfiguration"},
        "GetAccountPasswordPolicy": {"NoSuchEntity"},
    }
    for item in api_trace:
        if not item.get("error") or item.get("error_code") in expected_absence.get(item.get("operation"), set()):
            continue
        service = item.get("service", "unknown")
        api = f"{service}:{item.get('operation', 'unknown')}"
        if any(f["StatusPlain"] == "UNKNOWN" and (api.lower() in f.get("Check", "").lower() or
               f"{service}:*" in f.get("Check", "").lower()) for f in findings):
            continue
        findings.append({"Check": f"SCAN-ERR API coverage incomplete\nAPI: {api}", "Status": WARN,
                         "StatusPlain": "UNKNOWN", "Details": item.get("cli_response", "API call failed"),
                         "Recommendation": "Restore API access and repeat this check."})
    meta = dict(meta, Complete=not any(f["StatusPlain"] == "UNKNOWN" for f in findings))

    rows: List[Dict[str, str]] = []
    for f in findings:
        rows.append({
            "Check": f.get("Check",""),
            "Status": "UNKNOWN" if _status_plain(f) == "UNKNOWN" else f.get("Status", OK),
            "Details": f.get("Details",""),
            "Recommendation": f.get("Recommendation",""),
        })

    print(_header_meta(meta))
    table = _render_table(rows)
    if table:
        print(table)

    failed = []
    for f in findings:
        sp = _status_plain(f)
        ff = dict(f)
        ff["StatusPlain"] = sp
        if sp in ("WARN","BAD","UNKNOWN"):
            failed.append(ff)

    record = {
        "Meta": meta,
        "Findings": findings,
        "FailedFindings": failed,
        "Aux": aux if isinstance(aux, dict) else {"api_trace": api_trace},
        "meta": meta,
        "findings": findings,
        "failed_findings": failed,
        "api_trace": api_trace,  # flattened
    }

    service = str(meta.get("Service","unknown"))
    target  = str(meta.get("Target","none"))
    out = _save_record(service, target, record)
    print(f"\nSaved run artifacts to: {out.resolve()}")
    return out
