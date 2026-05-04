#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

try:
    import requests
    from requests import Response, Session
    from requests.exceptions import RequestException
except ModuleNotFoundError:
    requests = None
    Response = Any  # type: ignore[assignment]
    Session = Any  # type: ignore[assignment]
    RequestException = Exception  # type: ignore[assignment]

try:
    from rich.console import Console
    from rich.progress import BarColumn, Progress, TaskProgressColumn, TextColumn
    from rich.table import Table
except ModuleNotFoundError:
    Console = Any  # type: ignore[assignment]
    Progress = Any  # type: ignore[assignment]
    Table = None  # type: ignore[assignment]


TEXT_EXTENSIONS = {
    ".env",
    ".ini",
    ".json",
    ".pem",
    ".py",
    ".sh",
    ".tf",
    ".tfvars",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache"}
OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")
ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-(?:api|admin)[A-Za-z0-9_-]{16,}\b")
AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
NETWORK_ERROR_STATUS = "Unverified (Network Error)"
AWS_ID_ONLY_STATUS = "Unverified (ID Only)"


@dataclass(frozen=True)
class Finding:
    """Represents a single secret-like match found at a specific file and line."""

    provider: str
    key: str
    source_path: Path
    source_line: int


@dataclass
class ScanRow:
    """Stores the rendered result for one finding after validation and enrichment."""

    location: str
    provider: str
    masked_key: str
    status: str
    risk_score: str
    last_used: str
    source_file: Path


class SafeHttpClient:
    """Performs provider API requests with small delays, retries, and 429 backoff."""

    def __init__(self, timeout: float = 10.0, retries: int = 3, inter_call_delay: float = 0.1) -> None:
        if requests is None:
            raise RuntimeError("Missing dependency: requests. Install with `pip install -r requirements.txt`.")
        self.timeout = timeout
        self.retries = retries
        self.inter_call_delay = inter_call_delay
        self.session = Session()
        self.session.headers.update({"User-Agent": "ZombieKey-Sniffer/1.0"})

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        last_error: RequestException | None = None
        last_response: Response | None = None
        for attempt in range(self.retries):
            time.sleep(self.inter_call_delay)
            try:
                response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            except RequestException as exc:
                last_error = exc
                if attempt == self.retries - 1:
                    raise
                time.sleep(min(2**attempt, 2))
                continue

            last_response = response
            if response.status_code != 429:
                return response
            retry_after = response.headers.get("retry-after")
            sleep_for = float(retry_after) if retry_after and retry_after.isdigit() else 2**attempt
            time.sleep(min(sleep_for, 10))

        if last_response is not None:
            return last_response
        if last_error is not None:
            raise last_error
        raise RuntimeError("Unexpected request failure.")


class ValidatorContext:
    """Caches optional admin lookups used to enrich active findings with metadata."""

    def __init__(self, client: SafeHttpClient) -> None:
        self.client = client
        self.openai_inventory: list[dict[str, Any]] | None = None
        self.anthropic_inventory: list[dict[str, Any]] | None = None


def iso_date(value: datetime | None) -> str:
    if value is None:
        return "N/A"
    return value.astimezone(UTC).strftime("%Y-%m-%d")


def parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def iter_text_files(root: Path, max_bytes: int) -> list[Path]:
    """Yields candidate text files under the scan root while skipping common noise directories."""

    files: list[Path] = []
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in TEXT_EXTENSIONS and path.name not in {".env", ".env.local"}:
            continue
        try:
            if path.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        files.append(path)
    return files


def scan_directory(root: Path, max_bytes: int, console: Console) -> list[Finding]:
    """Scans readable candidate files line by line and records every matching secret pattern."""

    findings: list[Finding] = []
    files = iter_text_files(root, max_bytes)
    console.print(f"[cyan]Phase 1/2:[/cyan] Scanning {len(files)} files")
    with Progress(
        TextColumn("{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Scanning files", total=len(files) or 1)
        for path in files:
            try:
                with path.open("r", encoding="utf-8", errors="ignore") as handle:
                    for line_number, line in enumerate(handle, 1):
                        findings.extend(scan_line(path, line_number, line))
            except (OSError, UnicodeError, ValueError):
                pass
            progress.advance(task_id)
    return findings


def scan_line(path: Path, line_number: int, line: str) -> list[Finding]:
    """Matches provider-specific secret regexes against one line of text."""

    matches: list[Finding] = []
    for match in OPENAI_KEY_RE.finditer(line):
        key = match.group(0)
        if not key.startswith("sk-ant-"):
            matches.append(Finding("OpenAI", key, path, line_number))
    for match in ANTHROPIC_KEY_RE.finditer(line):
        matches.append(Finding("Anthropic", match.group(0), path, line_number))
    for match in AWS_ACCESS_KEY_RE.finditer(line):
        matches.append(Finding("AWS", match.group(0), path, line_number))
    for match in GOOGLE_API_KEY_RE.finditer(line):
        matches.append(Finding("Google Cloud", match.group(0), path, line_number))
    return matches


def mask_key(key: str) -> str:
    if len(key) <= 8:
        return f"{key[:4]}...{key[-2:]}"
    if key.startswith("AIza"):
        return f"{key[:4]}...{key[-4:]}"
    if key.startswith("sk-ant-"):
        return f"{key[:7]}...{key[-4:]}"
    if key.startswith("sk-"):
        return f"{key[:7]}...{key[-4:]}"
    return f"{key[:4]}...{key[-4:]}"


def format_location(path: Path, line_number: int, root: Path, max_width: int = 34) -> str:
    parent_name = path.parent.name if path.parent.name else "."
    location = f"{parent_name}/{path.name}:{line_number}"

    if len(location) <= max_width:
        return location

    line_suffix = f":{line_number}"
    available = max_width - len(line_suffix) - 3
    if available <= 0:
        return f"...{line_suffix}"
    return f"...{location[-(available + len(line_suffix)):]}"


def risk_score_for_status(status: str) -> str:
    if status == "Active":
        return "[bold red]CRITICAL (High Exposure)[/bold red]"
    if status == "Revoked":
        return "[bold green]SECURE[/bold green]"
    return "[bold yellow]LOW (Review Required)[/bold yellow]"


def recursive_number_total(payload: Any) -> int:
    if isinstance(payload, bool):
        return 0
    if isinstance(payload, int):
        return payload
    if isinstance(payload, float):
        return int(payload)
    if isinstance(payload, list):
        return sum(recursive_number_total(item) for item in payload)
    if isinstance(payload, dict):
        return sum(recursive_number_total(item) for item in payload.values())
    return 0


def openai_headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def anthropic_headers(api_key: str) -> dict[str, str]:
    return {"x-api-key": api_key, "anthropic-version": "2023-06-01"}


def verify_openai_key(client: SafeHttpClient, key: str) -> str:
    """Checks whether an OpenAI key can access a non-billable models endpoint."""

    try:
        response = client.request("GET", "https://api.openai.com/v1/models", headers=openai_headers(key))
    except RequestException:
        return NETWORK_ERROR_STATUS
    if response.ok:
        return "Active"
    if response.status_code in {401, 403}:
        return "Revoked"
    return NETWORK_ERROR_STATUS


def verify_anthropic_key(client: SafeHttpClient, key: str) -> str:
    """Checks whether an Anthropic key can access a non-billable models endpoint."""

    try:
        response = client.request("GET", "https://api.anthropic.com/v1/models", headers=anthropic_headers(key))
    except RequestException:
        return NETWORK_ERROR_STATUS
    if response.ok:
        return "Active"
    if response.status_code in {401, 403}:
        return "Revoked"
    return NETWORK_ERROR_STATUS


def verify_google_key(client: SafeHttpClient, key: str) -> str:
    """Checks whether a Google API key is accepted by the Identity Toolkit config endpoint."""

    try:
        response = client.request(
            "GET",
            "https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig",
            params={"key": key},
        )
    except RequestException:
        return NETWORK_ERROR_STATUS

    if response.status_code == 200:
        return "Active"

    body_text = response.text.lower()
    if response.status_code in {400, 403} and "api key not valid" in body_text:
        return "Revoked"

    return NETWORK_ERROR_STATUS


def verify_aws_key(_: str) -> str:
    """Marks AWS access key IDs as ID-only because live verification needs the secret key too."""

    return AWS_ID_ONLY_STATUS


def load_openai_inventory(ctx: ValidatorContext, admin_key: str) -> list[dict[str, Any]]:
    if ctx.openai_inventory is not None:
        return ctx.openai_inventory

    inventory: list[dict[str, Any]] = []
    after: str | None = None
    while True:
        params = {"limit": 100}
        if after:
            params["after"] = after
        try:
            response = ctx.client.request(
                "GET",
                "https://api.openai.com/v1/organization/projects",
                headers=openai_headers(admin_key),
                params=params,
            )
        except RequestException:
            break
        if not response.ok:
            break

        payload = response.json()
        for project in payload.get("data", []):
            project_id = project.get("id")
            if not project_id:
                continue
            inventory.extend(load_openai_project_keys(ctx, admin_key, project_id))
        if not payload.get("has_more") or not payload.get("last_id"):
            break
        after = payload["last_id"]

    ctx.openai_inventory = inventory
    return inventory


def load_openai_project_keys(ctx: ValidatorContext, admin_key: str, project_id: str) -> list[dict[str, Any]]:
    project_keys: list[dict[str, Any]] = []
    after: str | None = None
    while True:
        params = {"limit": 100}
        if after:
            params["after"] = after
        try:
            response = ctx.client.request(
                "GET",
                f"https://api.openai.com/v1/organization/projects/{project_id}/api_keys",
                headers=openai_headers(admin_key),
                params=params,
            )
        except RequestException:
            break
        if not response.ok:
            break

        payload = response.json()
        for item in payload.get("data", []):
            item["project_id"] = project_id
            project_keys.append(item)
        if not payload.get("has_more") or not payload.get("last_id"):
            break
        after = payload["last_id"]
    return project_keys


def load_anthropic_inventory(ctx: ValidatorContext, admin_key: str) -> list[dict[str, Any]]:
    if ctx.anthropic_inventory is not None:
        return ctx.anthropic_inventory

    inventory: list[dict[str, Any]] = []
    after_id: str | None = None
    while True:
        params = {"limit": 100}
        if after_id:
            params["after_id"] = after_id
        try:
            response = ctx.client.request(
                "GET",
                "https://api.anthropic.com/v1/organizations/api_keys",
                headers=anthropic_headers(admin_key),
                params=params,
            )
        except RequestException:
            break
        if not response.ok:
            break

        payload = response.json()
        inventory.extend(payload.get("data", []))
        if not payload.get("has_more") or not payload.get("last_id"):
            break
        after_id = payload["last_id"]

    ctx.anthropic_inventory = inventory
    return inventory


def lookup_anthropic_last_used(ctx: ValidatorContext, admin_key: str, api_key_id: str, now: datetime) -> str:
    params = [
        ("starting_at", datetime(now.year, now.month, 1, tzinfo=UTC).isoformat().replace("+00:00", "Z")),
        ("ending_at", now.astimezone(UTC).isoformat().replace("+00:00", "Z")),
        ("bucket_width", "1d"),
        ("api_key_ids[]", api_key_id),
    ]
    try:
        response = ctx.client.request(
            "GET",
            f"https://api.anthropic.com/v1/organizations/usage_report/messages?{urlencode(params)}",
            headers=anthropic_headers(admin_key),
        )
    except RequestException:
        return "N/A"
    if not response.ok:
        return "N/A"

    for bucket in reversed(response.json().get("data", [])):
        if recursive_number_total(bucket) > 0:
            parsed = parse_iso_datetime(
                bucket.get("bucket_start") or bucket.get("starting_at") or bucket.get("start_time")
            )
            if parsed:
                return iso_date(parsed)
    return "Never"


def match_redacted_inventory(full_key: str, inventory: list[dict[str, Any]], field_name: str) -> dict[str, Any] | None:
    for item in inventory:
        hint = item.get(field_name) or ""
        if "..." not in hint:
            continue
        prefix, suffix = hint.split("...", 1)
        if full_key.startswith(prefix) and full_key.endswith(suffix):
            return item
    return None


def enrich_last_used(finding: Finding, ctx: ValidatorContext, status: str, now: datetime) -> str:
    """Adds optional last-used metadata for active keys when admin credentials are available."""

    if status != "Active":
        return "N/A"

    if finding.provider == "OpenAI":
        admin_key = os.getenv("ZKS_OPENAI_ADMIN_KEY")
        if not admin_key:
            return "N/A"
        inventory = load_openai_inventory(ctx, admin_key)
        match = match_redacted_inventory(finding.key, inventory, "redacted_value")
        if match and match.get("last_used_at"):
            return iso_date(datetime.fromtimestamp(match["last_used_at"], tz=UTC))
        return "N/A"

    if finding.provider == "Anthropic":
        admin_key = os.getenv("ZKS_ANTHROPIC_ADMIN_KEY")
        if not admin_key:
            return "N/A"
        inventory = load_anthropic_inventory(ctx, admin_key)
        match = match_redacted_inventory(finding.key, inventory, "partial_key_hint")
        if match and match.get("id"):
            return lookup_anthropic_last_used(ctx, admin_key, match["id"], now)
        return "N/A"

    return "N/A"


def build_row(finding: Finding, root: Path, ctx: ValidatorContext, now: datetime) -> ScanRow:
    """Builds a display row by validating one finding and computing its risk score."""

    if finding.provider == "OpenAI":
        status = verify_openai_key(ctx.client, finding.key)
    elif finding.provider == "Anthropic":
        status = verify_anthropic_key(ctx.client, finding.key)
    elif finding.provider == "Google Cloud":
        status = verify_google_key(ctx.client, finding.key)
    else:
        status = verify_aws_key(finding.key)

    row = ScanRow(
        location=format_location(finding.source_path, finding.source_line, root),
        provider=finding.provider,
        masked_key=mask_key(finding.key),
        status=status,
        risk_score=risk_score_for_status(status),
        last_used=enrich_last_used(finding, ctx, status, now),
        source_file=finding.source_path,
    )
    return row


def build_rows(findings: list[Finding], root: Path, ctx: ValidatorContext, now: datetime) -> list[ScanRow]:
    """Validates all discovered findings while reporting visible progress to the terminal."""

    rows: list[ScanRow] = []
    console = Console()
    console.print(f"[cyan]Phase 2/2:[/cyan] Validating {len(findings)} discovered keys")
    with Progress(
        TextColumn("{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Validating keys", total=len(findings) or 1)
        for finding in findings:
            rows.append(build_row(finding, root, ctx, now))
            progress.advance(task_id)
    return rows


def security_summary(rows: list[ScanRow]) -> tuple[int, int, int]:
    """Summarizes overall exposure counts for the final footer."""

    total_secrets = len(rows)
    active_threats = sum(1 for row in rows if row.status == "Active")
    files_impacted = len({row.source_file.resolve() for row in rows})
    return total_secrets, active_threats, files_impacted


def render(rows: list[ScanRow], root: Path, console: Console) -> None:
    """Renders the final table with location-first emphasis and a posture summary footer."""

    if Table is None:
        raise RuntimeError("Missing dependency: rich. Install with `pip install -r requirements.txt`.")

    root_label = root.name or root.resolve().parent.name or str(root)
    table = Table(title=f"ZombieKey-Sniffer — {root_label}")
    table.add_column("Location", style="bold white", no_wrap=True)
    table.add_column("Provider")
    table.add_column("Key (Masked)")
    table.add_column("Status")
    table.add_column("Risk Score")
    table.add_column("Last Used")

    for row in rows:
        table.add_row(
            row.location,
            row.provider,
            row.masked_key,
            row.status,
            row.risk_score,
            row.last_used,
        )

    console.print(table)
    total_secrets, active_threats, files_impacted = security_summary(rows)
    console.print("[bold]Security Posture Summary[/bold]")
    console.print(f"Total Secrets Found: {total_secrets}")
    console.print(f"Active Threats: {active_threats}")
    console.print(f"Files Impacted: {files_impacted}")
    console.print("Note: AWS access key IDs require the matching secret key for a live validation check.")


def parse_args() -> argparse.Namespace:
    """Defines the command-line interface for selecting a scan target and file-size limits."""

    parser = argparse.ArgumentParser(
        description="Scan a local directory for likely API keys and validate them safely against official provider endpoints.",
        epilog="Example: python3 zombiekey_sniffer.py ./my-project --max-file-mb 4",
    )
    parser.add_argument("directory", type=Path, help="Local directory to scan recursively.")
    parser.add_argument("--max-file-mb", type=int, default=2, help="Skip files larger than this many megabytes.")
    return parser.parse_args()


def main() -> int:
    """Runs the CLI workflow from argument parsing through scan, validation, and reporting."""

    args = parse_args()
    if requests is None or Table is None:
        missing = []
        if requests is None:
            missing.append("requests")
        if Table is None:
            missing.append("rich")
        print(f"Missing dependencies: {', '.join(missing)}. Install with `pip install -r requirements.txt`.", file=sys.stderr)
        return 1

    root = args.directory.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        print(f"Directory not found: {root}", file=sys.stderr)
        return 1

    console = Console()
    findings = scan_directory(root, max_bytes=args.max_file_mb * 1024 * 1024, console=console)
    if not findings:
        console.print("No supported key patterns found.")
        console.print("[bold]Security Posture Summary[/bold]")
        console.print("Total Secrets Found: 0")
        console.print("Active Threats: 0")
        console.print("Files Impacted: 0")
        return 0

    now = datetime.now(UTC)
    rows = build_rows(findings, root, ValidatorContext(SafeHttpClient()), now)
    render(rows, root, console)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
