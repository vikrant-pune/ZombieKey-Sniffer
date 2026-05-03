#!/usr/bin/env python3
from __future__ import annotations

import argparse
import calendar
import hashlib
import hmac
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

try:
    import requests
    from requests import Response, Session
except ModuleNotFoundError:
    requests = None
    Response = Any  # type: ignore[assignment]
    Session = Any  # type: ignore[assignment]

try:
    from rich.console import Console
    from rich.table import Table
except ModuleNotFoundError:
    Console = Any  # type: ignore[assignment]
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
AWS_SECRET_NAMED_RE = re.compile(
    r"""(?ix)
    (?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|awsSecretAccessKey)
    \s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?
    """
)
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")


@dataclass(frozen=True)
class Finding:
    provider: str
    key: str
    source_path: Path
    auxiliary: dict[str, str] = field(default_factory=dict)


@dataclass
class ScanRow:
    provider: str
    masked_key: str
    status: str
    last_used: str
    monthly_spend: str
    numeric_spend: Decimal | None = None


class SafeHttpClient:
    def __init__(self, timeout: float = 10.0, retries: int = 3) -> None:
        if requests is None:
            raise RuntimeError("Missing dependency: requests. Install with `pip install -r requirements.txt`.")
        self.timeout = timeout
        self.retries = retries
        self.session = Session()
        self.session.headers.update({"User-Agent": "ZombieKey-Sniffer/1.0"})

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        last_response: Response | None = None
        for attempt in range(self.retries):
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            last_response = response
            if response.status_code != 429:
                return response
            retry_after = response.headers.get("retry-after")
            sleep_for = float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt
            time.sleep(min(sleep_for, 10))
        assert last_response is not None
        return last_response


class ValidatorContext:
    def __init__(self, client: SafeHttpClient) -> None:
        self.client = client
        self.openai_inventory: list[dict[str, Any]] | None = None
        self.anthropic_inventory: list[dict[str, Any]] | None = None


def month_start_utc(now: datetime) -> datetime:
    return datetime(now.year, now.month, 1, tzinfo=UTC)


def month_end_utc(now: datetime) -> datetime:
    _, last_day = calendar.monthrange(now.year, now.month)
    return datetime(now.year, now.month, last_day, 23, 59, 59, tzinfo=UTC)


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


def mask_key(key: str) -> str:
    if len(key) <= 12:
        return f"{key[:4]}...{key[-2:]}"
    prefix_len = 7 if key.startswith(("sk-", "AIza")) else 4
    return f"{key[:prefix_len]}...{key[-4:]}"


def parse_money(value: str) -> Decimal | None:
    if not value or value == "N/A":
        return None
    try:
        return Decimal(value.replace("$", ""))
    except InvalidOperation:
        return None


def iter_text_files(root: Path, max_bytes: int) -> list[Path]:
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


def scan_directory(root: Path, max_bytes: int) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_text_files(root, max_bytes):
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        findings.extend(Finding("OpenAI", match, path) for match in OPENAI_KEY_RE.findall(content) if not match.startswith("sk-ant-"))
        findings.extend(Finding("Anthropic", match, path) for match in ANTHROPIC_KEY_RE.findall(content))
        findings.extend(Finding("Google Cloud", match, path) for match in GOOGLE_API_KEY_RE.findall(content))

        aws_ids = AWS_ACCESS_KEY_RE.findall(content)
        aws_secrets = AWS_SECRET_NAMED_RE.findall(content)
        if aws_ids:
            if aws_secrets:
                for access_key, secret_key in zip(aws_ids, aws_secrets):
                    findings.append(Finding("AWS", access_key, path, auxiliary={"secret_key": secret_key}))
            else:
                findings.extend(Finding("AWS", access_key, path) for access_key in aws_ids)

    unique: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        unique[(finding.provider, finding.key)] = finding
    return list(unique.values())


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


def response_to_rate_limited(response: Response) -> ScanRow | None:
    if response.status_code == 429:
        return ScanRow("?", "?", "Rate Limited", "N/A", "N/A")
    return None


def openai_headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def validate_openai(finding: Finding, ctx: ValidatorContext, now: datetime) -> ScanRow:
    masked = mask_key(finding.key)
    response = ctx.client.request("GET", "https://api.openai.com/v1/models", headers=openai_headers(finding.key))
    if response.status_code == 429:
        return ScanRow("OpenAI", masked, "Rate Limited", "N/A", "N/A")
    if response.status_code in {401, 403}:
        return ScanRow("OpenAI", masked, "Dead", "N/A", "N/A")
    if not response.ok:
        return ScanRow("OpenAI", masked, f"Error {response.status_code}", "N/A", "N/A")

    last_used = "N/A"
    admin_key = os.getenv("ZKS_OPENAI_ADMIN_KEY")
    if admin_key:
        inventory = load_openai_inventory(ctx, admin_key)
        match = match_redacted_inventory(finding.key, inventory, "redacted_value")
        if match and match.get("last_used_at"):
            last_used = iso_date(datetime.fromtimestamp(match["last_used_at"], tz=UTC))
    if last_used == "N/A":
        last_used = f">{(now - timedelta(days=30)).strftime('%Y-%m-%d')}?"
    return ScanRow("OpenAI", masked, "Active", last_used, "N/A")


def load_openai_inventory(ctx: ValidatorContext, admin_key: str) -> list[dict[str, Any]]:
    if ctx.openai_inventory is not None:
        return ctx.openai_inventory

    projects: list[dict[str, Any]] = []
    after: str | None = None
    while True:
        params = {"limit": 100}
        if after:
            params["after"] = after
        response = ctx.client.request(
            "GET",
            "https://api.openai.com/v1/organization/projects",
            headers=openai_headers(admin_key),
            params=params,
        )
        if not response.ok:
            break
        payload = response.json()
        data = payload.get("data", [])
        projects.extend(data)
        if not payload.get("has_more") or not payload.get("last_id"):
            break
        after = payload["last_id"]

    inventory: list[dict[str, Any]] = []
    for project in projects:
        project_id = project.get("id")
        if not project_id:
            continue
        after = None
        while True:
            params = {"limit": 100}
            if after:
                params["after"] = after
            response = ctx.client.request(
                "GET",
                f"https://api.openai.com/v1/organization/projects/{project_id}/api_keys",
                headers=openai_headers(admin_key),
                params=params,
            )
            if not response.ok:
                break
            payload = response.json()
            for item in payload.get("data", []):
                item["project_id"] = project_id
                inventory.append(item)
            if not payload.get("has_more") or not payload.get("last_id"):
                break
            after = payload["last_id"]

    ctx.openai_inventory = inventory
    return inventory


def anthropic_headers(api_key: str) -> dict[str, str]:
    return {"x-api-key": api_key, "anthropic-version": "2023-06-01"}


def validate_anthropic(finding: Finding, ctx: ValidatorContext, now: datetime) -> ScanRow:
    masked = mask_key(finding.key)
    response = ctx.client.request("GET", "https://api.anthropic.com/v1/models", headers=anthropic_headers(finding.key))
    if response.status_code == 429:
        return ScanRow("Anthropic", masked, "Rate Limited", "N/A", "N/A")
    if response.status_code in {401, 403}:
        return ScanRow("Anthropic", masked, "Dead", "N/A", "N/A")
    if not response.ok:
        return ScanRow("Anthropic", masked, f"Error {response.status_code}", "N/A", "N/A")

    last_used = "N/A"
    admin_key = os.getenv("ZKS_ANTHROPIC_ADMIN_KEY")
    if admin_key:
        inventory = load_anthropic_inventory(ctx, admin_key)
        match = match_redacted_inventory(finding.key, inventory, "partial_key_hint")
        if match and match.get("id"):
            last_used = lookup_anthropic_last_used(ctx, admin_key, match["id"], now)
    if last_used == "N/A":
        last_used = f">{(now - timedelta(days=30)).strftime('%Y-%m-%d')}?"
    return ScanRow("Anthropic", masked, "Active", last_used, "N/A")


def load_anthropic_inventory(ctx: ValidatorContext, admin_key: str) -> list[dict[str, Any]]:
    if ctx.anthropic_inventory is not None:
        return ctx.anthropic_inventory

    inventory: list[dict[str, Any]] = []
    after_id: str | None = None
    while True:
        params = {"limit": 100}
        if after_id:
            params["after_id"] = after_id
        response = ctx.client.request(
            "GET",
            "https://api.anthropic.com/v1/organizations/api_keys",
            headers=anthropic_headers(admin_key),
            params=params,
        )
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
        ("starting_at", month_start_utc(now).isoformat().replace("+00:00", "Z")),
        ("ending_at", now.astimezone(UTC).isoformat().replace("+00:00", "Z")),
        ("bucket_width", "1d"),
        ("api_key_ids[]", api_key_id),
    ]
    response = ctx.client.request(
        "GET",
        f"https://api.anthropic.com/v1/organizations/usage_report/messages?{urlencode(params)}",
        headers=anthropic_headers(admin_key),
    )
    if not response.ok:
        return "N/A"
    payload = response.json()
    buckets = payload.get("data", [])
    for bucket in reversed(buckets):
        if recursive_number_total(bucket) > 0:
            bucket_start = (
                bucket.get("bucket_start")
                or bucket.get("starting_at")
                or bucket.get("start_time")
            )
            parsed = parse_iso_datetime(bucket_start)
            if parsed:
                return iso_date(parsed)
    return "Never"


def validate_google_cloud(finding: Finding, ctx: ValidatorContext) -> ScanRow:
    masked = mask_key(finding.key)
    oauth_token = os.getenv("ZKS_GCP_OAUTH_TOKEN")
    if not oauth_token:
        return ScanRow("Google Cloud", masked, "Unknown", "N/A", "N/A")
    response = ctx.client.request(
        "GET",
        "https://apikeys.googleapis.com/v2/keys:lookupKey",
        headers={"Authorization": f"Bearer {oauth_token}"},
        params={"keyString": finding.key},
    )
    if response.status_code == 429:
        return ScanRow("Google Cloud", masked, "Rate Limited", "N/A", "N/A")
    if response.status_code == 404:
        return ScanRow("Google Cloud", masked, "Dead", "N/A", "N/A")
    if response.ok:
        return ScanRow("Google Cloud", masked, "Active", "N/A", "N/A")
    return ScanRow("Google Cloud", masked, f"Error {response.status_code}", "N/A", "N/A")


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def aws_sigv4_headers(access_key: str, secret_key: str, service: str, region: str, host: str, query: str) -> dict[str, str]:
    now = datetime.now(UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    canonical_request = "\n".join(
        [
            "GET",
            "/",
            query,
            f"host:{host}\n" f"x-amz-date:{amz_date}\n",
            "host;x-amz-date",
            hashlib.sha256(b"").hexdigest(),
        ]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    signing_key = _sign(_sign(_sign(_sign(f"AWS4{secret_key}".encode("utf-8"), date_stamp), region), service), "aws4_request")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    authorization = (
        "AWS4-HMAC-SHA256 "
        f"Credential={access_key}/{credential_scope}, "
        "SignedHeaders=host;x-amz-date, "
        f"Signature={signature}"
    )
    return {"x-amz-date": amz_date, "Authorization": authorization}


def aws_get(ctx: ValidatorContext, access_key: str, secret_key: str, service: str, region: str, params: dict[str, str]) -> Response:
    host = f"{service}.{region}.amazonaws.com"
    query = urlencode(sorted(params.items()))
    headers = aws_sigv4_headers(access_key, secret_key, service, region, host, query)
    return ctx.client.request("GET", f"https://{host}/?{query}", headers=headers)


def validate_aws(finding: Finding, ctx: ValidatorContext) -> ScanRow:
    masked = mask_key(finding.key)
    secret_key = finding.auxiliary.get("secret_key")
    if not secret_key:
        return ScanRow("AWS", masked, "Unknown", "N/A", "N/A")

    identity_response = aws_get(
        ctx,
        finding.key,
        secret_key,
        service="sts",
        region="us-east-1",
        params={"Action": "GetCallerIdentity", "Version": "2011-06-15"},
    )
    if identity_response.status_code == 429:
        return ScanRow("AWS", masked, "Rate Limited", "N/A", "N/A")
    if identity_response.status_code in {401, 403} or "InvalidClientTokenId" in identity_response.text:
        return ScanRow("AWS", masked, "Dead", "N/A", "N/A")
    if not identity_response.ok:
        return ScanRow("AWS", masked, f"Error {identity_response.status_code}", "N/A", "N/A")

    last_used = "N/A"
    last_used_response = aws_get(
        ctx,
        finding.key,
        secret_key,
        service="iam",
        region="us-east-1",
        params={
            "Action": "GetAccessKeyLastUsed",
            "Version": "2010-05-08",
            "AccessKeyId": finding.key,
        },
    )
    if last_used_response.ok:
        match = re.search(r"<LastUsedDate>([^<]+)</LastUsedDate>", last_used_response.text)
        last_used = iso_date(parse_iso_datetime(match.group(1))) if match else "Never"
    return ScanRow("AWS", masked, "Active", last_used, "N/A")


def match_redacted_inventory(full_key: str, inventory: list[dict[str, Any]], field_name: str) -> dict[str, Any] | None:
    for item in inventory:
        hint = item.get(field_name) or ""
        if "..." not in hint:
            continue
        prefix, suffix = hint.split("...", 1)
        if full_key.startswith(prefix) and full_key.endswith(suffix):
            return item
    return None


def build_rows(findings: list[Finding], ctx: ValidatorContext, now: datetime) -> list[ScanRow]:
    rows: list[ScanRow] = []
    for finding in findings:
        if finding.provider == "OpenAI":
            rows.append(validate_openai(finding, ctx, now))
        elif finding.provider == "Anthropic":
            rows.append(validate_anthropic(finding, ctx, now))
        elif finding.provider == "AWS":
            rows.append(validate_aws(finding, ctx))
        elif finding.provider == "Google Cloud":
            rows.append(validate_google_cloud(finding, ctx))
    for row in rows:
        row.numeric_spend = parse_money(row.monthly_spend)
    return rows


def savings_total(rows: list[ScanRow], now: datetime) -> Decimal:
    cutoff = now - timedelta(days=30)
    total = Decimal("0")
    for row in rows:
        if row.status != "Active" or row.numeric_spend is None:
            continue
        if row.last_used in {"Never", "N/A"}:
            total += row.numeric_spend
            continue
        try:
            last_used = datetime.strptime(row.last_used, "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError:
            continue
        if last_used < cutoff:
            total += row.numeric_spend
    return total


def render(rows: list[ScanRow], root: Path, console: Console, now: datetime) -> None:
    if Table is None:
        raise RuntimeError("Missing dependency: rich. Install with `pip install -r requirements.txt`.")
    table = Table(title=f"ZombieKey-Sniffer — {root}")
    table.add_column("Provider")
    table.add_column("Key (Masked)")
    table.add_column("Status")
    table.add_column("Last Used")
    table.add_column("Monthly Spend", justify="right")

    for row in rows:
        table.add_row(row.provider, row.masked_key, row.status, row.last_used, row.monthly_spend)

    console.print(table)
    console.print(f"Potential Monthly Savings: ${savings_total(rows, now):.2f}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local-only API key scanner with safe validation.")
    parser.add_argument("directory", type=Path, help="Directory to scan recursively.")
    parser.add_argument("--max-file-mb", type=int, default=2, help="Skip files larger than this size.")
    return parser.parse_args()


def main() -> int:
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

    findings = scan_directory(root, max_bytes=args.max_file_mb * 1024 * 1024)
    console = Console()
    if not findings:
        console.print("No supported key patterns found.")
        console.print("Potential Monthly Savings: $0.00")
        return 0

    now = datetime.now(UTC)
    client = SafeHttpClient()
    rows = build_rows(findings, ValidatorContext(client), now)
    render(rows, root, console, now)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
