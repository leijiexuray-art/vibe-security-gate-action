#!/usr/bin/env python3
"""Standalone GitHub Action entrypoint for Vibe Security Gate.

Zero external dependencies (Python 3.11+ stdlib only).
Mirrors the deterministic security & Supabase RLS rules from pricegate.vibegate.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

_SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "NONE": 99,
}

_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 35,
    "high": 20,
    "medium": 10,
    "low": 5,
}

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".next",
        "dist",
        "build",
        ".venv",
        "venv",
        "__pycache__",
        ".turbo",
        "coverage",
        ".svelte-kit",
        ".nuxt",
    }
)

_MAX_FILE_BYTES = 1_048_576

_SQL_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:\"?[\w]+\"?\.)?\"?([\w]+)\"?",
    re.IGNORECASE,
)
_SQL_ENABLE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:\"?[\w]+\"?\.)?\"?([\w]+)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)
_SQL_CREATE_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+(?:\"([^\"]+)\"|'([^']+)'|([\w]+))\s+ON\s+(?:\"?[\w]+\"?\.)?\"?([\w]+)\"?(.*?)(?:;|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_USING_TRUE_RE = re.compile(r"\bUSING\s*\(\s*true\s*\)", re.IGNORECASE)
_SQL_WITH_CHECK_TRUE_RE = re.compile(r"\bWITH\s+CHECK\s*\(\s*true\s*\)", re.IGNORECASE)
_SQL_FOR_ACTION_RE = re.compile(r"\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b", re.IGNORECASE)

_WEBHOOK_MENTION_RE = re.compile(r"(?:stripe|creem|webhook)", re.IGNORECASE)
_BODY_PARSE_RE = re.compile(
    r"(?:\breq\.json\s*\(|\brequest\.json\s*\(|\brequest\.body\b|\breq\.body\b|\bjson\.loads\s*\(|\bJSON\.parse\s*\()",
)
_WEBHOOK_VERIFY_RE = re.compile(
    r"(?:constructEvent|verify|hmac|signature|x-creem-signature|stripe-signature)",
    re.IGNORECASE,
)

_AI_CALL_RE = re.compile(
    r"(?:\bopenai\b|\banthropic\b|generativelanguage|chat\.completions)",
    re.IGNORECASE,
)
_AI_AUTH_RE = re.compile(
    r"(?:\bgetUser\b|\bgetSession\b|\bauth\s*\(|\bverifyToken\b|\bAuthorization\b)",
)
_AI_RATELIMIT_RE = re.compile(r"(?:ratelimit|limiter)", re.IGNORECASE)
_ROUTE_HINT_RE = re.compile(
    r"(?:export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|@(?:app|router)\.(?:get|post|put|patch|delete)\b|\bapp\.(?:get|post|put|patch|delete)\s*\()",
    re.IGNORECASE,
)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Stripe secret key", re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{8,})\b")),
    ("GitHub personal access token", re.compile(r"\b(ghp_[A-Za-z0-9]{12,})\b")),
    ("Google API key", re.compile(r"\b(AIzaSy[A-Za-z0-9_\-]{10,})\b")),
]
_JWT_RE = re.compile(r"\b(eyJhbGci[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)\b")
_CLIENT_ENV_SECRET_RE = re.compile(
    r"\b((?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY)[A-Z0-9_]*)\b"
)
_SERVICE_ROLE_ASSIGN_RE = re.compile(
    r"\bSUPABASE_SERVICE_ROLE_KEY\b\s*[:=]\s*['\"]?([A-Za-z0-9._\-]{12,})['\"]?"
)

_CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"}
_SCAN_EXTS = _CODE_EXTS | {".sql"}


@dataclass
class SecurityFinding:
    rule_id: str
    severity: str
    file_path: str
    line: int
    title: str
    explanation: str
    fix_snippet: str


def _line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _is_sql_file(path: str) -> bool:
    return path.lower().endswith(".sql")


def _is_code_file(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in _CODE_EXTS)


def _should_scan_file(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in _SCAN_EXTS


def _is_route_file(path: str, content: str) -> bool:
    lower = path.lower()
    if any(seg in lower for seg in ("/api/", "api/", "route.", "/routes/", "routes/", "handler", "endpoint")):
        return True
    return bool(_ROUTE_HINT_RE.search(content))


def _redact_secret(raw: str) -> str:
    if len(raw) <= 8:
        return "***"
    if len(raw) <= 12:
        return f"{raw[:3]}...{raw[-2:]}"
    return f"{raw[:4]}...{raw[-4:]}"


def _jwt_is_service_role(token: str, context_line: str) -> bool:
    if "service_role" in context_line.lower():
        return True
    parts = token.split(".")
    if len(parts) < 2:
        return False
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8", errors="ignore")
        data = json.loads(decoded)
        return isinstance(data, dict) and str(data.get("role", "")).lower() == "service_role"
    except Exception:
        return False


def _scan_sql_rls(files: dict[str, str]) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    rls_enabled_tables: set[str] = set()

    sql_files = {p: c for p, c in files.items() if _is_sql_file(p)}
    for content in sql_files.values():
        for match in _SQL_ENABLE_RLS_RE.finditer(content):
            rls_enabled_tables.add(match.group(1).lower())

    for path, content in sql_files.items():
        for match in _SQL_CREATE_TABLE_RE.finditer(content):
            table = match.group(1)
            if table.lower() not in rls_enabled_tables:
                findings.append(
                    SecurityFinding(
                        rule_id="VIBE-RLS-MISSING",
                        severity="critical",
                        file_path=path,
                        line=_line_number(content, match.start()),
                        title=f"Table `{table}` is missing Row Level Security",
                        explanation=(
                            f"Table `{table}` is created without a matching "
                            f"`ALTER TABLE ... {table} ENABLE ROW LEVEL SECURITY` statement. "
                            "In Supabase, tables without RLS are exposed to anyone holding the anon key."
                        ),
                        fix_snippet=(
                            f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;\n"
                            f"CREATE POLICY \"{table}_owner_access\" ON public.{table}\n"
                            f"  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);"
                        ),
                    )
                )

        for match in _SQL_CREATE_POLICY_RE.finditer(content):
            policy_name = match.group(1) or match.group(2) or match.group(3) or "unnamed_policy"
            table = match.group(4)
            body = match.group(5)
            has_using_true = bool(_SQL_USING_TRUE_RE.search(body))
            has_check_true = bool(_SQL_WITH_CHECK_TRUE_RE.search(body))
            if not (has_using_true or has_check_true):
                continue

            action_match = _SQL_FOR_ACTION_RE.search(body)
            action = action_match.group(1).upper() if action_match else "ALL"
            is_public_readonly = (
                action == "SELECT"
                and not has_check_true
                and "public" in policy_name.lower()
            )
            if is_public_readonly:
                continue

            findings.append(
                SecurityFinding(
                    rule_id="VIBE-RLS-OPEN",
                    severity="critical",
                    file_path=path,
                    line=_line_number(content, match.start()),
                    title=f"Overly permissive RLS policy `{policy_name}` on `{table}`",
                    explanation=(
                        f"Policy `{policy_name}` (`FOR {action}`) on `{table}` uses an "
                        "unrestricted `USING (true)` or `WITH CHECK (true)` predicate, "
                        "allowing unauthorized reads or writes."
                    ),
                    fix_snippet=(
                        f"DROP POLICY IF EXISTS \"{policy_name}\" ON public.{table};\n"
                        f"CREATE POLICY \"{policy_name}\" ON public.{table}\n"
                        f"  FOR {action} USING (auth.uid() = user_id)"
                        + (" WITH CHECK (auth.uid() = user_id);" if action != "SELECT" else ";")
                    ),
                )
            )

    return findings


def _scan_webhooks(files: dict[str, str]) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for path, content in files.items():
        if not _is_code_file(path):
            continue
        if not (_WEBHOOK_MENTION_RE.search(path) or _WEBHOOK_MENTION_RE.search(content)):
            continue
        body_match = _BODY_PARSE_RE.search(content)
        if not body_match:
            continue
        if _WEBHOOK_VERIFY_RE.search(content):
            continue

        findings.append(
            SecurityFinding(
                rule_id="VIBE-WEBHOOK-UNVERIFIED",
                severity="critical",
                file_path=path,
                line=_line_number(content, body_match.start()),
                title="Webhook handler parses payload without signature verification",
                explanation=(
                    "This webhook endpoint parses the request body without verifying the "
                    "provider signature (e.g. `stripe.webhooks.constructEvent`, HMAC, or "
                    "`x-creem-signature`), allowing forged billing or entitlement events."
                ),
                fix_snippet=(
                    "const rawBody = await req.text();\n"
                    "const sig = req.headers.get('stripe-signature') ?? '';\n"
                    "const event = stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!);"
                ),
            )
        )
    return findings


def _scan_secrets(files: dict[str, str]) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for path, content in files.items():
        lines = content.splitlines()
        is_client_component = '"use client"' in content or "'use client'" in content
        reported_lines: set[int] = set()

        for idx, line in enumerate(lines, start=1):
            if idx in reported_lines:
                continue

            matched_label: str | None = None
            redacted: str | None = None

            for label, pattern in _SECRET_PATTERNS:
                m = pattern.search(line)
                if m:
                    matched_label = label
                    redacted = _redact_secret(m.group(1))
                    break

            if not matched_label:
                jwt_match = _JWT_RE.search(line)
                if jwt_match and _jwt_is_service_role(jwt_match.group(1), line):
                    matched_label = "Supabase service_role JWT"
                    redacted = _redact_secret(jwt_match.group(1))

            if not matched_label:
                client_env = _CLIENT_ENV_SECRET_RE.search(line)
                if client_env:
                    matched_label = f"Client-exposed secret env var `{client_env.group(1)}`"
                    redacted = _redact_secret(client_env.group(1))

            if not matched_label:
                sr_assign = _SERVICE_ROLE_ASSIGN_RE.search(line)
                if sr_assign:
                    val = sr_assign.group(1)
                    if not val.lower().startswith(("your_", "placeholder", "example", "changeme")):
                        matched_label = "Hardcoded `SUPABASE_SERVICE_ROLE_KEY`"
                        redacted = _redact_secret(val)
                elif is_client_component and "SUPABASE_SERVICE_ROLE_KEY" in line:
                    matched_label = "`SUPABASE_SERVICE_ROLE_KEY` referenced in client component"
                    redacted = "SUPABASE_SERVICE_ROLE_KEY"

            if matched_label and redacted:
                reported_lines.add(idx)
                findings.append(
                    SecurityFinding(
                        rule_id="VIBE-SECRET-LEAK",
                        severity="critical",
                        file_path=path,
                        line=idx,
                        title=f"Secret leak detected: {matched_label}",
                        explanation=(
                            f"Detected {matched_label} (`{redacted}`) in `{path}`. "
                            "Hardcoded credentials or client-exposed `NEXT_PUBLIC_`/`VITE_` server keys "
                            "can be extracted by any user."
                        ),
                        fix_snippet=(
                            "// Remove the hardcoded secret, rotate it immediately, and load it server-side only:\n"
                            "const secret = process.env.SERVER_ONLY_SECRET_KEY;"
                        ),
                    )
                )
    return findings


def _scan_unauth_ai_routes(files: dict[str, str]) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for path, content in files.items():
        if not _is_code_file(path):
            continue
        if not _is_route_file(path, content):
            continue
        ai_match = _AI_CALL_RE.search(content)
        if not ai_match:
            continue
        if _AI_AUTH_RE.search(content) or _AI_RATELIMIT_RE.search(content):
            continue

        findings.append(
            SecurityFinding(
                rule_id="VIBE-UNAUTH-AI-ROUTE",
                severity="high",
                file_path=path,
                line=_line_number(content, ai_match.start()),
                title="AI API route lacks authentication and rate limiting",
                explanation=(
                    "This route invokes an LLM API without verifying user authentication "
                    "(`getUser`/`getSession`/`auth()`/`verifyToken`/`Authorization`) or "
                    "applying rate limiting, exposing your API quota to wallet-drain abuse."
                ),
                fix_snippet=(
                    "const { data: { user } } = await supabase.auth.getUser();\n"
                    "if (!user) return new Response('Unauthorized', { status: 401 });"
                ),
            )
        )
    return findings


def _collect_files(target_dir: str) -> dict[str, str]:
    root = Path(target_dir)
    if not root.exists():
        return {}
    if root.is_file():
        if _should_scan_file(root) and root.stat().st_size <= _MAX_FILE_BYTES:
            return {root.as_posix(): root.read_text(encoding="utf-8", errors="replace")}
        return {}

    collected: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if not _should_scan_file(fpath):
                continue
            try:
                if fpath.stat().st_size > _MAX_FILE_BYTES:
                    continue
                rel = fpath.relative_to(root).as_posix()
                collected[rel] = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return collected


def _build_cursor_fix_prompt(target_dir: str, findings: Iterable[SecurityFinding]) -> str:
    items = list(findings)
    if not items:
        return f"# Vibe Security Gate ({target_dir})\n\nAll security checks passed. No fixes required."

    lines = [
        f"# Vibe Security Gate — Cursor Fix Prompt ({target_dir})",
        "",
        "Fix all security issues below in this codebase without breaking existing functionality. "
        "Do not hardcode secrets; use server-side environment variables and least-privilege RLS policies.",
        "",
    ]
    for i, finding in enumerate(items, start=1):
        loc = f"{finding.file_path}:{finding.line}"
        lines.extend(
            [
                f"## {i}. [{finding.severity.upper()}] {finding.rule_id} — {finding.title}",
                f"- **Location**: `{loc}`",
                f"- **Issue**: {finding.explanation}",
                "- **Suggested Fix**:",
                "```",
                finding.fix_snippet,
                "```",
                "",
            ]
        )
    return "\n".join(lines).strip()


def _escape_gh_cmd(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _write_github_output(outputs: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key, value in outputs.items():
            if "\n" in value or "\r" in value:
                delim = f"EOF_{uuid.uuid4().hex}"
                fh.write(f"{key}<<{delim}\n{value}\n{delim}\n")
            else:
                fh.write(f"{key}={value}\n")


def _write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown + "\n")


def _build_summary_markdown(
    target_dir: str,
    files_scanned: int,
    findings: list[SecurityFinding],
    verdict: str,
    fail_on: str,
    cursor_fix_prompt: str,
) -> str:
    icon = {"PASS": "✅", "WARN": "⚠️", "BLOCK": "🛑"}.get(verdict, "ℹ️")
    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")
    risk_score = min(100, sum(_SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings))

    lines = [
        f"## {icon} Vibe Security Gate — `{verdict}`",
        "",
        f"- **Target directory**: `{target_dir}`",
        f"- **Files scanned**: `{files_scanned}`",
        f"- **Risk score**: `{risk_score}/100`",
        f"- **Findings**: `{critical_count}` critical · `{high_count}` high (fail threshold: `{fail_on}`)",
        "",
    ]

    if not findings:
        lines.append("All scanned SQL, API routes, webhooks, and env files passed Vibe Security checks.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Location | Title |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in findings:
            title = f.title.replace("|", "\\|")
            lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | `{f.file_path}:{f.line}` | {title} |")

        lines.extend(
            [
                "",
                "### Copy-Paste Cursor Fix Prompt",
                "",
                "<details>",
                "<summary>Click to expand Cursor / Claude Code Fix Prompt</summary>",
                "",
                cursor_fix_prompt,
                "",
                "</details>",
            ]
        )

    lines.extend(
        [
            "",
            "_Powered by [Vibe Security Gate](https://apify.com/pricegate/pricegate-7) — zero-retention deterministic security audit._",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    target_dir = os.environ.get("INPUT_TARGET_DIR", ".").strip() or "."
    fail_on = os.environ.get("INPUT_FAIL_ON", "CRITICAL").strip().upper()
    if fail_on not in _SEVERITY_RANK:
        fail_on = "CRITICAL"

    files = _collect_files(target_dir)
    findings: list[SecurityFinding] = []
    if files:
        findings.extend(_scan_sql_rls(files))
        findings.extend(_scan_webhooks(files))
        findings.extend(_scan_secrets(files))
        findings.extend(_scan_unauth_ai_routes(files))

    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")

    threshold_rank = _SEVERITY_RANK[fail_on]
    should_block = any(_SEVERITY_RANK.get(f.severity.upper(), 0) >= threshold_rank for f in findings)

    if should_block:
        verdict = "BLOCK"
    elif findings:
        verdict = "WARN"
    else:
        verdict = "PASS"

    for f in findings:
        level = "error" if f.severity in ("critical", "high") else "warning"
        msg = _escape_gh_cmd(f"{f.title} — {f.explanation}")
        print(f"::{level} file={f.file_path},line={f.line},title={f.rule_id}::{msg}")

    if not files:
        print(f"::notice title=Vibe Security Gate::No scannable files found in: {target_dir}")

    cursor_fix_prompt = _build_cursor_fix_prompt(target_dir, findings)
    summary_md = _build_summary_markdown(
        target_dir=target_dir,
        files_scanned=len(files),
        findings=findings,
        verdict=verdict,
        fail_on=fail_on,
        cursor_fix_prompt=cursor_fix_prompt,
    )

    _write_step_summary(summary_md)
    _write_github_output(
        {
            "verdict": verdict,
            "critical_count": str(critical_count),
            "high_count": str(high_count),
            "cursor_fix_prompt": cursor_fix_prompt,
        }
    )

    print(
        f"Vibe Security Gate: verdict={verdict} files={len(files)} "
        f"critical={critical_count} high={high_count}"
    )
    return 1 if verdict == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
