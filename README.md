# Vibe Security Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Vibe%20Security%20Gate-red?logo=github)](https://github.com/marketplace/actions/vibe-security-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-brightgreen)]()

Zero-dependency security & Supabase RLS gate built for vibe-coded Next.js, Supabase, Stripe/Creem, and AI apps. Catches missing RLS, open `USING (true)` policies, unverified billing webhooks, hardcoded/client-exposed secrets, and unauthenticated LLM routes in **under 2 seconds**, and outputs a ready-to-paste **Cursor Fix Prompt** directly in your GitHub Step Summary.

## Quickstart

```yaml
name: Vibe Security Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  vibe-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit Supabase RLS, Webhooks & Secrets
        uses: leijiexuray-art/vibe-security-gate-action@v1
        with:
          target_dir: '.'
          fail_on: 'CRITICAL'
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `target_dir` | `.` | Directory to scan (`.sql`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.env*`). |
| `fail_on` | `CRITICAL` | Minimum severity to fail the check (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`). |
| `license_key` | `""` | Optional PriceGate Pro license key. |

## Outputs

| Output | Description |
| :--- | :--- |
| `verdict` | Gate verdict: `PASS`, `WARN`, or `BLOCK`. |
| `critical_count` | Number of `CRITICAL` findings. |
| `high_count` | Number of `HIGH` findings. |
| `cursor_fix_prompt` | Copy-paste Markdown fix prompt for Cursor, Windsurf, or Claude Code. |

## Built-in Deterministic Rules

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `VIBE-RLS-MISSING` | `CRITICAL` | SQL `CREATE TABLE` without matching `ENABLE ROW LEVEL SECURITY`. |
| `VIBE-RLS-OPEN` | `CRITICAL` | `CREATE POLICY` with unrestricted `USING (true)` or `WITH CHECK (true)` (excludes public read-only `SELECT` policies). |
| `VIBE-WEBHOOK-UNVERIFIED` | `CRITICAL` | Stripe/Creem webhook route parsing request body without signature verification. |
| `VIBE-SECRET-LEAK` | `CRITICAL` | Hardcoded Stripe/GitHub/Google keys, Supabase `service_role` JWTs, or `NEXT_PUBLIC_`/`VITE_` server secrets. |
| `VIBE-UNAUTH-AI-ROUTE` | `HIGH` | API route calling OpenAI/Anthropic/Gemini without auth checks or rate limiting. |

## Serverless API & Apify Actor

Need to audit repositories programmatically or from an AI coding workflow?

- **Apify Actor (Pay-Per-Event)**: [https://apify.com/pricegate/pricegate-7](https://apify.com/pricegate/pricegate-7)

## Pro License

This GitHub Action is MIT-licensed and free for open-source and individual repositories. For teams needing custom secret patterns, org-wide policy presets, PR comment bots, and priority support, configure `license_key` or contact PriceGate Pro.
