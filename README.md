# Vibe Security Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Vibe%20Security%20Gate-red?logo=github)](https://github.com/marketplace/actions/vibe-security-gate)
[![Free Online Scanner](https://img.shields.io/badge/Try_Online-Free_Scanner-38bdf8)](https://pricegate-tools.leijiexuray.workers.dev/vibe)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-brightgreen)]()

Zero-dependency security & Supabase RLS gate built for AI-generated / vibe-coded Next.js, Supabase, Stripe/Creem, Lovable, Bolt, and Cursor apps. Catches missing RLS, permissive `USING (true)` policies, unverified billing webhooks, hardcoded/client-exposed secrets, and unauthenticated LLM routes in **under 2 seconds**, and outputs a ready-to-paste **Cursor Fix Prompt**.

- **Try Free Online Scanner (no signup, zero data stored)**: https://pricegate-tools.leijiexuray.workers.dev/vibe
- **Apify Actor (Pay-Per-Event API & MCP)**: https://apify.com/pricegate/pricegate-7
- **VibeGate Launch Security Kit (`$19` — local CLI + `.cursorrules` + multi-tenant RLS SQL + raw-body Stripe/Creem webhooks)**: https://leijiexura.gumroad.com/l/fmvdpx

## Quickstart

```yaml
name: Vibe Security Gate
on: [pull_request]
jobs:
  vibe-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: leijiexuray-art/vibe-security-gate-action@main
        with:
          target_dir: '.'
          fail_on: 'CRITICAL'
```

## What It Catches

| Finding | Severity | Why AI Coding Agents Introduce It |
| :--- | :--- | :--- |
| `SUPABASE_RLS_MISSING` / `DISABLED` | `CRITICAL` | SQL migrations create `public` tables with RLS off by default, exposing rows via public `anon` key |
| `SUPABASE_RLS_PERMISSIVE` | `HIGH` | Agent writes `USING (true)` to silence permission errors during "fix it" loops |
| `SUPABASE_SERVICE_ROLE_EXPOSED` | `CRITICAL` | `SUPABASE_SERVICE_ROLE_KEY` prefixed with `NEXT_PUBLIC_` / `VITE_` or imported into `'use client'` files |
| `WEBHOOK_NO_SIGNATURE_VERIFY` | `CRITICAL` | Stripe/Creem webhook calls `await req.json()` instead of raw-body `await req.text()` HMAC verification |
| `HARDCODED_SECRET` | `CRITICAL` | Live `sk-proj-*`, `sk_live_*`, or Supabase secret keys committed into route helpers |
| `UNAUTH_AI_ROUTE` | `HIGH` | `/api/chat` or `/api/generate` calls OpenAI/Anthropic without checking `auth.getUser()` |

## Pre-Launch Security Guides

- [Supabase RLS Checklist Before You Launch](https://pricegate-tools.leijiexuray.workers.dev/guides/supabase-rls-checklist)
- [Verify Stripe Webhook Signatures in the Next.js App Router](https://pricegate-tools.leijiexuray.workers.dev/guides/verify-stripe-webhook-signature-nextjs)
- [Fix Exposed Supabase service_role Keys in Next.js](https://pricegate-tools.leijiexuray.workers.dev/guides/fix-exposed-supabase-service-role-key-nextjs)
- [Protect Next.js AI API Routes From Credit Drain](https://pricegate-tools.leijiexuray.workers.dev/guides/protect-nextjs-ai-api-routes-from-credit-drain)
