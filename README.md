# Vibe Security Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Vibe%20Security%20Gate-red?logo=github)](https://github.com/marketplace/actions/vibe-security-gate)
[![Free Online Scanner](https://img.shields.io/badge/Try_Online-Free_Scanner-38bdf8)](https://pricegate-tools.leijiexuray.workers.dev/vibe)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Zero-dependency security & Supabase RLS gate built for vibe-coded Next.js, Supabase, Stripe/Creem, and AI apps. Catches missing RLS, open `USING (true)` policies, unverified billing webhooks, hardcoded/client-exposed secrets, and unauthenticated LLM routes in **under 2 seconds**, and outputs a ready-to-paste **Cursor Fix Prompt**.

- **Try Free Online Scanner (no signup)**: https://pricegate-tools.leijiexuray.workers.dev/vibe
- **Apify Actor (Pay-Per-Event API)**: https://apify.com/pricegate/pricegate-7
- **VibeGate Launch Security Kit ($19 — local CLI + `.cursorrules` + RLS SQL + raw-body webhooks)**: https://leijiexura.gumroad.com/l/fmvdpx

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
