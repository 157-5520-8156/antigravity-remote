# Antigravity Remote（青笺）

Self-hosted mobile-first PWA & authenticated reverse proxy for monitoring and continuing desktop Antigravity conversations from your phone.

## Features

- **Minimalist Light & Dark Botanical UI** (`public/index.html`, `public/manifest.webmanifest`, `public/sw.js`):
  - Mobile-optimized conversation view with compact process folding (tool calls, internal system notices, subagent handoffs, and short transitional updates collapse to a single line by default; toggleable in Settings).
  - **Mobile Auxiliary Pane** (4 tabs: Artifacts browser, Git Files Changed + Unified Diff viewer, Workspace File Browser with `@` path insertion, and Subagents & Background Tasks).
  - **Composer Power Tools**: `/` Slash Commands & installed Skills menu, `@` File / Conversation / Skill mention autocomplete, Web Speech voice dictation, Stop + auto-refill prompt re-editing, in-chat full-text search, and one-tap Markdown export.
  - Collapsible project groups on Home, search & status filters, pin/archive/rename, and local Skills/Plugins/MCP read-only catalog in Settings.
  - Inline image/video/audio rendering, proper nested & loose ordered-list Markdown rendering, and in-app File Preview Sheet (code with line numbers & `#L` highlight, Markdown preview/source toggle, images, HTTP 206 Range video/audio playback, PDF viewer, pure-JS ZIP archive listing, and safe attachment download).
- **Authenticated Performance & Push Gateway** (`auth-proxy.mjs`):
  - HMAC-SHA256 `HttpOnly` / `Secure` 30-day session cookies + per-IP brute-force cooldown.
  - Brotli / Gzip response compression + immutable static asset caching + ETag/304.
  - Safe user-directory file reader (`/_files/read`, `/_files/raw`) with symlink resolution, sensitive path blocking, and XSS-safe `Content-Disposition` policy.
  - Live subagent & background task activity reader (`/_activity/*`) powered by documented `transcript.jsonl` logs.
  - Zero-dependency RFC 8291 (`aes128gcm`) + RFC 8292 (`VAPID ES256`, `Urgency: high`) background Web Push engine (`/_push/*`) with 24/7 watcher for approvals, task completion, subagent completion, and delayed lock-screen push testing.
- **Tailscale Funnel + macOS LaunchAgent Installer** (`setup-funnel.sh`):
  - Installs `auth-proxy.mjs` outside `~/Documents` into `~/.antigravity-remote-auth/` (avoiding macOS TCC blocks) as a `KeepAlive` LaunchAgent on `127.0.0.1:8791` and exposes it via `tailscale funnel --https=8443`.

## Architecture

```text
Phone (iOS/Android PWA)
  └─▶ Tailscale Funnel (HTTPS :8443)
        └─▶ auth-proxy.mjs (127.0.0.1:8791, LaunchAgent)
              ├─▶ Auth, Brotli/Gzip, /_files/*, /_activity/*, /_push/*
              └─▶ server.mjs (127.0.0.1:8790, upstream local API & static shell)
```

## Quick Start (macOS)

1. Start the upstream local server on port `8790`:

   ```bash
   PORT=8790 nohup node server.mjs > /tmp/ag-remote-8790.log 2>&1 &
   ```

2. Install & start the authenticated proxy LaunchAgent and Tailscale Funnel on `:8443`:

   ```bash
   bash setup-funnel.sh start
   ```

3. Retrieve your generated passcode from `~/.antigravity-remote-auth/auth.json` (permissions `0600`) and open your Tailscale Funnel URL on mobile.

4. To stop the gateway and `:8443` Funnel rule without affecting other Funnel ports:

   ```bash
   bash setup-funnel.sh stop
   ```

## Security Notes

- `auth.json`, `state.json`, and `push-state.json` hold runtime credentials/keys and are strictly excluded via `.gitignore`.
- Never expose `server.mjs` directly to the public internet without `auth-proxy.mjs`.
