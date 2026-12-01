# LMArenaBridge

An OpenAI-compatible API bridge to [LM Arena](https://arena.ai). It exposes `POST /api/v1/chat/completions` and proxies requests through LMArena's internal API, using browser automation to handle Cloudflare and reCAPTCHA challenges.

## Status — November 2026

Sorry for going quiet — the repo sat without an update for about 3 months (since late August 2026), and in that time LMArena changed enough to break the bridge: chat now requires a real logged-in `arena-auth-prod-v1` session, the request payload and headers moved, and the old reCAPTCHA header auth is rejected outright.

As of 23 November 2026 the bridge works again against the live site — both streaming and non-streaming completions return real responses. I intend to keep it maintained through at least 23 December 2026, so if LMArena breaks it again, file an issue and it should get fixed.

## What's required now

- A real **arena.ai** account. You have two ways to authenticate:
  1. **Email & Password Auto-Refresh (Recommended):** Configure `arena_email` and `arena_password` in `config.json` (or via the `/dashboard` UI, or `LM_ARENA_EMAIL` / `LM_ARENA_PASSWORD` environment variables). Whenever cookies expire or return `401`, the bridge automatically signs in via `POST https://arena.ai/nextjs-api/sign-in/email` and saves all returned `Set-Cookie` headers.
  2. **Manual Cookie Setup:** Signed-in Arena sessions exceed the single-cookie size limit and are split across `arena-auth-prod-v1.0` and `arena-auth-prod-v1.1`. **Do not paste `arena-auth-prod-v1.0` alone** (Arena returns `401 {"message":"User not found"}`). Combine `.0` + `.1` together — or paste a raw `Cookie` header or JSON cookie export array directly into `/dashboard`, and the bridge will merge the chunks automatically.
- Python 3.10+ (3.12 recommended), plus Playwright/Camoufox browsers for Cloudflare and reCAPTCHA handling.
- *(Optional)* **Proxy:** Configure an HTTP/SOCKS5 proxy via `/dashboard`, `proxy_url` in `config.json`, or `LM_PROXY_URL` (supports standard URLs and `host:port:user:pass` shorthand).

### Battle-free sessions

Set `bid_dodge_turns` in `config.json` or `/dashboard` (default `80`, maximum `150`; `0` disables it). Arena's `direct-battle` mode can turn about 10% of follow-up turns into blind two-model battles. The bridge searches for UUIDv7 session IDs that avoid those turns and stops after five seconds, using the best ID found.

## Running

```bash
python -m src.main
```

The server listens on `:5102` by default (configurable in `src/constants.py`). Manage Arena credentials, auth tokens, and API keys at `/dashboard` (default password: `admin` — change `password` in `config.json`). Send requests with `Authorization: Bearer <api-key>`:

```bash
curl http://localhost:5102/api/v1/chat/completions \
  -H "Authorization: Bearer <api-key>" \
  -H "Content-Type: application/json" \
  -d '{"model": "<model-id>", "messages": [{"role": "user", "content": "hi"}]}'
```

## Diagnostics (`/debug`)

While logged in to the dashboard, open `GET /debug` (or copy it from `/dashboard`) to get a plain-text, copy-pasteable diagnostics summary (git commit, uptime, token health counts, loaded cookie names, model counts, config flags) with **no tokens, passwords, emails, or API keys**. Include `/debug` output when filing bug reports.

See `CLAUDE.md` for the architecture overview and test commands.

## Chat API limitations

The OpenAI-compatible chat completions endpoint and the Anthropic-style `/api/v1/messages` endpoint are intended for chat, not as drop-in backends for Claude Code or other agents that require tool calling.

- The bridge sends only the final message's content for each new turn. It prepends system instructions as plain text, not as a separate system role. Follow-ups can reuse an existing Arena conversation, but the bridge does not replay the client-supplied history.
- Tool definitions and tool choices are not sent to Arena. Tool calls and tool results are not supported.
- `max_tokens` and reasoning controls such as `reasoning_effort` are not forwarded to Arena.

## Notes

- LMArena rate-limits chat creation aggressively (real `Retry-After` of ~20 minutes when hammered) — keep request bursts small.
- Your `config.json` holds live credentials. It's gitignored — never commit it.
