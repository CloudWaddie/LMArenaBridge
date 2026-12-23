<div align="center">

# LMArenaBridge

**OpenAI- and Anthropic-compatible API bridge for [LM Arena](https://arena.ai)**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![OpenAI Compatible](https://img.shields.io/badge/OpenAI-Compatible-412991?style=for-the-badge&logo=openai&logoColor=white)](#quick-start)
[![GitHub Issues](https://img.shields.io/github/issues/CloudWaddie/LMArenaBridge?style=for-the-badge&color=3b82f6)](https://github.com/CloudWaddie/LMArenaBridge/issues)
[![Last Commit](https://img.shields.io/github/last-commit/CloudWaddie/LMArenaBridge?style=for-the-badge&color=22c55e)](https://github.com/CloudWaddie/LMArenaBridge/commits/main)

[Quick Start](#quick-start) · [Authentication](#authentication) · [Dashboard](#dashboard) · [Battle-Free Sessions](#battle-free-sessions) · [Configuration](#configuration) · [Diagnostics](#diagnostics-debug) · [Limitations](#chat-api-limitations)

</div>

---

LMArenaBridge exposes `POST /api/v1/chat/completions` (OpenAI) and `POST /api/v1/messages` (Anthropic) backed by LM Arena's evaluation API, with automatic session refresh, chunked cookie handling, proxy routing, and browser automation for Cloudflare and reCAPTCHA challenges.

> [!NOTE]
> **Status — November/December 2026:** After a ~3 month hiatus, the bridge is working again against live `arena.ai` for both streaming and non-streaming completions. Arena now requires a real signed-in `arena-auth-prod-v1` session (legacy anonymous/reCAPTCHA-only auth is rejected). Maintenance is planned through at least 23 December 2026 — if Arena breaks something again, open an issue with your `/debug` output.

---

## Dashboard

Manage Arena credentials, chunked auth cookies, API keys, proxy routing, battle-free session targeting, and `/debug` diagnostics from a dark-mode web console at `http://localhost:5102/dashboard`.

![LMArenaBridge Dashboard — Overview & Auth](docs/images/dashboard-overview.png)

![LMArenaBridge Dashboard — Proxy, Battle-Free Sessions & Usage](docs/images/dashboard-settings.png)

---

## Quick Start

### Prerequisites

- **Python 3.10+** (Python 3.12 recommended)
- **Playwright / Camoufox** browsers for Cloudflare Turnstile and reCAPTCHA handling
- A real **[arena.ai](https://arena.ai)** account

### Install & Run

```bash
pip install -r requirements.txt   # pinned, hashed lockfile
python -m src.main
```

Runtime dependencies are declared in `requirements.in` and pinned into `requirements.txt`; test and lint tooling lives in `requirements-dev.in` / `requirements-dev.txt`. The locks are resolved in universal mode so the platform and Python-version markers (`uvloop` off Windows, `pyobjc` only on macOS, and so on) survive and the same file installs on Windows, macOS and Linux across Python 3.10–3.12. After changing either `.in` file, regenerate its lock:

```bash
uv pip compile requirements.in --universal -o requirements.txt
uv pip compile requirements-dev.in --universal -o requirements-dev.txt
```

The server listens on **`http://localhost:5102`** by default (configurable in `src/constants.py`).

1. Open **`http://localhost:5102/dashboard`** and sign in (default password: `admin`).
2. Add your Arena email & password (or paste your session cookie) and create an API key.
3. Point any OpenAI-compatible client at `http://localhost:5102/api/v1`:

```bash
curl http://localhost:5102/api/v1/chat/completions \
  -H "Authorization: Bearer <api-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<model-id>",
    "messages": [{"role": "user", "content": "Hello!"}]
  }'
```

Every API request must carry one of the configured keys, as either `Authorization: Bearer <api-key>` or `x-api-key: <api-key>` (the latter is what the Anthropic SDK sends to `/api/v1/messages`). Calls without a valid key are rejected with `401`.

On first start the bridge generates a key if you have none. Retrieve it from `/dashboard`. The dashboard refuses to delete the last configured key, since without one the API would accept anonymous traffic; edit `config.json` directly only if you accept that risk, and the next restart re-provisions a key anyway.

The same first start provisions a `userscript_proxy_secret` in `config.json`. Every call to the userscript-proxy endpoints (`/api/v1/userscript/poll` and `/api/v1/userscript/push`) must carry it in an `X-LMBridge-Secret` header — paste the generated value into your userscript. Without a configured secret those endpoints return `503`.

> [!CAUTION]
> Change the default dashboard `password` (`admin`) in `config.json` before exposing the bridge beyond `localhost`. `config.json` stores live credentials and is gitignored — **never commit it**. It is written with `0600` permissions, and the server logs a warning at startup if the default password is still set while bound to a non-loopback address.

---

## Authentication

You have two ways to authenticate with `arena.ai`:

### 1. Email & Password Auto-Refresh *(Recommended)*

Add accounts in the **Arena accounts** section of `/dashboard`, or configure `arena_accounts` in `config.json`:

```json
{
  "arena_accounts": [
    { "email": "first@example.com", "password": "<password>" },
    { "email": "second@example.com", "password": "<password>" }
  ]
}
```

The bridge signs in to each saved account, keeps its session and refresh credentials together, and rotates available accounts for new conversations. Follow-up requests retain the account that owns their upstream conversation. Single-account `arena_email` / `arena_password` settings and `LM_ARENA_EMAIL` / `LM_ARENA_PASSWORD` remain supported. Manual tokens can still be added to the same pool.

> [!TIP]
> For security, `/dashboard` only accepts Arena password submissions over **HTTPS** or **localhost**.

### 2. Manual Chunked Cookie Setup

Signed-in Arena sessions exceed the browser single-cookie limit and are split across `arena-auth-prod-v1.0` and `arena-auth-prod-v1.1`.

> [!WARNING]
> **Do not paste `arena-auth-prod-v1.0` alone** — Arena rejects truncated sessions with `401 {"message":"User not found"}`. Concatenate `.0` + `.1` together, or paste a raw `Cookie` header or JSON cookie export directly into `/dashboard` and the bridge will merge the chunks automatically.

---

## Battle-Free Sessions

Arena's `direct-battle` mode deterministically turns ~10% of follow-up turns into blind two-model battles using `seedrandom` (ARC4) seeded with the conversation's UUIDv7 session ID.

LMArenaBridge ports Arena's exact PRNG and searches off the event loop for UUIDv7 session IDs whose rolls stay `>= 0.1` for a configurable number of consecutive follow-up turns (**default: `80`**, max: `150`, `0` disables).

| Target (`bid_dodge_turns`) | Typical search time | Behavior |
| :--- | :--- | :--- |
| `0` | Instant | Disabled (standard random UUIDv7) |
| `80` *(default)* | ~0.2 s per new chat | Battle-free for 80 follow-up turns |
| `100` | ~1.6 s per new chat | Battle-free for 100 follow-up turns |
| `120`–`150` | Capped at 5.0 s | Stops at the 5 s budget and uses the best ID found |

Configure this in `/dashboard` (**Battle-free Sessions**) or via `bid_dodge_turns` in `config.json`.

---

## Configuration

| Setting (`config.json`) | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `password` | — | `"admin"` | Dashboard login password |
| `arena_accounts` | — | `[]` | Saved email/password accounts with independently renewed sessions |
| `arena_email` / `arena_password` | `LM_ARENA_EMAIL` / `LM_ARENA_PASSWORD` | `""` | Legacy single account for automatic sign-in and cookie refresh |
| `auth_tokens` | — | `[]` | Combined `arena-auth-prod-v1` cookie tokens (auto-chunked on send) |
| `proxy_url` | `LM_PROXY_URL` | `""` | Optional HTTP/HTTPS/SOCKS5 proxy (`scheme://user:pass@host:port` or `host:port:user:pass`) |
| `bid_dodge_turns` | — | `80` | Battle-free follow-up turn target (`0`–`150`, 5 s search cap) |
| `userscript_proxy_secret` | — | auto-generated on first start | Shared secret required by `/api/v1/userscript/poll` and `/push` (`X-LMBridge-Secret` header) |
| `api_keys` | — | `[]` | Client API keys with per-key RPM rate limits |
| `playwright_browser` | — | `"chromium"` | Browser engine for Playwright fetches, token refresh, and account recovery (`chromium` or `firefox`) |
| `firefox_profile_dir` | — | `firefox_grecaptcha/` | Persistent profile for Playwright Firefox fetch and token refresh |
| `firefox_executable_path` | — | `""` | Path to installed Firefox for native Firefox automation through WebDriver BiDi |
| `firefox_window_class` | — | `""` | Dedicated Firefox application ID for window-manager rules |
| `firefox_profile_source_dir` | — | `""` | Optional source for an Arena-only Firefox cookie snapshot |
| `firefox_profile_sync_interval_seconds` | — | `1800` | Minimum time between profile refreshes (`0` disables automatic refresh after the initial copy) |

Set `playwright_browser` to `"firefox"` in `config.json`. Use `firefox_executable_path` to launch your installed Firefox through WebDriver BiDi and `firefox_profile_dir` to use an existing profile. Close Firefox before the bridge launches that profile, since Firefox requires exclusive access. Without `firefox_executable_path`, install the Playwright-compatible Firefox build with `python -m playwright install firefox`.

Use a dedicated, private `firefox_profile_dir`, never a personal profile. To opt into cookie sync, set `firefox_profile_source_dir` to a separate trusted Firefox profile. The bridge filters the cookie database in memory to `arena.ai` and `lmarena.ai` cookies before writing the managed snapshot. It does not copy extensions, passwords, browsing history or other storage. Keep this directory private: the cookies can grant access to your account. Run `python -m src.firefox_profile` to refresh the snapshot when the bridge's browser is idle.

External helpers are opt-in. For video frame extraction, set `LMAB_FFMPEG_PATH` to the absolute path of a trusted, patched FFmpeg installation. For the optional local vault adapter on Unix, set `ARENA_VAULT_DIR` only to a private directory you control: its `bin/arena_browser_login.py` runs as the bridge user. Neither helper is downloaded by the bridge.

Tool calls are suggestions from an untrusted upstream model. The bridge checks the tool name and call envelope but cannot verify intent. Clients must validate arguments, isolate tool execution, and require approval before sensitive actions, including when a prompt includes a document or tool result.

See [`CLAUDE.md`](CLAUDE.md) for architecture details, transport fallback order, and test commands.

---

## Diagnostics (`/debug`)

While logged in to `/dashboard`, open **`GET /debug`** (or click **Copy /debug output** on the dashboard) for a plain-text, copy-pasteable report containing git commit, uptime, token health counts, loaded cookie names, model counts, proxy status, and config flags — with **no tokens, passwords, emails, or API keys**.

> [!IMPORTANT]
> Always include `/debug` output when filing a bug report.

---

## API compatibility

The bridge serves the same inference routes under `/v1` and `/api/v1`.

| Client | Route | Supported behavior |
| :--- | :--- | :--- |
| OpenAI | `POST /chat/completions` | Text, image input on supported models, client-defined tools, streamed deltas, and optional final usage |
| OpenAI | `POST /responses` | Stateless text and image input, client-defined function calls and outputs, and Responses SSE events. Send the full input history with each request and use `store: false` |
| Anthropic | `POST /messages` | Text, image input on supported models, tool use and results, and Messages SSE events |
| Anthropic | `POST /messages/count_tokens` | Local input estimate without an upstream request |
| Both | `GET /models`, `GET /models/{model_id}` | Model listing and retrieval. Send `anthropic-version` for Anthropic's model format |

Arena takes a text prompt. The bridge embeds system and developer instructions and tool schemas in that prompt, then translates structured model output into client tool calls. Tool execution stays with the client. Chat Completions and Messages can reuse Arena conversations. OpenAI Responses replays the supplied input history on each request.

Treat every proposed tool call as untrusted. Only declare tools you intend to expose; validate arguments and require authorization on the client before executing anything. Malformed batches and examples embedded in prose are not repaired into calls. Do not send secrets or confidential file contents to Arena.

The `X-LMArenaBridge-Usage: estimated` header identifies usage estimates. Arena does not expose its tokenizer or model sampling controls to the bridge, so token budgets, reasoning settings, and sampling parameters are advisory. The bridge supports one choice per request and text output formatting. Custom stop sequences, log probabilities, stored Responses, provider-hosted tools, embeddings, audio, and batch jobs are outside this compatibility layer.

Upstream failures return protocol-specific errors. For a stream that has already started, the error arrives as a stream event. Arena continues to enforce its own access and rate limits.
