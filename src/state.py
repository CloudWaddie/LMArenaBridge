"""
Global state management for LMArenaBridge.
Holds in-memory state that needs to be shared across modules.
"""

import asyncio
from collections import defaultdict
from typing import Any

# In-memory stores
chat_sessions: dict[str, dict[str, dict]] = defaultdict(dict)
dashboard_sessions: dict[str, str] = {}
api_key_usage: dict[str, list] = defaultdict(list)
model_usage_stats: defaultdict = defaultdict(int)

# Token cycling
current_token_index: int = 0

# Config file tracking
_last_config_file: str | None = None

# Conversation tracking
conversation_tokens: dict[str, str] = {}
request_failed_tokens: dict[str, set] = {}

# Ephemeral tokens
EPHEMERAL_ARENA_AUTH_TOKEN: str | None = None
SUPABASE_ANON_KEY: str | None = None

# reCAPTCHA
RECAPTCHA_TOKEN: str | None = None
# Initialize expiry far in the past to force a refresh on startup
RECAPTCHA_EXPIRY: Any = None  # Will be set on init

# Bounds simultaneous ephemeral Camoufox launches (reCAPTCHA mint + buffered
# fetch transports). The long-lived userscript-proxy browser is not counted.
CAMOUFOX_LAUNCH_LIMIT = 2
camoufox_launch_semaphore = asyncio.Semaphore(CAMOUFOX_LAUNCH_LIMIT)

# Image cache: { md5_hash: { key: str, url: str, expiry: float } }
IMAGES_CACHE: dict[str, dict] = {}

# Discovered actions: { action_name: action_id }
DISCOVERED_ACTIONS: dict[str, str] = {}
