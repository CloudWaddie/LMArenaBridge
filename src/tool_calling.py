"""Multi-turn message history serialization and toggleable tool-calling compatibility layer.

Arena's internal chat endpoint accepts only a single `userMessage.content` string with no
native `tools` or `messages[]` fields. This module:
  1. Preserves full client message history (system, user, assistant, tool) when starting a
     new Arena session, without duplicating system prompts on matching follow-up turns.
  2. Encodes client tool definitions and parses model tool calls when `tool_calling_mode`
     is `"json"` (default) or `"xml"`, or disables/rejects them with `"off"` / `"error"`.
  3. Translates Anthropic Messages API `system` blocks, `tools`, `tool_use`, and `tool_result`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import uuid
from typing import Any

VALID_TOOL_CALLING_MODES = ("json", "xml", "off", "error")
DEFAULT_TOOL_CALLING_MODE = "json"

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
_XML_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL | re.IGNORECASE)


def get_tool_calling_mode(config: dict | None = None) -> str:
    """Resolve active tool calling mode from LM_TOOL_CALLING_MODE env or config (default: 'json')."""
    raw = (
        str(
            os.environ.get("LM_TOOL_CALLING_MODE")
            or (config.get("tool_calling_mode") if isinstance(config, dict) else "")
            or DEFAULT_TOOL_CALLING_MODE
        )
        .strip()
        .lower()
    )
    return raw if raw in VALID_TOOL_CALLING_MODES else DEFAULT_TOOL_CALLING_MODE


def _coerce_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                btype = item.get("type")
                if btype in ("reasoning", "thinking"):
                    continue  # never leak reasoning content into prompts
                if btype == "text":
                    parts.append(str(item.get("text") or ""))
                elif btype == "tool_result":
                    parts.append(_coerce_text(item.get("content")))
                elif btype == "tool_use":
                    parts.append(
                        json.dumps(
                            {"name": item.get("name"), "arguments": item.get("input", {})},
                            ensure_ascii=False,
                        )
                    )
                elif "text" in item:
                    parts.append(str(item.get("text") or ""))
        return "\n".join(p for p in parts if p)
    return str(content)


def _tool_fn(tool: Any) -> dict | None:
    """Unwrap a tool dict: bare {function:{...}} counts even without type:function."""
    if not isinstance(tool, dict):
        return None
    fn = tool.get("function")
    if isinstance(fn, dict):
        return fn
    return tool


def extract_tool_names(tools: list[dict] | None) -> set[str]:
    names: set[str] = set()
    for tool in tools or []:
        fn = _tool_fn(tool)
        if fn is not None and fn.get("name"):
            names.add(str(fn["name"]))
    return names


def format_tools_instructions(
    tools: list[dict] | None,
    tool_choice: Any = None,
    *,
    mode: str = DEFAULT_TOOL_CALLING_MODE,
) -> str:
    """Format OpenAI tool definitions into compact instructions for the model."""
    if not tools or mode not in ("json", "xml") or tool_choice == "none":
        return ""

    specs: list[dict[str, Any]] = []
    for tool in tools:
        fn = _tool_fn(tool)
        if fn is None or not fn.get("name"):
            continue
        spec: dict[str, Any] = {"name": fn["name"]}
        if fn.get("description"):
            spec["description"] = fn["description"]
        if fn.get("parameters") is not None:
            spec["parameters"] = fn["parameters"]
        specs.append(spec)
    if not specs:
        return ""

    choice_note = ""
    if tool_choice == "required":
        choice_note = " You MUST invoke at least one tool in this turn."
    elif isinstance(tool_choice, dict):
        forced = (tool_choice.get("function") or {}).get("name") or tool_choice.get("name")
        if forced:
            choice_note = f' You MUST call the tool named "{forced}" in this turn.'

    if mode == "xml":
        fmt = (
            'To call a tool, output one or more `<tool_call>{"name": "<tool_name>", "arguments": {<json_args>}}</tool_call>` blocks. '
            "Do not fabricate tool results; wait for the user to provide them."
        )
    else:
        fmt = (
            "To call one or more tools, respond with a fenced JSON block of the exact shape:\n"
            '```json\n{"tool_calls": [{"name": "<tool_name>", "arguments": {<json_args>}}]}\n```\n'
            "Do not fabricate tool results; wait for the tool output to be provided."
        )

    return f"Available tools:\n{json.dumps(specs, ensure_ascii=False)}\n{fmt}{choice_note}"


def _format_single_message(msg: dict, *, override_text: str | None = None) -> str:
    role = str(msg.get("role") or "user").lower()
    text = override_text if override_text is not None else _coerce_text(msg.get("content"))
    if role == "tool":
        name = msg.get("name") or msg.get("tool_call_id") or "tool"
        return f"Tool ({name}) result:\n{text}"
    if role == "assistant":
        parts = [text] if text else []
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            calls_compact = []
            for tc in tool_calls:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and fn.get("name"):
                    args = fn.get("arguments", "{}")
                    if isinstance(args, str):
                        with contextlib.suppress(Exception):
                            args = json.loads(args)
                    calls_compact.append({"name": fn["name"], "arguments": args})
            if calls_compact:
                parts.append(
                    f"```json\n{json.dumps({'tool_calls': calls_compact}, ensure_ascii=False)}\n```"
                )
        return "Assistant:\n" + "\n".join(parts)
    return f"User:\n{text}"


def _truncate_middle(text: str, max_length: int, head_ratio: float = 0.65) -> str:
    if len(text) <= max_length:
        return text
    marker_tmpl = "\n\n[...proxy truncated {n} characters to fit LMArena limit...]\n\n"
    budget = max_length - len(marker_tmpl.format(n=len(text)))
    head = int(budget * head_ratio)
    tail = budget - head
    dropped = len(text) - budget
    return text[:head] + marker_tmpl.format(n=dropped) + text[-tail:]


def _compact_tool_block(prompt: str, level: int = 1) -> str:
    """Shrink JSON specs inside `Available tools:`.

    Level 1: truncate description strings to 240 chars.
    Level 2: drop parameter-level description/examples/default keys entirely
    (structure and names preserved - never cut the JSON array mid-way).
    """
    idx = prompt.find("Available tools:\n")
    if idx < 0:
        return prompt
    start = idx + len("Available tools:\n")
    try:
        specs, end = json.JSONDecoder().raw_decode(prompt[start:])
    except Exception:
        return prompt

    def shrink(obj, depth=0, key=None, in_params=False):
        if isinstance(obj, str):
            # Only `description` values may be truncated: truncating enum
            # values, names, defaults, etc. would invent invalid values.
            if key == "description" and len(obj) > 240:
                return obj[:240] + "…"
            return obj
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if level >= 2 and in_params and k in ("description", "examples", "default"):
                    continue
                out[k] = shrink(v, depth + 1, key=k, in_params=in_params or k == "parameters")
            return out
        if isinstance(obj, list):
            return [shrink(v, depth + 1, key=key, in_params=in_params) for v in obj]
        return obj

    compact = json.dumps(shrink(specs), ensure_ascii=False, separators=(",", ":"))
    return prompt[:start] + compact + prompt[start + end:]


def _compact_skills_catalog(prompt: str) -> str:
    """Towa-style system prompts inline a huge skills list; keep name+path, drop prose.

    Only lines inside a ``<skills>...</skills>`` section are compressed. Without
    such a section, look-alike lines elsewhere are real content, not a catalog,
    so the prompt is returned unchanged (callers fall through to other fitting).
    """
    if not re.search(r"<skills\b[^>]*>", prompt, re.IGNORECASE):
        return prompt
    out = []
    in_skills = False
    for line in prompt.split("\n"):
        lower = line.lower()
        if re.search(r"</skills\s*>", lower):
            in_skills = False
            out.append(line)
            continue
        if re.search(r"<skills\b[^>]*>", lower):
            in_skills = True
            out.append(line)
            continue
        if in_skills:
            m = re.match(r"^- ([\w.\-]+): (.+)$", line)
            if m and len(line) > 200:
                path_m = re.search(r"(\(/[^)]+SKILL\.md\))", line)
                line = f"- {m.group(1)}: {path_m.group(1)}" if path_m else f"- {m.group(1)}:"
        out.append(line)
    return "\n".join(out)


def _fit_to_limit(prompt: str, max_length: int) -> str:
    """Guarantee len(prompt) <= max_length.

    Stages (each logged at debug level via the marker comment channel):
    skills-catalog -> tool descriptions (240) -> tool schema keys dropped ->
    middle-out truncation (head-heavy: preserves tail instruction/choice notes).
    """
    if len(prompt) <= max_length:
        return prompt
    fitted = _compact_skills_catalog(prompt)
    if len(fitted) > max_length:
        fitted = _compact_tool_block(fitted, level=1)
    if len(fitted) > max_length:
        fitted = _compact_tool_block(fitted, level=2)
    if len(fitted) > max_length:
        fitted = _truncate_middle(fitted, max_length, head_ratio=0.55)
    return fitted


def build_prompt_from_messages(
    messages: list[dict],
    last_message_text: str,
    *,
    is_followup_session: bool = False,
    tools: list[dict] | None = None,
    tool_choice: Any = None,
    tool_mode: str = DEFAULT_TOOL_CALLING_MODE,
    max_length: int = 113567,
) -> str:
    """Build the Arena `userMessage.content` prompt while preserving history and tool schemas."""
    system_parts = [_coerce_text(m.get("content")) for m in messages if m.get("role") == "system"]
    system_prompt = "\n\n".join(p for p in system_parts if p)
    non_system = [m for m in messages if m.get("role") != "system"]
    tool_block = format_tools_instructions(tools, tool_choice, mode=tool_mode)

    if is_followup_session and non_system:
        # Trailing unit = consecutive tool results, optionally followed by one
        # user message (Anthropic conversion puts accompanying text/images
        # there). Without this, tool-result text is lost on follow-ups.
        suffix: list[dict] = []
        idx = len(non_system) - 1
        if (
            idx >= 1
            and str(non_system[idx].get("role") or "").lower() == "user"
            and str(non_system[idx - 1].get("role") or "").lower() == "tool"
        ):
            suffix.append(non_system[idx])
            idx -= 1
        while idx >= 0 and str(non_system[idx].get("role") or "").lower() == "tool":
            suffix.append(non_system[idx])
            idx -= 1
        if suffix:
            suffix.reverse()
            parts: list[str] = []
            for m in suffix:
                if str(m.get("role") or "").lower() == "tool":
                    parts.append(_format_single_message(m))
                else:
                    # Accompanying user text; images ride as attachments (text may be empty).
                    txt = _coerce_text(m.get("content"))
                    if txt:
                        parts.append(f"User:\n{txt}")
            if parts:
                return _fit_to_limit("\n\n".join(parts), max_length)
        return _fit_to_limit(last_message_text, max_length)

    # Single-turn without tools: keep exact legacy format for full backward compatibility.
    if len(non_system) <= 1 and not tool_block:
        if system_prompt and last_message_text:
            return _fit_to_limit(f"{system_prompt}\n\n{last_message_text}", max_length)
        return _fit_to_limit(last_message_text or system_prompt, max_length)

    header_parts = [p for p in (system_prompt, tool_block) if p]
    header = "\n\n".join(header_parts)

    if len(non_system) <= 1:
        body = (
            last_message_text
            if non_system and non_system[0].get("role") == "user"
            else (
                _format_single_message(non_system[0], override_text=last_message_text)
                if non_system
                else ""
            )
        )
        return _fit_to_limit(f"{header}\n\n{body}".strip() if header else body, max_length)

    history_msgs = non_system[:-1]
    history_entries = [_format_single_message(m) for m in history_msgs]
    current_entry = _format_single_message(non_system[-1], override_text=last_message_text)

    def _has_tool_calls(msg: dict, entry: str) -> bool:
        if str(msg.get("role") or "").lower() != "assistant":
            return False
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            return True
        # Fallback for content-based tool_use blocks already rendered into the entry.
        return '"tool_calls"' in entry

    # Group history into atomic turns: an assistant entry carrying tool_calls
    # plus all immediately following Tool entries is one unit, so truncation
    # never orphans a tool result or strands a tool_call without its results.
    # Consecutive orphan Tool entries (no preceding tool-calling assistant)
    # form their own unit.
    history_units: list[list[str]] = []
    unit_open_for_tools: bool = False
    for msg, entry in zip(history_msgs, history_entries):
        is_tool = str(msg.get("role") or "").lower() == "tool" or entry.startswith("Tool (")
        if is_tool and history_units and unit_open_for_tools:
            history_units[-1].append(entry)
            continue
        history_units.append([entry])
        unit_open_for_tools = False if is_tool else _has_tool_calls(msg, entry)

    def _assemble(units: list[list[str]]) -> str:
        hist = [entry for unit in units for entry in unit]
        sections: list[str] = []
        if header:
            sections.append(header)
        if hist:
            sections.append("Conversation history:\n" + "\n\n".join(hist))
        sections.append(current_entry)
        return "\n\n".join(sections)

    prompt = _assemble(history_units)
    while len(prompt) > max_length and history_units:
        history_units.pop(0)
        # Never leave the remaining history starting with a Tool result:
        # drop whole leading units that begin with a Tool entry.
        while history_units and (
            history_units[0][0].startswith("Tool (")
        ):
            history_units.pop(0)
        prompt = _assemble(history_units)
    return _fit_to_limit(prompt, max_length)


def _normalize_tool_call_item(item: Any, allowed_names: set[str] | None) -> dict | None:
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or "").strip()
    if not name:
        return None
    if allowed_names:
        # Tolerate legacy namespacing (functions.bash, default.bash): match on
        # the terminal segment and canonicalize to the allowed name.
        if name not in allowed_names:
            terminal = name.rsplit(".", 1)[-1]
            match = next(
                (a for a in allowed_names if a == terminal or a.rsplit(".", 1)[-1] == terminal),
                None,
            )
            if match is None:
                return None
            name = match
    args = item.get("arguments", item.get("input", {}))
    args_str = (
        args
        if isinstance(args, str)
        else json.dumps(args if args is not None else {}, ensure_ascii=False)
    )
    return {
        "id": f"call_{uuid.uuid4().hex[:24]}",
        "type": "function",
        "function": {"name": name, "arguments": args_str},
    }


def _loads_lenient(s: str):
    """json.loads tolerant to model sloppiness: literal control chars in strings
    (astra frequently emits multi-line bash commands with raw newlines inside
    JSON string values), trailing commas, surrounding prose/fences."""
    candidates = [s]
    stripped = s.strip()
    if stripped.startswith("{"):
        # balanced-brace substring from first { to its matching }
        depth = 0
        in_str = False
        esc = False
        for i, ch in enumerate(stripped):
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidates.append(stripped[: i + 1])
                    break
    seen = set()
    for cand in candidates:
        no_trailing = re.sub(r",(\s*[}\]])", r"\1", cand)
        variants = [
            cand,
            no_trailing,  # trailing commas
            # invalid escapes (\d, \s, \w in commands): double the backslash
            re.sub(r"(?<!\\)\\(?![\"\\/bfnrtu])", r"\\\\", no_trailing),
        ]
        for v in variants:
            if v in seen:
                continue
            seen.add(v)
            try:
                return json.loads(v, strict=False)
            except Exception:
                continue
    # last resort: python-literal style (single quotes, True/False/None)
    import ast

    for cand in candidates:
        try:
            obj = ast.literal_eval(cand)
        except Exception:
            continue
        if isinstance(obj, (dict, list)):
            return json.loads(json.dumps(obj, default=str), strict=False)
    return None


def parse_tool_calls_from_text(
    text: str,
    *,
    mode: str = DEFAULT_TOOL_CALLING_MODE,
    allowed_names: set[str] | None = None,
) -> tuple[str, list[dict]]:
    """Extract OpenAI-format tool_calls from model text according to `mode` ('json' or 'xml')."""
    if not text or mode not in ("json", "xml"):
        return text, []

    found: list[dict] = []
    spans_to_strip: list[tuple[int, int]] = []

    def _accept_items(items, span):
        named = [it for it in items if isinstance(it, dict) and it.get("name")]
        parsed = [tc for it in items if (tc := _normalize_tool_call_item(it, allowed_names))]
        if parsed:
            found.extend(parsed)
            # Only strip the block when every named item was accepted;
            # otherwise keep the text as evidence instead of erasing calls.
            if len(parsed) == len(named):
                spans_to_strip.append(span)
        return parsed

    def _items_of(obj):
        return (
            obj.get("tool_calls")
            if isinstance(obj, dict) and isinstance(obj.get("tool_calls"), list)
            else [obj]
        )

    if mode == "xml":
        for m in _XML_TOOL_CALL_RE.finditer(text):
            obj = _loads_lenient(m.group(1))
            if obj is None:
                continue
            _accept_items(_items_of(obj), m.span())
        if not found:
            # Unclosed <tool_call> (stream truncated / missing close tag)
            m2 = re.search(r"<tool_call>\s*(.*)$", text, re.DOTALL)
            if m2:
                body = re.sub(r"```\s*$", "", m2.group(1).strip())
                obj = _loads_lenient(body)
                if obj is not None:
                    _accept_items(_items_of(obj), m2.span())
        if not found:
            # Cross-mode secondary: fenced JSON under xml mode
            for m in _JSON_FENCE_RE.finditer(text):
                obj = _loads_lenient(m.group(1))
                if obj is None:
                    continue
                _accept_items(_items_of(obj), m.span())
    else:
        for m in _JSON_FENCE_RE.finditer(text):
            obj = _loads_lenient(m.group(1))
            if obj is None:
                continue
            if isinstance(obj, dict) and (
                isinstance(obj.get("tool_calls"), list)
                or ("name" in obj and ("arguments" in obj or "input" in obj))
            ):
                _accept_items(_items_of(obj), m.span())

        if not found:
            stripped = text.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                obj = _loads_lenient(stripped)
                if isinstance(obj, dict) and isinstance(obj.get("tool_calls"), list):
                    parsed = [
                        tc
                        for it in obj["tool_calls"]
                        if (tc := _normalize_tool_call_item(it, allowed_names))
                    ]
                    if parsed:
                        return "", parsed
        if not found:
            # Cross-mode secondary: <tool_call> markup under json mode
            for m in _XML_TOOL_CALL_RE.finditer(text):
                obj = _loads_lenient(m.group(1))
                if obj is None:
                    continue
                _accept_items(_items_of(obj), m.span())

    if not found:
        return text, []

    out_parts: list[str] = []
    pos = 0
    for start, end in spans_to_strip:
        out_parts.append(text[pos:start])
        pos = end
    out_parts.append(text[pos:])
    remaining = "".join(out_parts).strip()
    return remaining, found


def _anthropic_images_to_openai_parts(content: Any) -> list[dict[str, Any]]:
    """Collect Anthropic ``image`` blocks (base64/url sources) as OpenAI image_url parts."""
    blocks: list[Any] = []
    if isinstance(content, list):
        blocks = content
    elif isinstance(content, dict):
        blocks = [content]
    parts: list[dict[str, Any]] = []
    for block in blocks:
        if not isinstance(block, dict) or block.get("type") != "image":
            continue
        url: str | None = None
        source = block.get("source")
        if isinstance(source, dict):
            data = source.get("data")
            if isinstance(data, str) and data:
                if data.startswith("data:"):
                    url = data
                else:
                    media_type = (
                        source.get("media_type") or source.get("mime_type") or "image/png"
                    )
                    url = f"data:{media_type};base64,{data}"
            elif isinstance(source.get("url"), str) and source.get("url"):
                url = str(source["url"])
        elif isinstance(source, str) and source:
            url = source
        if not url and isinstance(block.get("url"), str) and block.get("url"):
            url = str(block["url"])
        if url:
            parts.append({"type": "image_url", "image_url": {"url": url}})
    return parts


def _anthropic_document_to_openai_part(block: dict) -> dict[str, Any]:
    """Anthropic document block -> OpenAI file part (or visible text placeholder for URLs)."""
    import base64 as _b64

    source = block.get("source") if isinstance(block.get("source"), dict) else {}
    title = str(block.get("title") or "document")
    stype = source.get("type")
    if stype == "base64" and isinstance(source.get("data"), str) and source["data"]:
        media = source.get("media_type") or "application/pdf"
        ext = "pdf" if "pdf" in media else "bin"
        fname = title if "." in title else f"{title}.{ext}"
        return {
            "type": "file",
            "file": {"filename": fname, "file_data": f"data:{media};base64,{source['data']}"},
        }
    if stype == "text" and isinstance(source.get("data"), str):
        data = _b64.b64encode(source["data"].encode("utf-8")).decode()
        fname = title if "." in title else f"{title}.txt"
        return {
            "type": "file",
            "file": {"filename": fname, "file_data": f"data:text/plain;base64,{data}"},
        }
    url = source.get("url") if stype == "url" else None
    return {"type": "text", "text": f"[document: {url or title}]"}


def anthropic_to_openai_request(request: Any) -> dict[str, Any]:
    """Translate an AnthropicMessageRequest into an OpenAI-compatible chat completions body."""
    openai_messages: list[dict[str, Any]] = []

    if request.system:
        sys_text = _coerce_text(request.system)
        if sys_text:
            openai_messages.append({"role": "system", "content": sys_text})

    for msg in request.messages:
        role = msg.get("role", "user")
        content = msg.get("content", "")
        if isinstance(content, list):
            text_parts: list[str] = []
            ordered_parts: list[dict[str, Any]] = []
            tool_calls: list[dict[str, Any]] = []
            tool_results: list[dict[str, Any]] = []
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text":
                    text_parts.append(str(block.get("text") or ""))
                    ordered_parts.append({"type": "text", "text": str(block.get("text") or "")})
                elif btype in ("thinking", "reasoning"):
                    continue  # dropped deliberately: never forwarded as text
                elif btype == "image":
                    ordered_parts.extend(_anthropic_images_to_openai_parts([block]))
                elif btype == "document":
                    ordered_parts.append(_anthropic_document_to_openai_part(block))
                elif btype == "tool_use":
                    tool_calls.append(
                        {
                            "id": str(block.get("id") or f"call_{uuid.uuid4().hex[:24]}"),
                            "type": "function",
                            "function": {
                                "name": str(block.get("name") or ""),
                                "arguments": json.dumps(block.get("input", {}), ensure_ascii=False),
                            },
                        }
                    )
                elif btype == "tool_result":
                    tr_text = _coerce_text(block.get("content"))
                    tr_images = _anthropic_images_to_openai_parts(block.get("content"))
                    # Images ride INSIDE the tool message: a trailing synthetic
                    # user message breaks follow-up tool-turn detection and
                    # loses the tool text on that path.
                    tr_content: Any = (
                        [{"type": "text", "text": tr_text}] + tr_images if tr_images else tr_text
                    )
                    tool_results.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(block.get("tool_use_id") or ""),
                            "content": tr_content,
                        }
                    )
            if tool_results:
                openai_messages.extend(tool_results)
                if text_parts:
                    openai_messages.append({"role": role, "content": "\n".join(text_parts)})
            else:
                has_rich = any(p.get("type") != "text" for p in ordered_parts)
                entry: dict[str, Any] = {
                    "role": role,
                    "content": ordered_parts if has_rich else "\n".join(text_parts),
                }
                if tool_calls:
                    entry["tool_calls"] = tool_calls
                openai_messages.append(entry)
        else:
            openai_messages.append({"role": role, "content": content})

    openai_body: dict[str, Any] = {
        "model": request.model,
        "messages": openai_messages,
        "max_tokens": request.max_tokens,
        "stream": request.stream,
    }
    if request.temperature is not None:
        openai_body["temperature"] = request.temperature
    if getattr(request, "tools", None):
        openai_body["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": t.get("name", ""),
                    "description": t.get("description", ""),
                    "parameters": t.get("input_schema", t.get("parameters", {})),
                },
            }
            for t in request.tools
            if isinstance(t, dict) and t.get("name")
        ]
    tc = getattr(request, "tool_choice", None)
    if isinstance(tc, dict):
        t_type = tc.get("type")
        if t_type == "any":
            openai_body["tool_choice"] = "required"
        elif t_type == "tool" and tc.get("name"):
            openai_body["tool_choice"] = {"type": "function", "function": {"name": tc["name"]}}
        elif t_type == "none":
            openai_body["tool_choice"] = "none"
    return openai_body


def openai_response_to_anthropic(result: dict[str, Any], model: str) -> dict[str, Any]:
    """Convert an OpenAI chat completion response (including tool_calls) into Anthropic format."""
    choices = result.get("choices") or []
    msg = choices[0].get("message", {}) if choices else {}
    text_content = str(msg.get("content") or "")
    tool_calls = msg.get("tool_calls") or []

    blocks: list[dict[str, Any]] = []
    if text_content:
        blocks.append({"type": "text", "text": text_content})
    for tc in tool_calls:
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments", "{}")
        try:
            parsed_input = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
        except Exception:
            parsed_input = {"raw": raw_args}
        blocks.append(
            {
                "type": "tool_use",
                "id": tc.get("id") or f"toolu_{uuid.uuid4().hex[:24]}",
                "name": fn.get("name", ""),
                "input": parsed_input,
            }
        )
    if not blocks:
        blocks.append({"type": "text", "text": ""})

    usage = result.get("usage") or {}
    return {
        "id": result.get("id", f"msg_{uuid.uuid4()}"),
        "type": "message",
        "role": "assistant",
        "content": blocks,
        "model": model,
        "stop_reason": "tool_use" if tool_calls else "end_turn",
        "usage": {
            "input_tokens": usage.get("prompt_tokens", 0),
            "output_tokens": usage.get("completion_tokens", len(text_content)),
        },
    }
