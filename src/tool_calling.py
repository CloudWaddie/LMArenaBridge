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

from .api_compat import anthropic_stop_reason, anthropic_usage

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


def extract_tool_names(tools: list[dict] | None) -> set[str]:
    names: set[str] = set()
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        fn = tool.get("function") if tool.get("type") == "function" else tool
        if isinstance(fn, dict) and fn.get("name"):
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
        if not isinstance(tool, dict):
            continue
        fn = tool.get("function") if tool.get("type") == "function" else tool
        if not isinstance(fn, dict) or not fn.get("name"):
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
            "To call a tool, output a fenced JSON block containing one call:\n"
            '```json\n{"name": "<tool_name>", "arguments": {}}\n```\n'
            "Put all tool parameters inside the arguments object. Use a separate block "
            "for each call. End the response after the call blocks and continue after "
            "the host returns the tool results."
        )

    execution = (
        "The listed tools are available through the external host agent. The host converts "
        "your call block into native tool calls, executes them with the agent's permissions, "
        "and returns the actual results. Use the listed tools to perform requested actions, "
        "including inspecting files, running commands, and checking the current environment "
        "when the corresponding tools are provided. Report a capability as unavailable only "
        "when its tool is absent or the host reports that it cannot be used."
    )
    return f"Available tools:\n{json.dumps(specs, ensure_ascii=False)}\n{execution}\n{fmt}{choice_note}"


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
                    call = {"name": fn["name"], "arguments": args}
                    if tc.get("id"):
                        call["id"] = tc["id"]
                    calls_compact.append(call)
            if calls_compact:
                parts.append(
                    f"```json\n{json.dumps({'tool_calls': calls_compact}, ensure_ascii=False)}\n```"
                )
        return "Assistant:\n" + "\n".join(parts)
    return f"User:\n{text}"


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
    instruction_roles = ("system", "developer")
    system_parts = [
        _coerce_text(m.get("content")) for m in messages if m.get("role") in instruction_roles
    ]
    system_prompt = "\n\n".join(p for p in system_parts if p)
    non_system = [m for m in messages if m.get("role") not in instruction_roles]
    tool_block = format_tools_instructions(tools, tool_choice, mode=tool_mode)

    if is_followup_session and non_system:
        trailing_tools: list[dict] = []
        if non_system[-1].get("role") == "tool":
            for m in reversed(non_system):
                if m.get("role") == "tool":
                    trailing_tools.append(m)
                else:
                    break
            trailing_tools.reverse()
            current_turn = "\n\n".join(_format_single_message(m) for m in trailing_tools)
        else:
            current_turn = last_message_text
        # Tool availability and schemas belong to the current client request.
        # Arena's stored conversation may predate those definitions or permissions.
        return "\n\n".join(p for p in (tool_block, current_turn) if p)

    # Single-turn without tools: keep exact legacy format for full backward compatibility.
    if len(non_system) <= 1 and not tool_block:
        if system_prompt and last_message_text:
            return f"{system_prompt}\n\n{last_message_text}"
        return last_message_text or system_prompt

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
        return f"{header}\n\n{body}".strip() if header else body

    history_entries = [_format_single_message(m) for m in non_system[:-1]]
    current_entry = _format_single_message(non_system[-1], override_text=last_message_text)

    def _assemble(hist: list[str]) -> str:
        sections: list[str] = []
        if header:
            sections.append(header)
        if hist:
            sections.append("Conversation history:\n" + "\n\n".join(hist))
        sections.append(current_entry)
        return "\n\n".join(sections)

    prompt = _assemble(history_entries)
    while len(prompt) > max_length and history_entries:
        history_entries.pop(0)
        prompt = _assemble(history_entries)
    return prompt


def _normalize_tool_call_item(item: Any, allowed_names: set[str] | None) -> dict | None:
    if not isinstance(item, dict):
        return None
    fn = item.get("function") if isinstance(item.get("function"), dict) else item
    name = str(fn.get("name") or "").strip()
    if not name or (allowed_names is not None and name not in allowed_names):
        return None
    args = fn.get("arguments", fn.get("input", {}))
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
        args_str = args
    elif args is None or isinstance(args, dict):
        args_str = json.dumps(args or {}, ensure_ascii=False)
    else:
        return None
    return {
        "id": f"call_{uuid.uuid4().hex[:24]}",
        "type": "function",
        "function": {"name": name, "arguments": args_str},
    }


def _is_single_tool_call(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    fn = item.get("function") if isinstance(item.get("function"), dict) else item
    return "name" in fn and ("arguments" in fn or "input" in fn)


def _decode_fenced_tool_json(block: str) -> Any:
    try:
        return json.loads(block)
    except json.JSONDecodeError as exc:
        # A batch can end with an extra brace after its last complete call.
        # Repair only that separator, leaving every call and argument byte intact.
        if not re.fullmatch(r"}\s*]\s*}\s*", block[exc.pos :]):
            return None
        with contextlib.suppress(json.JSONDecodeError):
            batch = json.loads(block[: exc.pos] + block[exc.pos + 1 :])
            if isinstance(batch, dict) and isinstance(batch.get("tool_calls"), list):
                return batch
        return None


def _parse_json_tool_value(value: Any, allowed_names: set[str] | None) -> list[dict]:
    if isinstance(value, dict) and isinstance(value.get("tool_calls"), list):
        return [
            call
            for item in value["tool_calls"]
            if (call := _normalize_tool_call_item(item, allowed_names))
        ]
    if _is_single_tool_call(value) and (call := _normalize_tool_call_item(value, allowed_names)):
        return [call]
    return []


def _parse_bare_tool_calls(text: str, allowed_names: set[str] | None) -> list[dict]:
    try:
        value = json.loads(text)
    except ValueError:
        pass
    except RecursionError:
        return []
    else:
        return _parse_json_tool_value(value, allowed_names)

    # Some replies omit the fences and print one JSON object per line.
    # Treat the whole reply as text if any line isn't a valid, allowed call.
    calls: list[dict] = []
    previous = ""
    for line in text.split("\n"):
        line = line.strip()
        if not line or line == previous:
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            return []
        if not _is_single_tool_call(value) or not (
            call := _normalize_tool_call_item(value, allowed_names)
        ):
            return []
        calls.append(call)
        previous = line  # Suppress identical adjacent lines in this fallback format.
    return calls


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

    if mode == "xml":
        for m in _XML_TOOL_CALL_RE.finditer(text):
            try:
                obj = json.loads(m.group(1))
            except Exception:
                continue
            items = (
                obj.get("tool_calls")
                if isinstance(obj, dict) and isinstance(obj.get("tool_calls"), list)
                else [obj]
            )
            parsed = [tc for it in items if (tc := _normalize_tool_call_item(it, allowed_names))]
            if parsed:
                found.extend(parsed)
                spans_to_strip.append(m.span())
    else:
        for m in _JSON_FENCE_RE.finditer(text):
            obj = _decode_fenced_tool_json(m.group(1))
            if parsed := _parse_json_tool_value(obj, allowed_names):
                found.extend(parsed)
                spans_to_strip.append(m.span())

        if not found:
            stripped = text.strip()
            if (
                stripped.startswith("{")
                and stripped.endswith("}")
                and (parsed := _parse_bare_tool_calls(stripped, allowed_names))
            ):
                return "", parsed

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
            parts: list[dict[str, Any]] = []
            tool_calls: list[dict[str, Any]] = []
            tool_results: list[dict[str, Any]] = []
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text":
                    parts.append({"type": "text", "text": str(block.get("text") or "")})
                elif btype == "image":
                    source = block.get("source") or {}
                    if (
                        source.get("type") == "base64"
                        and source.get("media_type")
                        and source.get("data")
                    ):
                        url = f"data:{source['media_type']};base64,{source['data']}"
                    elif source.get("type") == "url" and source.get("url"):
                        url = source["url"]
                    else:
                        raise ValueError("An image requires a base64 or URL source.")
                    parts.append({"type": "image_url", "image_url": {"url": url}})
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
                    tool_results.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(block.get("tool_use_id") or ""),
                            "content": (
                                "Tool reported an error:\n" if block.get("is_error") else ""
                            )
                            + _coerce_text(block.get("content")),
                        }
                    )
                elif btype not in ("thinking", "redacted_thinking"):
                    raise ValueError(f"Unsupported Messages content block type: {btype}.")
            translated_content = (
                parts
                if any(part["type"] == "image_url" for part in parts)
                else "\n".join(part["text"] for part in parts)
            )
            if tool_results:
                openai_messages.extend(tool_results)
                if translated_content:
                    openai_messages.append({"role": role, "content": translated_content})
            else:
                entry: dict[str, Any] = {"role": role, "content": translated_content}
                if tool_calls:
                    entry["tool_calls"] = tool_calls
                openai_messages.append(entry)
        else:
            openai_messages.append({"role": role, "content": content})

    openai_body: dict[str, Any] = {
        "model": request.model,
        "messages": openai_messages,
        "max_tokens": getattr(request, "max_tokens", None),
        "stream": getattr(request, "stream", False),
        "stream_options": {"include_usage": True},
    }
    if request.temperature is not None:
        openai_body["temperature"] = request.temperature
    if getattr(request, "tools", None):
        if any(
            not t.get("name") or not isinstance(t.get("input_schema", t.get("parameters")), dict)
            for t in request.tools
        ):
            raise ValueError("Messages supports client-defined tools with an input_schema.")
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
        if tc.get("disable_parallel_tool_use"):
            openai_body["parallel_tool_calls"] = False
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
        except (ValueError, TypeError):
            parsed_input = {"raw": raw_args}
        if not isinstance(parsed_input, dict):
            parsed_input = {"raw": parsed_input}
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
        "id": f"msg_{uuid.uuid4().hex}",
        "type": "message",
        "role": "assistant",
        "content": blocks,
        "model": model,
        "stop_reason": "tool_use"
        if tool_calls
        else anthropic_stop_reason(choices[0].get("finish_reason") if choices else None),
        "stop_sequence": None,
        "usage": anthropic_usage(usage),
    }
