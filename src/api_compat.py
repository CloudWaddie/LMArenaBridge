"""Wire-format adapters for inference clients."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

from fastapi import HTTPException
from starlette.responses import JSONResponse, StreamingResponse


def sse(data: dict, event: str | None = None) -> str:
    prefix = f"event: {event}\n" if event else ""
    return f"{prefix}data: {json.dumps(data)}\n\n"


def stream_response(iterator: AsyncIterator[str]) -> StreamingResponse:
    return StreamingResponse(
        iterator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "X-LMArenaBridge-Usage": "estimated",
        },
    )


def error_status(error: dict, default: int = 502) -> int:
    code = str(error.get("code") or "").removeprefix("http_")
    if code.isdecimal() and 400 <= int(code) <= 599:
        return int(code)
    return {
        "authentication_error": 401,
        "forbidden_error": 403,
        "permission_error": 403,
        "not_found_error": 404,
        "invalid_request_error": 400,
        "rate_limit_error": 429,
        "overloaded_error": 529,
        "timeout_error": 504,
    }.get(error.get("type"), default)


def error_body(status: int, message: str, *, anthropic: bool = False) -> dict:
    kind = {
        401: "authentication_error",
        403: "permission_error",
        404: "not_found_error",
        413: "request_too_large",
        429: "rate_limit_error",
        529: "overloaded_error",
    }.get(status, "api_error" if status >= 500 else "invalid_request_error")
    if anthropic:
        return {"type": "error", "error": {"type": kind, "message": message}}
    return {
        "error": {
            "message": message,
            "type": "server_error" if status >= 500 else kind,
            "param": None,
            "code": None,
        }
    }


def error_response(
    error: dict, *, anthropic: bool = False, status: int | None = None, headers: dict | None = None
) -> JSONResponse:
    status = status if status is not None else error_status(error)
    message = str(error.get("message") or "Inference request failed")
    body = error_body(status, message, anthropic=anthropic)
    if not anthropic:
        body["error"]["code"] = error.get("code")
        # Retain the detail field used by existing bridge clients.
        body["detail"] = message
    return JSONResponse(body, status_code=status, headers=headers)


def usage_estimate(prompt: str, text: str, reasoning: str = "") -> dict[str, int]:
    """Estimate usage when upstream provides no tokenizer or billing counts."""

    def estimate(value: str) -> int:
        return (len(value.encode("utf-8", errors="replace")) + 3) // 4

    input_tokens = estimate(prompt)
    reasoning_tokens = estimate(reasoning)
    output_tokens = estimate(text) + reasoning_tokens
    result = {
        "prompt_tokens": input_tokens,
        "completion_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
    }
    if reasoning_tokens:
        result["reasoning_tokens"] = reasoning_tokens
    return result


def anthropic_stop_reason(reason: str | None) -> str:
    return {
        "length": "max_tokens",
        "tool_calls": "tool_use",
        "function_call": "tool_use",
        "content_filter": "refusal",
    }.get(reason, "end_turn")


def anthropic_usage(usage: dict) -> dict:
    return {
        "input_tokens": usage.get("prompt_tokens", 0),
        "output_tokens": usage.get("completion_tokens", 0),
    }


async def _chat_events(response: StreamingResponse):
    """Read the bridge's internal Chat Completions stream and preserve keepalives."""
    iterator = response.body_iterator
    buffer = ""
    try:
        async for part in iterator:
            buffer += part.decode("utf-8") if isinstance(part, bytes) else part
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if line.startswith(":"):
                    yield None
                if not line.startswith("data:"):
                    continue
                value = line[5:].strip()
                if value == "[DONE]":
                    return
                obj = json.loads(value)
                if isinstance(obj, dict):
                    yield obj
    finally:
        if close := getattr(iterator, "aclose", None):
            await close()


class _ChatOutput:
    """Collect tool argument fragments and terminal metadata shared by both adapters."""

    def __init__(self) -> None:
        self.calls: dict[int, dict] = {}
        self.finish: str | None = None
        self.usage: dict = {}
        self.error: dict | None = None

    def consume(self, event: dict) -> str:
        if error := event.get("error"):
            self.error = error
            return ""
        self.usage = event.get("usage") or self.usage
        choices = event.get("choices") or []
        if not choices:
            return ""
        choice = choices[0]
        self.finish = choice.get("finish_reason") or self.finish
        delta = choice.get("delta") or {}
        for call in delta.get("tool_calls") or []:
            combined = self.calls.setdefault(
                call.get("index", 0), {"id": None, "function": {"name": "", "arguments": ""}}
            )
            if call.get("id"):
                combined["id"] = call["id"]
            function = call.get("function") or {}
            for field in ("name", "arguments"):
                combined["function"][field] += function.get(field) or ""
        return delta.get("content") or ""

    def failure(self) -> dict | None:
        if self.error:
            return self.error
        if not self.finish:
            return {"message": "Upstream stream ended without a final result.", "code": "http_502"}
        return None


async def anthropic_events(response: StreamingResponse, model: str, input_tokens: int):
    def event(kind: str, **fields: Any) -> str:
        return sse({"type": kind, **fields}, kind)

    message = {
        "id": f"msg_{uuid.uuid4().hex}",
        "type": "message",
        "role": "assistant",
        "content": [],
        "model": model,
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": 0},
    }
    yield event("message_start", message=message)
    output = _ChatOutput()
    text_started = False
    async for chunk in _chat_events(response):
        if chunk is None:
            yield event("ping")
            continue
        text = output.consume(chunk)
        if output.error:
            break
        if text:
            if not text_started:
                yield event(
                    "content_block_start", index=0, content_block={"type": "text", "text": ""}
                )
                text_started = True
            yield event("content_block_delta", index=0, delta={"type": "text_delta", "text": text})
    if error := output.failure():
        yield sse(error_body(error_status(error), error["message"], anthropic=True), "error")
        return
    if text_started:
        yield event("content_block_stop", index=0)
    for idx, (_, call) in enumerate(sorted(output.calls.items()), start=int(text_started)):
        fn = call["function"]
        block = {"type": "tool_use", "id": call["id"], "name": fn["name"], "input": {}}
        yield event("content_block_start", index=idx, content_block=block)
        yield event(
            "content_block_delta",
            index=idx,
            delta={"type": "input_json_delta", "partial_json": fn["arguments"] or "{}"},
        )
        yield event("content_block_stop", index=idx)
    yield event(
        "message_delta",
        delta={
            "stop_reason": "tool_use" if output.calls else anthropic_stop_reason(output.finish),
            "stop_sequence": None,
        },
        usage=anthropic_usage(output.usage),
    )
    yield event("message_stop")


def responses_to_chat(request: dict) -> dict:
    """Convert supported Responses input items into stateless chat history."""
    if any(request.get(key) for key in ("previous_response_id", "conversation", "background")):
        raise HTTPException(400, "Send the complete Responses input with each request.")
    if request.get("store") is True:
        raise HTTPException(400, "Stored responses are unavailable. Use store=false.")
    text_options = request.get("text") or {}
    if not isinstance(text_options, dict) or (text_options.get("format") or {"type": "text"}) != {
        "type": "text"
    }:
        raise HTTPException(400, "Only text Responses output is supported.")
    items = request.get("input")
    if isinstance(items, str):
        items = [{"role": "user", "content": items}]
    if not isinstance(items, list) or not items:
        raise HTTPException(400, "input must be a string or a nonempty array.")
    messages = []
    if instructions := request.get("instructions"):
        messages.append({"role": "developer", "content": instructions})
    for item in items:
        if not isinstance(item, dict):
            raise HTTPException(400, "Each input item must be an object.")
        kind = item.get("type", "message")
        if kind == "function_call":
            if not all(
                isinstance(item.get(field), str) and item[field]
                for field in ("name", "call_id", "arguments")
            ):
                raise HTTPException(400, "function_call requires name, call_id, and arguments.")
            call = {
                "id": item.get("call_id"),
                "type": "function",
                "function": {"name": item.get("name"), "arguments": item.get("arguments", "{}")},
            }
            if messages and messages[-1].get("role") == "assistant":
                messages[-1].setdefault("tool_calls", []).append(call)
            else:
                messages.append({"role": "assistant", "content": None, "tool_calls": [call]})
        elif (
            kind == "function_call_output"
            and isinstance(item.get("output"), str)
            and item.get("call_id")
        ):
            messages.append(
                {"role": "tool", "tool_call_id": item.get("call_id"), "content": item["output"]}
            )
        elif kind == "message":
            content = item.get("content", "")
            if isinstance(content, list):
                parts = []
                for block in content:
                    if not isinstance(block, dict):
                        raise HTTPException(400, "Each message content part must be an object.")
                    if block.get("type") in ("input_text", "output_text"):
                        parts.append({"type": "text", "text": block.get("text", "")})
                    elif block.get("type") == "input_image" and block.get("image_url"):
                        parts.append(
                            {"type": "image_url", "image_url": {"url": block["image_url"]}}
                        )
                    else:
                        raise HTTPException(400, "Unsupported Responses message content type.")
                content = parts
            messages.append({"role": item.get("role"), "content": content})
        else:
            raise HTTPException(400, "Unsupported Responses input item.")
    tools = request.get("tools") or []
    if not isinstance(tools, list) or any(
        not isinstance(tool, dict) or tool.get("type") != "function" for tool in tools
    ):
        raise HTTPException(400, "Responses supports client-defined function tools.")
    choice = request.get("tool_choice", "auto")
    if isinstance(choice, dict):
        if choice.get("type") != "function":
            raise HTTPException(400, "Unsupported Responses tool choice.")
        choice = {"type": "function", "function": {"name": choice.get("name")}}
    return {
        "model": request.get("model"),
        "messages": messages,
        "stream": request.get("stream", False),
        "stream_options": {"include_usage": True},
        "tools": [{"type": "function", "function": tool} for tool in tools],
        "tool_choice": choice,
        "parallel_tool_calls": request.get("parallel_tool_calls", True),
        "max_completion_tokens": request.get("max_output_tokens"),
    }


def _output_text(text: str) -> dict:
    return {"type": "output_text", "text": text, "annotations": []}


def _response_message(status: str, content: list[dict]) -> dict:
    return {
        "id": f"msg_{uuid.uuid4().hex}",
        "type": "message",
        "role": "assistant",
        "status": status,
        "content": content,
    }


def _response_call(call: dict) -> dict:
    return {
        "id": f"fc_{uuid.uuid4().hex}",
        "type": "function_call",
        "status": "completed",
        "call_id": call["id"],
        **call["function"],
    }


def _response(request: dict, status: str) -> dict:
    return {
        "id": f"resp_{uuid.uuid4().hex}",
        "object": "response",
        "created_at": int(time.time()),
        "model": request.get("model"),
        "status": status,
        "output": [],
        "error": None,
        "incomplete_details": None,
        "usage": None,
        "instructions": request.get("instructions"),
        "max_output_tokens": request.get("max_output_tokens"),
        "metadata": request.get("metadata") or {},
        "parallel_tool_calls": request.get("parallel_tool_calls", True),
        "previous_response_id": None,
        "store": False,
        "temperature": request.get("temperature") if request.get("temperature") is not None else 1,
        "tools": request.get("tools") or [],
        "tool_choice": request.get("tool_choice", "auto"),
        "top_p": request.get("top_p") if request.get("top_p") is not None else 1,
        "text": {"format": {"type": "text"}},
        "truncation": "disabled",
    }


def _finish_response(response: dict, reason: str | None, usage: dict) -> None:
    incomplete = {"length": "max_output_tokens", "content_filter": "content_filter"}.get(reason)
    response["status"] = "incomplete" if incomplete else "completed"
    response["incomplete_details"] = {"reason": incomplete} if incomplete else None
    response["usage"] = {
        **anthropic_usage(usage),
        "total_tokens": usage.get("total_tokens", 0),
        "input_tokens_details": {"cached_tokens": 0},
        "output_tokens_details": {"reasoning_tokens": usage.get("reasoning_tokens", 0)},
    }


def chat_to_response(request: dict, result: dict) -> dict:
    response = _response(request, "completed")
    choice = result["choices"][0]
    message = choice["message"]
    _finish_response(response, choice.get("finish_reason"), result.get("usage") or {})
    if text := message.get("content"):
        response["output"].append(_response_message(response["status"], [_output_text(text)]))
    response["output"].extend(_response_call(call) for call in message.get("tool_calls") or [])
    return response


async def responses_events(request: dict, stream: StreamingResponse):
    sequence = 0

    def event(kind: str, **fields: Any) -> str:
        nonlocal sequence
        data = {"type": kind, "sequence_number": sequence, **fields}
        sequence += 1
        return sse(data, kind)

    response = _response(request, "in_progress")
    yield event("response.created", response=response)
    yield event("response.in_progress", response=response)
    output = _ChatOutput()
    item = None
    text_parts = []
    async for chunk in _chat_events(stream):
        if chunk is None:
            yield ": keep-alive\n\n"
            continue
        text = output.consume(chunk)
        if output.error:
            break
        if not text:
            continue
        if item is None:
            item = _response_message("in_progress", [])
            yield event("response.output_item.added", output_index=0, item=item)
            yield event(
                "response.content_part.added",
                output_index=0,
                item_id=item["id"],
                content_index=0,
                part=_output_text(""),
            )
        text_parts.append(text)
        yield event(
            "response.output_text.delta",
            output_index=0,
            item_id=item["id"],
            content_index=0,
            delta=text,
            logprobs=[],
        )
    if error := output.failure():
        response["status"] = "failed"
        response["error"] = {"code": "server_error", "message": error["message"]}
        yield event("response.failed", response=response)
        return
    _finish_response(response, output.finish, output.usage)
    if item is not None:
        text = "".join(text_parts)
        item["status"] = response["status"]
        item["content"] = [_output_text(text)]
        fields = {"output_index": 0, "item_id": item["id"], "content_index": 0}
        yield event("response.output_text.done", **fields, text=text, logprobs=[])
        yield event("response.content_part.done", **fields, part=item["content"][0])
        yield event("response.output_item.done", output_index=0, item=item)
        response["output"].append(item)
    for _, call in sorted(output.calls.items()):
        index = len(response["output"])
        tool = _response_call(call)
        yield event(
            "response.output_item.added",
            output_index=index,
            item={**tool, "status": "in_progress", "arguments": ""},
        )
        for suffix, field in (("delta", "delta"), ("done", "arguments")):
            yield event(
                f"response.function_call_arguments.{suffix}",
                item_id=tool["id"],
                output_index=index,
                **{field: tool["arguments"]},
            )
        yield event("response.output_item.done", output_index=index, item=tool)
        response["output"].append(tool)
    yield event(f"response.{response['status']}", response=response)
