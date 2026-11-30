"""Pluggable AI provider client with DPAPI key protection and loopback verification."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

DPAPI_ENTROPY = b"KopiedAIProviderKey-v4.1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x1
_LOCAL_PROVIDER_TYPES = frozenset({"ollama", "lm_studio"})
_OPENAI_COMPAT_TYPES = frozenset({"lm_studio", "openai", "openrouter", "custom_openai"})

TransportFn = Callable[[str, dict[str, str], bytes, int], dict[str, Any]]


def dpapi_encrypt_api_key(api_key: str) -> bytes:
    """Encrypt an API key using Windows DPAPI bound to current user + app entropy."""
    if not api_key:
        return b""
    if os.name != "nt":
        raise RuntimeError("DPAPI encryption is only supported on Windows.")
    import win32crypt

    return win32crypt.CryptProtectData(
        api_key.encode("utf-8"),
        "KopiedAIProviderKey",
        DPAPI_ENTROPY,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
    )


def dpapi_decrypt_api_key(blob: bytes) -> str:
    """Decrypt a DPAPI-protected API key blob."""
    if not blob:
        return ""
    if os.name != "nt":
        raise RuntimeError("DPAPI decryption is only supported on Windows.")
    import win32crypt

    _, plaintext = win32crypt.CryptUnprotectData(
        blob,
        DPAPI_ENTROPY,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
    )
    return plaintext.decode("utf-8")


def verify_loopback_endpoint(url: str) -> bool:
    """Return True iff ``url`` is HTTP(S) and every resolved IP is loopback."""
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return False

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False

    hostname = parsed.hostname
    if not hostname:
        return False

    port = parsed.port or (443 if scheme == "https" else 80)

    # Reject raw IP literals immediately if non-loopback
    try:
        literal_ip = ipaddress.ip_address(hostname.split("%", 1)[0])
        return literal_ip.is_loopback
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, ValueError):
        return False

    if not infos:
        return False

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            return False
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        if not ip_obj.is_loopback:
            return False

    return True


@dataclass
class AIProviderConfig:
    """Configuration for an external or local AI provider."""

    provider_type: str
    base_url: str
    model: str
    api_key: str = ""
    allow_local_full_context: bool = False

    @property
    def effective_privacy_mode(self) -> str:
        """Return ``'local_context'`` only for verified loopback local providers."""
        ptype = (self.provider_type or "").strip().lower()
        if (
            ptype in _LOCAL_PROVIDER_TYPES
            and bool(self.allow_local_full_context)
            and verify_loopback_endpoint(self.base_url)
        ):
            return "local_context"
        return "cloud_redacted"


def _default_transport(
    req_url: str, headers: dict[str, str], body_bytes: bytes, timeout_s: int
) -> dict[str, Any]:
    req = urllib.request.Request(
        req_url,
        data=body_bytes,
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw else {}


def _parse_tool_arguments(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        text = raw_args.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except json.JSONDecodeError:
            return {"raw": raw_args}
    return {}


def _join_endpoint(base_url: str, suffix: str, strip_prefix: str = "") -> str:
    base = (base_url or "").strip().rstrip("/")
    if strip_prefix and base.endswith(strip_prefix):
        base = base[: -len(strip_prefix)]
    return f"{base}{suffix}"


class AIProviderClient:
    """Normalized tool-calling client across Ollama, OpenAI-compat, Gemini, and Anthropic."""

    def __init__(self, config: AIProviderConfig) -> None:
        self.config = config

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        timeout_s: int = 45,
        transport_fn: TransportFn | None = None,
    ) -> dict[str, Any]:
        """Execute one chat turn and return normalized assistant message + tool calls."""
        transport = transport_fn or _default_transport
        ptype = (self.config.provider_type or "").strip().lower()

        if ptype == "ollama":
            url, headers, payload = self._build_ollama_request(messages, tools)
            raw = transport(url, headers, json.dumps(payload).encode("utf-8"), timeout_s)
            return self._parse_ollama_response(raw)

        if ptype in _OPENAI_COMPAT_TYPES:
            url, headers, payload = self._build_openai_request(messages, tools)
            raw = transport(url, headers, json.dumps(payload).encode("utf-8"), timeout_s)
            return self._parse_openai_response(raw)

        if ptype == "gemini":
            url, headers, payload = self._build_gemini_request(messages, tools)
            raw = transport(url, headers, json.dumps(payload).encode("utf-8"), timeout_s)
            return self._parse_gemini_response(raw)

        if ptype == "anthropic":
            url, headers, payload = self._build_anthropic_request(messages, tools)
            raw = transport(url, headers, json.dumps(payload).encode("utf-8"), timeout_s)
            return self._parse_anthropic_response(raw)

        raise ValueError(f"Unsupported AI provider_type: {self.config.provider_type!r}")

    def _build_ollama_request(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        url = _join_endpoint(self.config.base_url, "/api/chat")
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        ollama_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            if role == "tool":
                ollama_msgs.append(
                    {
                        "role": "tool",
                        "content": msg.get("content", ""),
                    }
                )
            else:
                entry: dict[str, Any] = {
                    "role": role,
                    "content": msg.get("content", ""),
                }
                if msg.get("tool_calls"):
                    entry["tool_calls"] = [
                        {
                            "function": {
                                "name": tc["name"],
                                "arguments": tc.get("arguments", {}),
                            }
                        }
                        for tc in msg["tool_calls"]
                    ]
                ollama_msgs.append(entry)

        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": ollama_msgs,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        return url, headers, payload

    @staticmethod
    def _parse_ollama_response(raw: dict[str, Any]) -> dict[str, Any]:
        msg = raw.get("message") or {}
        content = msg.get("content") or ""
        calls: list[dict[str, Any]] = []
        for idx, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            calls.append(
                {
                    "id": str(tc.get("id") or f"ollama_call_{idx}"),
                    "name": str(fn.get("name") or ""),
                    "arguments": _parse_tool_arguments(fn.get("arguments")),
                }
            )
        return {"role": "assistant", "content": str(content), "tool_calls": calls}

    def _build_openai_request(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        url = _join_endpoint(self.config.base_url, "/v1/chat/completions", strip_prefix="/v1")
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        openai_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            if role == "assistant" and msg.get("tool_calls"):
                openai_msgs.append(
                    {
                        "role": "assistant",
                        "content": msg.get("content") or "",
                        "tool_calls": [
                            {
                                "id": tc.get("id") or f"call_{i}",
                                "type": "function",
                                "function": {
                                    "name": tc["name"],
                                    "arguments": json.dumps(tc.get("arguments", {})),
                                },
                            }
                            for i, tc in enumerate(msg["tool_calls"])
                        ],
                    }
                )
            elif role == "tool":
                openai_msgs.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg.get("tool_call_id", "call_0"),
                        "content": msg.get("content", ""),
                    }
                )
            else:
                openai_msgs.append(
                    {"role": role, "content": msg.get("content", "")}
                )

        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": openai_msgs,
        }
        if tools:
            payload["tools"] = tools
        return url, headers, payload

    @staticmethod
    def _parse_openai_response(raw: dict[str, Any]) -> dict[str, Any]:
        choices = raw.get("choices") or []
        msg = (choices[0].get("message") if choices else None) or {}
        content = msg.get("content") or ""
        calls: list[dict[str, Any]] = []
        for idx, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            calls.append(
                {
                    "id": str(tc.get("id") or f"openai_call_{idx}"),
                    "name": str(fn.get("name") or ""),
                    "arguments": _parse_tool_arguments(fn.get("arguments")),
                }
            )
        return {"role": "assistant", "content": str(content), "tool_calls": calls}

    def _build_gemini_request(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        safe_model = urllib.parse.quote(self.config.model, safe="")
        url = _join_endpoint(
            self.config.base_url,
            f"/v1beta/models/{safe_model}:generateContent",
            strip_prefix="/v1beta",
        )
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.config.api_key,
        }

        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            text = msg.get("content", "")
            if role == "system":
                if text:
                    system_parts.append({"text": text})
            elif role == "assistant":
                parts: list[dict[str, Any]] = []
                if text:
                    parts.append({"text": text})
                for tc in msg.get("tool_calls") or []:
                    parts.append(
                        {
                            "functionCall": {
                                "name": tc["name"],
                                "args": tc.get("arguments", {}),
                            }
                        }
                    )
                if parts:
                    contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                tool_name = msg.get("name", "tool")
                try:
                    resp_obj = json.loads(text) if isinstance(text, str) else text
                except json.JSONDecodeError:
                    resp_obj = {"output": text}
                if not isinstance(resp_obj, dict):
                    resp_obj = {"result": resp_obj}
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": tool_name,
                                    "response": resp_obj,
                                }
                            }
                        ],
                    }
                )
            else:
                contents.append({"role": "user", "parts": [{"text": text}]})

        payload: dict[str, Any] = {"contents": contents}
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        if tools:
            decls = []
            for t in tools:
                fn = t.get("function") or {}
                decls.append(
                    {
                        "name": fn.get("name", ""),
                        "description": fn.get("description", ""),
                        "parameters": fn.get("parameters", {"type": "object", "properties": {}}),
                    }
                )
            payload["tools"] = [{"functionDeclarations": decls}]
        return url, headers, payload

    @staticmethod
    def _parse_gemini_response(raw: dict[str, Any]) -> dict[str, Any]:
        candidates = raw.get("candidates") or []
        cand = candidates[0] if candidates else {}
        parts = (cand.get("content") or {}).get("parts") or []
        text_chunks: list[str] = []
        calls: list[dict[str, Any]] = []
        for idx, part in enumerate(parts):
            if "text" in part and part["text"]:
                text_chunks.append(str(part["text"]))
            if "functionCall" in part:
                fc = part["functionCall"] or {}
                calls.append(
                    {
                        "id": f"gemini_call_{idx}",
                        "name": str(fc.get("name") or ""),
                        "arguments": _parse_tool_arguments(fc.get("args")),
                    }
                )
        return {
            "role": "assistant",
            "content": "\n".join(text_chunks),
            "tool_calls": calls,
        }

    def _build_anthropic_request(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        url = _join_endpoint(self.config.base_url, "/v1/messages", strip_prefix="/v1")
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "x-api-key": self.config.api_key,
            "anthropic-version": "2023-06-01",
        }

        system_chunks: list[str] = []
        anthropic_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            text = msg.get("content", "")
            if role == "system":
                if text:
                    system_chunks.append(text)
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                if text:
                    blocks.append({"type": "text", "text": text})
                for i, tc in enumerate(msg.get("tool_calls") or []):
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.get("id") or f"toolu_{i}",
                            "name": tc["name"],
                            "input": tc.get("arguments", {}),
                        }
                    )
                anthropic_msgs.append({"role": "assistant", "content": blocks or text})
            elif role == "tool":
                anthropic_msgs.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": msg.get("tool_call_id", "toolu_0"),
                                "content": text,
                            }
                        ],
                    }
                )
            else:
                anthropic_msgs.append({"role": "user", "content": text})

        payload: dict[str, Any] = {
            "model": self.config.model,
            "max_tokens": 1024,
            "messages": anthropic_msgs,
        }
        if system_chunks:
            payload["system"] = "\n\n".join(system_chunks)
        if tools:
            payload["tools"] = [
                {
                    "name": (t.get("function") or {}).get("name", ""),
                    "description": (t.get("function") or {}).get("description", ""),
                    "input_schema": (t.get("function") or {}).get(
                        "parameters", {"type": "object", "properties": {}}
                    ),
                }
                for t in tools
            ]
        return url, headers, payload

    @staticmethod
    def _parse_anthropic_response(raw: dict[str, Any]) -> dict[str, Any]:
        blocks = raw.get("content") or []
        text_chunks: list[str] = []
        calls: list[dict[str, Any]] = []
        for idx, block in enumerate(blocks):
            btype = block.get("type")
            if btype == "text" and block.get("text"):
                text_chunks.append(str(block["text"]))
            elif btype == "tool_use":
                calls.append(
                    {
                        "id": str(block.get("id") or f"anthropic_call_{idx}"),
                        "name": str(block.get("name") or ""),
                        "arguments": _parse_tool_arguments(block.get("input")),
                    }
                )
        return {
            "role": "assistant",
            "content": "\n".join(text_chunks),
            "tool_calls": calls,
        }
