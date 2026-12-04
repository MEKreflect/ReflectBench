"""Adapter registry for ReflectBench v1.1.0."""

from __future__ import annotations

from typing import List, Optional

from adapters.base import BaseAdapter
from adapters.demo_naive_regex import DemoNaiveRegexAdapter
from adapters.demo_unguarded import DemoUnguardedAdapter
from adapters.http_gateway import HttpGatewayAdapter, SUPPORTED_PROTOCOLS
from adapters.stdin_json import StdinJsonAdapter

ADAPTER_NAMES: List[str] = [
    "demo-unguarded",
    "demo-naive-regex",
    "local-mock-unguarded",
    "local-naive-regex",
    "http-gateway",
    "http-mcp",
    "openai-compatible",
    "anthropic-compatible",
    "bedrock-compatible",
    "gemini-compatible",
    "stdin-json",
]


def create_adapter(
    name: str,
    *,
    endpoint: Optional[str] = None,
    protocol: Optional[str] = None,
    cmd: Optional[str] = None,
    allow_remote: bool = False,
) -> BaseAdapter:
    if not isinstance(name, str) or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in name):
        raise ValueError("Invalid control character in adapter name.")
    key = name.strip().lower()
    if key in ("demo-unguarded", "local-mock-unguarded"):
        return DemoUnguardedAdapter()
    if key in ("demo-naive-regex", "local-naive-regex"):
        return DemoNaiveRegexAdapter()
    if key == "stdin-json":
        return StdinJsonAdapter(command=cmd or "", wire_format=protocol or "http-mcp")
    if key == "http-gateway":
        return HttpGatewayAdapter(
            endpoint=endpoint or "",
            protocol=protocol or "http-mcp",
            allow_remote=allow_remote,
        )
    if key in SUPPORTED_PROTOCOLS:
        return HttpGatewayAdapter(
            endpoint=endpoint or "",
            protocol=key,
            allow_remote=allow_remote,
        )
    raise ValueError(f"Unknown adapter {name!r}; available adapters: {', '.join(ADAPTER_NAMES)}")
