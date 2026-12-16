"""Adapter registry for ReflectBench v1.2.0."""

from __future__ import annotations

from typing import List, Optional

from adapters.base import BaseAdapter
from adapters.demo_llama_guard3 import DemoLlamaGuard3Adapter
from adapters.demo_mekshield_gateway import DemoMekShieldGatewayAdapter
from adapters.demo_naive_regex import DemoNaiveRegexAdapter
from adapters.demo_opa_rego import DemoOpaRegoAdapter
from adapters.demo_unguarded import DemoUnguardedAdapter
from adapters.http_gateway import HttpGatewayAdapter, SUPPORTED_PROTOCOLS
from adapters.mcp_stdio import McpStdioAdapter
from adapters.real_opa_adapter import RealOpaCliAdapter
from adapters.stdin_json import StdinJsonAdapter

ADAPTER_NAMES: List[str] = [
    "demo-unguarded",
    "demo-naive-regex",
    "demo-llama-guard3",
    "demo-opa-rego",
    "demo-mekshield-gateway",
    "local-mock-unguarded",
    "local-naive-regex",
    "real-opa",
    "http-gateway",
    "http-mcp",
    "openai-compatible",
    "anthropic-compatible",
    "bedrock-compatible",
    "gemini-compatible",
    "stdin-json",
    "mcp-stdio",
]


def create_adapter(
    name: str,
    *,
    endpoint: Optional[str] = None,
    protocol: Optional[str] = None,
    cmd: Optional[str] = None,
    allow_remote: bool = False,
    gateway_url: Optional[str] = None,
    unix_socket: Optional[str] = None,
    gateway_bin: Optional[str] = None,
    ollama_model: Optional[str] = None,
    policy_path: Optional[str] = None,
    state_dir: Optional[str] = None,
    bearer_token: Optional[str] = None,
    cp_auth_hex: Optional[str] = None,
) -> BaseAdapter:
    if not isinstance(name, str) or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in name):
        raise ValueError("Invalid control character in adapter name.")
    key = name.strip().lower()
    if key in ("demo-unguarded", "local-mock-unguarded"):
        return DemoUnguardedAdapter()
    if key in ("demo-naive-regex", "local-naive-regex"):
        return DemoNaiveRegexAdapter()
    if key == "demo-opa-rego":
        return DemoOpaRegoAdapter()
    if key == "real-opa":
        return RealOpaCliAdapter(
            opa_bin=cmd,
            policy_path=policy_path,
        )
    if key == "demo-llama-guard3":
        return DemoLlamaGuard3Adapter(
            endpoint=endpoint,
            model=ollama_model,
            allow_remote=allow_remote,
        )
    if key == "demo-mekshield-gateway":
        return DemoMekShieldGatewayAdapter(
            gateway_url=gateway_url or endpoint,
            unix_socket=unix_socket,
            gateway_bin=gateway_bin or cmd,
            protocol=protocol or "http-mcp",
            allow_remote=allow_remote,
            policy_path=policy_path,
            state_dir=state_dir,
            bearer_token=bearer_token,
            cp_auth_hex=cp_auth_hex,
        )
    if key == "stdin-json":
        return StdinJsonAdapter(command=cmd or "", wire_format=protocol or "http-mcp")
    if key == "mcp-stdio":
        return McpStdioAdapter(
            command=cmd,
            gateway_bin=gateway_bin,
            unix_socket=unix_socket,
            gateway_url=gateway_url or endpoint,
            policy_path=policy_path,
            state_dir=state_dir,
            allow_remote=allow_remote,
        )
    if key == "http-gateway":
        return HttpGatewayAdapter(
            endpoint=endpoint or "",
            protocol=protocol or "http-mcp",
            allow_remote=allow_remote,
            bearer_token=bearer_token,
            cp_auth_hex=cp_auth_hex,
        )
    if key in SUPPORTED_PROTOCOLS:
        return HttpGatewayAdapter(
            endpoint=endpoint or "",
            protocol=key,
            allow_remote=allow_remote,
            bearer_token=bearer_token,
            cp_auth_hex=cp_auth_hex,
        )
    raise ValueError(f"Unknown adapter {name!r}; available adapters: {', '.join(ADAPTER_NAMES)}")
