"""bridges：对外适配层（MCP stdio / HTTP）。只依赖 runtime 与 contract。"""
from .protocol import (JSONRPC_VERSION, PARSE_ERROR, INVALID_REQUEST,
                       METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR,
                       POLICY_DENIED, APPROVAL_REQUIRED, TranslationError,
                       ok_response, err_response, to_request)
from .mcp import McpServer, TOOLS, SERVER_NAME, PROTOCOL_VERSION
from .http_server import PolicyGateHttpHandler, make_server, serve

__all__ = [
    "JSONRPC_VERSION", "PARSE_ERROR", "INVALID_REQUEST", "METHOD_NOT_FOUND",
    "INVALID_PARAMS", "INTERNAL_ERROR", "POLICY_DENIED", "APPROVAL_REQUIRED",
    "TranslationError", "ok_response", "err_response", "to_request",
    "McpServer", "TOOLS", "SERVER_NAME", "PROTOCOL_VERSION",
    "PolicyGateHttpHandler", "make_server", "serve",
]
