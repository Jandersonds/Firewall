"""Thread-safe NDJSON Unix Domain Socket RPC client used by unprivileged fw-web."""

from __future__ import annotations

import json
import socket
import threading
import uuid
from pathlib import Path
from typing import Any, Optional

from .engine_protocol import DEFAULT_ENGINE_SOCKET, MAX_RPC_MESSAGE_BYTES, RpcResponse


class EngineRpcError(RuntimeError):
    """Raised when an RPC call to fw-engine fails or is denied."""

    def __init__(self, message: str, code: str = "RPC_ERROR"):
        super().__init__(message)
        self.code = code


class EngineClient:
    """Communicates exclusively over /run/fw/engine.sock with zero shell execution."""

    def __init__(
        self,
        socket_path: str | Path = DEFAULT_ENGINE_SOCKET,
        timeout: float = 30.0,
    ):
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)
        self._lock = threading.Lock()

    def call(
        self,
        action: str,
        params: Optional[dict[str, Any]] = None,
        actor: str = "system",
        timeout: Optional[float] = None,
    ) -> Any:
        req_id = uuid.uuid4().hex[:16]
        payload = {
            "id": req_id,
            "action": action,
            "params": params or {},
            "actor": actor or "system",
        }
        encoded = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        if len(encoded) > MAX_RPC_MESSAGE_BYTES:
            raise EngineRpcError("Payload RPC excede o limite de 4 MiB.", code="PAYLOAD_TOO_LARGE")

        effective_timeout = float(timeout if timeout is not None else self.timeout)

        # Open a lightweight per-request Unix socket connection to avoid stale/half-open state
        # across concurrent FastAPI worker threads.
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(effective_timeout)
                sock.connect(str(self.socket_path))
                sock.sendall(encoded)

                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_RPC_MESSAGE_BYTES:
                        raise EngineRpcError("Resposta RPC excede o limite de 4 MiB.", code="RESPONSE_TOO_LARGE")
                    nl = chunk.find(b"\n")
                    if nl >= 0:
                        chunks.append(chunk[:nl])
                        break
                    chunks.append(chunk)
        except FileNotFoundError as exc:
            raise EngineRpcError(f"Socket do fw-engine não encontrado ({self.socket_path}).", code="ENGINE_UNAVAILABLE") from exc
        except PermissionError as exc:
            raise EngineRpcError(f"Permissão negada ao acessar {self.socket_path}.", code="PERMISSION_DENIED") from exc
        except TimeoutError as exc:
            raise EngineRpcError(f"Tempo limite aguardando fw-engine ({action}).", code="TIMEOUT") from exc
        except OSError as exc:
            raise EngineRpcError(f"Falha de comunicação com fw-engine: {exc}", code="ENGINE_UNAVAILABLE") from exc

        raw_line = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw_line:
            raise EngineRpcError(f"Resposta vazia do fw-engine para '{action}'.", code="EMPTY_RESPONSE")

        try:
            parsed = json.loads(raw_line)
            resp = RpcResponse.model_validate(parsed)
        except Exception as exc:
            raise EngineRpcError(f"Resposta inválida do fw-engine: {exc}", code="PROTOCOL_ERROR") from exc

        if not resp.ok:
            err = resp.error
            raise EngineRpcError(
                err.message if err else f"Erro desconhecido em '{action}'.",
                code=err.code if err else "ENGINE_ERROR",
            )
        return resp.result

    def ping(self, timeout: float = 3.0) -> dict[str, Any]:
        return self.call("engine_ping", timeout=timeout)

    def is_available(self) -> bool:
        try:
            res = self.ping(timeout=2.0)
            return bool(isinstance(res, dict) and res.get("status") == "ok")
        except EngineRpcError:
            return False
