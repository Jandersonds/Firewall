"""Reusable Network Objects & Service Aliases manager (Hosts, Subnets, IP Groups, Services)."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .models import NetworkObjectCreate
from .nftables_manager import NftablesError, NftablesManager

DEFAULT_OBJECTS: list[dict[str, Any]] = [
    {
        "id": "obj_rfc1918",
        "name": "Redes_Privadas_RFC1918",
        "obj_type": "group",
        "value": "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
        "description": "Faixas privadas internas (LAN / VLANs / VPN)",
        "builtin": True,
    },
    {
        "id": "obj_dns_public",
        "name": "DNS_Publicos",
        "obj_type": "group",
        "value": "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4",
        "description": "Resolvedores públicos Cloudflare e Google",
        "builtin": True,
    },
    {
        "id": "obj_svc_web",
        "name": "HTTP_HTTPS",
        "obj_type": "service",
        "value": "tcp:80,443",
        "description": "Tráfego web padrão HTTP e HTTPS",
        "builtin": True,
    },
    {
        "id": "obj_svc_voip",
        "name": "VoIP_SIP",
        "obj_type": "service",
        "value": "udp:5060,5061",
        "description": "Sinalização SIP para telefonia IP",
        "builtin": True,
    },
    {
        "id": "obj_svc_rdp",
        "name": "Acesso_RDP",
        "obj_type": "service",
        "value": "tcp:3389",
        "description": "Área de Trabalho Remota (Windows RDP)",
        "builtin": True,
    },
]


class ObjectsError(RuntimeError):
    """Raised when a network object operation fails."""


class ObjectsManager:
    def __init__(self, settings: Settings, firewall: NftablesManager):
        self.settings = settings
        self.firewall = firewall
        self.config_file = settings.data_dir / "objects.json"
        self._lock = threading.RLock()

    def _sync_nft_objects_set(self, items: list[dict[str, Any]]) -> None:
        elems: list[str] = []
        for item in items:
            if item.get("obj_type") in ("host", "subnet", "group"):
                for token in str(item.get("value") or "").split(","):
                    t = token.strip()
                    if t and ":" not in t:
                        elems.append(t)
        try:
            self.firewall.sync_set_atomic("filter", "net_objects_v4", elems)
        except NftablesError:
            pass

    def load_objects(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self.config_file.exists():
                return json.loads(json.dumps(DEFAULT_OBJECTS))
            try:
                stored = json.loads(self.config_file.read_text(encoding="utf-8"))
                if isinstance(stored, list):
                    return stored
            except (OSError, json.JSONDecodeError):
                pass
            return json.loads(json.dumps(DEFAULT_OBJECTS))

    def save_objects(self, items: list[dict[str, Any]]) -> None:
        with self._lock:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(
                json.dumps(items, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

    def upsert_object(self, req: NetworkObjectCreate, actor: str) -> dict[str, Any]:
        with self._lock:
            items = self.load_objects()
            oid = req.id or f"obj_{uuid.uuid4().hex[:8]}"
            existing = next((x for x in items if x.get("id") == oid), None)
            if not existing:
                # Prevent duplicate names
                if any(x.get("name", "").lower() == req.name.lower() for x in items):
                    raise ObjectsError(f"Já existe um objeto chamado '{req.name}'.")
            entry = {
                "id": oid,
                "name": req.name,
                "obj_type": req.obj_type,
                "value": req.value,
                "description": (req.description or "").strip(),
                "builtin": bool(existing.get("builtin", False)) if existing else False,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            updated = [x for x in items if x.get("id") != oid]
            updated.append(entry)
            self.save_objects(updated)
            self._sync_nft_objects_set(updated)
            self.firewall.log_audit(actor, "object_upsert", f"Objeto '{entry['name']}' ({entry['obj_type']}: {entry['value']})")
            return {"object": entry, "objects": updated}

    def delete_object(self, obj_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            items = self.load_objects()
            target = next((x for x in items if x.get("id") == obj_id), None)
            if not target:
                raise ObjectsError(f"Objeto '{obj_id}' não encontrado.")
            if target.get("builtin"):
                raise ObjectsError("Objetos padrão do sistema não podem ser excluídos.")
            remaining = [x for x in items if x.get("id") != obj_id]
            self.save_objects(remaining)
            self._sync_nft_objects_set(remaining)
            self.firewall.log_audit(actor, "object_delete", f"Objeto '{target['name']}' removido")
            return {"deleted": obj_id, "objects": remaining}

    def list_status(self) -> dict[str, Any]:
        items = self.load_objects()
        counts = {"host": 0, "subnet": 0, "group": 0, "service": 0}
        for i in items:
            t = i.get("obj_type", "host")
            counts[t] = counts.get(t, 0) + 1
        return {"objects": items, "counts": counts, "total": len(items)}
