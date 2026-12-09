"""Beobachtete Container-Images (weitergereicht an M3, nur Admins).

Passwoerter gehen unveraendert an M3 und werden dort verschluesselt; M4 speichert sie nicht und schreibt
sie nie ins Audit-Log (nur, ob Zugangsdaten gesetzt oder geaendert wurden).
"""
from __future__ import annotations

import psycopg
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from .. import audit, services
from ..db import get_conn
from ..deps import require_role

router = APIRouter(prefix="/api/images", tags=["images"])


class ImageCreate(BaseModel):
    asset_key: str = Field(min_length=1, max_length=200)
    image: str = Field(min_length=1, max_length=500)
    registry: str | None = Field(default=None, max_length=255)
    registry_username: str | None = Field(default=None, max_length=255)
    registry_password: str | None = Field(default=None, max_length=4096)
    scan_interval_hours: int = Field(default=24, ge=1, le=720)


class ImageUpdate(BaseModel):
    is_enabled: bool | None = None
    scan_interval_hours: int | None = Field(default=None, ge=1, le=720)
    registry_username: str | None = Field(default=None, max_length=255)
    registry_password: str | None = Field(default=None, max_length=4096)
    clear_credentials: bool = False


@router.get("")
def list_images(_: dict = Depends(require_role("admin"))) -> dict:
    return services.m3_json(services.m3("GET", "/images"))


@router.post("", status_code=201)
def create_image(body: ImageCreate, request: Request, admin: dict = Depends(require_role("admin")),
                 conn: psycopg.Connection = Depends(get_conn)) -> dict:
    result = services.m3_json(services.m3("POST", "/images",
                                          json={**body.model_dump(), "created_by": admin["username"]}))
    with conn.transaction():
        audit.write(conn, request, admin, "create", "image_source", result.get("id"),
                    {"asset_key": body.asset_key, "image_ref": result.get("image_ref"),
                     "scan_interval_hours": body.scan_interval_hours,
                     "with_credentials": bool(body.registry_username)})
    return result


@router.patch("/{source_id}")
def update_image(source_id: int, body: ImageUpdate, request: Request, admin: dict = Depends(require_role("admin")),
                 conn: psycopg.Connection = Depends(get_conn)) -> dict:
    payload = body.model_dump(exclude_unset=True)
    result = services.m3_json(services.m3("PATCH", f"/images/{source_id}", json=payload))
    details = {k: v for k, v in payload.items() if k != "registry_password"}
    if body.registry_password:
        details["password_changed"] = True
    with conn.transaction():
        audit.write(conn, request, admin, "update", "image_source", source_id,
                    {"image_ref": result.get("image_ref"), **details})
    return result


@router.delete("/{source_id}")
def delete_image(source_id: int, request: Request, admin: dict = Depends(require_role("admin")),
                 conn: psycopg.Connection = Depends(get_conn)) -> dict:
    result = services.m3_json(services.m3("DELETE", f"/images/{source_id}"))
    with conn.transaction():
        audit.write(conn, request, admin, "delete", "image_source", source_id,
                    {"components_deactivated": result.get("components_deactivated")})
    return result


@router.post("/{source_id}/scan", status_code=202)
def scan_image(source_id: int, request: Request, admin: dict = Depends(require_role("admin")),
               conn: psycopg.Connection = Depends(get_conn)) -> dict:
    result = services.m3_json(services.m3("POST", f"/images/{source_id}/scan"))
    with conn.transaction():
        audit.write(conn, request, admin, "run_now", "image_source", source_id)
    return result
