"""Schema graph builder for the platform admin UML explorer.

Read-only and engine agnostic. Produces one payload that the admin console can
render as a UML class/ER diagram regardless of the storage engine:

  connections -> entities -> fields, plus typed relationships.

Supported relationship sources
------------------------------
* relational: declared foreign keys (``PRAGMA``/``information_schema`` based)
* relational fallback: column naming inference (``*_id`` -> table)
* document (MongoDB): index flagged references, field-name references,
  array-of-id references (``*_ids``) and references nested inside embedded
  documents (``address.laundry_id``).

Nothing here reads document *values*; inference only uses names, types and
index metadata. Results are metadata only, so the payload is safe to log.
"""
from __future__ import annotations

import os
from typing import Any, Iterable, Optional

MAX_ENTITIES = 200
MAX_FIELDS = 60
MAX_EMBEDDED_DEPTH = 1

DOCUMENT_ENGINES = {"mongodb", "mongo", "firestore", "couchdb", "dynamodb", "documentdb", "cosmosdb"}
RELATIONAL_ENGINES = {"postgres", "postgresql", "mysql", "mariadb", "sqlite", "prisma", "mssql", "oracle"}


def engine_kind(engine: str | None) -> str:
    """Classify an engine as ``document``, ``relational`` or ``unknown``.

    Accepts composite ids such as ``prisma-postgresql`` or ``mongodb-atlas``.
    """
    value = (engine or "").strip().lower()
    if not value:
        return "unknown"
    if value in DOCUMENT_ENGINES or any(token in value for token in ("mongo", "document", "cosmos", "dynamo", "firestore", "couch")):
        return "document"
    if value in RELATIONAL_ENGINES or any(
        token in value for token in ("postgres", "mysql", "maria", "sqlite", "prisma", "mssql", "oracle")
    ):
        return "relational"
    return "unknown"


# ---------------------------------------------------------------------------
# Reference inference (shared with the legacy /relationships endpoint)
# ---------------------------------------------------------------------------
_TENANT_FIELDS = ("laundry_id", "tenant_id", "associated_laundry_id", "laundry_slug")

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "quotation_id": ("quotations", "quotation"),
    "gatepass_id": ("gatepasses", "gatepass", "gate_passes"),
    "delivery_id": ("deliveries", "delivery"),
    "bill_id": ("bills", "bill"),
    "invoice_id": ("invoices", "invoice"),
    "payment_id": ("payments", "payment"),
    "order_id": ("orders", "order", "shop_bills", "bills"),
    "entity_id": ("entities", "entity"),
    "item_id": ("items", "item"),
    "customer_id": ("customers", "customer"),
    "employee_id": ("employees", "employee"),
    "worker_id": ("workers", "worker"),
}

_EXPLICIT_TARGETS: dict[str, tuple[str, ...]] = {
    "user_id": ("users", "user", "memberships"),
    "member_id": ("users", "user", "memberships"),
    "auth_id": ("users", "user"),
    "hotel_id": ("hotels", "hotel"),
    "shop_id": ("shops", "shop"),
    "client_id": ("client_accounts", "users"),
    "laundry_id": ("laundries", "tenants", "tenant_registry"),
    "tenant_id": ("laundries", "tenants", "tenant_registry"),
    "associated_laundry_id": ("laundries", "tenants", "tenant_registry"),
    "laundry_slug": ("laundries", "tenants", "tenant_registry"),
    "hotel_code": ("hotels",),
    "shop_code": ("shops",),
}


def _plural_candidates(base: str) -> list[str]:
    candidates = [base, base + "s", base + "es"]
    if base.endswith("y"):
        candidates.append(base[:-1] + "ies")
    if base.endswith("s"):
        candidates.append(base + "es")
    candidates.extend([base + "_records", base + "_collection"])
    return candidates


def _singular_candidates(name: str) -> Iterable[str]:
    yield name
    if name.endswith("ies"):
        yield name[:-3] + "y"
    if name.endswith("es"):
        yield name[:-2]
    if name.endswith("s"):
        yield name[:-1]


def resolve_reference_target(field: str, known: set[str]) -> Optional[str]:
    """Conservative target entity for a reference-ish field name.

    Never returns a query instruction - only a collection/table that already
    exists in ``known``.
    """
    f = (field or "").strip()
    if not f:
        return None

    if f in _EXPLICIT_TARGETS:
        for cand in _EXPLICIT_TARGETS[f]:
            if cand in known:
                return cand

    if f in _FIELD_ALIASES:
        for cand in _FIELD_ALIASES[f]:
            if cand in known:
                return cand

    # array of ids: order_ids -> order_id
    if f.endswith("_ids") and len(f) > 4:
        f = f[:-1]

    if not f.endswith("_id") or f in {"_id", "id"}:
        return None

    base = f[:-3]
    if not base:
        return None
    for cand in _plural_candidates(base):
        if cand in known:
            return cand
    return None


def _legacy_target_fields(field: str, target: str) -> list[str]:
    """Best-known target key for conservative inferences (kept stable)."""
    f = (field or "").strip()
    if f in _TENANT_FIELDS and target == "laundries":
        return ["laundry_id"]
    if f == "auth_id":
        return ["auth_id"]
    if f == "hotel_id" and target == "hotels":
        return ["hotel_id"]
    if f == "hotel_code" and target == "hotels":
        return ["hotel_id"]
    if f == "shop_id" and target == "shops":
        return ["shop_id"]
    if f == "shop_code" and target == "shops":
        return ["shop_id"]
    return ["_id"]


# Backwards-compatible private aliases (the router imports these names).
_mongo_target_for_field = resolve_reference_target
_mongo_target_fields = _legacy_target_fields


def target_field_for(field: str, target: str, target_fields: set[str] | None) -> str:
    """Pick the referenced key on the target side.

    Prefers the legacy explicit mapping, then a same-named key on the target,
    then the conventional primary key.
    """
    explicit = _legacy_target_fields(field, target)
    available = target_fields or set()
    if explicit and explicit[0] != "_id" and (not available or explicit[0] in available):
        return explicit[0]
    f = (field or "").strip()
    if f.endswith("_ids"):
        f = f[:-1]
    if f in available and f not in {"_id", "id"}:
        return f
    for candidate in ("id", "_id", "uuid"):
        if candidate in available:
            return candidate
    return "id" if "id" in available else "_id"


# ---------------------------------------------------------------------------
# Graph assembly
# ---------------------------------------------------------------------------
def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return bool(value)


def _normalise_fields(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        lower = name.lower()
        out.append(
            {
                "name": name,
                "type": str(item.get("type") or "unknown"),
                "nullability": _as_bool(item.get("nullability"), True),
                "sensitive": _as_bool(item.get("sensitive"))
                or any(p in lower for p in ("password", "token", "secret", "key")),
                "primary_key": _as_bool(item.get("primary_key")) or name in {"_id", "id"},
                "reference": False,
                "embedded": str(item.get("type") or "").lower() in {"document", "array", "object", "dict"},
                "nested": [str(n) for n in (item.get("nested") or []) if n][:12],
            }
        )
    return out


def _nested_paths(desc: dict[str, Any]) -> dict[str, set[str]]:
    """Nested field map emitted by the document inspector: path -> sub keys."""
    raw = desc.get("nested") or {}
    out: dict[str, set[str]] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                out[str(key)] = {str(k) for k in value.keys()}
            elif isinstance(value, (list, tuple, set)):
                out[str(key)] = {str(k) for k in value}
    return out


def _embedded_references(
    name: str,
    nested: dict[str, set[str]],
    known: set[str],
) -> list[dict[str, Any]]:
    """References found inside embedded documents (MongoDB composition)."""
    found: list[dict[str, Any]] = []
    for parent, children in nested.items():
        for child in sorted(children):
            target = resolve_reference_target(child, known)
            if not target or target == name:
                continue
            found.append(
                {
                    "field": child,
                    "via": f"{parent}.{child}",
                    "target": target,
                    "array": False,
                }
            )
    return found


def _unique_sources(desc: dict[str, Any]) -> set[tuple[str, ...]]:
    """Column sets covered by a unique index (used for 1:1 detection)."""
    out: set[tuple[str, ...]] = set()
    for idx in desc.get("indexes") or []:
        if not isinstance(idx, dict) or not idx.get("unique"):
            continue
        keys = idx.get("keys") or []
        fields: list[str] = []
        for key in keys:
            if isinstance(key, (list, tuple)) and key:
                fields.append(str(key[0]))
            elif isinstance(key, str):
                fields.append(key)
        if fields:
            out.add(tuple(fields))
    return out


def _cardinality(source_fields: list[str], unique: set[tuple[str, ...]], via_array: bool) -> str:
    if via_array:
        return "n-n"
    if tuple(source_fields) in unique:
        return "1-1"
    return "n-1"


def build_schema_graph(
    insp,
    *,
    db_id: str = "main",
    connection_id: str | None = None,
    engine: str | None = None,
    max_entities: int = MAX_ENTITIES,
    max_fields: int = MAX_FIELDS,
    budget_ms: int = 20000,
    describe_limit: int = 40,
) -> dict[str, Any]:
    """Build a render-ready UML graph for one live inspector.

    ``budget_ms`` keeps the endpoint responsive on large schemas: once the
    budget is exhausted the graph returns what it has plus the names it had to
    skip (``partial`` / ``skipped_entities``) instead of timing out.
    """
    import time

    deadline = time.monotonic() + max(1.0, budget_ms / 1000.0)
    engine_name = (engine or getattr(insp, "id", "") or "").strip().lower()
    kind = engine_kind(engine_name)
    conn_id = connection_id or engine_name or "primary"

    try:
        summaries = list(insp.list_entities() or [])
    except Exception:
        summaries = []

    summaries = [s for s in summaries if isinstance(s, dict) and s.get("name")][:max_entities]
    known = {str(s["name"]) for s in summaries}

    entities: list[dict[str, Any]] = []
    descriptions: dict[str, dict[str, Any]] = {}
    field_sets: dict[str, set[str]] = {}
    skipped: list[str] = []

    for index, summary in enumerate(summaries):
        name = str(summary.get("name"))
        if index > 0 and time.monotonic() > deadline:
            skipped = [str(s.get("name")) for s in summaries[index:] if s.get("name")]
            break
        desc: dict[str, Any] = {}
        try:
            desc = insp.describe_entity(name, sample_limit=describe_limit) or {}
        except TypeError:
            try:
                desc = insp.describe_entity(name) or {}
            except Exception:
                desc = {}
        except Exception:
            desc = {}
        descriptions[name] = desc
        fields = _normalise_fields(desc.get("fields"))
        field_sets[name] = {f["name"] for f in fields}
        nested = _nested_paths(desc)
        for field in fields:
            if field["name"] in nested:
                field["nested"] = sorted(nested[field["name"]])[:12]
                field["embedded"] = True
        entities.append(
            {
                "id": f"{conn_id}:{name}",
                "name": name,
                "connection_id": conn_id,
                "engine": engine_name or "unknown",
                "engine_kind": kind,
                "approx_count": summary.get("approx_count"),
                "tenant_owned": _as_bool(summary.get("tenant_owned")),
                "control_plane": _as_bool(summary.get("control_plane")),
                "field_count": len(fields),
                "index_count": len(desc.get("indexes") or []),
                "fields": fields[:max_fields],
                "truncated_fields": max(0, len(fields) - max_fields),
                "schema_available": bool(desc),
            }
        )

    relationships: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...], str]] = set()
    field_meta_cache: dict[str, dict[str, dict[str, Any]]] = {
        name: {f["name"]: f for f in _normalise_fields((descriptions.get(name) or {}).get("fields"))}
        for name in descriptions
    }

    def add_relationship(
        source: str,
        source_fields: list[str],
        target: str,
        target_fields: list[str],
        *,
        kind_name: str,
        name: str | None = None,
        via: str | None = None,
        array: bool = False,
        on_delete: str | None = None,
        on_update: str | None = None,
    ) -> None:
        if not source or not target or target not in known or source not in known:
            return
        if source == target and not via:
            return
        signature = (source, tuple(source_fields), f"{target}:{via or ''}")
        if signature in seen:
            return
        seen.add(signature)
        desc = descriptions.get(source) or {}
        unique = _unique_sources(desc)
        field_meta = field_meta_cache.get(source) or {}
        nullable = True
        if source_fields and source_fields[0] in field_meta:
            nullable = _as_bool(field_meta[source_fields[0]].get("nullability"), True)
        relationships.append(
            {
                "id": "|".join([source, ",".join(source_fields), target, via or ""]),
                "source": f"{conn_id}:{source}",
                "source_entity": source,
                "source_fields": source_fields,
                "target": f"{conn_id}:{target}",
                "target_entity": target,
                "target_fields": target_fields,
                "kind": kind_name,
                "cardinality": _cardinality(source_fields, unique, array),
                "name": name or f"{source}_{'_'.join(source_fields)}_rel",
                "via": via,
                "nullable": nullable,
                "on_delete": on_delete,
                "on_update": on_update,
            }
        )

    for entity in entities:
        name = entity["name"]
        desc = descriptions.get(name) or {}

        # 1) Declared foreign keys (relational engines).
        for fk in desc.get("foreign_keys") or []:
            if not isinstance(fk, dict):
                continue
            target = fk.get("target_entity") or fk.get("referred_table") or fk.get("target")
            source_fields = list(fk.get("source_fields") or fk.get("constrained_columns") or [])
            target_fields = list(fk.get("target_fields") or fk.get("referred_columns") or [])
            if not target or not source_fields:
                continue
            if not target_fields:
                target_fields = [target_field_for(source_fields[0], str(target), field_sets.get(str(target)))]
            add_relationship(
                name,
                [str(f) for f in source_fields],
                str(target),
                [str(f) for f in target_fields],
                kind_name="foreign_key",
                name=fk.get("name"),
                on_delete=fk.get("on_delete"),
                on_update=fk.get("on_update"),
            )

        # 2) Index-flagged references (document engines).
        for idx in desc.get("indexes") or []:
            if not isinstance(idx, dict) or not idx.get("foreign_key"):
                continue
            keys = idx.get("keys") or []
            source_fields = [str(k[0]) for k in keys if isinstance(k, (list, tuple)) and k]
            if not source_fields:
                continue
            target = resolve_reference_target(source_fields[0], known)
            if not target:
                continue
            add_relationship(
                name,
                source_fields,
                target,
                [target_field_for(source_fields[0], target, field_sets.get(target))],
                kind_name="reference",
                name=idx.get("name"),
            )

        # 3) Field-name references (covers schemaless documents + relational
        #    schemas that do not declare constraints).
        for field in entity["fields"]:
            fname = field["name"]
            target = resolve_reference_target(fname, known)
            if not target or target == name:
                continue
            add_relationship(
                name,
                [fname],
                target,
                [target_field_for(fname, target, field_sets.get(target))],
                kind_name="reference",
                array=fname.endswith("_ids"),
            )

        # 4) References nested inside embedded documents (composition paths).
        for ref in _embedded_references(name, _nested_paths(desc), known):
            add_relationship(
                name,
                [ref["field"]],
                ref["target"],
                [target_field_for(ref["field"], ref["target"], field_sets.get(ref["target"]))],
                kind_name="embedded",
                via=ref["via"],
                array=ref["array"],
            )

    # Mark referenced source fields so the UI can draw FK markers.
    referenced: set[tuple[str, str]] = set()
    for rel in relationships:
        for field in rel["source_fields"]:
            referenced.add((rel["source_entity"], field))
    for entity in entities:
        for field in entity["fields"]:
            field["reference"] = (entity["name"], field["name"]) in referenced

    degree: dict[str, int] = {e["name"]: 0 for e in entities}
    for rel in relationships:
        degree[rel["source_entity"]] = degree.get(rel["source_entity"], 0) + 1
        degree[rel["target_entity"]] = degree.get(rel["target_entity"], 0) + 1

    isolated = sorted(name for name, value in degree.items() if value == 0)
    kinds: dict[str, int] = {}
    for rel in relationships:
        kinds[rel["kind"]] = kinds.get(rel["kind"], 0) + 1

    for entity in entities:
        entity["degree"] = degree.get(entity["name"], 0)
        entity["html_id"] = entity["id"]

    return {
        "database_id": db_id,
        "engine": engine_name or "unknown",
        "engine_kind": kind,
        "entities": entities,
        "relationships": relationships,
        "partial": bool(skipped),
        "skipped_entities": skipped,
        "stats": {
            "entities": len(entities),
            "relationships": len(relationships),
            "by_kind": kinds,
            "isolated": isolated,
            "isolated_count": len(isolated),
            "field_count": sum(e["field_count"] for e in entities),
            "skipped": len(skipped),
            "budget_ms": budget_ms,
        },
    }


def _mask_url(value: str | None) -> str | None:
    """Delegate to the audit masker; degrade safely if imported standalone."""
    try:
        from .audit import mask_secret

        return mask_secret(value)
    except Exception:
        if not value:
            return value
        text = str(value)
        if "@" in text and "://" in text:
            scheme, _, rest = text.partition("://")
            _, _, host = rest.rpartition("@")
            return f"{scheme}://***@{host}"
        return "***"


def connection_catalog(
    *,
    db_type: str | None = None,
    database_url: str | None = None,
    extra_engines: list[str] | None = None,
    entity_count: int = 0,
    latency_ms: float | None = None,
    status: str = "unknown",
    database_name: str | None = None,
) -> list[dict[str, Any]]:
    """Describe every configured connection, secrets masked.

    The live inspector covers one engine; the remaining ``DB_TARGETS`` are
    reported as ``configured`` so the console never hides a connection.
    """
    engine = (db_type or os.getenv("DB_TYPE") or "mongodb").strip().lower()
    targets: list[str] = []
    for target in extra_engines or []:
        value = (target or "").strip().lower()
        if value and value not in targets:
            targets.append(value)

    def url_for(target: str) -> str | None:
        if target == engine:
            return database_url or os.getenv("DATABASE_URL")
        return os.getenv(f"DB_{target.upper()}_URL")

    ordered = [engine] + [t for t in targets if t != engine]
    catalog: list[dict[str, Any]] = []
    for index, target in enumerate(ordered):
        live = index == 0
        raw_url = url_for(target)
        name = database_name
        if not name and raw_url and "://" in raw_url:
            path = raw_url.partition("://")[2]
            _, slash, tail = path.partition("/")
            candidate = tail.split("?")[0].split("/")[0].strip()
            name = candidate or None
        catalog.append(
            {
                "id": target,
                "engine": target,
                "kind": engine_kind(target),
                "role": "primary" if live else "secondary",
                "status": status if live else "configured",
                "masked_url": _mask_url(raw_url),
                "database": name,
                "latency_ms": latency_ms if live else None,
                "entity_count": entity_count if live else None,
                "inspected": live,
            }
        )
    return catalog
