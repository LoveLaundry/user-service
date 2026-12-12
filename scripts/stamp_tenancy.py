#!/usr/bin/env python3
"""One-time, idempotent backfill of ``laundry_id`` on pre-tenancy documents.

Tenant reads treat a document that lacks ``laundry_id`` as belonging to
``lovelaundry`` only while ``ALLOW_LEGACY_UNSTAMPED`` is set (the migration
window). Running this script materialises that assumption so tenant-scoped
indexes, counts and exports are exact, after which the flag can be removed.

Only documents MISSING ``laundry_id`` are ever touched; an existing value is
never overwritten, so the script is safe to run repeatedly and against a live
database. Nothing is written unless ``--apply`` is given.

Scope notes:
- MongoDB backend only (the SQLAlchemy backend has its own migration path).
- ``users`` and ``client_accounts`` carry ``laundry_id`` and are covered.
- ``hotels``/``shops`` use ``associated_laundry_id`` instead — they are NOT
  stamped here; run the entity migration scripts if needed.
- ``laundries`` is the tenant registry itself and is never rewritten.
- Sync ledgers, admin/audit collections and rate-limit counters have no
  tenant dimension and are never selected.

Run from the ``user-service`` directory::

    python -m scripts.stamp_tenancy                  # report only
    python -m scripts.stamp_tenancy --apply          # persist the backfill
    python -m scripts.stamp_tenancy --apply --laundry-id lovelaundry
    python -m scripts.stamp_tenancy --only users,client_accounts --apply
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.user_service.database.connection_manager import ROLE_MAIN, get_database
from src.user_service.memberships import LOVE_LAUNDRY_ID

MISSING_LAUNDRY_ID = {"$or": [{"laundry_id": {"$exists": False}}, {"laundry_id": None}]}

TENANT_COLLECTIONS: tuple = (
    "users",
    "client_accounts",
)


def select_collections(
    available: Iterable[str],
    only: Optional[Set[str]] = None,
    skip: Optional[Set[str]] = None,
) -> List[str]:
    candidates = set(TENANT_COLLECTIONS) & set(available)
    if only:
        candidates &= only
    return sorted(candidates - set(skip or ()))


def stamp_database(
    db: Any,
    laundry_id: str = LOVE_LAUNDRY_ID,
    *,
    apply: bool = False,
    only: Optional[Set[str]] = None,
    skip: Optional[Set[str]] = None,
) -> Dict[str, int]:
    names = db.list_collection_names()
    counts: Dict[str, int] = {}
    for name in select_collections(names, only, skip):
        collection = db[name]
        if apply:
            result = collection.update_many(
                MISSING_LAUNDRY_ID, {"$set": {"laundry_id": laundry_id}}
            )
            counts[name] = result.modified_count
        else:
            counts[name] = collection.count_documents(MISSING_LAUNDRY_ID)
    return counts


def _report(counts: Dict[str, int], laundry_id: str, applied: bool) -> None:
    verb = "stamped" if applied else "would stamp"
    for name in sorted(counts):
        print(f"  {counts[name]:>8}  {name}")
    print(f"  {'-' * 8}")
    print(f"  {sum(counts.values()):>8}  TOTAL ({verb}, laundry_id={laundry_id})")


def _split(value: str) -> Optional[Set[str]]:
    items = {part.strip() for part in value.split(",") if part.strip()}
    return items or None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--laundry-id", default=LOVE_LAUNDRY_ID, help="tenant id to write (default: %(default)s)"
    )
    parser.add_argument("--apply", action="store_true", help="persist changes (default: report only)")
    parser.add_argument("--dry-run", action="store_true", help="report only (the default)")
    parser.add_argument("--only", default="", help="comma-separated allow-list of collections")
    parser.add_argument("--skip", default="", help="comma-separated collections to skip")
    args = parser.parse_args(argv)

    apply = args.apply and not args.dry_run
    try:
        counts = stamp_database(
            get_database(ROLE_MAIN),
            args.laundry_id,
            apply=apply,
            only=_split(args.only),
            skip=_split(args.skip),
        )
    except Exception as exc:  # pragma: no cover - operator-facing
        print(f"stamp_tenancy failed: {exc}", file=sys.stderr)
        return 1

    _report(counts, args.laundry_id, apply)
    if not apply:
        print("(report only – re-run with --apply to persist)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
