"""Conformance test skeleton (Phase 6).

The SAME suite must pass for every adapter (mongodb/sql/prisma).
This skeleton documents the required cases; adapter fixtures will be wired
when docker-compose test services are available.
"""
import pytest

REQUIRED_CASES = [
    "create_and_get_by_id",
    "find_many_pagination_sort",
    "unique_per_tenant",
    "update_with_version_check",
    "soft_delete",
    "count_scoped",
    "transaction_commit_rollback",
]


@pytest.mark.parametrize("case", REQUIRED_CASES)
def test_conformance_case_placeholder(case):
    # Placeholder: real adapter fixtures will execute each case against
    # postgres, mysql, mongo (replica set), and prisma providers.
    assert case in REQUIRED_CASES
