"""Kill-test harness infrastructure for the blast-radius gate.

``FakeSchemaProbe`` supplies the live schema facts the analyzer joins against —
configured per-test with non-null counts per column and row counts per table. It
stands in for a real database probe (Postgres in production), so the gate's
intelligence (structure x live impact) is exercised deterministically without a
database.
"""

from __future__ import annotations

import pytest

from fakes import FakeSchemaProbe


@pytest.fixture
def empty_probe():
    return FakeSchemaProbe()
