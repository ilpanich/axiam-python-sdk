"""Every name a package announces exists (``from axiam_sdk import *`` works)."""

from __future__ import annotations

import importlib
import pkgutil

import pytest

import axiam_sdk

PACKAGES = ["axiam_sdk"] + [
    m.name for m in pkgutil.iter_modules(axiam_sdk.__path__, "axiam_sdk.") if m.ispkg
]


@pytest.mark.parametrize("name", [n for n in PACKAGES if not n.rpartition(".")[2].startswith("_")])
def test_every_announced_name_exists(name: str) -> None:
    module = importlib.import_module(name)
    assert [n for n in getattr(module, "__all__", []) if not hasattr(module, n)] == []
