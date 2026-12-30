"""tests/test_deps.py — indirect dependencies (hermetic: metadata is faked)."""
from __future__ import annotations

import pytest

from t24 import deps

INSTALLED = {
    "flask": ("2.3.0", ["Jinja2>=3.0", "asgiref>=3; extra == 'async'"]),
    "jinja2": ("3.1.2", ["MarkupSafe>=2.0"]),
    "markupsafe": ("2.1.0", []),
    "colorapp": ("1.0", ["colorama; sys_platform == 'nowhere'"]),
    "colorama": ("0.4", []),
    "asgiref": ("3.7", []),
}


@pytest.fixture(autouse=True)
def _fake_metadata(monkeypatch):
    monkeypatch.setattr(deps, "_installed", INSTALLED.get)


def test_direct_child_is_reported():
    assert "flask" in deps.unlisted_reason("jinja2", "Flask==2.3.0\n")


def test_grandchild_is_reported():
    assert "jinja2" in deps.unlisted_reason("MarkupSafe", "Flask==2.3.0\n")


def test_unrelated_package_is_absent():
    assert deps.unlisted_reason("pyyaml", "Flask==2.3.0\n") is None


def test_extra_only_when_requested():
    assert deps.unlisted_reason("asgiref", "Flask==2.3.0\n") is None
    assert deps.unlisted_reason("asgiref", "Flask[async]==2.3.0\n")


def test_other_platform_still_counts():
    assert deps.unlisted_reason("colorama", "colorapp==1.0\n")


@pytest.mark.parametrize("req", ["notinstalled==1.0\n", "Flask==9.9\n"])
def test_unverifiable_tree_is_not_cleared(req):
    assert "cannot" in deps.unlisted_reason("pyyaml", req)
