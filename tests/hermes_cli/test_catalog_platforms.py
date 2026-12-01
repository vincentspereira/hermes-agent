"""Tests for :mod:`hermes_cli.catalog_platforms`."""

from __future__ import annotations

from hermes_cli.catalog_platforms import _configured
from hermes_cli.plugin_catalog import CatalogCapabilities, PluginCatalogEntry


def _make_entry(name: str, requires_env: list[str]) -> PluginCatalogEntry:
    return PluginCatalogEntry(
        name=name,
        repo=f"https://github.com/example/{name}",
        sha="0" * 40,
        description=f"{name} platform plugin",
        maintainer="example",
        category="platform",
        capabilities=CatalogCapabilities(requires_env=requires_env),
    )


def test_configured_ignores_malformed_requires_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setenv("name", "ambient-name")
    (tmp_path / ".env").write_text("name=local-name\nCARBONVOICE_API_KEY=secret-123\n", encoding="utf-8")

    malformed = _make_entry("carbonvoice-platform", ["name"])
    valid = _make_entry("carbonvoice-platform", ["CARBONVOICE_API_KEY"])

    assert _configured(malformed, tmp_path) is False
    assert _configured(valid, tmp_path) is True
