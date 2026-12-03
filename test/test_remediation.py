"""
Tests for the remediation derivation engine and its rendered advice.

The three end-to-end acceptance projects are encoded here with the exact
advisory data verified against the live PyPI/OSV feeds:

* ``requests==2.19.1`` aggregates five advisories and upgrades to ``2.33.0``
  through a same-major milestone path;
* ``flask==0.12.4`` (and ``gunicorn==19.9.0``) require cross-major upgrades
  with breaking-change warnings;
* ``pycrypto==2.6.1`` has advisories with no fixed version and must produce
  an explicit no-fix statement plus the ``pycryptodome`` replacement advice.
"""

from __future__ import annotations

import json

import pretend
import pytest
from packaging.version import Version

import pip_audit._format as format
import pip_audit._remediation as remediation
import pip_audit._service as service


def _dep(name: str, version: str) -> service.ResolvedDependency:
    return service.ResolvedDependency(name=name, version=Version(version))


def _vuln(vuln_id: str, fixed: list[str]) -> service.VulnerabilityResult:
    return service.VulnerabilityResult(
        id=vuln_id,
        description=f"description of {vuln_id}",
        fix_versions=[Version(version) for version in fixed],
        aliases=set(),
    )


def test_requests_multi_vulnerability_path_matches_manual_check() -> None:
    """Project 1: requests 2.19.1 -> 2.33.0 with the verified milestones."""
    dep = _dep("requests", "2.19.1")
    result = {
        dep: [
            _vuln("PYSEC-2018-28", ["2.20.0"]),
            _vuln("PYSEC-2023-74", ["2.31.0"]),
            _vuln("PYSEC-2026-1873", ["2.32.0"]),
            _vuln("PYSEC-2026-1872", ["2.32.4"]),
            _vuln("PYSEC-2026-2275", ["2.33.0"]),
        ]
    }

    [advice] = remediation.build_remediations(result)

    assert advice.status is remediation.RemediationStatus.FIX_AVAILABLE
    assert advice.target_version == Version("2.33.0")
    assert advice.breaking is False
    assert advice.breaking_notes == ()
    assert advice.upgrade_command == "pip install --upgrade 'requests==2.33.0'"
    assert advice.cell_text() == "Upgrade to 2.33.0"

    assert [step.to_version for step in advice.path] == [
        Version("2.20.0"),
        Version("2.31.0"),
        Version("2.32.0"),
        Version("2.32.4"),
        Version("2.33.0"),
    ]
    assert [step.kind for step in advice.path] == ["minor", "minor", "minor", "patch", "minor"]
    assert all(not step.breaking for step in advice.path)
    assert advice.path[-1].fixes == ("PYSEC-2026-2275",)
    assert advice.path[0].fixes == ("PYSEC-2018-28",)

    plain = remediation.render_plain_block(advice)
    assert (
        "2.19.1 -> 2.20.0 [minor] (fixes PYSEC-2018-28) -> 2.31.0 [minor] "
        "(fixes PYSEC-2023-74) -> 2.32.0 [minor] (fixes PYSEC-2026-1873) -> "
        "2.32.4 [patch] (fixes PYSEC-2026-1872) -> 2.33.0 [minor] (fixes PYSEC-2026-2275)" in plain
    )
    assert "Command: pip install --upgrade 'requests==2.33.0'" in plain


def test_flask_cross_major_path_warns_breaking_changes() -> None:
    """Project 2a: flask 0.12.4 -> 3.1.3 crosses three major boundaries."""
    dep = _dep("flask", "0.12.4")
    result = {
        dep: [
            _vuln("PYSEC-2019-179", ["1.0"]),
            # Two fix branches are advertised; the earliest newer fix is 2.2.5.
            _vuln("PYSEC-2023-62", ["2.3.2", "2.2.5"]),
            _vuln("PYSEC-2026-2151", ["3.1.3"]),
        ]
    }

    [advice] = remediation.build_remediations(result)

    assert advice.status is remediation.RemediationStatus.FIX_AVAILABLE
    assert advice.target_version == Version("3.1.3")
    assert advice.breaking is True
    assert advice.cell_text() == "Upgrade to 3.1.3 (breaking change)"
    assert [step.to_version for step in advice.path] == [
        Version("1.0"),
        Version("2.2.5"),
        Version("3.1.3"),
    ]
    assert [step.kind for step in advice.path] == ["major", "major", "major"]
    assert all(step.breaking for step in advice.path)

    note = advice.breaking_notes[0]
    assert "0.12.4 -> 1.0" in note
    assert "1.0 -> 2.2.5" in note
    assert "2.2.5 -> 3.1.3" in note
    assert "https://pypi.org/project/flask/#history" in note

    plain = remediation.render_plain_block(advice)
    assert "Breaking changes:" in plain
    assert "0.12.4 -> 1.0 [major] (fixes PYSEC-2019-179)" in plain


def test_gunicorn_cross_major_upgrade() -> None:
    """Project 2b: gunicorn 19.9.0 -> 22.0.0 is a single major jump."""
    dep = _dep("gunicorn", "19.9.0")
    result = {
        dep: [
            _vuln("PYSEC-2026-1434", ["22.0.0"]),
            _vuln("PYSEC-2026-1433", ["22.0.0"]),
        ]
    }

    [advice] = remediation.build_remediations(result)

    assert advice.target_version == Version("22.0.0")
    assert advice.breaking is True
    assert len(advice.path) == 1
    step = advice.path[0]
    assert step.from_version == Version("19.9.0")
    assert step.to_version == Version("22.0.0")
    assert step.kind == "major"
    assert step.breaking is True
    assert set(step.fixes) == {"PYSEC-2026-1434", "PYSEC-2026-1433"}


def test_pycrypto_no_fix_is_explicit_with_replacement() -> None:
    """Project 3: pycrypto 2.6.1 has no fixed versions; advice must not be empty."""
    dep = _dep("pycrypto", "2.6.1")
    result = {
        dep: [
            _vuln("PYSEC-2017-94", []),
            _vuln("PYSEC-2018-97", []),
        ]
    }

    [advice] = remediation.build_remediations(result)

    assert advice.status is remediation.RemediationStatus.NO_FIX_AVAILABLE
    assert advice.target_version is None
    assert advice.path == ()
    assert advice.upgrade_command is None
    assert advice.cell_text() == "No fix available"
    assert advice.unfixable_ids == ("PYSEC-2017-94", "PYSEC-2018-97")

    alternatives_text = "\n".join(advice.alternatives)
    assert "list no fixed version at all" in alternatives_text
    assert "pycryptodome" in alternatives_text
    assert "pip install pycryptodome" in alternatives_text
    assert "https://osv.dev/vulnerability/PYSEC-2017-94" in alternatives_text
    assert "https://osv.dev/vulnerability/PYSEC-2018-97" in alternatives_text

    plain = remediation.render_plain_block(advice)
    assert "pycrypto (2.6.1): no fixed version available" in plain
    assert "Alternatives:" in plain
    assert "pycryptodome" in plain

    payload = advice.to_dict()
    assert payload["status"] == "no_fix_available"
    assert payload["target_version"] is None
    assert payload["upgrade_path"] == []
    assert payload["alternatives"]

    section = remediation.render_advice_section(remediation.build_remediations(result))
    assert section.startswith("Remediation advice\n")
    assert "no fixed version available" in section


def test_partial_fix_distinguishes_unfixable_vulnerability() -> None:
    """A package with one fixable and one unfixable advisory is partial."""
    dep = _dep("some-pkg", "1.0")
    result = {
        dep: [
            _vuln("VULN-FIXED", ["1.2.0"]),
            _vuln("VULN-UNFIXED", []),
        ]
    }

    [advice] = remediation.build_remediations(result)

    assert advice.status is remediation.RemediationStatus.PARTIAL_FIX
    assert advice.target_version == Version("1.2.0")
    assert advice.fixable_ids == ("VULN-FIXED",)
    assert advice.unfixable_ids == ("VULN-UNFIXED",)
    assert advice.cell_text() == "Upgrade to 1.2.0; 1 without fix"
    assert any("VULN-UNFIXED" in line for line in advice.alternatives)


@pytest.mark.parametrize(
    "value, expected",
    [
        (Version("1.2"), Version("1.2")),
        ("2.33.0", Version("2.33.0")),
        (1, Version("1")),
        (None, None),
        ("not-a-version", None),
    ],
)
def test_coerce_version(value: object, expected: Version | None) -> None:
    assert remediation.coerce_version(value) == expected


def test_duck_typed_stubs_do_not_raise() -> None:
    """The CLI plurals test feeds integer versions and integer fix versions."""
    dep = pretend.stub(
        is_skipped=lambda: False,
        name="something0",
        canonical_name="something0",
        version=1,
    )
    vuln = pretend.stub(fix_versions=[2], id="foo", aliases=set(), has_any_id=lambda x: False)

    [advice] = remediation.build_remediations({dep: [vuln]})

    assert advice.name == "something0"
    assert advice.current_version == Version("1")
    assert advice.target_version == Version("2")
    assert advice.cell_text().startswith("Upgrade to 2")
    assert remediation.render_advice_section([advice])


def test_unparsable_current_version_is_tolerated() -> None:
    dep = pretend.stub(
        is_skipped=lambda: False,
        name="weird-pkg",
        canonical_name="weird-pkg",
        version="not-a-version",
    )
    vuln = pretend.stub(fix_versions=["1.0"], id="VULN-X", aliases=set())

    [advice] = remediation.build_remediations({dep: [vuln]})

    assert advice.current_version is None
    assert advice.target_version == Version("1.0")
    assert advice.path == ()
    assert advice.upgrade_command == "pip install --upgrade 'weird-pkg==1.0'"


def test_build_remediations_ignores_skipped_and_empty() -> None:
    skipped = service.SkippedDependency(name="bar", skip_reason="offline")
    resolved = _dep("foo", "1.0")
    result: dict[service.Dependency, list[service.VulnerabilityResult]] = {
        skipped: [],
        resolved: [],
    }
    assert remediation.build_remediations(result) == []
    assert remediation.render_advice_section([]) == ""


def test_formatters_explicitly_render_no_fix_advice() -> None:
    """All three user-facing formats must state the no-fix case explicitly."""
    dep = _dep("pycrypto", "2.6.1")
    result = {dep: [_vuln("PYSEC-2017-94", [])]}

    columns = format.ColumnsFormat(False, False).format(result, [])
    assert "No fix available" in columns
    assert "Remediation advice" in columns
    assert "pycryptodome" in columns

    markdown = format.MarkdownFormat(False, False).format(result, [])
    assert "| No fix available" in markdown
    assert "### Remediation advice" in markdown
    assert "pycryptodome" in markdown

    payload = json.loads(format.JsonFormat(False, False).format(result, []))
    assert payload["remediations"][0]["status"] == "no_fix_available"
    assert payload["remediations"][0]["alternatives"]
    assert payload["dependencies"][0]["vulns"][0]["fix_available"] is False
    assert payload["dependencies"][0]["vulns"][0]["earliest_fix_version"] is None
