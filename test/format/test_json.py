import json

import pytest

import pip_audit._format as format


def _payload(fmt: format.JsonFormat, vuln_data, fixes=None) -> dict:
    return json.loads(fmt.format(vuln_data, fixes or []))


def _remediation_by_name(payload: dict, name: str) -> dict:
    return next(item for item in payload["remediations"] if item["name"] == name)


@pytest.mark.parametrize("output_desc, output_aliases", ([True, False], [True, False]))
def test_json_manifest(output_desc, output_aliases):
    fmt = format.JsonFormat(output_desc, output_aliases)

    assert fmt.is_manifest


def test_json(vuln_data):
    json_format = format.JsonFormat(True, True)
    payload = _payload(json_format, vuln_data)

    # The original top-level contract is preserved; remediations is additive.
    assert set(payload) == {"dependencies", "fixes", "remediations"}
    assert payload["fixes"] == []

    assert payload["dependencies"] == [
        {
            "name": "foo",
            "version": "1.0",
            "vulns": [
                {
                    "id": "VULN-0",
                    "fix_versions": ["1.1", "1.4"],
                    "earliest_fix_version": "1.1",
                    "fix_available": True,
                    "breaking_upgrade": False,
                    "aliases": ["CVE-0000-00000"],
                    "description": "The first vulnerability",
                },
                {
                    "id": "VULN-1",
                    "fix_versions": ["1.0"],
                    "earliest_fix_version": None,
                    "fix_available": False,
                    "breaking_upgrade": False,
                    "aliases": ["CVE-0000-00001"],
                    "description": "The second vulnerability",
                },
            ],
        },
        {
            "name": "bar",
            "version": "0.1",
            "vulns": [
                {
                    "id": "VULN-2",
                    "fix_versions": [],
                    "earliest_fix_version": None,
                    "fix_available": False,
                    "breaking_upgrade": False,
                    "aliases": ["CVE-0000-00002"],
                    "description": "The third vulnerability",
                }
            ],
        },
    ]

    foo_advice = _remediation_by_name(payload, "foo")
    assert foo_advice["status"] == "partial_fix"
    assert foo_advice["current_version"] == "1.0"
    assert foo_advice["target_version"] == "1.1"
    assert foo_advice["breaking_change"] is False
    assert foo_advice["upgrade_command"] == "pip install --upgrade 'foo==1.1'"
    assert foo_advice["upgrade_path"] == [
        {"from": "1.0", "to": "1.1", "kind": "minor", "breaking": False, "fixes": ["VULN-0"]}
    ]
    assert foo_advice["fixable_vulnerabilities"] == ["VULN-0"]
    assert foo_advice["unfixable_vulnerabilities"] == ["VULN-1"]
    assert foo_advice["alternatives"]

    bar_advice = _remediation_by_name(payload, "bar")
    assert bar_advice["status"] == "no_fix_available"
    assert bar_advice["target_version"] is None
    assert bar_advice["upgrade_path"] == []
    assert bar_advice["upgrade_command"] is None
    assert bar_advice["unfixable_vulnerabilities"] == ["VULN-2"]
    assert any("VULN-2" in line for line in bar_advice["alternatives"])
    assert any("osv.dev/vulnerability/VULN-2" in line for line in bar_advice["alternatives"])


def test_json_no_desc(vuln_data):
    json_format = format.JsonFormat(False, True)
    payload = _payload(json_format, vuln_data)

    foo_vulns = payload["dependencies"][0]["vulns"]
    assert all("description" not in vuln for vuln in foo_vulns)
    assert all("aliases" in vuln for vuln in foo_vulns)
    # Derived fields are always emitted, independent of the desc/aliases flags.
    assert foo_vulns[0]["earliest_fix_version"] == "1.1"
    assert foo_vulns[0]["fix_available"] is True
    assert payload["remediations"]


def test_json_no_desc_no_aliases(vuln_data):
    json_format = format.JsonFormat(False, False)
    payload = _payload(json_format, vuln_data)

    vuln = payload["dependencies"][0]["vulns"][0]
    assert set(vuln) == {
        "id",
        "fix_versions",
        "earliest_fix_version",
        "fix_available",
        "breaking_upgrade",
    }
    assert vuln["fix_versions"] == ["1.1", "1.4"]

    no_fix_vuln = payload["dependencies"][1]["vulns"][0]
    assert no_fix_vuln["fix_versions"] == []
    assert no_fix_vuln["earliest_fix_version"] is None
    assert no_fix_vuln["fix_available"] is False


def test_json_skipped_dep(vuln_data_skipped_dep):
    json_format = format.JsonFormat(False, True)
    payload = _payload(json_format, vuln_data_skipped_dep)

    assert payload["dependencies"][0]["name"] == "foo"
    assert payload["dependencies"][0]["vulns"][0]["id"] == "VULN-0"
    assert payload["dependencies"][1] == {"name": "bar", "skip_reason": "skip-reason"}

    assert len(payload["remediations"]) == 1
    advice = payload["remediations"][0]
    assert advice["name"] == "foo"
    assert advice["status"] == "fix_available"
    assert advice["target_version"] == "1.1"


def test_json_fix(vuln_data, fix_data):
    json_format = format.JsonFormat(True, True)
    payload = _payload(json_format, vuln_data, fix_data)

    # The existing fixes serialization is unchanged.
    assert payload["fixes"] == [
        {"name": "foo", "old_version": "1.0", "new_version": "1.8"},
        {"name": "bar", "old_version": "0.1", "new_version": "0.3"},
    ]
    # Remediation derivation is based on the audit result and still present.
    assert {item["name"] for item in payload["remediations"]} == {"foo", "bar"}


def test_json_skipped_fix(vuln_data, skipped_fix_data):
    json_format = format.JsonFormat(True, True)
    payload = _payload(json_format, vuln_data, skipped_fix_data)

    assert payload["fixes"] == [
        {"name": "foo", "old_version": "1.0", "new_version": "1.8"},
        {"name": "bar", "version": "0.1", "skip_reason": "skip-reason"},
    ]
    assert _remediation_by_name(payload, "bar")["status"] == "no_fix_available"
