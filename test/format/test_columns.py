import sys

import pytest

import pip_audit._format as format
from pip_audit._format.columns import _osc8_link
from pip_audit._format.interface import pypi_url, vuln_id_url


# Shortcuts for building expected output with OSC8 links
def _P(name):
    return _osc8_link(name, pypi_url(name))


def _V(vid):
    return _osc8_link(vid, vuln_id_url(vid))


_ADVICE_MARKER = "\n\nRemediation advice\n"


def _table_part(output: str) -> str:
    """Return the rendered table(s), dropping the trailing advice section."""
    return output.split(_ADVICE_MARKER, 1)[0]


@pytest.mark.parametrize("output_desc, output_aliases", ([True, False], [True, False]))
def test_columns_not_manifest(output_desc, output_aliases):
    fmt = format.ColumnsFormat(output_desc, output_aliases)
    assert not fmt.is_manifest


def test_columns(vuln_data):
    columns_format = format.ColumnsFormat(True, True)
    expected_table = """Name Version ID     Fix Versions Aliases        Description              Recommendation
---- ------- ------ ------------ -------------- ------------------------ -----------------------------
foo  1.0     VULN-0 1.1,1.4      CVE-0000-00000 The first vulnerability  Upgrade to 1.1; 1 without fix
foo  1.0     VULN-1 1.0          CVE-0000-00001 The second vulnerability Upgrade to 1.1; 1 without fix
bar  0.1     VULN-2              CVE-0000-00002 The third vulnerability  No fix available"""
    output = columns_format.format(vuln_data, [])
    assert _table_part(output) == expected_table

    assert "Remediation advice" in output
    assert "foo (1.0) -> upgrade to 1.1 (1 vulnerability(ies) without a fix)" in output
    assert "Upgrade path: 1.0 -> 1.1 [minor] (fixes VULN-0)" in output
    assert "Command: pip install --upgrade 'foo==1.1'" in output
    assert "bar (0.1): no fixed version available" in output
    assert "Advisories VULN-2 list no fixed version at all" in output
    assert "https://osv.dev/vulnerability/VULN-2" in output


def test_columns_no_desc(vuln_data):
    columns_format = format.ColumnsFormat(False, True)
    expected_table = """Name Version ID     Fix Versions Aliases        Recommendation
---- ------- ------ ------------ -------------- -----------------------------
foo  1.0     VULN-0 1.1,1.4      CVE-0000-00000 Upgrade to 1.1; 1 without fix
foo  1.0     VULN-1 1.0          CVE-0000-00001 Upgrade to 1.1; 1 without fix
bar  0.1     VULN-2              CVE-0000-00002 No fix available"""
    output = columns_format.format(vuln_data, [])
    assert _table_part(output) == expected_table
    assert "Remediation advice" in output


def test_columns_no_desc_no_aliases(vuln_data):
    columns_format = format.ColumnsFormat(False, False)
    expected_table = """Name Version ID     Fix Versions Recommendation
---- ------- ------ ------------ -----------------------------
foo  1.0     VULN-0 1.1,1.4      Upgrade to 1.1; 1 without fix
foo  1.0     VULN-1 1.0          Upgrade to 1.1; 1 without fix
bar  0.1     VULN-2              No fix available"""
    output = columns_format.format(vuln_data, [])
    assert _table_part(output) == expected_table
    assert "Remediation advice" in output


def test_columns_skipped_dep(vuln_data_skipped_dep):
    columns_format = format.ColumnsFormat(False, True)
    expected_table = """Name Version ID     Fix Versions Aliases        Recommendation
---- ------- ------ ------------ -------------- --------------
foo  1.0     VULN-0 1.1,1.4      CVE-0000-00000 Upgrade to 1.1

Name Skip Reason
---- -----------
bar  skip-reason"""
    output = columns_format.format(vuln_data_skipped_dep, [])
    assert _table_part(output) == expected_table
    assert "Remediation advice" in output
    assert "foo (1.0) -> upgrade to 1.1" in output
    assert "Upgrade path: 1.0 -> 1.1 [minor] (fixes VULN-0)" in output
    assert "No fix available" not in output


def test_columns_no_vuln_data(no_vuln_data):
    columns_format = format.ColumnsFormat(False, True)
    expected_columns = ""
    assert columns_format.format(no_vuln_data, []) == expected_columns


def test_column_no_vuln_data_skipped_dep(no_vuln_data_skipped_dep):
    columns_format = format.ColumnsFormat(False, True)
    expected_columns = """Name Skip Reason
---- -----------
bar  skip-reason"""
    assert columns_format.format(no_vuln_data_skipped_dep, []) == expected_columns


def test_columns_fix(vuln_data, fix_data):
    columns_format = format.ColumnsFormat(False, True)
    expected_table = """Name Version ID     Fix Versions Applied Fix                            Aliases        Recommendation
---- ------- ------ ------------ -------------------------------------- -------------- -----------------------------
foo  1.0     VULN-0 1.1,1.4      Successfully upgraded foo (1.0 => 1.8) CVE-0000-00000 Upgrade to 1.1; 1 without fix
foo  1.0     VULN-1 1.0          Successfully upgraded foo (1.0 => 1.8) CVE-0000-00001 Upgrade to 1.1; 1 without fix
bar  0.1     VULN-2              Successfully upgraded bar (0.1 => 0.3) CVE-0000-00002 No fix available"""
    output = columns_format.format(vuln_data, fix_data)
    assert _table_part(output) == expected_table
    # The applied-fix column is still rendered and the advice section is independent of fixes.
    assert "Successfully upgraded foo (1.0 => 1.8)" in output
    assert "Remediation advice" in output


def test_columns_skipped_fix(vuln_data, skipped_fix_data):
    columns_format = format.ColumnsFormat(False, True)
    expected_table = """Name Version ID     Fix Versions Applied Fix                            Aliases        Recommendation
---- ------- ------ ------------ -------------------------------------- -------------- -----------------------------
foo  1.0     VULN-0 1.1,1.4      Successfully upgraded foo (1.0 => 1.8) CVE-0000-00000 Upgrade to 1.1; 1 without fix
foo  1.0     VULN-1 1.0          Successfully upgraded foo (1.0 => 1.8) CVE-0000-00001 Upgrade to 1.1; 1 without fix
bar  0.1     VULN-2              Failed to fix bar (0.1): skip-reason   CVE-0000-00002 No fix available"""
    output = columns_format.format(vuln_data, skipped_fix_data)
    assert _table_part(output) == expected_table
    assert "Failed to fix bar (0.1): skip-reason" in output
    assert "Remediation advice" in output


def test_columns_terminal_links(monkeypatch, vuln_data):
    monkeypatch.setattr(sys, "stdout", type("FakeTTY", (), {"isatty": lambda self: True})())
    columns_format = format.ColumnsFormat(False, True)
    expected_table = f"""Name Version ID     Fix Versions Aliases        Recommendation
---- ------- ------ ------------ -------------- -----------------------------
{_P("foo")}  1.0     {_V("VULN-0")} 1.1,1.4      {_V("CVE-0000-00000")} Upgrade to 1.1; 1 without fix
{_P("foo")}  1.0     {_V("VULN-1")} 1.0          {_V("CVE-0000-00001")} Upgrade to 1.1; 1 without fix
{_P("bar")}  0.1     {_V("VULN-2")}              {_V("CVE-0000-00002")} No fix available"""
    output = columns_format.format(vuln_data, [])
    assert _table_part(output) == expected_table
    assert "Remediation advice" in output
