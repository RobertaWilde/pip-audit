"""
Functionality for formatting vulnerability results as an array of JSON objects.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pip_audit._fix as fix
import pip_audit._remediation as remediation
import pip_audit._service as service

from .interface import VulnerabilityFormat


class JsonFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as an array of
    JSON objects.
    """

    def __init__(self, output_desc: bool, output_aliases: bool):
        """
        Create a new `JsonFormat`.

        `output_desc` is a flag to determine whether descriptions for each vulnerability should be
        included in the output as they can be quite long and make the output difficult to read.

        `output_aliases` is a flag to determine whether aliases (such as CVEs) for each
        vulnerability should be included in the output.
        """
        self.output_desc = output_desc
        self.output_aliases = output_aliases

    @property
    def is_manifest(self) -> bool:
        """
        See `VulnerabilityFormat.is_manifest`.
        """
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """
        Returns a JSON formatted string for a given mapping of dependencies to vulnerability
        results.

        See `VulnerabilityFormat.format`.
        """
        remediations = remediation.build_remediations(result)
        output_json = {
            "dependencies": [
                self._format_dep(dep, vulns, remediations) for dep, vulns in result.items()
            ],
            "fixes": [self._format_fix(f) for f in fixes],
            "remediations": [item.to_dict() for item in remediations],
        }
        return json.dumps(output_json)

    def _format_dep(
        self,
        dep: service.Dependency,
        vulns: list[service.VulnerabilityResult],
        remediations: list[remediation.Remediation],
    ) -> dict[str, Any]:
        if dep.is_skipped():
            dep = cast(service.SkippedDependency, dep)
            return {
                "name": dep.canonical_name,
                "skip_reason": dep.skip_reason,
            }

        dep = cast(service.ResolvedDependency, dep)
        advice = next((item for item in remediations if item.dep == dep), None)
        vuln_advice = {item.vuln_id: item for item in advice.per_vulnerability} if advice else {}
        return {
            "name": dep.canonical_name,
            "version": str(dep.version),
            "vulns": [self._format_vuln(vuln, vuln_advice) for vuln in vulns],
        }

    def _format_vuln(
        self,
        vuln: service.VulnerabilityResult,
        vuln_advice: dict[str, remediation.VulnerabilityRemediation] | None = None,
    ) -> dict[str, Any]:
        vuln_json: dict[str, Any] = {
            "id": vuln.id,
            "fix_versions": [str(version) for version in vuln.fix_versions],
        }
        derived = (vuln_advice or {}).get(vuln.id)
        vuln_json["earliest_fix_version"] = (
            str(derived.earliest_fix) if derived is not None and derived.earliest_fix else None
        )
        vuln_json["fix_available"] = derived is not None and derived.earliest_fix is not None
        vuln_json["breaking_upgrade"] = bool(derived is not None and derived.breaking_upgrade)
        if self.output_aliases:
            vuln_json["aliases"] = list(vuln.aliases)
        if self.output_desc:
            vuln_json["description"] = vuln.description
        return vuln_json

    def _format_fix(self, fix_version: fix.FixVersion) -> dict[str, Any]:
        if fix_version.is_skipped():
            fix_version = cast(fix.SkippedFixVersion, fix_version)
            return {
                "name": fix_version.dep.canonical_name,
                "version": str(fix_version.dep.version),
                "skip_reason": fix_version.skip_reason,
            }
        fix_version = cast(fix.ResolvedFixVersion, fix_version)
        return {
            "name": fix_version.dep.canonical_name,
            "old_version": str(fix_version.dep.version),
            "new_version": str(fix_version.version),
        }
