"""
Functionality for formatting vulnerability results as a Markdown table.
"""

from __future__ import annotations

from textwrap import dedent
from typing import cast

from packaging.version import Version

import pip_audit._fix as fix
import pip_audit._remediation as remediation
import pip_audit._service as service

from .interface import VulnerabilityFormat, pypi_url, vuln_id_url


def _md_link(text: str, url: str) -> str:
    """Return a Markdown link."""
    return f"[{text}]({url})"


class MarkdownFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as a set of
    Markdown tables.
    """

    def __init__(self, output_desc: bool, output_aliases: bool) -> None:
        """
        Create a new `MarkdownFormat`.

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
        return False

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """
        Returns a Markdown formatted string representing a set of vulnerability results and applied
        fixes.
        """
        remediations = remediation.build_remediations(result)
        remediation_by_dep = {item.dep: item for item in remediations}
        output = self._format_vuln_results(result, fixes, remediation_by_dep)
        skipped_deps_output = self._format_skipped_deps(result)
        if skipped_deps_output:
            # If we wrote the results table already, we need to add some line breaks to ensure that
            # the skipped dependency table renders correctly.
            if output:
                output += "\n"
            output += skipped_deps_output
        advice_output = self._format_advice(remediations)
        if advice_output:
            if output:
                output += "\n\n"
            output += advice_output
        return output

    def _format_vuln_results(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
        remediation_by_dep: dict[service.Dependency, remediation.Remediation],
    ) -> str:
        header = "Name | Version | ID | Fix Versions"
        border = "--- | --- | --- | ---"
        if fixes:
            header += " | Applied Fix"
            border += " | ---"
        if self.output_aliases:
            header += " | Aliases"
            border += " | ---"
        if self.output_desc:
            header += " | Description"
            border += " | ---"
        header += " | Recommendation"
        border += " | ---"

        vuln_rows = [
            self._format_vuln(
                cast(service.ResolvedDependency, dep),
                vuln,
                next((f for f in fixes if f.dep == dep), None),
                remediation_by_dep.get(dep),
            )
            for dep, vulns in result.items()
            if not dep.is_skipped()
            for vuln in vulns
        ]

        if not vuln_rows:
            return ""

        return dedent(
            f"""
            {header}
            {border}
            """
        ) + "\n".join(vuln_rows)

    def _format_vuln(
        self,
        dep: service.ResolvedDependency,
        vuln: service.VulnerabilityResult,
        applied_fix: fix.FixVersion | None,
        advice: remediation.Remediation | None,
    ) -> str:
        name_link = _md_link(dep.canonical_name, pypi_url(dep.canonical_name))
        id_link = _md_link(vuln.id, vuln_id_url(vuln.id))
        vuln_text = (
            f"{name_link} | {dep.version} | {id_link} | "
            f"{self._format_fix_versions(vuln.fix_versions)}"
        )
        if applied_fix is not None:
            vuln_text += f" | {self._format_applied_fix(applied_fix)}"
        if self.output_aliases:
            linked_aliases = ", ".join(_md_link(a, vuln_id_url(a)) for a in vuln.aliases)
            vuln_text += f" | {linked_aliases}"
        if self.output_desc:
            vuln_text += f" | {vuln.description}"
        vuln_text += f" | {advice.cell_text() if advice is not None else ''}"
        return vuln_text

    def _format_advice(self, remediations: list[remediation.Remediation]) -> str:
        """
        Render the per-package remediation advice as a Markdown section.
        """
        if not remediations:
            return ""
        lines: list[str] = ["### Remediation advice", ""]
        for item in remediations:
            if item.target_version is not None:
                heading = (
                    f"**{item.name} ({item.current_version_raw}) -> upgrade to "
                    f"{item.target_version}**"
                )
            else:
                heading = (
                    f"**{item.name} ({item.current_version_raw}): no fixed version available**"
                )
            lines.append(heading)
            lines.append("")

            if item.path:
                chain_start = (
                    str(item.current_version)
                    if item.current_version is not None
                    else str(item.path[0].from_version)
                )
                chain = [chain_start]
                for step in item.path:
                    segment = f"{step.to_version} [{step.kind}]"
                    if step.fixes:
                        segment += f" (fixes {', '.join(step.fixes)})"
                    chain.append(segment)
                lines.append(f"- Upgrade path: `{' -> '.join(chain)}`")

            if item.upgrade_command is not None:
                lines.append(f"- Command: `{item.upgrade_command}`")

            lines.extend(f"- Breaking changes: {note}" for note in item.breaking_notes)

            if item.alternatives:
                lines.append("- Alternatives:")
                lines.extend(f"  - {alternative}" for alternative in item.alternatives)

            lines.append("")
        return "\n".join(lines).rstrip()

    def _format_fix_versions(self, fix_versions: list[Version]) -> str:
        return ",".join([str(version) for version in fix_versions])

    def _format_applied_fix(self, applied_fix: fix.FixVersion) -> str:
        if applied_fix.is_skipped():
            applied_fix = cast(fix.SkippedFixVersion, applied_fix)
            return (
                f"Failed to fix {applied_fix.dep.canonical_name} ({applied_fix.dep.version}): "
                f"{applied_fix.skip_reason}"
            )
        applied_fix = cast(fix.ResolvedFixVersion, applied_fix)
        return (
            f"Successfully upgraded {applied_fix.dep.canonical_name} ({applied_fix.dep.version} "
            f"=> {applied_fix.version})"
        )

    def _format_skipped_deps(
        self, result: dict[service.Dependency, list[service.VulnerabilityResult]]
    ) -> str:
        header = "Name | Skip Reason"
        border = "--- | ---"

        skipped_dep_rows: list[str] = []
        for dep in result.keys():
            if dep.is_skipped():
                dep = cast(service.SkippedDependency, dep)
                skipped_dep_rows.append(self._format_skipped_dep(dep))

        if not skipped_dep_rows:
            return ""

        return dedent(
            f"""
            {header}
            {border}
            """
        ) + "\n".join(skipped_dep_rows)

    def _format_skipped_dep(self, dep: service.SkippedDependency) -> str:
        return f"{dep.name} | {dep.skip_reason}"
