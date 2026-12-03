"""
Derive remediation advice for dependencies with known vulnerabilities.

`pip_audit._service.VulnerabilityResult` carries the raw versions that the
vulnerability feed advertises as fixed. The raw list does not tell the user
*which* version they should upgrade to from the version they currently have,
whether the upgrade crosses a breaking version boundary, or what to do when
the feed lists no fixed version at all.

This module turns the audit result into actionable guidance:

* the earliest advisory fix that is newer than the installed version for each
  vulnerability;
* a single target version that satisfies every vulnerability of a package
  (the maximum of the per-vulnerability earliest fixes);
* the ordered upgrade path (milestones) from the current version to the
  target, with SemVer-style breaking-change flags;
* an explicit ``no_fix_available`` status and concrete alternative advice
  when no fixed release exists.

The derivation is a pure function of the audit result. It performs no network
requests and tolerates the duck-typed stubs used by the test suite (versions
may be plain integers rather than `packaging.version.Version`).
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._service.interface import Dependency, VulnerabilityResult


def osv_url(vuln_id: str) -> str:
    """Return the OSV URL for a vulnerability identifier."""
    return f"https://osv.dev/vulnerability/{vuln_id}"


def pypi_project_url(name: str) -> str:
    """Return the PyPI project URL for a package name."""
    return f"https://pypi.org/project/{name}/"


class RemediationStatus(str, enum.Enum):
    """
    The overall remediation status for one vulnerable dependency.
    """

    FIX_AVAILABLE = "fix_available"
    """Every reported vulnerability has a newer advisory fix version."""

    PARTIAL_FIX = "partial_fix"
    """Some vulnerabilities are fixable by upgrading, others have no fix."""

    NO_FIX_AVAILABLE = "no_fix_available"
    """None of the reported vulnerabilities has a usable fixed version."""


@dataclass(frozen=True)
class UpgradeStep:
    """
    One milestone on the upgrade path between two consecutive versions.
    """

    from_version: Version
    """The version the path leaves from."""

    to_version: Version
    """The milestone version reached by this step."""

    kind: str
    """The bump kind: ``patch``, ``minor`` or ``major``."""

    breaking: bool
    """Whether this step crosses a boundary that may contain breaking changes."""

    fixes: tuple[str, ...]
    """The vulnerability identifiers whose earliest fix is this milestone."""


@dataclass(frozen=True)
class VulnerabilityRemediation:
    """
    The derived remediation for a single vulnerability result.
    """

    vuln_id: str
    """The identifier of the vulnerability."""

    fix_versions: tuple[Version, ...]
    """All normalized advisory fix versions, sorted ascending."""

    earliest_fix: Version | None
    """
    The earliest advisory fix strictly newer than the installed version, or
    ``None`` when no such version exists.
    """

    breaking_upgrade: bool
    """Whether upgrading from the installed version to `earliest_fix` may break."""


@dataclass(frozen=True)
class Remediation:
    """
    The derived remediation advice for one dependency with vulnerabilities.
    """

    dep: Dependency
    """The audited dependency that the advice applies to."""

    name: str
    """The canonical (PEP 503) package name."""

    current_version: Version | None
    """The installed version, normalized; ``None`` if it could not be parsed."""

    current_version_raw: str
    """The installed version as it appeared in the audit result."""

    status: RemediationStatus
    """The aggregate remediation status."""

    target_version: Version | None
    """The recommended single upgrade target, or ``None`` if no fix exists."""

    path: tuple[UpgradeStep, ...]
    """The ordered milestone path from the current version to the target."""

    breaking: bool
    """Whether the recommended path contains at least one breaking boundary."""

    breaking_notes: tuple[str, ...]
    """Human-readable breaking-change warnings."""

    upgrade_command: str | None
    """A ready-to-run ``pip install`` command for the target, if available."""

    per_vulnerability: tuple[VulnerabilityRemediation, ...]
    """The per-vulnerability derivations."""

    fixable_ids: tuple[str, ...]
    """Identifiers of vulnerabilities with a usable upgrade target."""

    unfixable_ids: tuple[str, ...]
    """Identifiers of vulnerabilities without a usable fixed version."""

    advisory_urls: tuple[tuple[str, str], ...]
    """``(vulnerability id, OSV URL)`` pairs for every reported vulnerability."""

    alternatives: tuple[str, ...]
    """Concrete alternative advice when some or all vulnerabilities lack a fix."""

    def cell_text(self) -> str:
        """
        Return the short, one-line recommendation used in table cells.
        """
        if self.target_version is None:
            return "No fix available"
        text = f"Upgrade to {self.target_version}"
        if self.breaking:
            text += " (breaking change)"
        if self.status is RemediationStatus.PARTIAL_FIX:
            text += f"; {len(self.unfixable_ids)} without fix"
        return text

    def to_dict(self) -> dict[str, Any]:
        """
        Serialize the remediation to a JSON-friendly dictionary.
        """
        return {
            "name": self.name,
            "current_version": self.current_version_raw or None,
            "status": self.status.value,
            "target_version": str(self.target_version) if self.target_version is not None else None,
            "breaking_change": self.breaking,
            "upgrade_command": self.upgrade_command,
            "upgrade_path": [
                {
                    "from": str(step.from_version),
                    "to": str(step.to_version),
                    "kind": step.kind,
                    "breaking": step.breaking,
                    "fixes": list(step.fixes),
                }
                for step in self.path
            ],
            "fixable_vulnerabilities": list(self.fixable_ids),
            "unfixable_vulnerabilities": list(self.unfixable_ids),
            "breaking_notes": list(self.breaking_notes),
            "alternatives": list(self.alternatives),
        }


# Curated replacements for packages that are effectively abandoned and whose
# advisories carry no fixed version. Keys are PEP 503 canonical names; the
# value is the maintained replacement name plus a short, factual note.
PACKAGE_REPLACEMENTS: dict[str, tuple[str, str]] = {
    "pycrypto": (
        "pycryptodome",
        "PyCrypto has been unmaintained since its 2.6.1 release and no advisory "
        "publishes a fixed version; pycryptodome is a maintained drop-in fork that "
        "keeps the same Crypto import namespace",
    ),
}


def coerce_version(value: Any) -> Version | None:
    """
    Coerce a version value (a `Version`, string or numeric stub) to `Version`.

    Returns ``None`` when the value cannot be interpreted as a PEP 440 version.
    """
    if isinstance(value, Version):
        return value
    if value is None:
        return None
    try:
        return Version(str(value))
    except (InvalidVersion, TypeError):
        return None


def _dedupe(items: Any) -> tuple[str, ...]:
    """
    Return the distinct string items in first-seen order.
    """
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        text = str(item)
        if text not in seen:
            seen.add(text)
            result.append(text)
    return tuple(result)


def _bump_kind(from_version: Version, to_version: Version) -> str:
    """
    Classify the bump between two versions as ``major``, ``minor`` or ``patch``.
    """
    if to_version.major > from_version.major:
        return "major"
    if to_version.minor > from_version.minor:
        return "minor"
    return "patch"


def _is_breaking_transition(from_version: Version, to_version: Version) -> bool:
    """
    Heuristically decide whether a version transition may break consumers.

    A major bump is always treated as potentially breaking. Within the 0.x
    initial-development series, SemVer allows breaking changes on minor bumps
    as well.
    """
    if to_version.major > from_version.major:
        return True
    if from_version.major == 0 and to_version.major == 0 and to_version.minor > from_version.minor:
        return True
    return False


def _build_vulnerability_remediation(
    vuln: VulnerabilityResult | Any,
    current_version: Version | None,
) -> VulnerabilityRemediation:
    """
    Derive the earliest usable fix for one vulnerability result.
    """
    raw_fix_versions = getattr(vuln, "fix_versions", None) or []
    fix_versions = tuple(
        sorted(
            {
                normalized
                for raw in raw_fix_versions
                if (normalized := coerce_version(raw)) is not None
            }
        )
    )

    vuln_id = str(getattr(vuln, "id", "unknown"))
    earliest_fix: Version | None = None
    breaking_upgrade = False

    if current_version is not None:
        newer_fixes = [version for version in fix_versions if version > current_version]
        if newer_fixes:
            earliest_fix = min(newer_fixes)
            breaking_upgrade = _is_breaking_transition(current_version, earliest_fix)
    elif fix_versions:
        # Without a parseable current version we can still report the earliest
        # advertised fix, but we cannot judge the transition.
        earliest_fix = min(fix_versions)

    return VulnerabilityRemediation(
        vuln_id=vuln_id,
        fix_versions=fix_versions,
        earliest_fix=earliest_fix,
        breaking_upgrade=breaking_upgrade,
    )


def _build_path(
    current_version: Version | None,
    milestones: list[tuple[Version, str]],
) -> tuple[UpgradeStep, ...]:
    """
    Build the ordered milestone path from the current version to the target.
    """
    if current_version is None or not milestones:
        return ()

    fixes_by_version: dict[Version, list[str]] = {}
    for version, vuln_id in milestones:
        fixes_by_version.setdefault(version, []).append(vuln_id)

    steps: list[UpgradeStep] = []
    previous = current_version
    for milestone in sorted(fixes_by_version):
        # Milestones are strictly newer than the current version by construction.
        if milestone <= previous:
            continue
        fixes = tuple(sorted(set(fixes_by_version[milestone])))
        steps.append(
            UpgradeStep(
                from_version=previous,
                to_version=milestone,
                kind=_bump_kind(previous, milestone),
                breaking=_is_breaking_transition(previous, milestone),
                fixes=fixes,
            )
        )
        previous = milestone
    return tuple(steps)


def _build_breaking_notes(name: str, path: tuple[UpgradeStep, ...]) -> tuple[str, ...]:
    """
    Build consolidated breaking-change warnings for the upgrade path.
    """
    breaking_steps = [step for step in path if step.breaking]
    if not breaking_steps:
        return ()

    boundaries = ", ".join(
        (
            f"{step.from_version} -> {step.to_version} "
            f"({'major' if step.to_version.major > step.from_version.major else '0.x minor'})"
        )
        for step in breaking_steps
    )
    return (
        f"the recommended path crosses potentially breaking version boundaries: {boundaries}. "
        f"Review the package changelog and release notes and run your test suite before "
        f"deploying: {pypi_project_url(name)}#history",
    )


def _build_alternatives(
    name: str,
    current_raw: str,
    unfixable: tuple[VulnerabilityRemediation, ...],
    unfixable_urls: tuple[str, ...],
) -> tuple[str, ...]:
    """
    Build concrete alternative advice for vulnerabilities without a fix.
    """
    no_fix_items = [item for item in unfixable if not item.fix_versions]
    stale_fix_items = [item for item in unfixable if item.fix_versions]
    no_fix_ids = tuple(item.vuln_id for item in no_fix_items)
    stale_fix_ids = tuple(item.vuln_id for item in stale_fix_items)

    alternatives: list[str] = [
        f"No upgrade target is available for {name}=={current_raw}.",
    ]
    if no_fix_ids:
        alternatives.append(
            f"Advisories {', '.join(no_fix_ids)} list no fixed version at all, so no release "
            "resolves these vulnerabilities."
        )
    if stale_fix_ids:
        alternatives.append(
            f"Advisories {', '.join(stale_fix_ids)} list fixed versions that are not newer than "
            f"the installed {current_raw}; re-check the feed or verify the installed version."
        )

    replacement = PACKAGE_REPLACEMENTS.get(canonicalize_name(name))
    if replacement is not None:
        replacement_name, note = replacement
        alternatives.append(
            f"{note}. Install the maintained replacement with: pip install {replacement_name}"
        )

    if unfixable_urls:
        alternatives.append(
            "Check each advisory for vendor workarounds or mitigations: "
            + ", ".join(unfixable_urls)
        )

    alternatives.extend(
        [
            "If the vulnerable code path is not used, remove the dependency or disable "
            "the affected feature.",
            "Otherwise isolate handling of untrusted input, restrict network access to "
            "the vulnerable component, and run the application with least privilege while "
            "the vulnerability remains unpatched.",
            "Re-run pip-audit after the upstream project publishes a fix; this advice is "
            "derived from the current vulnerability feed and will change when new "
            "fixed versions are published.",
        ]
    )
    return tuple(alternatives)


def _build_remediation(
    dep: Dependency,
    vulns: list[VulnerabilityResult] | list[Any],
) -> Remediation:
    """
    Build the aggregate remediation for one dependency and its vulnerabilities.
    """
    name = str(getattr(dep, "canonical_name", None) or getattr(dep, "name", ""))
    current_raw_value = getattr(dep, "version", None)
    current_version = coerce_version(current_raw_value)
    current_raw = str(current_raw_value) if current_raw_value is not None else ""

    per_vulnerability = tuple(
        _build_vulnerability_remediation(vuln, current_version) for vuln in vulns
    )

    fixes_with_ids: list[tuple[Version, str]] = [
        (item.earliest_fix, item.vuln_id)
        for item in per_vulnerability
        if item.earliest_fix is not None
    ]
    unfixable = [item for item in per_vulnerability if item.earliest_fix is None]

    fixable_ids = _dedupe(vuln_id for _version, vuln_id in fixes_with_ids)
    unfixable_ids = _dedupe(item.vuln_id for item in unfixable)
    advisory_urls = tuple(
        (vuln_id, osv_url(vuln_id))
        for vuln_id in _dedupe(item.vuln_id for item in per_vulnerability)
    )

    target_version: Version | None
    path: tuple[UpgradeStep, ...]
    if fixes_with_ids:
        target_version = max(version for version, _vuln_id in fixes_with_ids)
        path = _build_path(current_version, fixes_with_ids)
    else:
        target_version = None
        path = ()

    if not fixes_with_ids:
        status = RemediationStatus.NO_FIX_AVAILABLE
    elif unfixable:
        status = RemediationStatus.PARTIAL_FIX
    else:
        status = RemediationStatus.FIX_AVAILABLE

    breaking_notes = _build_breaking_notes(name, path)
    breaking = any(step.breaking for step in path)
    upgrade_command = (
        f"pip install --upgrade '{name}=={target_version}'" if target_version is not None else None
    )

    unfixable_items = tuple(item for item in per_vulnerability if item.earliest_fix is None)
    unfixable_urls = tuple(url for vuln_id, url in advisory_urls if vuln_id in set(unfixable_ids))
    alternatives = (
        _build_alternatives(name, current_raw, unfixable_items, unfixable_urls)
        if unfixable_ids
        else ()
    )

    return Remediation(
        dep=dep,
        name=name,
        current_version=current_version,
        current_version_raw=current_raw,
        status=status,
        target_version=target_version,
        path=path,
        breaking=breaking,
        breaking_notes=breaking_notes,
        upgrade_command=upgrade_command,
        per_vulnerability=per_vulnerability,
        fixable_ids=fixable_ids,
        unfixable_ids=unfixable_ids,
        advisory_urls=advisory_urls,
        alternatives=alternatives,
    )


def build_remediations(
    result: dict[Dependency, list[VulnerabilityResult]],
) -> list[Remediation]:
    """
    Build remediation advice for every resolved dependency with vulnerabilities.

    Skipped dependencies and dependencies without vulnerabilities are ignored,
    matching the rows rendered by the human-readable formatters.
    """
    remediations: list[Remediation] = []
    for dep, vulns in result.items():
        if dep.is_skipped() or not vulns:
            continue
        remediations.append(_build_remediation(dep, vulns))
    return remediations


def render_plain_block(remediation: Remediation) -> str:
    """
    Render one remediation as a plain-text block for the columns format.
    """
    lines: list[str] = []
    if remediation.target_version is not None:
        heading = (
            f"{remediation.name} ({remediation.current_version_raw}) -> upgrade to "
            f"{remediation.target_version}"
        )
        if remediation.status is RemediationStatus.PARTIAL_FIX:
            heading += f" ({len(remediation.unfixable_ids)} vulnerability(ies) without a fix)"
    else:
        heading = (
            f"{remediation.name} ({remediation.current_version_raw}): no fixed version available"
        )
    lines.append(heading)

    if remediation.path:
        chain_start = (
            str(remediation.current_version)
            if remediation.current_version is not None
            else str(remediation.path[0].from_version)
        )
        chain = [chain_start]
        for step in remediation.path:
            segment = f"{step.to_version} [{step.kind}]"
            if step.fixes:
                segment += f" (fixes {', '.join(step.fixes)})"
            chain.append(segment)
        lines.append("  Upgrade path: " + " -> ".join(chain))

    if remediation.upgrade_command is not None:
        lines.append(f"  Command: {remediation.upgrade_command}")

    lines.extend(f"  Breaking changes: {note}" for note in remediation.breaking_notes)

    if remediation.alternatives:
        lines.append("  Alternatives:")
        lines.extend(f"    - {alternative}" for alternative in remediation.alternatives)

    return "\n".join(lines)


def render_advice_section(remediations: list[Remediation]) -> str:
    """
    Render the trailing ``Remediation advice`` section for the columns format.
    """
    if not remediations:
        return ""
    blocks = [render_plain_block(remediation) for remediation in remediations]
    return "Remediation advice\n" + "\n\n".join(blocks)
