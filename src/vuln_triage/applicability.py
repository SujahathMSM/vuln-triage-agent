"""Patch applicability: does this CVE actually affect what's installed?

Scanners report what they *think* is there (banners, file paths, heuristics).
The CMDB says what is installed. NVD's CPE data says which versions are
vulnerable. Comparing the three catches false positives (patched hosts still
flagged) and tells us which version fixes the problem.
"""

from __future__ import annotations

from .models import Applicability, Asset, CpeRange, CveIntel, Finding
from .versions import V, in_range, tokenize


def _exact_match(installed: str, r: CpeRange) -> bool:
    base = tokenize(r.version)
    inst = tokenize(installed)
    if r.update not in ("*", "-", ""):
        return inst == tokenize(r.version + r.update)
    if inst == base:
        return True
    # CPE update "*" = any update of this version, e.g. 10.2.7 matches 10.2.7-h1
    return r.update == "*" and inst[: len(base)] == base and len(inst) > len(base) and inst[len(base)][0] == 1


def _range_hit(installed: str, r: CpeRange) -> bool:
    if r.version not in ("*", "-"):
        return _exact_match(installed, r)
    if r.version == "-":
        return False  # "not applicable" version marker: can't decide from it
    has_bounds = any([r.start_incl, r.start_excl, r.end_incl, r.end_excl])
    if not has_bounds:
        return True  # every version listed as vulnerable
    return in_range(installed, start_incl=r.start_incl, start_excl=r.start_excl,
                    end_incl=r.end_incl, end_excl=r.end_excl)


def assess(finding: Finding, asset: Asset | None, intel: CveIntel) -> Applicability:
    if asset is None:
        return Applicability(status="asset_unknown",
                             reason=f"{finding.host} ({finding.ip}) is not in the CMDB; cannot verify installed versions.")
    if not intel.affected:
        return Applicability(status="unverified",
                             reason="No affected-version data available for this CVE; treating scanner result as valid.")

    affected_products = {r.cpe_product for r in intel.affected}
    installed = [s for s in asset.software if s.cpe_product in affected_products]
    if not installed:
        return Applicability(
            status="unverified",
            reason=(f"CMDB lists no software on {asset.name} matching the affected products "
                    f"({', '.join(sorted(affected_products)[:4])}{'...' if len(affected_products) > 4 else ''}); "
                    "treating scanner result as valid."),
        )

    for sw in installed:
        ranges = [r for r in intel.affected if r.cpe_product == sw.cpe_product]
        hits = [r for r in ranges if _range_hit(sw.version, r)]
        if hits:
            fixes = [r.end_excl for r in hits if r.end_excl]
            fixed_in = max(fixes, key=V) if fixes else None
            how = f"upgrade to {fixed_in} or later" if fixed_in else "fixed version not stated in NVD; check vendor advisory"
            return Applicability(status="affected", product=sw.cpe_product, installed_version=sw.version,
                                 fixed_in=fixed_in,
                                 reason=f"{sw.name} {sw.version} is inside a vulnerable range ({how}).")

    sw = installed[0]
    return Applicability(
        status="not_affected", product=sw.cpe_product, installed_version=sw.version,
        reason=(f"CMDB shows {sw.name} {sw.version}, outside all {len([r for r in intel.affected if r.cpe_product == sw.cpe_product])} "
                f"vulnerable range(s) in NVD; likely scanner false positive ({finding.detection_type} detection)."),
    )
