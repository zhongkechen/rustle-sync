# SPDX-License-Identifier: MPL-2.0

"""The single catalog for cumulative black-box E2E coverage."""

from dataclasses import dataclass

PROFILES = ("v2", "v3", "rustle")


@dataclass(frozen=True)
class Case:
    name: str
    tier: str
    kind: str
    role: str | None = None
    share_format: str | None = None
    mode: str | None = None


def _sync_cases(tier, formats):
    return tuple(
        Case(f"{fmt}-{mode}-{role}-creates", tier, "sync", role, fmt, mode)
        for fmt in formats
        for mode in ("read-write", "read-only")
        for role in ("target", "peer")
    )


CATALOG = (
    *_sync_cases("v2", ("ab", "def")),
    *_sync_cases("v3", ("gh",)),
    *(Case(f"advanced-{role}-owns", "v3", "membership", role)
      for role in ("target", "peer")),
    *(Case(name, "rustle", "contract") for name in (
        "management_contract", "default_share_contract", "filesystem_contract",
        "ciphertext_replica_contract", "lan_discovery_contract", "placeholder_contract", "link_hub_contract",
    )),
)


def select_cases(profile, *, creators=("target", "peer")):
    if profile == "all":
        profile = "rustle"
    if profile not in PROFILES:
        raise ValueError(f"Unknown E2E profile: {profile}")
    if not creators or set(creators) - {"target", "peer"}:
        raise ValueError("Creators must be target or peer")
    tiers = PROFILES[:PROFILES.index(profile) + 1]
    return tuple(case for case in CATALOG
                 if case.tier in tiers and (case.kind != "sync" or case.role in creators))

def requires_version(tier):
    if tier not in PROFILES:
        raise ValueError(f"Unknown E2E tier: {tier}")

    def tag(case):
        case.minimum_version = tier
        return case

    return tag
