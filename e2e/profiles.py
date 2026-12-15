# SPDX-License-Identifier: MPL-2.0

"""The single catalog for cumulative black-box E2E coverage."""

from dataclasses import dataclass

PROFILES = ("v2", "v3", "rustle")
FEATURES = ("advanced", "archive", "discovery", "devices", "diagnostics",
            "encrypted-replicas", "jobs", "links", "management", "metadata",
            "migration", "recovery", "selective-sync", "sync", "transport", "web")
CONTRACT_FEATURES = {
    "management_contract": "management", "default_share_contract": "sync",
    "filesystem_contract": "archive", "ciphertext_replica_contract": "encrypted-replicas",
    "lan_discovery_contract": "discovery", "placeholder_contract": "selective-sync",
    "link_hub_contract": "links",
}


@dataclass(frozen=True)
class Case:
    name: str
    tier: str
    kind: str
    role: str | None = None
    share_format: str | None = None
    mode: str | None = None
    behavior: str | None = None

    @property
    def feature(self):
        if self.kind == "recovery":
            return "recovery"
        if self.kind == "transport":
            return "transport"
        if self.kind == "contract":
            return CONTRACT_FEATURES[self.name]
        if self.kind == "membership":
            return "advanced"
        return "metadata" if self.behavior == "file-mtime" else "sync"


def _sync_cases(tier, formats):
    return tuple(
        Case(f"{fmt}-{mode}-{role}-creates", tier, "sync", role, fmt, mode)
        for fmt in formats
        for mode in ("read-write", "read-only")
        for role in ("target", "peer")
    )


CATALOG = (
    *_sync_cases("v2", ("ab", "def")),
    *(Case(f"ab-file-mtime-{role}-creates", "v2", "sync", role, "ab", "read-only",
           behavior="file-mtime") for role in ("peer", "target")),
    *(Case(f"ab-resume-peer-as-{source}", "v2", "recovery", source, "ab")
      for source in ("primary", "backup")),
    Case("direct-tcp-known-peer", "v2", "transport", "peer", "ab", "read-write"),
    *_sync_cases("v3", ("gh",)),
    *(Case(f"advanced-{role}-owns", "v3", "membership", role)
      for role in ("target", "peer")),
    *(Case(f"advanced-{role}-denies", "rustle", "membership", role, mode="deny")
      for role in ("target", "peer")),
    *(Case(name, "rustle", "contract") for name in CONTRACT_FEATURES),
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

def requires_version(tier, *, feature=None):
    if tier not in PROFILES:
        raise ValueError(f"Unknown E2E tier: {tier}")

    if feature is not None and feature not in FEATURES:
        raise ValueError(f"Unknown E2E feature: {feature}")

    def tag(case):
        case.minimum_version = tier
        case.feature = feature
        return case

    return tag
