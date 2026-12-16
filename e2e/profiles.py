# SPDX-License-Identifier: MPL-2.0

"""The single catalog for cumulative black-box E2E coverage."""

from dataclasses import dataclass

PROFILES = ("v2", "v3", "rustle")
COVERAGE = ("full", "interop", "interop-aa", "interop-advanced")
INTEROP = frozenset({"interop"})
FEATURES = ("advanced", "archive", "discovery", "devices", "diagnostics",
            "encrypted-replicas", "jobs", "links", "management", "metadata",
            "migration", "recovery", "selective-sync", "sync", "transport", "web")
CONTRACTS = {
    "management_contract": ("v2", "management"),
    "default_share_contract": ("v2", "sync"),
    "filesystem_contract": ("v2", "archive"),
    "ciphertext_replica_contract": ("v2", "encrypted-replicas"),
    "lan_discovery_contract": ("v2", "discovery"),
    "placeholder_contract": ("v3", "selective-sync"),
    "link_hub_contract": ("v3", "links"),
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
    coverage: frozenset[str] = frozenset()

    @property
    def feature(self):
        if self.kind == "recovery":
            return "recovery"
        if self.kind == "transport":
            return "transport"
        if self.kind == "contract":
            return CONTRACTS[self.name][1]
        if self.kind == "membership":
            return "advanced"
        return "metadata" if self.behavior == "file-mtime" else "sync"


def _sync_cases(tier, formats):
    return tuple(
        Case(f"{fmt}-{mode}-{role}-creates", tier, "sync", role, fmt, mode,
             coverage=(INTEROP | {"interop-aa"} if (fmt, mode, role) == ("ab", "read-write", "peer")
                       else INTEROP))
        for fmt in formats
        for mode in ("read-write", "read-only")
        for role in ("target", "peer")
    )


CATALOG = (
    *_sync_cases("v2", ("ab", "def", "gh")),
    *(Case(f"ab-file-mtime-{role}-creates", "v2", "sync", role, "ab", "read-only",
           behavior="file-mtime", coverage=INTEROP) for role in ("peer", "target")),
    *(Case(f"ab-resume-peer-as-{source}", "v2", "recovery", source, "ab", coverage=INTEROP)
      for source in ("primary", "backup")),
    Case("direct-tcp-known-peer", "v2", "transport", "peer", "ab", "read-write", coverage=INTEROP),
    *(Case(f"advanced-{role}-owns", "v3", "membership", role, coverage=INTEROP | {"interop-advanced"})
      for role in ("target", "peer")),
    *(Case(f"advanced-{role}-denies", "v3", "membership", role, mode="deny")
      for role in ("target", "peer")),
    *(Case(name, tier, "contract") for name, (tier, _) in CONTRACTS.items()),
)


def select_cases(profile):
    if profile == "all":
        profile = "rustle"
    if profile not in PROFILES:
        raise ValueError(f"Unknown E2E profile: {profile}")
    tiers = PROFILES[:PROFILES.index(profile) + 1]
    return tuple(case for case in CATALOG if case.tier in tiers)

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
