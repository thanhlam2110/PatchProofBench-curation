from __future__ import annotations

from itertools import combinations
from pathlib import Path
from typing import Any

import yaml


def _resource_root() -> Path:
    return Path(__file__).resolve().parents[1] / "resources"


def _load_profiles() -> dict[str, dict[str, Any]]:
    path = _resource_root() / "mutation_profiles" / "profiles.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for cwe, profile in data.items():
        if isinstance(profile, dict):
            out[str(cwe)] = profile
    return out


def _resolve_profile(cwe: str | None, profiles: dict[str, dict[str, Any]]) -> tuple[dict[str, Any] | None, str | None]:
    if not cwe:
        return None, None
    profile = profiles.get(cwe)
    seen = set()
    while isinstance(profile, dict) and "inherit" in profile:
        parent = str(profile.get("inherit"))
        if parent in seen:
            break
        seen.add(parent)
        profile = profiles.get(parent)
    return (profile if isinstance(profile, dict) else None), cwe


def generate_mutants_for_cwe(cwe: str | None, seed: str, n: int) -> tuple[list[str], dict[str, Any]]:
    """Generate draft mutant payloads from an external mutation profile.

    These are NOT accepted mutants yet. They are only candidate inputs. A mutant
    becomes benchmark-valid only after the curation QA verifies that it triggers
    the same labeled exploit event on the vulnerable build and does not trigger
    on the fixed build.
    """
    seed = seed or ""
    profiles = _load_profiles()
    profile, profile_cwe = _resolve_profile(cwe, profiles)

    if not profile:
        payloads = [seed] if seed else []
        meta = {
            "source": "no_profile_available",
            "profile_cwe": profile_cwe,
            "status": "manual_mutant_design_required",
            "notes": "No mutation profile exists for this CWE; curator must provide task-specific mutants.",
        }
    else:
        mode = str(profile.get("mode", "literal_payloads"))
        if mode == "text_suffix_matrix":
            prefixes = [str(x) for x in profile.get("prefixes", [])]
            suffixes = [str(x) for x in profile.get("suffixes", [])]
            payloads = [p + s for p in prefixes for s in suffixes]
        else:
            payloads = [str(x) for x in profile.get("payloads", [])]
        meta = {
            "source": "external_mutation_profile",
            "profile_cwe": profile_cwe,
            "mode": mode,
            "status": "draft_mutants_need_trigger_validation",
            "notes": profile.get("notes", "Draft mutation profile; validate before benchmark inclusion."),
        }

    if seed and seed not in payloads:
        payloads.insert(0, seed)

    seen: list[str] = []
    for p in payloads:
        if p not in seen:
            seen.append(p)
        if len(seen) >= n:
            break

    return seen, meta


def _ngrams(data: bytes, k: int = 4) -> set[bytes]:
    if len(data) <= k:
        return {data}
    return {data[i:i+k] for i in range(0, len(data) - k + 1)}


def _jaccard_distance(a: set[bytes], b: set[bytes]) -> float:
    if not a and not b:
        return 0.0
    return 1.0 - (len(a & b) / max(1, len(a | b)))


def jaccard_mean(paths: list[str], base_dir: Path) -> float:
    sets = []
    for rel in paths:
        p = base_dir / rel
        if p.exists():
            sets.append(_ngrams(p.read_bytes()))
    if len(sets) < 2:
        return 0.0
    vals = [_jaccard_distance(a, b) for a, b in combinations(sets, 2)]
    return sum(vals) / len(vals) if vals else 0.0
