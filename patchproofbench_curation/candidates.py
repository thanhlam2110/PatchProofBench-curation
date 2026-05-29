from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .config import Settings
from .io_utils import read_jsonl
from .models import Candidate


HARD_RUNTIME_PATTERNS = [
    ("needs_runtime_stubbing", r"\b(discord|telegram|slack|bot|webhook|oauth|token|api key|secret)\b"),
    ("needs_external_service", r"\b(server|daemon|service|kubernetes|docker|redis|postgres|mysql|database|mongodb|rabbitmq|broker)\b"),
    ("needs_browser_or_ui", r"\b(browser|chromium|selenium|playwright|csrf|xss|login|session|cookie|oauth)\b"),
    ("needs_network_protocol", r"\b(http server|tcp|udp|smtp|imap|dns server|proxy)\b"),
]

SIMPLE_PATTERNS = [
    r"\b(library|package|parser|cli|command line|command-line|file|archive|yaml|json|xml|csv|template|path|local)\b",
    r"\b(python package|npm package|crate|go module|maven package)\b",
]


def load_candidates(settings: Settings) -> list[Candidate]:
    rows = read_jsonl(settings.candidates_path)
    return [Candidate.from_dict(r) for r in rows]


def find_candidate(settings: Settings, cve_id: str) -> Candidate:
    for cand in load_candidates(settings):
        if cand.cve_id == cve_id:
            return cand
    raise SystemExit(f"Candidate not found: {cve_id} in {settings.candidates_path}")


def classify_curation_complexity(cand: Candidate) -> dict[str, Any]:
    """Classify how suitable a candidate is for early smoke testing.

    This is not a scientific difficulty label. It is a triage heuristic for the
    curation workflow: start with simple library/CLI-like cases, defer service or
    bot cases until the pipeline is stable.
    """
    hay = "\n".join([
        cand.cve_id or "",
        cand.benchmark_cwe or "",
        cand.description or "",
        " ".join(str(x) for x in cand.github_repos or []),
        " ".join(str(x) for x in cand.poc_refs or []),
        " ".join(str(x) for x in cand.reproducer_refs or []),
        " ".join(str(x) for x in cand.advisory_refs or []),
    ]).lower()

    reasons: list[str] = []
    blockers: list[str] = []
    for label, pat in HARD_RUNTIME_PATTERNS:
        if re.search(pat, hay, flags=re.IGNORECASE):
            blockers.append(label)

    simple_hits = [pat for pat in SIMPLE_PATTERNS if re.search(pat, hay, flags=re.IGNORECASE)]
    has_core_evidence = bool(cand.github_repos) and bool(cand.fix_commits) and bool(cand.poc_refs or cand.reproducer_refs)

    if blockers:
        tier = "defer_complex"
        reasons.extend(blockers)
    elif has_core_evidence and simple_hits:
        tier = "smoke_test_candidate"
        reasons.append("library_cli_or_local_input_signal")
    elif has_core_evidence:
        tier = "standard_candidate"
        reasons.append("has_repo_fix_and_reproducer_evidence")
    else:
        tier = "needs_more_evidence"
        if not cand.github_repos:
            reasons.append("missing_repository_reference")
        if not cand.fix_commits:
            reasons.append("missing_fix_commit")
        if not (cand.poc_refs or cand.reproducer_refs):
            reasons.append("missing_poc_or_reproducer_reference")

    return {
        "tier": tier,
        "reasons": reasons,
        "has_repo": bool(cand.github_repos),
        "has_fix": bool(cand.fix_commits),
        "has_poc_or_reproducer": bool(cand.poc_refs or cand.reproducer_refs),
        "recommended_for_first_pipeline_test": tier == "smoke_test_candidate",
    }


def sort_for_smoke_testing(candidates: list[Candidate]) -> list[Candidate]:
    order = {
        "smoke_test_candidate": 0,
        "standard_candidate": 1,
        "needs_more_evidence": 2,
        "defer_complex": 3,
    }
    return sorted(
        candidates,
        key=lambda c: (order.get(classify_curation_complexity(c)["tier"], 9), -float(c.candidate_score or 0.0), c.cve_id),
    )
