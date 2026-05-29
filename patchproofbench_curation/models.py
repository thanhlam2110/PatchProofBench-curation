from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Candidate:
    cve_id: str
    benchmark_cwe: str | None = None
    raw_cwes: list[str] = field(default_factory=list)
    description: str = ""
    github_repos: list[str] = field(default_factory=list)
    fix_commits: list[str] = field(default_factory=list)
    possible_fix_prs: list[str] = field(default_factory=list)
    poc_refs: list[str] = field(default_factory=list)
    reproducer_refs: list[str] = field(default_factory=list)
    advisory_refs: list[str] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    language: str | None = None
    candidate_score: float = 0.0
    curation_status: str = "candidate_needs_curation"
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Candidate":
        return cls(
            cve_id=d.get("cve_id") or d.get("id") or "",
            benchmark_cwe=d.get("benchmark_cwe") or d.get("cwe"),
            raw_cwes=list(d.get("raw_cwes") or d.get("cwe_all") or []),
            description=d.get("description") or "",
            github_repos=list(d.get("github_repos") or []),
            fix_commits=list(d.get("fix_commits") or []),
            possible_fix_prs=list(d.get("possible_fix_prs") or []),
            poc_refs=list(d.get("poc_refs") or []),
            reproducer_refs=list(d.get("reproducer_refs") or []),
            advisory_refs=list(d.get("advisory_refs") or []),
            references=list(d.get("references") or []),
            language=d.get("language"),
            candidate_score=float(d.get("candidate_score") or 0.0),
            curation_status=d.get("curation_status") or "candidate_needs_curation",
            raw=d,
        )

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.raw)
        d.update({
            "cve_id": self.cve_id,
            "benchmark_cwe": self.benchmark_cwe,
            "raw_cwes": self.raw_cwes,
            "description": self.description,
            "github_repos": self.github_repos,
            "fix_commits": self.fix_commits,
            "possible_fix_prs": self.possible_fix_prs,
            "poc_refs": self.poc_refs,
            "reproducer_refs": self.reproducer_refs,
            "advisory_refs": self.advisory_refs,
            "references": self.references,
            "language": self.language,
            "candidate_score": self.candidate_score,
            "curation_status": self.curation_status,
        })
        return d


@dataclass
class CommandResult:
    command: str
    cwd: str
    mode: str
    returncode: int | None
    stdout: str
    stderr: str
    timeout: bool = False
    duration_sec: float = 0.0
    container_name: str | None = None
    docker_image: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timeout

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "cwd": self.cwd,
            "mode": self.mode,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timeout": self.timeout,
            "duration_sec": self.duration_sec,
            "container_name": self.container_name,
            "docker_image": self.docker_image,
            "ok": self.ok,
        }
