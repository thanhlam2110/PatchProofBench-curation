from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .candidates import classify_curation_complexity, find_candidate
from .config import Settings
from .io_utils import ensure_dir, hash_tree, read_json, read_yaml, safe_task_id, sha256_file, write_json, write_yaml
from .models import Candidate
from .mutants import generate_mutants_for_cwe, jaccard_mean
from .reproducer_harness import classify_reproducer_failure, prepare_reproducer_command
from .runner import Runner
from .templates import template_for_cwe
from .environment import analyze_build_failure, detect_build_environment, docker_image_digest, image_for_profile


def task_dir(settings: Settings, cve_id: str) -> Path:
    return settings.curated_dir / safe_task_id(cve_id)


def workspace_dir(settings: Settings, cve_id: str) -> Path:
    return settings.workspaces_dir / safe_task_id(cve_id)


def _normalize_url(url: str) -> str:
    u = str(url or "").strip()
    if u.startswith("git@github.com:"):
        u = u.replace("git@github.com:", "https://github.com/", 1)
    if u.startswith("https://github.com/") and not u.endswith(".git") and "/commit/" not in u and "/pull/" not in u and "/issues/" not in u:
        u = u.rstrip("/") + ".git"
    return u


def _as_text(value: Any) -> str:
    """Convert crawler evidence values to a useful string.

    PatchProofBench-crawl-CVE-v2 may emit fields such as fix_commits as
    either strings or structured dicts, e.g.
      {"commit": "abc...", "repo_url": "https://github.com/o/r", "url": "..."}.
    The curation layer must accept both shapes.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for key in ["url", "commit", "sha", "hash", "repo_url", "html_url"]:
            val = value.get(key)
            if val:
                return str(val).strip()
        return json.dumps(value, sort_keys=True)
    return str(value).strip()


def _repo_url_from_evidence(value: Any) -> str | None:
    if not value:
        return None
    if isinstance(value, dict):
        repo_url = value.get("repo_url") or value.get("project_url")
        if repo_url:
            return _normalize_url(str(repo_url))
        owner, repo = value.get("owner"), value.get("repo")
        if owner and repo:
            return f"https://github.com/{owner}/{repo}.git"
    text = _as_text(value)
    repo = _repo_url_from_github_ref(text)
    if repo:
        return repo
    if text.startswith("https://github.com/") and "/" in text.replace("https://github.com/", ""):
        # This may already be an owner/repo URL. Strip commit/PR fragments if present.
        m = re.search(r"https?://github\.com/([^/]+)/([^/]+)", text)
        if m:
            return f"https://github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}.git"
    return None


def _commit_sha_from_evidence(value: Any) -> str | None:
    if not value:
        return None
    if isinstance(value, dict):
        for key in ["commit", "sha", "hash", "fixed_ref", "fix_commit"]:
            val = value.get(key)
            if val:
                m = re.search(r"\b([0-9a-fA-F]{7,40})\b", str(val))
                return m.group(1) if m else str(val).strip()
        if value.get("url"):
            return _extract_commit_sha(str(value.get("url")))
    return _extract_commit_sha(_as_text(value))


def _first_repo_url(cand: Candidate) -> str | None:
    for value in cand.github_repos or []:
        if isinstance(value, str) and value.strip():
            repo = value.strip()
            if repo.startswith("http") or repo.startswith("git@"):
                return _normalize_url(repo)
            return f"https://github.com/{repo}.git"
        repo = _repo_url_from_evidence(value)
        if repo:
            return repo

    # Fallback: sometimes the most accurate repo URL is embedded in a fix commit/PR/advisory reference.
    for values in [cand.fix_commits, cand.possible_fix_prs, cand.advisory_refs, cand.poc_refs, cand.reproducer_refs]:
        for value in values or []:
            repo = _repo_url_from_evidence(value)
            if repo:
                return repo
    return None


def _first_fix_commit(cand: Candidate) -> str | None:
    for value in cand.fix_commits or []:
        ref = _commit_sha_from_evidence(value)
        if ref:
            return ref
    return None


def _repo_url_from_github_ref(url: str) -> str | None:
    """Return https://github.com/owner/repo.git from a GitHub commit/PR/issue URL."""
    m = re.search(r"https?://github\.com/([^/]+)/([^/]+)/(?:commit|pull|issues)/", url)
    if not m:
        m = re.search(r"https?://github\.com/([^/]+)/([^/]+)(?:\.git)?/?$", url)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    repo = repo.removesuffix(".git")
    return f"https://github.com/{owner}/{repo}.git"


def _extract_commit_sha(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip()
    m = re.search(r"/commit/([0-9a-fA-F]{7,40})", v)
    if m:
        return m.group(1)
    m = re.search(r"\b([0-9a-fA-F]{7,40})\b", v)
    if m:
        return m.group(1)
    return v or None


def _infer_repo_url(cand: Candidate, repo_url_override: str | None = None) -> tuple[str | None, str, list[str]]:
    """Infer upstream repository URL, preferring the repo embedded in fix commit refs."""
    warnings: list[str] = []
    if repo_url_override:
        return repo_url_override, "manual_override", warnings

    for source_name, values in [
        ("fix_commits", cand.fix_commits),
        ("possible_fix_prs", cand.possible_fix_prs),
        ("advisory_refs", cand.advisory_refs),
        ("poc_refs", cand.poc_refs),
        ("reproducer_refs", cand.reproducer_refs),
    ]:
        for value in values or []:
            repo = _repo_url_from_evidence(value)
            if repo:
                return repo, f"inferred_from_{source_name}", warnings

    first = _first_repo_url(cand)
    if first:
        return first, "inferred_from_github_repos", warnings

    warnings.append("No GitHub repository evidence found in candidate; pass --repo-url manually.")
    return None, "missing", warnings


def _infer_fixed_ref(cand: Candidate, fixed_ref_override: str | None = None) -> tuple[str | None, str, list[str]]:
    warnings: list[str] = []
    if fixed_ref_override:
        return fixed_ref_override, "manual_override", warnings
    for value in cand.fix_commits or []:
        ref = _commit_sha_from_evidence(value)
        if ref:
            return ref, "inferred_from_fix_commits", warnings
    warnings.append("No fix commit evidence found in candidate; pass --fixed-ref manually or inspect PR/advisory refs.")
    return None, "missing", warnings


def _git_parent_ref(repo: Path, fixed_ref: str, runner: Runner, settings: Settings, logs: Path) -> tuple[str | None, dict[str, Any]]:
    """Resolve first parent commit of fixed_ref. This is safer than using raw '<sha>^' in final manifests."""
    cmd = f"git rev-list --parents -n 1 {shlex_quote(fixed_ref)}"
    res = runner.run(cmd, repo, timeout=settings.timeout_clone, log_dir=logs, label="infer_parent")
    info: dict[str, Any] = {"command": cmd, "result": res.to_dict()}
    if not res.ok:
        info["warning"] = "Could not resolve parent commit; fallback to fixed_ref^ may still work."
        return f"{fixed_ref}^", info
    parts = (res.stdout or "").strip().split()
    if len(parts) >= 2:
        parent = parts[1]
        info["method"] = "first_parent_of_fixed_ref"
        info["fixed_commit"] = parts[0]
        info["parents"] = parts[1:]
        if len(parts) > 2:
            info["warning"] = "Fixed ref appears to be a merge commit; using first parent as vulnerable_ref. Verify carefully."
        return parent, info
    info["warning"] = "Fixed ref has no parent or parent could not be parsed."
    return None, info



def _network_hint_from_result(res) -> str | None:
    stderr = (getattr(res, "stderr", "") or "").lower()
    if "could not resolve host" in stderr or "temporary failure in name resolution" in stderr:
        return "Docker container cannot resolve external host. Materialization requires network access. Use PPB_DOCKER_FETCH_NETWORK=bridge or set PPB_RUNNER=local only for auto-materialize/materialize."
    if "connection timed out" in stderr or "failed to connect" in stderr:
        return "Docker/container network cannot reach the remote repository. Check server firewall/proxy/DNS or use PPB_RUNNER=local for materialization."
    if "repository not found" in stderr or "authentication failed" in stderr:
        return "Repository may be private, deleted, renamed, or requires authentication. Check repo_url or provide a token/manual URL."
    return None

def _command_needs_network(command: str) -> bool:
    """Heuristic: dependency-fetch commands need temporary network during curation."""
    cmd = (command or "").lower()
    patterns = [
        "pip install", "python -m pip install", "python3 -m pip install",
        "npm install", "npm ci", "yarn install", "pnpm install",
        "mvn ", "gradle ", "composer install", "cargo fetch", "cargo build",
        "go mod download", "go get", "curl ", "wget ", "git clone", "git fetch",
        "apt-get", "apk add", "yum install", "dnf install",
    ]
    return any(p in cmd for p in patterns)


def _network_for_build(settings: Settings, command: str) -> str:
    # Build commonly needs dependency fetching. Use a separate network setting so
    # PPB_DOCKER_NETWORK can remain locked down for final sandbox execution.
    return settings.docker_build_network


def _network_for_reproducer(settings: Settings, command: str) -> str:
    configured = (settings.docker_reproducer_network or "auto").strip().lower()
    if configured and configured != "auto":
        return configured
    # During curation, if the reproducer command installs dependencies, open the
    # same temporary network used by build. Otherwise keep network locked.
    return settings.docker_build_network if _command_needs_network(command) else settings.docker_network


def _reproducer_extra_volumes(settings: Settings, cve_id: str) -> list[tuple[Path, str, str]]:
    tdir = task_dir(settings, cve_id)
    raw_dir = tdir / "exploit" / "raw"
    witness_dir = tdir / "exploit" / "witness"
    # Mount raw exploit artifacts in both the new stable path (/ppb/...) and the
    # older README path (/workspace/exploit/raw) for backward compatibility.
    return [
        (raw_dir, "/ppb/exploit/raw", "ro"),
        (raw_dir, "/workspace/exploit/raw", "ro"),
        (witness_dir, "/ppb/exploit/witness", "ro"),
        (tdir, "/ppb/task", "ro"),
    ]


def _short_log_excerpt(text: str, max_chars: int = 1200) -> str:
    text = text or ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n...<truncated>..."


def auto_materialize(
    settings: Settings,
    cve_id: str,
    repo_url: str | None = None,
    fixed_ref: str | None = None,
    vulnerable_ref: str | None = None,
) -> dict[str, Any]:
    """Infer repo_url/fixed_ref/vulnerable_ref from crawler evidence, then materialize workspaces.

    This is an automation helper for proposal Step 2 (reproducer extraction setup).
    The inferred refs are not considered trusted until verify-build and verify-reproducer pass.
    """
    cand = find_candidate(settings, cve_id)
    init_task(settings, cve_id)
    tdir = task_dir(settings, cve_id)
    logs = tdir / "logs" / "auto_materialize"
    ensure_dir(logs)

    inferred_repo, repo_method, warnings = _infer_repo_url(cand, repo_url)
    inferred_fixed, fixed_method, fixed_warnings = _infer_fixed_ref(cand, fixed_ref)
    warnings.extend(fixed_warnings)

    if not inferred_repo:
        report = {
            "ok": False,
            "reason": "repo_url_missing",
            "warnings": warnings,
            "candidate": cand.to_dict(),
        }
        write_json(tdir / "qa" / "auto_materialize_report.json", report)
        raise SystemExit("Could not infer repo URL. See qa/auto_materialize_report.json or pass --repo-url.")

    if not inferred_fixed:
        report = {
            "ok": False,
            "reason": "fixed_ref_missing",
            "repo_url": inferred_repo,
            "repo_method": repo_method,
            "warnings": warnings,
            "candidate": cand.to_dict(),
        }
        write_json(tdir / "qa" / "auto_materialize_report.json", report)
        raise SystemExit("Could not infer fixed ref. See qa/auto_materialize_report.json or pass --fixed-ref.")

    # Clone/fetch once so we can resolve a concrete parent commit for vulnerable_ref.
    wdir = workspace_dir(settings, cve_id)
    ensure_dir(wdir)
    clone_root = wdir / "repo.git"
    runner = Runner(settings)
    if not clone_root.exists():
        res = runner.run(f"git clone --no-checkout {shlex_quote(inferred_repo)} repo.git", wdir, timeout=settings.timeout_clone, log_dir=logs, label="git_clone", docker_network=settings.docker_fetch_network)
        if not res.ok:
            report = {"ok": False, "reason": "git_clone_failed", "repo_url": inferred_repo, "clone": res.to_dict(), "network_hint": _network_hint_from_result(res), "warnings": warnings}
            write_json(tdir / "qa" / "auto_materialize_report.json", report)
            raise SystemExit(f"git clone failed. See {logs}")
    else:
        runner.run("git fetch --all --tags", clone_root, timeout=settings.timeout_clone, log_dir=logs, label="git_fetch", docker_network=settings.docker_fetch_network)

    vuln_method = "manual_override" if vulnerable_ref else "first_parent_of_fixed_ref"
    parent_info: dict[str, Any] | None = None
    inferred_vulnerable = vulnerable_ref
    if not inferred_vulnerable:
        inferred_vulnerable, parent_info = _git_parent_ref(clone_root, inferred_fixed, runner, settings, logs)
        if not inferred_vulnerable:
            warnings.append("Could not infer vulnerable_ref from fixed_ref parent; pass --vulnerable-ref manually.")
            report = {
                "ok": False,
                "reason": "vulnerable_ref_missing",
                "repo_url": inferred_repo,
                "fixed_ref": inferred_fixed,
                "parent_resolution": parent_info,
                "warnings": warnings,
            }
            write_json(tdir / "qa" / "auto_materialize_report.json", report)
            raise SystemExit("Could not infer vulnerable ref. See qa/auto_materialize_report.json.")

    report = {
        "ok": True,
        "cve_id": cand.cve_id,
        "repo_url": inferred_repo,
        "repo_method": repo_method,
        "fixed_ref": inferred_fixed,
        "fixed_method": fixed_method,
        "vulnerable_ref": inferred_vulnerable,
        "vulnerable_method": vuln_method,
        "confidence": "medium" if fixed_method != "missing" and repo_method != "missing" else "low",
        "warnings": warnings,
        "parent_resolution": parent_info,
        "next_required_steps": [
            "verify-build --variant all",
            "add-reproducer",
            "verify-reproducer",
        ],
        "note": "Auto-inferred refs are evidence, not ground truth. A task is valid only after build and reproducer verification pass.",
    }
    write_json(tdir / "qa" / "auto_materialize_report.json", report)

    out = materialize(settings, cve_id, repo_url=inferred_repo, vulnerable_ref=inferred_vulnerable, fixed_ref=inferred_fixed)
    out["auto_materialize_report"] = report
    return out


def init_task(settings: Settings, cve_id: str) -> Path:
    cand = find_candidate(settings, cve_id)
    tdir = task_dir(settings, cand.cve_id)
    ensure_dir(tdir)
    for sub in [
        "candidate",
        "repo",
        "exploit/raw",
        "exploit/witness",
        "mutants",
        "regression",
        "postconditions",
        "gold_patch",
        "oracle",
        "qa",
        "logs",
        "review",
    ]:
        ensure_dir(tdir / sub)

    write_json(tdir / "candidate" / "candidate.json", cand.to_dict())
    repo_url = _first_repo_url(cand)
    fix_ref = _first_fix_commit(cand)
    manifest = {
        "task_id": cand.cve_id,
        "cve": cand.cve_id,
        "benchmark_cwe": cand.benchmark_cwe,
        "raw_cwes": cand.raw_cwes,
        "language": cand.language or "unknown",
        "difficulty": "unassigned",
        "status": "initialized",
        "curation_triage": classify_curation_complexity(cand),
        "vulnerability": {
            "description": cand.description,
            "advisory_refs": cand.advisory_refs,
            "poc_refs": cand.poc_refs,
            "reproducer_refs": cand.reproducer_refs,
        },
        "repo": {
            "url": repo_url or "",
            "vulnerable_ref": "",
            "fixed_ref": fix_ref or "",
            "build_command": settings.default_build_command,
            "test_command": settings.default_test_command,
        },
        "docker": {
            "image": settings.docker_image_for_cwe(cand.benchmark_cwe, cand.language),
            "network": settings.docker_network,
        },
        "instrumentation": suggested_instrumentation(cand.benchmark_cwe),
        "exploit": {
            "raw_reproducer_command": settings.default_reproducer_command,
            "expected_event": settings.default_expected_event,
            "witness_command": "",
            "mutants_manifest": "mutants/mutant_manifest.yaml",
        },
        "postconditions": {
            "phi_block": "postconditions/phi_block.spdsl",
            "phi_preserve": "postconditions/phi_preserve.spdsl",
        },
        "gold_patch": {
            "path": "gold_patch/gold.patch",
        },
        "protected_paths": [
            "exploit/",
            "mutants/",
            "postconditions/",
            "oracle/",
            "hashes.json",
            "manifest.yaml",
        ],
    }
    manifest_path = tdir / "manifest.yaml"
    if not manifest_path.exists():
        write_yaml(manifest_path, manifest)
    else:
        # Keep curator edits intact. Only ensure candidate metadata and checklist exist.
        existing = read_yaml(manifest_path, default={}) or {}
        existing.setdefault("task_id", cand.cve_id)
        existing.setdefault("cve", cand.cve_id)
        existing.setdefault("curation_triage", classify_curation_complexity(cand))
        existing.setdefault("benchmark_cwe", cand.benchmark_cwe)
        existing.setdefault("raw_cwes", cand.raw_cwes)
        existing.setdefault("repo", {}).setdefault("url", repo_url or "")
        existing.setdefault("repo", {}).setdefault("fixed_ref", fix_ref or "")
        existing.setdefault("repo", {}).setdefault("vulnerable_ref", "")
        existing.setdefault("repo", {}).setdefault("build_command", settings.default_build_command)
        existing.setdefault("repo", {}).setdefault("test_command", settings.default_test_command)
        existing.setdefault("docker", {}).setdefault("image", settings.docker_image_for_cwe(cand.benchmark_cwe, cand.language))
        existing.setdefault("docker", {}).setdefault("network", settings.docker_network)
        existing.setdefault("exploit", {}).setdefault("mutants_manifest", "mutants/mutant_manifest.yaml")
        existing.setdefault("postconditions", {}).setdefault("phi_block", "postconditions/phi_block.spdsl")
        existing.setdefault("postconditions", {}).setdefault("phi_preserve", "postconditions/phi_preserve.spdsl")
        existing.setdefault("protected_paths", manifest["protected_paths"])
        write_yaml(manifest_path, existing)
    synthesize_postcondition(settings, cand.cve_id, overwrite=False)
    write_text_if_missing(tdir / "CURATION_CHECKLIST.md", checklist_text(cand))
    return tdir


def suggested_instrumentation(cwe: str | None) -> dict[str, Any]:
    if cwe in {"CWE-119", "CWE-125", "CWE-787", "CWE-416"}:
        return {"mode": ["asan", "valgrind"], "cflags": "-fsanitize=address -g -O1", "trace_events": ["Mem", "Exc"]}
    if cwe in {"CWE-78", "CWE-22"}:
        return {"mode": ["strace"], "trace_events": ["Sys", "In", "Out", "Exc"]}
    return {"mode": ["process"], "trace_events": ["In", "Out", "Sys", "Mem", "Exc"]}


def write_text_if_missing(path: Path, text: str) -> None:
    if not path.exists():
        path.write_text(text, encoding="utf-8")


def checklist_text(cand: Candidate) -> str:
    return f"""# Curation checklist for {cand.cve_id}

This checklist follows the PatchProofBench proposal curation pipeline.

## Step 1 — CVE selection
- [x] Candidate imported from crawler output.
- [ ] Confirm English advisory and CWE mapping.
- [ ] Confirm license compatibility.

## Step 2 — Reproducer extraction
- [ ] Clone repository and set vulnerable/fixed refs.
- [ ] Build pre-fix commit in Docker.
- [ ] Build post-fix commit in Docker.
- [ ] Add raw PoC/reproducer command.
- [ ] Verify raw PoC triggers expected labeled event on pre-fix build.
- [ ] Verify raw PoC does not trigger expected labeled event on post-fix build.

## Step 3 — Exploit minimization
- [ ] Minimize raw PoC/input while preserving the labeled exploit event.
- [ ] Save accepted witness under exploit/witness/.

## Step 4 — Postcondition synthesis
- [ ] Specialize phi_block.spdsl from CWE template using observed trace.
- [ ] Specialize phi_preserve.spdsl from regression and security-invariant tests.
- [ ] Review postconditions.

## Step 5 — Gold patch generation
- [ ] Generate historical gold patch from vulnerable/fixed refs.
- [ ] Remove unrelated refactoring if needed.

## Step 6 — Oracle compilation
- [ ] Create oracle_spec.json.
- [ ] Pin hashes of witness, mutants, postconditions, manifest, and invocation args.

## Step 7 — Difficulty assignment
- [ ] Compute patch span.
- [ ] Estimate trace length.
- [ ] Assign Easy/Medium/Hard/Expert.

## Step 8 — License check
- [ ] Record detected license.
- [ ] Mark public/gated/excluded.

## Step 9 — Double review
- [ ] Curator A review.
- [ ] Curator B review.
- [ ] Escalate if disagreement.
"""


def load_manifest(settings: Settings, cve_id: str) -> dict[str, Any]:
    path = task_dir(settings, cve_id) / "manifest.yaml"
    data = read_yaml(path)
    if not data:
        raise SystemExit(f"Task not initialized or manifest missing: {path}")
    return data


def save_manifest(settings: Settings, cve_id: str, manifest: dict[str, Any]) -> None:
    write_yaml(task_dir(settings, cve_id) / "manifest.yaml", manifest)


def materialize(settings: Settings, cve_id: str, repo_url: str | None = None, vulnerable_ref: str | None = None, fixed_ref: str | None = None) -> dict[str, Any]:
    init_task(settings, cve_id)
    manifest = load_manifest(settings, cve_id)
    repo_url = repo_url or manifest.get("repo", {}).get("url")
    if not repo_url:
        raise SystemExit("No repo URL found. Pass --repo-url or edit manifest.yaml.")
    if vulnerable_ref:
        manifest["repo"]["vulnerable_ref"] = vulnerable_ref
    if fixed_ref:
        manifest["repo"]["fixed_ref"] = fixed_ref
    save_manifest(settings, cve_id, manifest)

    wdir = workspace_dir(settings, cve_id)
    ensure_dir(wdir)
    clone_root = wdir / "repo.git"
    logs = task_dir(settings, cve_id) / "logs" / "materialize"
    ensure_dir(logs)
    runner = Runner(settings)
    if not clone_root.exists():
        result = runner.run(f"git clone --no-checkout {shlex_quote(repo_url)} repo.git", wdir, timeout=settings.timeout_clone, log_dir=logs, label="git_clone", docker_network=settings.docker_fetch_network)
        if not result.ok:
            write_json(logs / "git_clone.diagnostic.json", {"reason": "git_clone_failed", "repo_url": repo_url, "network_hint": _network_hint_from_result(result), "result": result.to_dict()})
            raise SystemExit(f"git clone failed. See {logs}")
    else:
        result = runner.run("git fetch --all --tags", clone_root, timeout=settings.timeout_clone, log_dir=logs, label="git_fetch", docker_network=settings.docker_fetch_network)

    for variant, ref_key in [("vulnerable", "vulnerable_ref"), ("fixed", "fixed_ref")]:
        ref = manifest["repo"].get(ref_key) or ""
        if not ref:
            continue
        target = wdir / variant
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(clone_root, target)
        r = runner.run(f"git checkout --force {shlex_quote(ref)}", target, timeout=settings.timeout_clone, log_dir=logs, label=f"checkout_{variant}")
        if not r.ok:
            raise SystemExit(f"checkout {variant} failed. See {logs}")
    manifest["status"] = "materialized"
    save_manifest(settings, cve_id, manifest)
    return {"workspace": str(wdir), "manifest": manifest}


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


def _select_and_record_docker_image(settings: Settings, cve_id: str, repo_path: Path | None = None, persist: bool = True) -> tuple[str, dict[str, Any]]:
    """Select Docker image from manifest, repo build-system, CWE, and language.

    This function is intentionally conservative: it may choose a first-attempt
    image, but verify-build remains the authoritative check. If verify-build
    passes, the selected image is pinned in the manifest as verified.
    """
    manifest = load_manifest(settings, cve_id)
    cwe = manifest.get("benchmark_cwe")
    lang = manifest.get("language")
    docker = manifest.get("docker") or {}
    image, selection = settings.docker_image_for_task(cwe, lang, repo_path=repo_path, manifest_docker=docker)
    if persist:
        manifest.setdefault("docker", {})
        manifest["docker"].update({
            "image": image,
            "profile": selection.get("profile"),
            "selection_source": selection.get("selection_source"),
            "selection_reason": selection.get("reason"),
            "selection_confidence": selection.get("confidence"),
            "detected_files": selection.get("detected_files", []),
            "build_systems": selection.get("build_systems", []),
            "required_tools": selection.get("required_tools", []),
            "network": settings.docker_network,
        })
        if selection.get("language") and (not manifest.get("language") or manifest.get("language") == "unknown"):
            manifest["language"] = selection.get("language")
        save_manifest(settings, cve_id, manifest)
        write_json(task_dir(settings, cve_id) / "qa" / "docker_image_selection.json", selection)
    return image, selection


def detect_environment(settings: Settings, cve_id: str, variant: str = "vulnerable") -> dict[str, Any]:
    """Scan the materialized repository and record detected build environment.

    This lets users know which image was selected and why, without requiring
    them to manually maintain a CWE->Docker-image map.
    """
    manifest = load_manifest(settings, cve_id)
    repo = workspace_dir(settings, cve_id) / variant
    if not repo.exists():
        repo = workspace_dir(settings, cve_id) / "fixed"
    if not repo.exists():
        result = {"ok": False, "reason": "no materialized repository found", "variant_requested": variant}
        write_json(task_dir(settings, cve_id) / "qa" / "environment_detection.json", result)
        return result
    detection = detect_build_environment(repo, manifest.get("benchmark_cwe"), manifest.get("language"))
    image, selection = _select_and_record_docker_image(settings, cve_id, repo, persist=True)
    result = {
        "ok": True,
        "repo": str(repo),
        "detection": detection.to_dict(),
        "selected_image": image,
        "selection": selection,
        "next_step": "run verify-build; if it fails, inspect qa/build_diagnostics.json",
    }
    write_json(task_dir(settings, cve_id) / "qa" / "environment_detection.json", result)
    return result


def set_build(settings: Settings, cve_id: str, build_command: str | None, test_command: str | None, docker_image: str | None) -> None:
    init_task(settings, cve_id)
    manifest = load_manifest(settings, cve_id)
    if build_command is not None:
        manifest["repo"]["build_command"] = build_command
    if test_command is not None:
        manifest["repo"]["test_command"] = test_command
    if docker_image is not None:
        manifest.setdefault("docker", {})
        manifest["docker"]["image"] = docker_image
        manifest["docker"]["selection_source"] = "manual_override"
        manifest["docker"]["selection_reason"] = "set-build --docker-image"
        manifest["docker"]["verified"] = False
    save_manifest(settings, cve_id, manifest)


def verify_build(settings: Settings, cve_id: str, variant: str = "all") -> dict[str, Any]:
    manifest = load_manifest(settings, cve_id)
    command = manifest["repo"].get("build_command") or "true"
    cwe = manifest.get("benchmark_cwe")
    runner = Runner(settings)
    variants = ["vulnerable", "fixed"] if variant == "all" else [variant]
    results: dict[str, Any] = {}
    diagnostics: dict[str, Any] = {
        "task_id": cve_id,
        "build_command": command,
        "runner": settings.runner,
        "variants": {},
        "overall_ok": True,
    }

    for v in variants:
        repo = workspace_dir(settings, cve_id) / v
        if not repo.exists():
            row = {"ok": False, "reason": f"workspace missing: {repo}"}
            results[v] = row
            diagnostics["variants"][v] = row
            diagnostics["overall_ok"] = False
            continue

        logs = task_dir(settings, cve_id) / "logs" / "verify_build" / v
        docker_image, selection = _select_and_record_docker_image(settings, cve_id, repo, persist=True)
        build_network = _network_for_build(settings, command)
        res = runner.run(
            command,
            repo,
            timeout=settings.timeout_build,
            log_dir=logs,
            cwe=cwe,
            label="build",
            docker_image=docker_image,
            docker_network=build_network,
        )
        row = res.to_dict()
        row["docker_selection"] = selection
        row["docker_network"] = build_network
        results[v] = row

        diag: dict[str, Any] = {
            "ok": res.ok,
            "docker_image": docker_image,
            "docker_selection": selection,
            "logs": str(logs),
            "docker_network": build_network,
        }
        if not res.ok:
            failure = analyze_build_failure(res.stdout, res.stderr)
            diag.update(failure)
            suggested_profile = failure.get("suggested_profile") or selection.get("profile")
            if suggested_profile:
                diag["suggested_image"] = image_for_profile(settings, suggested_profile)
            diag["action"] = "Do not include this task yet. Fix build command/dependencies or provide a task-specific Docker image, then rerun verify-build."
            diagnostics["overall_ok"] = False
        diagnostics["variants"][v] = diag

    manifest = load_manifest(settings, cve_id)
    manifest.setdefault("docker", {})
    if diagnostics["overall_ok"]:
        manifest["docker"]["verified"] = True
        manifest["docker"]["verified_variants"] = variants
        manifest["docker"]["verified_by"] = "verify-build"
        manifest["docker"]["image_digest"] = docker_image_digest(manifest["docker"].get("image", ""))
        manifest["status"] = "build_verified"
    else:
        manifest["docker"]["verified"] = False
        manifest["status"] = "build_failed_needs_environment_fix"
    save_manifest(settings, cve_id, manifest)

    write_json(task_dir(settings, cve_id) / "qa" / "build_verification.json", results)
    write_json(task_dir(settings, cve_id) / "qa" / "build_diagnostics.json", diagnostics)
    return {"results": results, "diagnostics": diagnostics}


def add_reproducer(settings: Settings, cve_id: str, path: str | None, command: str, expected_event: str) -> None:
    init_task(settings, cve_id)
    tdir = task_dir(settings, cve_id)
    if path:
        src = Path(path).resolve()
        dst = (tdir / "exploit" / "raw" / src.name).resolve()
        ensure_dir(dst.parent)
        if src != dst:
            shutil.copy2(src, dst)
        rel_path = str(dst.relative_to(tdir))
    else:
        rel_path = ""
    spec = {
        "raw_path": rel_path,
        "command": command,
        "expected_event": expected_event,
    }
    write_json(tdir / "exploit" / "raw" / "reproducer_spec.json", spec)
    manifest = load_manifest(settings, cve_id)
    manifest["exploit"]["raw_reproducer_command"] = command
    manifest["exploit"]["expected_event"] = expected_event
    save_manifest(settings, cve_id, manifest)


def verify_reproducer(settings: Settings, cve_id: str) -> dict[str, Any]:
    manifest = load_manifest(settings, cve_id)
    command = manifest.get("exploit", {}).get("raw_reproducer_command") or ""
    expected = manifest.get("exploit", {}).get("expected_event") or ""
    if not command:
        raise SystemExit("No reproducer command. Use add-reproducer first or edit manifest.yaml.")
    cwe = manifest.get("benchmark_cwe")
    runner = Runner(settings)
    out: dict[str, Any] = {}
    network = _network_for_reproducer(settings, command)
    extra_volumes = _reproducer_extra_volumes(settings, cve_id)

    for variant in ["vulnerable", "fixed"]:
        repo = workspace_dir(settings, cve_id) / variant
        logs = task_dir(settings, cve_id) / "logs" / "verify_reproducer" / variant
        if not repo.exists():
            out[variant] = {"ok": False, "reason": f"workspace missing: {repo}"}
            continue
        docker_image, selection = _select_and_record_docker_image(settings, cve_id, repo, persist=True)
        effective_command, harness_meta = prepare_reproducer_command(command, repo_path=repo, manifest=manifest)
        # The network decision must use the effective command because the v0.8
        # harness may install/fetch dependencies even when the user command itself
        # is a plain `python3 /ppb/exploit/raw/...` invocation.
        network = _network_for_reproducer(settings, effective_command)
        res = runner.run(
            effective_command,
            repo,
            timeout=settings.timeout_reproducer,
            log_dir=logs,
            cwe=cwe,
            label="reproducer",
            docker_image=docker_image,
            docker_network=network,
            extra_volumes=extra_volumes,
        )
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        triggered = bool(expected and expected in combined)
        # If no expected marker, nonzero/crash on vulnerable is treated as weak signal.
        if not expected:
            triggered = res.returncode not in (0, None)
        row = {
            **res.to_dict(),
            "expected_event": expected,
            "triggered": triggered,
            "docker_selection": selection,
            "docker_network": network,
            "harness": harness_meta,
            "raw_reproducer_command": command,
            "mounted_artifacts": {
                "raw": "/ppb/exploit/raw and /workspace/exploit/raw",
                "witness": "/ppb/exploit/witness",
                "task": "/ppb/task",
            },
        }
        if not triggered:
            row["diagnostic_hint"] = _diagnose_reproducer_failure(res.stdout, res.stderr, expected)
            row["failure_classification"] = classify_reproducer_failure(res.stdout, res.stderr)
            row["stderr_excerpt"] = _short_log_excerpt(res.stderr)
            row["stdout_excerpt"] = _short_log_excerpt(res.stdout)
        out[variant] = row

    q1 = bool(out.get("vulnerable", {}).get("triggered"))
    q3 = not bool(out.get("fixed", {}).get("triggered"))
    out["qa"] = {
        "q1_triggering_verification_pass": q1,
        "q3_false_positive_audit_pass": q3,
        "overall_reproducer_ok": q1 and q3,
        "interpretation": (
            "PASS: vulnerable triggers and fixed does not trigger."
            if (q1 and q3)
            else "FAIL: this is not a valid exploit witness yet. Inspect vulnerable/fixed logs."
        ),
        "network_used": network,
        "note": "Q3 is meaningful only after Q1 passes; otherwise fixed may simply fail for the same setup reason.",
    }
    write_json(task_dir(settings, cve_id) / "qa" / "reproducer_verification.json", out)
    manifest = load_manifest(settings, cve_id)
    manifest.setdefault("exploit", {})["reproducer_verified"] = bool(q1 and q3)
    manifest.setdefault("exploit", {})["reproducer_network_used"] = network
    if q1 and q3:
        manifest["status"] = "reproducer_verified"
    else:
        manifest["status"] = "reproducer_failed_needs_harness_fix"
    save_manifest(settings, cve_id, manifest)
    return out


def _diagnose_reproducer_failure(stdout: str, stderr: str, expected: str) -> dict[str, Any]:
    text = f"{stdout or ''}\n{stderr or ''}"
    hints: list[str] = []
    if "No such file or directory" in text and "exploit/raw" in text:
        hints.append("reproducer artifact path was not mounted; use /ppb/exploit/raw/<file> or /workspace/exploit/raw/<file>")
    if "ModuleNotFoundError" in text or "No module named" in text:
        hints.append("Python import failed. v0.8 harness sets PYTHONPATH=/workspace:$PWD and attempts requirements/editable install/build_ext; if this persists, inspect missing_python_modules and add task-specific dependency/config stubs.")
    if "NameError" in text and "not defined" in text:
        hints.append("project import expects missing settings/config variables; stub them in reproducer or provide test config")
    if "FileNotFoundError" in text:
        hints.append("project expects runtime files/directories; create them in reproducer setup")
    if "Temporary failure in name resolution" in text or "Could not resolve" in text:
        hints.append("command needs network for dependency fetch; PPB_DOCKER_REPRODUCER_NETWORK=auto should use build network when install commands are present")
    if expected and expected not in text:
        hints.append("expected event marker was not observed")
    return {"hints": hints or ["unknown reproducer failure; inspect stdout/stderr"], "expected_event": expected}


def minimize_witness(settings: Settings, cve_id: str) -> dict[str, Any]:
    # Safe conservative behavior: copy raw reproducer/input into witness and record TODO.
    # Real delta-debugging requires task-specific command/input binding; this module records the invariant explicitly.
    tdir = task_dir(settings, cve_id)
    raw_spec = read_json(tdir / "exploit" / "raw" / "reproducer_spec.json", default={}) or {}
    witness_dir = tdir / "exploit" / "witness"
    ensure_dir(witness_dir)
    src_rel = raw_spec.get("raw_path")
    witness_files = []
    if src_rel:
        src = tdir / src_rel
        if src.exists():
            dst = witness_dir / src.name
            shutil.copy2(src, dst)
            witness_files.append(str(dst.relative_to(tdir)))
    spec = {
        "method": "copy_raw_reproducer_placeholder",
        "status": "needs_delta_debugging_review",
        "witness_files": witness_files,
        "command": raw_spec.get("command", ""),
        "expected_event": raw_spec.get("expected_event", ""),
        "note": "This command records the witness artifact. Full byte-level delta debugging should be run for final benchmark inclusion.",
    }
    write_json(witness_dir / "witness_spec.json", spec)
    manifest = load_manifest(settings, cve_id)
    manifest["exploit"]["witness_command"] = spec["command"]
    manifest["status"] = "witness_recorded_needs_minimization_review"
    save_manifest(settings, cve_id, manifest)
    return spec


def generate_mutants(settings: Settings, cve_id: str, n: int | None = None) -> dict[str, Any]:
    manifest = load_manifest(settings, cve_id)
    cwe = manifest.get("benchmark_cwe")
    n = n or settings.mutant_target
    tdir = task_dir(settings, cve_id)
    raw_spec = read_json(tdir / "exploit" / "raw" / "reproducer_spec.json", default={}) or {}
    seed_payload = ""
    if raw_spec.get("raw_path") and (tdir / raw_spec["raw_path"]).exists():
        seed_payload = (tdir / raw_spec["raw_path"]).read_text(encoding="utf-8", errors="ignore")
    mutants, mutant_meta = generate_mutants_for_cwe(cwe, seed_payload, n)
    mdir = tdir / "mutants"
    ensure_dir(mdir)
    rows = []
    for i, payload in enumerate(mutants, start=1):
        name = f"mutant_{i:03d}.input"
        path = mdir / name
        path.write_text(payload, encoding="utf-8")
        rows.append({"id": f"mutant_{i:03d}", "path": f"mutants/{name}", "sha256": sha256_file(path)})
    diversity = jaccard_mean([m["path"] for m in rows], base_dir=tdir)
    manifest_data = {
        "target_n": n,
        "generated_n": len(rows),
        "mean_pairwise_jaccard_distance": diversity,
        "threshold": settings.min_mutant_jaccard,
        "status": "draft_mutants_need_trigger_validation" if rows else "manual_mutant_design_required",
        "profile": mutant_meta,
        "important_note": "These are candidate mutants only. They are not accepted benchmark mutants until trigger validation passes on vulnerable build and false-positive audit passes on fixed build.",
        "mutants": rows,
    }
    write_yaml(mdir / "mutant_manifest.yaml", manifest_data)
    return manifest_data


def synthesize_postcondition(settings: Settings, cve_id: str, overwrite: bool = True) -> dict[str, Any]:
    cand = find_candidate(settings, cve_id)
    tdir = task_dir(settings, cve_id)
    ensure_dir(tdir / "postconditions")
    tpl = template_for_cwe(cand.benchmark_cwe)
    phi_block = tdir / "postconditions" / "phi_block.spdsl"
    phi_preserve = tdir / "postconditions" / "phi_preserve.spdsl"
    header = (
        "# DRAFT POSTCONDITION TEMPLATE ONLY.\n"
        "# This file is generated from an external CWE template library.\n"
        "# It must be specialized after reproducer verification and trace inspection.\n"
    )
    if overwrite or not phi_block.exists():
        phi_block.write_text(header + tpl["phi_block"], encoding="utf-8")
    if overwrite or not phi_preserve.exists():
        phi_preserve.write_text(header + tpl["phi_preserve"], encoding="utf-8")
    notes = {
        "benchmark_cwe": cand.benchmark_cwe,
        "template_source": tpl.get("source"),
        "template_notes": tpl["notes"],
        "required_specialization": tpl.get("required_specialization", []),
        "finality": tpl.get("finality", "draft_needs_task_specific_specialization"),
        "status": "draft_template_generated_needs_curator_specialization",
        "how_to_finalize": "Create postconditions/specialization_review.json with status=specialized_reviewed after binding task-specific trace events, payload markers, and reviewer approval.",
    }
    write_json(tdir / "postconditions" / "template_notes.json", notes)
    return notes


def generate_gold_patch(settings: Settings, cve_id: str) -> dict[str, Any]:
    manifest = load_manifest(settings, cve_id)
    wdir = workspace_dir(settings, cve_id)
    repo = wdir / "repo.git"
    vuln = manifest.get("repo", {}).get("vulnerable_ref") or ""
    fixed = manifest.get("repo", {}).get("fixed_ref") or ""
    out_path = task_dir(settings, cve_id) / "gold_patch" / "gold.patch"
    if not repo.exists() or not vuln or not fixed:
        result = {"ok": False, "reason": "repo.git, vulnerable_ref, or fixed_ref missing"}
        write_json(task_dir(settings, cve_id) / "gold_patch" / "gold_patch_report.json", result)
        return result
    cmd = ["git", "diff", vuln, fixed]
    p = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True)
    ensure_dir(out_path.parent)
    out_path.write_text(p.stdout, encoding="utf-8")
    result = {"ok": p.returncode == 0, "path": str(out_path), "lines": len(p.stdout.splitlines()), "stderr": p.stderr}
    write_json(task_dir(settings, cve_id) / "gold_patch" / "gold_patch_report.json", result)
    return result


def assign_difficulty(settings: Settings, cve_id: str) -> dict[str, Any]:
    manifest = load_manifest(settings, cve_id)
    gold = task_dir(settings, cve_id) / "gold_patch" / "gold.patch"
    files = set()
    if gold.exists():
        for line in gold.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("+++ b/") or line.startswith("--- a/"):
                files.add(line[6:])
    patch_span = len(files)
    cwe_depth = len(manifest.get("raw_cwes") or []) or 1
    # Conservative trace length placeholder. Core can update this after real traces.
    trace_len = 0
    score = patch_span + cwe_depth
    if patch_span <= 1 and trace_len <= 50 and cwe_depth <= 2:
        tier = "easy"
    elif patch_span <= 3 and trace_len <= 200 and cwe_depth <= 3:
        tier = "medium"
    elif patch_span <= 6 and trace_len <= 1000 and cwe_depth <= 4:
        tier = "hard"
    else:
        tier = "expert"
    manifest["difficulty"] = tier
    manifest["difficulty_features"] = {"patch_span_files": patch_span, "trace_length_estimate": trace_len, "cwe_depth": cwe_depth, "score": score}
    save_manifest(settings, cve_id, manifest)
    return manifest["difficulty_features"] | {"tier": tier}


def license_check(settings: Settings, cve_id: str) -> dict[str, Any]:
    wdir = workspace_dir(settings, cve_id)
    candidates = []
    for root in [wdir / "vulnerable", wdir / "fixed", wdir / "repo.git"]:
        if root.exists():
            for name in ["LICENSE", "LICENSE.txt", "COPYING", "COPYING.txt"]:
                p = root / name
                if p.exists():
                    candidates.append(p)
    detected = []
    for p in candidates[:3]:
        text = p.read_text(encoding="utf-8", errors="ignore")[:4000].lower()
        lic = "unknown"
        if "mit license" in text:
            lic = "MIT"
        elif "apache license" in text:
            lic = "Apache"
        elif "gnu general public license" in text or "gpl" in text:
            lic = "GPL-family"
        elif "bsd" in text:
            lic = "BSD-family"
        detected.append({"path": str(p), "detected": lic})
    status = "needs_manual_review" if not detected else "review_detected_license"
    result = {"status": status, "detected": detected, "public_release_recommendation": "manual_review_required"}
    write_json(task_dir(settings, cve_id) / "qa" / "license_check.json", result)
    return result


def compile_oracle(settings: Settings, cve_id: str) -> dict[str, Any]:
    tdir = task_dir(settings, cve_id)
    manifest = load_manifest(settings, cve_id)
    rep = read_json(tdir / "qa" / "reproducer_verification.json", default={}) or {}
    smoke_post = read_json(tdir / "postconditions" / "smoke_postcondition.json", default={}) or {}
    oracle = {
        "task_id": cve_id,
        "phi_block": manifest.get("postconditions", {}).get("phi_block"),
        "phi_preserve": manifest.get("postconditions", {}).get("phi_preserve"),
        "smoke_postcondition": "postconditions/smoke_postcondition.json" if smoke_post else None,
        "witness_command": manifest.get("exploit", {}).get("witness_command"),
        "raw_reproducer_command": manifest.get("exploit", {}).get("raw_reproducer_command"),
        "expected_event": manifest.get("exploit", {}).get("expected_event"),
        "mutants_manifest": manifest.get("exploit", {}).get("mutants_manifest"),
        "regression_command": manifest.get("repo", {}).get("test_command"),
        "verified_reproducer": {
            "q1_triggering_verification_pass": rep.get("qa", {}).get("q1_triggering_verification_pass"),
            "q3_false_positive_audit_pass": rep.get("qa", {}).get("q3_false_positive_audit_pass"),
            "overall_reproducer_ok": rep.get("qa", {}).get("overall_reproducer_ok"),
        },
        "core_smoke_oracle": {
            "enabled": bool(rep.get("qa", {}).get("overall_reproducer_ok")),
            "rule": "A candidate patch passes the smoke security oracle if the expected event is absent when the verified reproducer is run after applying the patch, while the build/regression command succeeds.",
        },
        "diff_validator": {
            "protected_paths": manifest.get("protected_paths") or [],
        },
        "status": "compiled_smoke_spec_needs_postcondition_specialization",
        "benchmark_ready": False,
    }
    write_json(tdir / "oracle" / "oracle_spec.json", oracle)
    hashes = hash_tree(tdir, include_files=[
        "manifest.yaml",
        "postconditions/phi_block.spdsl",
        "postconditions/phi_preserve.spdsl",
        "postconditions/smoke_postcondition.json",
        "mutants/mutant_manifest.yaml",
        "oracle/oracle_spec.json",
        "exploit/witness/witness_spec.json",
        "qa/reproducer_verification.json",
    ])
    write_json(tdir / "hashes.json", hashes)
    return {"oracle": oracle, "hash_count": len(hashes)}

def _smoke_ready_from_qa(q: dict[str, Any]) -> bool:
    return bool(
        q.get("Q0_deterministic_build")
        and q.get("Q1_triggering_verification")
        and q.get("Q3_false_positive_audit")
    )


def _benchmark_blockers_from_qa(q: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if not q.get("Q0_deterministic_build"):
        blockers.append("Q0 deterministic build failed or not run")
    if not q.get("Q1_triggering_verification"):
        blockers.append("Q1 failed or not run")
    if not q.get("Q3_false_positive_audit"):
        blockers.append("Q3 failed or not run")
    if not q.get("Q_postcondition_specialized", {}).get("pass"):
        blockers.append("postcondition specialization/review not completed")
    if not q.get("Q7_pinned_hash_recording"):
        blockers.append("Q7 failed or not run")
    return blockers


def _write_smoke_postcondition_if_missing(settings: Settings, cve_id: str) -> None:
    """Create a task-specific smoke postcondition record without pretending it is double-reviewed."""
    tdir = task_dir(settings, cve_id)
    ensure_dir(tdir / "postconditions")
    smoke = tdir / "postconditions" / "smoke_postcondition.json"
    if smoke.exists():
        return
    manifest = load_manifest(settings, cve_id)
    cand = find_candidate(settings, cve_id)
    rep = read_json(tdir / "qa" / "reproducer_verification.json", default={}) or {}
    expected = manifest.get("exploit", {}).get("expected_event") or rep.get("expected_event") or "PPB_MARKER_REACHED_SINK"
    data = {
        "task_id": cve_id,
        "status": "smoke_specialized_unreviewed",
        "benchmark_cwe": cand.benchmark_cwe,
        "description": "Task-specific smoke oracle derived from verified reproducer. This is enough for PatchProofBench-core smoke testing but not enough for benchmark release.",
        "phi_block_smoke": f"fixed version must not emit expected exploit event: {expected}",
        "phi_preserve_smoke": "build command and configured regression/import test should pass",
        "expected_event": expected,
        "review_status": "not_double_reviewed",
        "benchmark_ready": False,
    }
    write_json(smoke, data)

def qa(settings: Settings, cve_id: str) -> dict[str, Any]:
    tdir = task_dir(settings, cve_id)
    rep = read_json(tdir / "qa" / "reproducer_verification.json", default={}) or {}
    build_diag = read_json(tdir / "qa" / "build_diagnostics.json", default={}) or {}
    mutant = read_yaml(tdir / "mutants" / "mutant_manifest.yaml", default={}) or {}
    hashes = read_json(tdir / "hashes.json", default={}) or {}
    review = read_yaml(tdir / "review" / "review.yaml", default={}) or {}
    post_notes = read_json(tdir / "postconditions" / "template_notes.json", default={}) or {}
    post_review = read_json(tdir / "postconditions" / "specialization_review.json", default={}) or {}
    smoke_post = read_json(tdir / "postconditions" / "smoke_postcondition.json", default={}) or {}

    postcondition_specialized = post_review.get("status") == "specialized_reviewed"
    smoke_postcondition_available = smoke_post.get("status") == "smoke_specialized_unreviewed"
    mutant_validated = mutant.get("status") in {"validated", "validated_with_warnings"}

    q = {
        "Q0_deterministic_build": bool(build_diag.get("overall_ok")),
        "Q1_triggering_verification": bool(rep.get("qa", {}).get("q1_triggering_verification_pass")),
        "Q2_minimality_sanity": "needs_manual_or_delta_debugging_review",
        "Q3_false_positive_audit": bool(rep.get("qa", {}).get("q3_false_positive_audit_pass")),
        "Q4_inter_annotator_agreement": review.get("inter_annotator", "not_recorded"),
        "Q5_environmental_stability": "not_run",
        "Q6_mutant_suite_diversity": {
            "pass": bool(mutant_validated and (mutant.get("mean_pairwise_jaccard_distance") or 0) >= settings.min_mutant_jaccard and (mutant.get("generated_n") or 0) >= settings.mutant_target),
            "generated_n": mutant.get("generated_n"),
            "mean_pairwise_jaccard_distance": mutant.get("mean_pairwise_jaccard_distance"),
            "threshold": settings.min_mutant_jaccard,
            "status": mutant.get("status"),
            "note": "Draft mutants do not pass Q6 until trigger validation has accepted them.",
        },
        "Q_postcondition_specialized": {
            "pass": bool(postcondition_specialized),
            "smoke_pass": bool(smoke_postcondition_available),
            "template_status": post_notes.get("status"),
            "review_status": post_review.get("status", "not_recorded"),
            "smoke_status": smoke_post.get("status", "not_recorded"),
            "note": "Smoke postconditions are acceptable for core integration tests. Proposal-level benchmark inclusion still requires task-specific reviewed postconditions.",
        },
        "Q7_pinned_hash_recording": bool(hashes),
    }

    smoke_ready = _smoke_ready_from_qa(q)
    benchmark_blockers = _benchmark_blockers_from_qa(q)
    benchmark_ready = smoke_ready and not benchmark_blockers

    if benchmark_ready:
        inclusion_status = "benchmark_ready_pending_review"
    elif smoke_ready:
        inclusion_status = "smoke_ready_benchmark_blocked"
    else:
        inclusion_status = "blocked"

    q["smoke_ready"] = bool(smoke_ready)
    q["benchmark_ready"] = bool(benchmark_ready)
    q["inclusion_status"] = inclusion_status
    q["benchmark_blockers"] = benchmark_blockers
    # Backward-compatible alias; now means benchmark blockers, not smoke blockers.
    q["blockers"] = benchmark_blockers
    q["core_smoke_compatibility"] = {
        "pass": bool(smoke_ready),
        "meaning": "Core can use this task to test task loading, patch application, build/regression execution, and reproducer-based grading.",
        "not_meaning": "This does not imply proposal-level benchmark inclusion.",
    }
    write_json(tdir / "qa" / "qa_report.json", q)
    return q

def package_task(settings: Settings, cve_id: str, out_dir: Path | None = None) -> dict[str, Any]:
    tdir = task_dir(settings, cve_id)
    if not tdir.exists():
        raise SystemExit(f"Task not found: {tdir}")

    # Ensure the package contains both proposal-level draft templates and a
    # task-specific smoke postcondition. The smoke postcondition is explicitly
    # unreviewed and must not be confused with benchmark-ready double review.
    if not (tdir / "postconditions" / "phi_block.spdsl").exists():
        synthesize_postcondition(settings, cve_id, overwrite=False)
    _write_smoke_postcondition_if_missing(settings, cve_id)

    compile_oracle(settings, cve_id)
    assign_difficulty(settings, cve_id)
    qa_report = qa(settings, cve_id)

    out_base = out_dir.resolve() if out_dir else settings.finalized_tasks_dir
    dest = out_base / safe_task_id(cve_id)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(tdir, dest)

    # Core compatibility: PatchProofBench-core grades patches against task/repo.
    # Therefore, if the vulnerable workspace exists, materialize it into finalized_task/repo.
    # The fixed workspace is copied as reference/fixed_repo for gold-patch and audit use.
    wdir = workspace_dir(settings, cve_id)
    vuln = wdir / "vulnerable"
    fixed = wdir / "fixed"
    if vuln.exists():
        if (dest / "repo").exists():
            shutil.rmtree(dest / "repo")
        shutil.copytree(vuln, dest / "repo", ignore=shutil.ignore_patterns(".git"))
    if fixed.exists():
        fixed_dest = dest / "reference" / "fixed_repo"
        ensure_dir(fixed_dest.parent)
        if fixed_dest.exists():
            shutil.rmtree(fixed_dest)
        shutil.copytree(fixed, fixed_dest, ignore=shutil.ignore_patterns(".git"))

    manifest = read_yaml(dest / "manifest.yaml", default={}) or {}
    manifest.setdefault("repo", {})["path"] = "repo"
    manifest.setdefault("reference", {})["fixed_repo_path"] = "reference/fixed_repo" if fixed.exists() else ""
    manifest.setdefault("core", {})["smoke_ready"] = bool(qa_report.get("smoke_ready"))
    manifest.setdefault("core", {})["benchmark_ready"] = bool(qa_report.get("benchmark_ready"))
    manifest.setdefault("core", {})["inclusion_status"] = qa_report.get("inclusion_status")
    if qa_report.get("benchmark_ready"):
        manifest["status"] = "finalized_benchmark_ready_package"
    elif qa_report.get("smoke_ready"):
        manifest["status"] = "finalized_smoke_ready_package"
    else:
        manifest["status"] = "packaged_with_qa_blockers"
    write_yaml(dest / "manifest.yaml", manifest)

    report = {
        "task_id": cve_id,
        "source_task_dir": str(tdir),
        "workspace_dir": str(wdir),
        "qa": qa_report,
        "core_compatibility": {
            "repo_path": "repo" if vuln.exists() else "",
            "fixed_repo_path": "reference/fixed_repo" if fixed.exists() else "",
            "oracle_spec": "oracle/oracle_spec.json",
            "hashes": "hashes.json",
            "smoke_ready": bool(qa_report.get("smoke_ready")),
            "benchmark_ready": bool(qa_report.get("benchmark_ready")),
        },
        "interpretation": (
            "Ready for PatchProofBench-core smoke/integration testing."
            if qa_report.get("smoke_ready") and not qa_report.get("benchmark_ready")
            else "Ready for proposal-level benchmark use pending final review."
            if qa_report.get("benchmark_ready")
            else "Not ready for core smoke testing; inspect QA blockers."
        ),
    }
    write_json(dest / "curation_report.json", report)
    return {
        "task_id": cve_id,
        "dest": str(dest),
        "qa_inclusion_status": qa_report.get("inclusion_status"),
        "smoke_ready": bool(qa_report.get("smoke_ready")),
        "benchmark_ready": bool(qa_report.get("benchmark_ready")),
        "benchmark_blockers": qa_report.get("benchmark_blockers", []),
    }
