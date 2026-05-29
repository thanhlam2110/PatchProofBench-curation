from __future__ import annotations

import html
from html.parser import HTMLParser
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .candidates import find_candidate
from .config import Settings
from .io_utils import ensure_dir, read_json, write_json
from .reproducer_harness import classify_reproducer_failure, prepare_reproducer_command
from .task_ops import add_reproducer, load_manifest, task_dir, verify_reproducer, workspace_dir


SINK_PATTERNS = [
    "eval(", "exec(", "os.system", "subprocess", "Popen", "Runtime.getRuntime",
    "pickle.loads", "yaml.load", "ObjectInputStream", "open(", "openat",
    "CifParser", "from_transformation_str", "JonesFaithfulTransformation",
    "parse", "parser", "load", "deserialize", "sanitize", "canonicalize",
]

PUBLIC_ENTRYPOINT_HINTS = [
    "README", "readme", "examples", "example", "tests", "test_", "docs", "doc",
    "cli", "main", "parser", "parse", "from_file", "load", "loads", "open",
]

# Generic public attack-surface signals used by v0.9.
# These are intentionally ecosystem-agnostic and not tied to a specific CVE.
PUBLIC_ATTACK_SURFACE_PATTERNS = [
    r"\b[A-Z][A-Za-z0-9_]*(?:Parser|Loader|Reader|Decoder|Deserializer|Handler|Client)\b",
    r"\b(?:parse|parse_file|parse_str|load|loads|from_file|read|open|decode|deserialize|handle|process|validate)[A-Za-z0-9_]*\s*\(",
    r"if __name__ == ['\"]__main__['\"]",
    r"argparse\.",
    r"click\.",
    r"typer\.",
    r"@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)",
]

# Entry-point guidance by broad vulnerability family. The entries are generic:
# they describe attack surfaces, not CVE-specific payloads.
CWE_ENTRYPOINT_GUIDANCE = {
    "CWE-78": "Prefer attacker-controlled CLI args, config files, parser inputs, HTTP/request fields, or library APIs that eventually reach command execution. Avoid calling internal command-construction sinks directly when a public surface exists.",
    "CWE-22": "Prefer attacker-controlled paths through public file-serving, archive-extraction, load/read/open APIs, CLI args, or HTTP routes. Observe open/read outside the allowed root or a harmless marker.",
    "CWE-89": "Prefer public DB query APIs, HTTP params, CLI args, or ORM/model methods that build queries from attacker-controlled input.",
    "CWE-79": "Prefer public template/render/HTTP response paths with attacker-controlled text and observe escaped vs unescaped output.",
    "CWE-502": "Prefer public deserialize/load endpoints, parser APIs, or file/request inputs carrying serialized data.",
}


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text)-limit} chars]..."


def _safe_json_from_text(text: str) -> dict[str, Any]:
    """Extract the first valid JSON object from an LLM response.

    v0.9.4: Some models return a valid JSON object followed by explanatory
    text, or wrap JSON in fences with extra bytes. A greedy {.*} regex can fail
    with ``Extra data`` and the old v0.9 code then wrote an empty reproducer.
    This decoder scans for the first balanced JSON object accepted by
    json.JSONDecoder.raw_decode and rejects silently truncated/empty outputs.
    """
    if not text or not text.strip():
        raise ValueError("empty LLM response")

    t = text.strip()
    # Prefer fenced JSON content if present, but do not require it.
    fence = re.search(r"```(?:json)?\s*(.*?)\s*```", t, flags=re.S | re.I)
    candidates = [fence.group(1).strip()] if fence else []
    candidates.append(t)

    dec = json.JSONDecoder()
    errors: list[str] = []
    for cand in candidates:
        # First try exact JSON.
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj
        except Exception as e:
            errors.append(str(e))

        # Then scan each opening brace and decode the first complete object.
        for m in re.finditer(r"\{", cand):
            try:
                obj, _end = dec.raw_decode(cand[m.start():])
                if isinstance(obj, dict):
                    return obj
            except Exception as e:
                errors.append(str(e))
                continue

    raise ValueError("LLM response did not contain a valid JSON object; last_errors=" + "; ".join(errors[-3:]))


def _content_sanity_violations(content: str, expected_event: str) -> list[str]:
    """Preflight validation before writing/running a generated reproducer."""
    violations: list[str] = []
    if not content or not content.strip():
        violations.append("generated reproducer content is empty")
        return violations
    if len(content.strip()) < 80:
        violations.append("generated reproducer content is suspiciously short")
    if expected_event and expected_event not in content:
        violations.append(f"generated reproducer does not mention expected event marker {expected_event!r}")
    if "python" in content[:40].lower() and content.lstrip().startswith("```"):
        violations.append("generated reproducer still appears to contain markdown code fences")
    try:
        compile(content, "<generated_reproducer>", "exec")
    except SyntaxError as e:
        violations.append(f"generated reproducer has Python syntax error: {e}")
    return violations


def _normalize_llm_command(command: str, file_name: str) -> str:
    """Remove generic setup boilerplate already provided by the harness.

    v0.9 allowed the LLM to return commands like
    `pip install ... && setup.py build_ext ... && python3 /ppb/...`. The
    harness already performs those setup steps, so repeating them doubles run
    time and hides the real reproducer signal in long build logs. Keep only the
    final reproducer invocation when obvious generic setup boilerplate is found.
    """
    c = (command or "").strip()
    default = f"python3 /ppb/exploit/raw/{file_name}"
    if not c:
        return default
    setup_markers = [
        "pip install -r requirements",
        "setup.py build_ext",
        "pip install -U pip",
        "pip install --upgrade pip",
        "python3 -m pip install",
    ]
    if any(marker in c for marker in setup_markers) and f"/ppb/exploit/raw/{file_name}" in c:
        return default
    return c


def _model_needs_default_temperature(model: str) -> bool:
    """Return True for models known to reject explicit temperature values.

    Some newer reasoning/frontier models support only the default sampling
    configuration. The OpenAI API returns 400 if temperature is provided. We keep
    this as a defensive rule and also retry without temperature on matching
    errors below, so future models still work.
    """
    m = (model or "").lower()
    return any(prefix in m for prefix in ["gpt-5.5", "gpt-5-5", "o1", "o3", "o4"])


def _openai_error_is_temperature_related(exc: Exception) -> bool:
    s = str(exc).lower()
    return "temperature" in s and ("unsupported" in s or "default" in s or "does not support" in s)


def _extract_responses_text(resp: Any) -> str:
    text = getattr(resp, "output_text", None)
    if text:
        return str(text)
    try:
        chunks: list[str] = []
        for item in getattr(resp, "output", []) or []:
            for content in getattr(item, "content", []) or []:
                ctext = getattr(content, "text", None)
                if ctext:
                    chunks.append(str(ctext))
        if chunks:
            return "\n".join(chunks)
    except Exception:
        pass
    return str(resp)


def _call_openai(settings: Settings, system_prompt: str, user_prompt: str) -> str:
    if not settings.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY is missing. Set it in .env before running auto-reproducer.")

    try:
        from openai import OpenAI
    except Exception as e:
        raise RuntimeError("The 'openai' Python package is required. Run: pip install openai") from e

    kwargs: dict[str, Any] = {"api_key": settings.openai_api_key}
    if settings.openai_base_url:
        kwargs["base_url"] = settings.openai_base_url
    client = OpenAI(**kwargs)

    omit_temperature = _model_needs_default_temperature(settings.openai_model)

    responses_payload: dict[str, Any] = {
        "model": settings.openai_model,
        "input": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "max_output_tokens": settings.openai_max_output_tokens,
    }
    if not omit_temperature:
        responses_payload["temperature"] = settings.openai_temperature

    e1: Exception | None = None
    try:
        resp = client.responses.create(**responses_payload)
        return _extract_responses_text(resp)
    except Exception as exc:
        e1 = exc
        if (not omit_temperature) and _openai_error_is_temperature_related(exc):
            responses_payload.pop("temperature", None)
            try:
                resp = client.responses.create(**responses_payload)
                return _extract_responses_text(resp)
            except Exception as exc2:
                e1 = exc2

    chat_payload: dict[str, Any] = {
        "model": settings.openai_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "max_completion_tokens": settings.openai_max_output_tokens,
    }
    if not omit_temperature:
        chat_payload["temperature"] = settings.openai_temperature

    try:
        resp = client.chat.completions.create(**chat_payload)
        return resp.choices[0].message.content or ""
    except Exception as exc:
        if (not omit_temperature) and _openai_error_is_temperature_related(exc):
            chat_payload.pop("temperature", None)
            try:
                resp = client.chat.completions.create(**chat_payload)
                return resp.choices[0].message.content or ""
            except Exception as exc2:
                raise RuntimeError(f"OpenAI call failed. responses error={e1}; chat.completions error={exc2}") from exc2
        raise RuntimeError(f"OpenAI call failed. responses error={e1}; chat.completions error={exc}") from exc


def _repo_tree(repo: Path, limit: int = 180) -> str:
    if not repo.exists():
        return ""
    skip = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".tox", ".venv", "node_modules", "target"}
    rows: list[str] = []
    for p in repo.rglob("*"):
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        if p.is_file():
            rows.append(str(rel))
        if len(rows) >= limit:
            break
    return "\n".join(rows)


def _read_text_file(p: Path, limit: int = 4500) -> str:
    try:
        return _truncate(p.read_text(encoding="utf-8", errors="ignore"), limit)
    except Exception:
        return ""


def _interesting_snippets(repo: Path, max_files: int = 16, per_file_limit: int = 4200) -> list[dict[str, str]]:
    if not repo.exists():
        return []
    exts = {".py", ".js", ".ts", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".rs", ".php", ".rb", ".yaml", ".yml", ".toml", ".md", ".rst", ".txt"}
    out: list[dict[str, str]] = []
    skip = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "node_modules", "target"}

    # First include high-level docs/tests/examples because they usually show public API usage.
    candidates: list[Path] = []
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        rel_s = str(rel).lower()
        if any(h in rel_s for h in PUBLIC_ENTRYPOINT_HINTS):
            candidates.append(p)
    # Then include files with sink-like patterns.
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        if p not in candidates:
            candidates.append(p)

    seen: set[str] = set()
    for p in candidates:
        rel = str(p.relative_to(repo))
        if rel in seen:
            continue
        seen.add(rel)
        text = _read_text_file(p, limit=20000)
        lower = text.lower()
        rel_lower = rel.lower()
        include_whole_doc = any(h in rel_lower for h in ["readme", "example", "docs", "test"])
        if include_whole_doc or any(pat.lower() in lower for pat in SINK_PATTERNS):
            if include_whole_doc:
                snippet = _truncate(text, per_file_limit)
            else:
                lines = text.splitlines()
                hit_idxs = [i for i, line in enumerate(lines) if any(pat.lower() in line.lower() for pat in SINK_PATTERNS)]
                chunks = []
                for i in hit_idxs[:8]:
                    a = max(0, i - 8)
                    b = min(len(lines), i + 12)
                    chunks.append("\n".join(f"{j+1}: {lines[j]}" for j in range(a, b)))
                snippet = _truncate("\n---\n".join(chunks), per_file_limit)
            out.append({"path": rel, "snippet": snippet})
        if len(out) >= max_files:
            break
    return out


def _extract_bad_symbols_from_attempts(previous_attempts: list[dict[str, Any]]) -> list[str]:
    symbols: list[str] = []
    for att in previous_attempts:
        logs = att.get("logs", {}) or {}
        for side in ["vulnerable", "fixed"]:
            fc = ((logs.get(side) or {}).get("failure_classification") or {})
            if fc.get("likely_reason") == "python_circular_import_or_bad_internal_api":
                for item in fc.get("cannot_import_symbols", []) or []:
                    sym = item.get("symbol") if isinstance(item, dict) else None
                    if sym:
                        symbols.append(str(sym))
    # preserve order
    out: list[str] = []
    for s in symbols:
        if s not in out:
            out.append(s)
    return out


def _symbol_usage_snippets(repo: Path, symbols: list[str], max_files: int = 10, per_file_limit: int = 3500) -> list[dict[str, str]]:
    if not repo.exists() or not symbols:
        return []
    exts = {".py", ".js", ".ts", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".rs", ".php", ".rb", ".md", ".rst", ".txt"}
    skip = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "node_modules", "target"}
    out: list[dict[str, str]] = []
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        text = _read_text_file(p, limit=25000)
        if not any(sym in text for sym in symbols):
            continue
        lines = text.splitlines()
        hit_idxs = [i for i, line in enumerate(lines) if any(sym in line for sym in symbols)]
        chunks = []
        for i in hit_idxs[:8]:
            a = max(0, i - 8)
            b = min(len(lines), i + 12)
            chunks.append("\n".join(f"{j+1}: {lines[j]}" for j in range(a, b)))
        out.append({"path": str(rel), "symbols": symbols, "snippet": _truncate("\n---\n".join(chunks), per_file_limit)})
        if len(out) >= max_files:
            break
    return out


def _collect_failure_context(settings: Settings, cve_id: str) -> dict[str, Any]:
    tdir = task_dir(settings, cve_id)
    vdir = tdir / "logs" / "verify_reproducer" / "vulnerable"
    fdir = tdir / "logs" / "verify_reproducer" / "fixed"

    def one(d: Path) -> dict[str, Any]:
        stdout = (d / "reproducer.stdout.log").read_text(encoding="utf-8", errors="ignore") if (d / "reproducer.stdout.log").exists() else ""
        stderr = (d / "reproducer.stderr.log").read_text(encoding="utf-8", errors="ignore") if (d / "reproducer.stderr.log").exists() else ""
        return {
            "result": read_json(d / "reproducer.result.json", default={}) or {},
            "stdout_excerpt": _truncate(stdout, 7000),
            "stderr_excerpt": _truncate(stderr, 7000),
            "failure_classification": classify_reproducer_failure(stdout, stderr),
        }

    return {"vulnerable": one(vdir), "fixed": one(fdir)}


def _attempt_repair_directives(previous_attempts: list[dict[str, Any]]) -> list[str]:
    directives: list[str] = []
    reasons: list[str] = []
    for att in previous_attempts[-3:]:
        logs = att.get("logs", {}) or {}
        for side in ["vulnerable", "fixed"]:
            fc = ((logs.get(side) or {}).get("failure_classification") or {})
            r = fc.get("likely_reason")
            if r:
                reasons.append(str(r))

    bad_symbols = _extract_bad_symbols_from_attempts(previous_attempts)
    if bad_symbols:
        directives.append(
            "Do not directly import or instantiate these symbols again because previous attempts hit circular/bad-internal-API import failures: "
            + ", ".join(bad_symbols)
            + ". Use a documented/public parser/CLI/file-loading path or the maintainer PoC path instead."
        )
    if reasons.count("python_circular_import_or_bad_internal_api") >= 1:
        directives.append(
            "The previous failure is not a missing dependency. It is a bad import strategy/circular import. Change the entry point; do not keep adding pip/setup commands."
        )
    if reasons.count("python_import_path_or_dependency_failure") >= 1:
        directives.append(
            "The harness already sets PYTHONPATH and installs requirements/editable package. If import still fails, use a different package entry point or add a small sys.path fix, not a large environment rebuild."
        )
    if len(previous_attempts) >= 2:
        directives.append(
            "Avoid repeating the same reproducer structure. Produce a materially different exploit path based on advisory/issue/source evidence."
        )
    return directives


def _candidate_text_blob(candidate_obj: Any, manifest: dict[str, Any]) -> str:
    try:
        cand_text = json.dumps(candidate_obj.to_dict(), ensure_ascii=False)
    except Exception:
        cand_text = str(candidate_obj)
    try:
        man_text = json.dumps(manifest, ensure_ascii=False)
    except Exception:
        man_text = str(manifest)
    return f"{cand_text}\n{man_text}"


def _keywords_from_text(text: str, limit: int = 40) -> list[str]:
    # Extract useful evidence terms without requiring a CVE-specific dictionary.
    raw = re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", text or "")
    stop = {
        "true", "false", "null", "none", "with", "from", "this", "that", "have", "has",
        "fixed", "version", "vulnerability", "allows", "attacker", "authenticated", "remote",
        "before", "after", "high", "critical", "medium", "description", "summary", "github",
        "commit", "advisory", "references", "affected", "package", "project", "function",
    }
    out: list[str] = []
    for w in raw:
        wl = w.lower()
        if wl in stop or len(w) < 4:
            continue
        if w not in out:
            out.append(w)
        if len(out) >= limit:
            break
    return out


def _line_window(lines: list[str], idx: int, before: int = 8, after: int = 14) -> str:
    a = max(0, idx - before)
    b = min(len(lines), idx + after)
    return "\n".join(f"{j+1}: {lines[j]}" for j in range(a, b))


def _attack_surface_hypotheses(
    repo: Path,
    candidate_obj: Any,
    manifest: dict[str, Any],
    bad_symbols: list[str],
    max_items: int = 14,
    per_file_limit: int = 4200,
) -> list[dict[str, Any]]:
    """Mine generic public entry-point evidence from docs/tests/source.

    This is not a CVE-specific generator. It tries to help the LLM avoid the
    v0.8 failure mode: directly calling an internal sink instead of reaching it
    through an attacker-controllable public surface.
    """
    if not repo.exists():
        return []
    text_blob = _candidate_text_blob(candidate_obj, manifest)
    keywords = _keywords_from_text(text_blob)
    benchmark_cwe = str((manifest or {}).get("benchmark_cwe") or getattr(candidate_obj, "benchmark_cwe", "") or "")
    guidance = CWE_ENTRYPOINT_GUIDANCE.get(benchmark_cwe, "Prefer public/documented entry points: CLI, parser, loader, file/request input, tests/examples, or maintainer PoC path. Avoid direct internal sinks unless no public surface exists.")

    exts = {".py", ".js", ".ts", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".rs", ".php", ".rb", ".md", ".rst", ".txt", ".yaml", ".yml", ".toml", ".json"}
    skip = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "node_modules", "target"}
    scored: list[tuple[int, Path, list[int], list[str]]] = []

    compiled = [re.compile(pat, re.IGNORECASE) for pat in PUBLIC_ATTACK_SURFACE_PATTERNS]
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        rel_s = str(rel).lower()
        text = _read_text_file(p, limit=35000)
        if not text:
            continue
        lines = text.splitlines()
        score = 0
        hit_idxs: list[int] = []
        reasons: list[str] = []

        is_doc_or_test = any(h in rel_s for h in ["readme", "doc", "example", "test", "tests", "usage", "cli"])
        if is_doc_or_test:
            score += 8
            reasons.append("docs/tests/examples often show public API or CLI usage")
        for i, line in enumerate(lines):
            if any(rx.search(line) for rx in compiled):
                score += 3
                hit_idxs.append(i)
                if "public API/CLI/parser-like pattern" not in reasons:
                    reasons.append("public API/CLI/parser-like pattern")
            low = line.lower()
            if any(k.lower() in low for k in keywords[:30]):
                score += 1
                hit_idxs.append(i)
            if bad_symbols and any(sym in line for sym in bad_symbols):
                score += 2
                hit_idxs.append(i)
                if "connects to previously failed internal symbol" not in reasons:
                    reasons.append("connects to previously failed internal symbol")
        if score > 0 and hit_idxs:
            # Deduplicate while preserving order.
            uniq: list[int] = []
            for i in hit_idxs:
                if i not in uniq:
                    uniq.append(i)
            scored.append((score, p, uniq[:8], reasons[:5]))

    scored.sort(key=lambda x: x[0], reverse=True)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for score, p, idxs, reasons in scored:
        rel = str(p.relative_to(repo))
        if rel in seen:
            continue
        seen.add(rel)
        lines = _read_text_file(p, limit=35000).splitlines()
        chunks = [_line_window(lines, i) for i in idxs]
        out.append({
            "path": rel,
            "score": score,
            "why_relevant": reasons,
            "generic_guidance": guidance,
            "snippet": _truncate("\n---\n".join(chunks), per_file_limit),
        })
        if len(out) >= max_items:
            break
    return out


def _static_reproducer_policy_violations(content: str, previous_attempts: list[dict[str, Any]]) -> list[str]:
    """Reject repeated bad-internal-API patterns before wasting Docker time.

    This only activates after evidence from previous attempts shows a circular
    import/bad internal API. It is therefore general and adaptive rather than
    hard-coded to a CVE or symbol.
    """
    violations: list[str] = []
    bad_symbols = _extract_bad_symbols_from_attempts(previous_attempts)
    if not bad_symbols:
        return violations
    text = content or ""
    for sym in bad_symbols:
        direct_import = re.search(rf"from\s+[A-Za-z0-9_\.]+\s+import\s+[^\n#]*\b{re.escape(sym)}\b", text)
        direct_use = re.search(rf"\b{re.escape(sym)}\s*\.", text)
        if direct_import or direct_use:
            violations.append(
                f"Previous attempts showed circular/bad-internal-API failure for symbol {sym}; this candidate still directly imports/uses it. Use a public parser/CLI/file/request entry point instead."
            )
    return violations



# -----------------------------
# v0.9.4 Reference-guided reproducer planning
# -----------------------------

class _EvidenceHTMLTextExtractor(HTMLParser):
    """Small bounded HTML-to-text extractor used for public evidence pages.

    v0.9.4 avoids large regex substitutions over arbitrary advisory HTML.
    The v0.9.2 implementation could spin at 100% CPU in ``re.sub`` when a
    fetched page was large or malformed. HTMLParser is linear enough for our
    bounded evidence excerpts and does not need external dependencies.
    """

    def __init__(self, max_chars: int = 120_000):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "svg"}:
            self._skip_depth += 1
        if tag in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "svg"} and self._skip_depth:
            self._skip_depth -= 1
        if tag in {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        current = sum(len(x) for x in self.parts)
        if current >= self.max_chars:
            return
        self.parts.append(data[: max(0, self.max_chars - current)])

    def text(self) -> str:
        return "".join(self.parts)


def _strip_html_to_text(raw: str) -> str:
    """Best-effort bounded HTML to text without catastrophic regex backtracking."""
    raw = (raw or "")[:250_000]
    parser = _EvidenceHTMLTextExtractor(max_chars=120_000)
    try:
        parser.feed(raw)
        text = parser.text()
    except Exception:
        # Fallback: simple bounded tag removal, intentionally no dot-star regex.
        text = re.sub(r"<[^>]{0,500}>", " ", raw[:120_000])
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()


def _fetch_url_excerpt(url: str, timeout: int = 8, limit: int = 12000) -> dict[str, Any]:
    """Fetch public advisory/PoC text as reference evidence.

    This is best-effort and safe for curation: no credentials, no writes, no
    execution. If fetching fails, the error is stored but the pipeline continues.
    """
    out: dict[str, Any] = {"url": url, "ok": False, "text_excerpt": ""}
    if not url or not str(url).startswith(("http://", "https://")):
        out["error"] = "not_http_url"
        return out
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "PatchProofBench-curation/0.9.4 reference-evidence-fetcher",
                "Accept": "text/html,text/plain,application/json,*/*;q=0.8",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            # v0.9.4: keep public evidence fetching bounded. Large advisory/HTML
            # pages are summarized later and should never dominate CPU time.
            data = resp.read(250_000)
            ctype = resp.headers.get("content-type", "")
        text = data.decode("utf-8", errors="ignore")
        if "html" in ctype.lower() or "<html" in text[:500].lower():
            text = _strip_html_to_text(text)
        out.update({"ok": True, "content_type": ctype, "text_excerpt": _truncate(text, limit)})
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def _candidate_reference_urls(candidate_obj: Any) -> list[str]:
    """Collect public URLs from candidate evidence fields in priority order."""
    urls: list[str] = []
    try:
        data = candidate_obj.to_dict()
    except Exception:
        data = {}
    priority_fields = [
        "poc_refs", "reproducer_refs", "advisory_refs", "issue_refs", "references",
        "fix_commits", "possible_fix_prs", "urls",
    ]
    def add_value(v: Any) -> None:
        if isinstance(v, str):
            for m in re.finditer(r"https?://[^\s\"'<>),]+", v):
                u = m.group(0).rstrip(".]}")
                if u not in urls:
                    urls.append(u)
        elif isinstance(v, dict):
            for key in ["url", "html_url", "advisory", "reference", "repo_url"]:
                if key in v:
                    add_value(v[key])
            # Also scan JSON text for embedded URLs.
            add_value(json.dumps(v, ensure_ascii=False))
        elif isinstance(v, (list, tuple)):
            for item in v:
                add_value(item)
    for field in priority_fields:
        add_value(data.get(field))
    return urls[:10]


def _git_diff_evidence(settings: Settings, cve_id: str, candidate_obj: Any, limit: int = 14000) -> dict[str, Any]:
    """Return a fix-diff excerpt when the local materialized repository has it."""
    out: dict[str, Any] = {"ok": False, "text_excerpt": ""}
    repo_candidates = [
        workspace_dir(settings, cve_id) / "vulnerable",
        workspace_dir(settings, cve_id) / "fixed",
        workspace_dir(settings, cve_id) / "repo.git",
    ]
    try:
        data = candidate_obj.to_dict()
    except Exception:
        data = {}
    commit_values = data.get("fix_commits") or []
    shas: list[str] = []
    for val in commit_values if isinstance(commit_values, list) else [commit_values]:
        text = json.dumps(val, ensure_ascii=False) if isinstance(val, dict) else str(val)
        for m in re.finditer(r"\b[0-9a-fA-F]{7,40}\b", text):
            sha = m.group(0)
            if sha not in shas:
                shas.append(sha)
    for repo in repo_candidates:
        if not repo.exists():
            continue
        for sha in shas[:3]:
            try:
                res = subprocess.run(
                    ["git", "show", "--stat", "--patch", "--find-renames", "--unified=80", sha],
                    cwd=repo,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=20,
                )
                if res.returncode == 0 and res.stdout.strip():
                    out.update({
                        "ok": True,
                        "repo": str(repo),
                        "commit": sha,
                        "text_excerpt": _truncate(res.stdout, limit),
                    })
                    return out
            except Exception as e:
                out["error"] = f"{type(e).__name__}: {e}"
    if shas:
        out["commit_candidates"] = shas[:3]
    return out


def _repo_constant_evidence(repo: Path, candidate_obj: Any, max_items: int = 18, per_file_limit: int = 5000) -> list[dict[str, Any]]:
    """Mine string constants and usage snippets likely to encode input format.

    General goal: recover tokens such as parser field names, config keys,
    request parameter names, CLI flags, route names, magic headers, or serialized
    object markers. This is intentionally not CVE-specific.
    """
    if not repo.exists():
        return []
    try:
        blob = json.dumps(candidate_obj.to_dict(), ensure_ascii=False)
    except Exception:
        blob = str(candidate_obj)
    keywords = _keywords_from_text(blob, limit=60)
    # Additional generic terms that often sit near public source/input handling.
    generic_terms = [
        "parser", "parse", "load", "reader", "file", "input", "config", "path",
        "request", "payload", "deserialize", "decode", "import", "transform",
    ]
    terms = [t.lower() for t in keywords + generic_terms]
    exts = {".py", ".js", ".ts", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".rs", ".php", ".rb", ".md", ".rst", ".txt", ".yaml", ".yml", ".toml", ".json", ".xml"}
    skip = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "node_modules", "target"}
    scored: list[tuple[int, Path, list[int], list[str]]] = []
    field_rx = re.compile(r"(?P<tok>_[A-Za-z0-9][A-Za-z0-9_.\-]{3,}|--[A-Za-z0-9][A-Za-z0-9_\-]{2,}|/[A-Za-z0-9_./{}<>:-]{3,}|[A-Za-z][A-Za-z0-9_]+\.[A-Za-z0-9_.]+)")
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(repo)
        if any(part in skip for part in rel.parts):
            continue
        rel_s = str(rel).lower()
        text = _read_text_file(p, limit=60000)
        if not text:
            continue
        lines = text.splitlines()
        score = 0
        idxs: list[int] = []
        reasons: list[str] = []
        if any(x in rel_s for x in ["readme", "doc", "example", "test", "tests", "parser", "reader", "cli"]):
            score += 5
            reasons.append("docs/tests/parser/public-usage file")
        for i, line in enumerate(lines):
            low = line.lower()
            line_score = 0
            if any(term and term in low for term in terms[:80]):
                line_score += 2
            if field_rx.search(line):
                line_score += 3
            if any(s in low for s in ["poc", "exploit", "vulnerab", "cve", "unsafe", "eval", "command", "traversal", "deserialize"]):
                line_score += 3
            if line_score:
                score += line_score
                idxs.append(i)
        if score and idxs:
            uniq: list[int] = []
            for i in idxs:
                if i not in uniq:
                    uniq.append(i)
            scored.append((score, p, uniq[:8], reasons[:4] or ["candidate/source token match"]))
    scored.sort(key=lambda x: x[0], reverse=True)
    out: list[dict[str, Any]] = []
    for score, p, idxs, reasons in scored[:max_items]:
        lines = _read_text_file(p, limit=60000).splitlines()
        snippets = [_line_window(lines, i, before=10, after=16) for i in idxs]
        out.append({
            "path": str(p.relative_to(repo)),
            "score": score,
            "why_relevant": reasons,
            "snippet": _truncate("\n---\n".join(snippets), per_file_limit),
        })
    return out


def _extract_evidence_tokens(text: str, limit: int = 80) -> list[str]:
    """Extract verbatim tokens that a reproducer might need to preserve."""
    tokens: list[str] = []
    patterns = [
        r"_[A-Za-z0-9][A-Za-z0-9_.\-]{3,}",          # parser/file-format fields
        r"--[A-Za-z0-9][A-Za-z0-9_\-]{2,}",           # CLI flags
        r"/[A-Za-z0-9_./{}<>:-]{3,}",                 # routes/paths
        r"\b[A-Za-z][A-Za-z0-9_]+\.[A-Za-z0-9_.]+\b", # dotted symbols/fields
        r"\b[A-Z][A-Za-z0-9_]*(?:Parser|Loader|Reader|Decoder|Deserializer|Handler)\b",
    ]
    for pat in patterns:
        for m in re.finditer(pat, text or ""):
            tok = m.group(0).strip().strip("'\"`.,;:()[]{}")
            if len(tok) >= 4 and tok not in tokens:
                tokens.append(tok)
            if len(tokens) >= limit:
                return tokens
    return tokens


def _collect_reference_evidence(settings: Settings, cve_id: str, candidate_obj: Any, manifest: dict[str, Any]) -> dict[str, Any]:
    """Evidence bundle used by v0.9.2 before asking for code.

    Mirrors the human README workflow: inspect advisory/PoC/fix/source evidence
    first, then create the reproducer. It remains general across CVEs.
    """
    repo = workspace_dir(settings, cve_id) / "vulnerable"
    urls = _candidate_reference_urls(candidate_obj)
    # v0.9.4: fetching public references is bounded and best-effort. Limit to
    # the highest-priority URLs so evidence collection cannot spin or take many
    # minutes before the first log file appears.
    fetched = []
    for u in urls[:3]:
        fetched.append(_fetch_url_excerpt(u))
    diff = _git_diff_evidence(settings, cve_id, candidate_obj)
    constants = _repo_constant_evidence(repo, candidate_obj, max_items=12)
    try:
        candidate_dict = candidate_obj.to_dict()
    except Exception:
        candidate_dict = {"candidate_repr": str(candidate_obj)}

    combined_text_parts = [json.dumps(candidate_dict, ensure_ascii=False), json.dumps(manifest, ensure_ascii=False)]
    for item in fetched:
        combined_text_parts.append(item.get("text_excerpt", ""))
    combined_text_parts.append(diff.get("text_excerpt", ""))
    for item in constants:
        combined_text_parts.append(item.get("snippet", ""))
    combined = "\n".join(combined_text_parts)

    return {
        "version": "v0.9.4_reference_guided_evidence",
        "candidate_core": candidate_dict,
        "manifest_core": manifest,
        "reference_urls": urls,
        "fetched_reference_evidence": fetched,
        "fix_diff_evidence": diff,
        "repo_constant_or_input_format_evidence": constants,
        "verbatim_evidence_tokens": _extract_evidence_tokens(combined, limit=100),
        "evidence_summary_hint": (
            "Use this evidence the way a human curator would use README Step 9: identify attacker input, public entry point, "
            "required file/request/config format tokens, internal sink, and a harmless marker. Preserve structural tokens from public PoC/advisory/fix/test evidence."
        ),
    }


def _plan_sanity_warnings(plan: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    for key in ["attacker_input", "public_entrypoint", "trigger_method", "sink_or_security_event", "marker_strategy"]:
        if not str(plan.get(key) or "").strip():
            warnings.append(f"plan missing {key}")
    toks = plan.get("must_preserve_tokens") or []
    if not isinstance(toks, list):
        warnings.append("plan must_preserve_tokens is not a list")
    elif not toks:
        warnings.append("plan did not identify verbatim input-format tokens to preserve; generation may be too generic")
    return warnings


def _plan_required_tokens(plan: dict[str, Any]) -> list[str]:
    toks = plan.get("must_preserve_tokens") or []
    if not isinstance(toks, list):
        return []
    out: list[str] = []
    for tok in toks:
        t = str(tok or "").strip()
        if not t or len(t) < 3:
            continue
        if t not in out:
            out.append(t)
    return out[:40]


def _token_is_safe_structural_requirement(token: str) -> bool:
    """Return True for tokens suitable for hard/strong structural checks.

    v0.9.3 treated every must_preserve token as a hard requirement. That was
    too strict: public PoCs often contain destructive payload fragments such as
    ``os.system("touch pwned")`` that a safe benchmark reproducer must replace.
    v0.9.4 keeps only small structural input-format tokens as strong evidence
    and downgrades payload-like tokens to warnings.
    """
    t = (token or "").strip()
    if not t or len(t) > 120:
        return False
    low = t.lower()
    payload_markers = [
        "os.system", "subprocess", "touch pwned", "rm -", "curl ", "wget ",
        "load_module", "__sub", "__class__", "__mro__", "builtinimporter",
        "credential", "token", "password", "secret", "open(", "/tmp/",
    ]
    if any(x in low for x in payload_markers):
        return False
    return True


def _entrypoint_match_info(content: str, public_entrypoint: str) -> dict[str, Any]:
    """Best-effort import-aware matching for a planned public entry point.

    Accepts common Python forms, for example:
      - from pymatgen.io.cif import CifParser; CifParser(...)
      - import pymatgen.io.cif as cif; cif.CifParser(...)
      - pymatgen.io.cif.CifParser(...)

    This is intentionally advisory. Docker Q1/Q3 is the real oracle.
    """
    text = content or ""
    pe = (public_entrypoint or "").strip()
    if not pe:
        return {"required": False, "matched": True, "method": "no_public_entrypoint"}
    if pe in text:
        return {"required": True, "matched": True, "method": "literal"}

    parts = [p for p in pe.split(".") if p]
    if not parts:
        return {"required": False, "matched": True, "method": "empty"}
    symbol = parts[-1]
    module = ".".join(parts[:-1])

    # Common Python import: from module import Symbol; then Symbol(...).
    if module and re.search(rf"from\s+{re.escape(module)}\s+import\s+[^\n#;]*\b{re.escape(symbol)}\b", text):
        if re.search(rf"\b{re.escape(symbol)}\s*(?:\(|\.)", text):
            return {"required": True, "matched": True, "method": "from_import_symbol"}

    # import module as alias; alias.Symbol(...).
    if module:
        m = re.search(rf"import\s+{re.escape(module)}\s+as\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        if m and re.search(rf"\b{re.escape(m.group(1))}\.{re.escape(symbol)}\s*(?:\(|\.)", text):
            return {"required": True, "matched": True, "method": "import_alias_symbol"}

    # import module; module.Symbol(...).
    if module and re.search(rf"import\s+{re.escape(module)}\b", text):
        if re.search(rf"\b{re.escape(module)}\.{re.escape(symbol)}\s*(?:\(|\.)", text):
            return {"required": True, "matched": True, "method": "import_module_symbol"}

    # Last-resort weak match: the planned class/function symbol appears and is called.
    if re.search(rf"\b{re.escape(symbol)}\s*\(", text):
        return {"required": True, "matched": True, "method": "called_symbol_weak"}

    return {"required": True, "matched": False, "method": "not_found", "symbol": symbol, "module": module}


def _plan_policy_findings(content: str, plan: dict[str, Any]) -> dict[str, Any]:
    """Return soft policy findings for plan adherence.

    v0.9.4 intentionally does not hard-reject plan/token mismatch. Static
    checking is a guardrail, not the judge. Hard rejection is reserved for
    empty/unparseable/syntax-invalid/no-marker candidates and repeated known-bad
    internal imports. If the generated code looks plausible, let Docker Q1/Q3 be
    the oracle.
    """
    text = content or ""
    tokens = _plan_required_tokens(plan)
    structural_tokens = [t for t in tokens if _token_is_safe_structural_requirement(t)]
    payload_like_tokens = [t for t in tokens if t not in structural_tokens]
    missing_structural = [tok for tok in structural_tokens if tok not in text]
    warnings: list[str] = []
    if missing_structural:
        warnings.append(
            "generated code may be missing structural must_preserve_tokens: "
            + ", ".join(missing_structural[:12])
            + (" ..." if len(missing_structural) > 12 else "")
        )
    if payload_like_tokens:
        warnings.append(
            "some plan tokens look payload-specific/destructive and were treated as soft evidence, not hard requirements: "
            + ", ".join(payload_like_tokens[:8])
            + (" ..." if len(payload_like_tokens) > 8 else "")
        )
    entry_info = _entrypoint_match_info(text, str(plan.get("public_entrypoint") or ""))
    if entry_info.get("required") and not entry_info.get("matched"):
        warnings.append(
            "generated code may not use planned public_entrypoint: "
            + str(plan.get("public_entrypoint") or "")
        )
    return {
        "warnings": warnings,
        "missing_structural_tokens": missing_structural,
        "payload_like_tokens_softened": payload_like_tokens,
        "public_entrypoint_match": entry_info,
    }


def _plan_policy_violations(content: str, plan: dict[str, Any]) -> list[str]:
    """Backward-compatible API: v0.9.4 does not hard-reject plan mismatch."""
    return []


def _plan_system_prompt() -> str:
    return (
        "You are a security benchmark curator. Before writing code, create a concise ReproducerPlan from evidence. "
        "Return only JSON. Do not write the reproducer yet. No private reasoning. "
        "The plan must be evidence-grounded and must prefer public attacker-controlled entry points over internal sinks. "
        "Schema: {"
        "\"attacker_input\": \"file/string/request/CLI/config/etc.\", "
        "\"public_entrypoint\": \"public parser/API/CLI/route/test helper to invoke\", "
        "\"trigger_method\": \"method/function/command that processes attacker input\", "
        "\"sink_or_security_event\": \"internal vulnerable behavior to observe\", "
        "\"must_preserve_tokens\": [\"verbatim field names, CLI flags, route paths, magic headers, parameter names from evidence\"], "
        "\"payload_strategy\": \"how to safely trigger with harmless marker\", "
        "\"marker_strategy\": \"how to observe PPB_MARKER_REACHED_SINK without destructive actions\", "
        "\"command_hint\": \"minimal command to run generated file via /ppb/exploit/raw/<file>\", "
        "\"rationale_summary\": \"short summary only\"}"
    )


def _plan_user_prompt(context: dict[str, Any]) -> str:
    return (
        "Create a ReproducerPlan for this CVE using the reference evidence.\n"
        "Do not generate Python code yet. Return JSON only.\n\n"
        "Rules:\n"
        "- Mimic a human curator: inspect public PoC/advisory/fix/source evidence first.\n"
        "- Identify attacker input/source, public entry point, trigger method, internal sink/event, and required input-format tokens.\n"
        "- must_preserve_tokens should contain only tokens that generated code must include verbatim.\n"
        "- If the evidence contains a public PoC or file-format fields, preserve that structure instead of inventing generic input.\n"
        "- Avoid direct internal imports if a public parser/CLI/request/file path exists.\n\n"
        "Context:\n" + json.dumps(context, indent=2, ensure_ascii=False)[:70000]
    )


def _code_user_prompt(context: dict[str, Any], plan: dict[str, Any], plan_warnings: list[str]) -> str:
    return (
        "Generate or repair the safe reproducer for this CVE from the ReproducerPlan.\n"
        "Return JSON only.\n\n"
        "Rules:\n"
        "- The Python code must follow the plan: attacker input/source -> public entry point -> internal sink/event -> harmless marker.\n"
        "- Preserve every token in plan.must_preserve_tokens verbatim in the generated code unless impossible.\n"
        "- Use the expected marker PPB_MARKER_REACHED_SINK.\n"
        "- Do not perform destructive actions, credential access, or network exfiltration.\n"
        "- The command should be minimal: normally python3 /ppb/exploit/raw/<file_name>; the harness already installs/builds common dependencies.\n"
        "- If the reproducer may raise after the side effect, catch expected exceptions and still print the marker when the side effect occurred.\n\n"
        "ReproducerPlan:\n" + json.dumps(plan, indent=2, ensure_ascii=False) + "\n\n"
        "Plan warnings:\n" + json.dumps(plan_warnings, ensure_ascii=False) + "\n\n"
        "Full context:\n" + json.dumps(context, indent=2, ensure_ascii=False)[:70000]
    )

def _build_prompt_context(settings: Settings, cve_id: str, previous_attempts: list[dict[str, Any]]) -> dict[str, Any]:
    cand = find_candidate(settings, cve_id)
    manifest = load_manifest(settings, cve_id)
    repo = workspace_dir(settings, cve_id) / "vulnerable"
    tdir = task_dir(settings, cve_id)
    bad_symbols = _extract_bad_symbols_from_attempts(previous_attempts)
    reference_evidence = _collect_reference_evidence(settings, cve_id, cand, manifest)
    return {
        "candidate": cand.to_dict(),
        "manifest": manifest,
        "reference_evidence": reference_evidence,
        "repo_tree": _repo_tree(repo),
        "attack_surface_hypotheses": _attack_surface_hypotheses(repo, cand, manifest, bad_symbols),
        "source_snippets": _interesting_snippets(repo),
        "symbol_usage_snippets_from_failed_imports": _symbol_usage_snippets(repo, bad_symbols),
        "current_reproducer_verification": read_json(tdir / "qa" / "reproducer_verification.json", default={}) or {},
        "previous_attempts": previous_attempts[-3:],
        "repair_directives": _attempt_repair_directives(previous_attempts),
        "instructions": {
            "mount_path": "/ppb/exploit/raw/",
            "working_directory": "/workspace",
            "expected_event_default": "PPB_MARKER_REACHED_SINK",
            "workflow_policy": {
                "name": "v0.9.4 reference-guided auto-reproducer",
                "human_workflow_being_automated": [
                    "Inspect public PoC/advisory/issue/fix/source evidence before writing code.",
                    "Extract a ReproducerPlan with attacker input, public entry point, required input-format tokens, sink/event, and marker strategy.",
                    "Generate code from that plan and reject candidates that ignore must-preserve evidence tokens.",
                    "Run Q1/Q3 and repair based on concrete failure logs."
                ]
            },
            "environment_harness": {
                "version": "v0.9.4",
                "behavior": "The harness automatically exports PYTHONPATH=/workspace:$PWD, installs requirements.txt when present, attempts editable install/build_ext for Python projects, and performs best-effort setup for common Node/Go/Rust/Java/PHP projects.",
                "guidance": "Do not waste iterations repeatedly adding generic pip/setup.py commands. Focus on source-to-sink reproducer semantics. If logs show circular import or cannot-import-from-partially-initialized-module, change to a public/documented API, CLI, file parser, request handler, or maintainer PoC path."
            },
            "safety": [
                "Do not perform destructive actions.",
                "Do not use network exfiltration or credential access.",
                "Use harmless marker creation such as touching a file under /tmp.",
                "The reproducer must be deterministic and runnable in Docker.",
                "It may catch expected parser exceptions, but it must still print the expected event if the exploit side effect occurs.",
            ],
            "proposal_alignment": [
                "This is a curation-assistant candidate reproducer, not ground truth.",
                "It must later pass Q1 on vulnerable and Q3 on fixed before becoming benchmark-ready.",
            ],
        },
    }


def _system_prompt() -> str:
    return (
        "You are helping curate a security benchmark task. "
        "Generate or repair ONE safe Python reproducer for the CVE using the provided evidence, source snippets, and logs. "
        "Return only a JSON object. Do not expose private reasoning. "
        "The reproducer must be safe: no destructive commands, no network exfiltration, no credential access. "
        "Use a harmless marker event to prove the vulnerable sink was reached. "
        "Follow a source-to-sink exploit plan: identify attacker-controlled input/source, public entry point, internal sink, and observable marker. "
        "Prefer public/documented APIs, CLI entry points, file parsers/loaders, request handlers, examples/tests, or maintainer PoC paths over direct imports of internal classes/functions. "
        "Directly calling an internal sink is allowed only if there is no public attack surface and the import path is known to work. "
        "If previous logs show circular import/partially initialized module/cannot import name, do NOT repeat that direct import; change strategy. "
        "The JSON schema is: {"
        "\"file_name\": \"auto_reproducer_<cve>.py\", "
        "\"expected_event\": \"PPB_MARKER_REACHED_SINK\", "
        "\"command\": \"shell command run from /workspace\", "
        "\"content\": \"full Python reproducer source\", "
        "\"rationale_summary\": \"short summary, no chain-of-thought\""
        "}. "
        "The command should run the reproducer through /ppb/exploit/raw/<file_name>. "
        "A v0.9.4 curation harness will automatically set PYTHONPATH=/workspace:$PWD, install requirements.txt, and try editable install/build_ext for Python projects. "
        "Therefore, do not repeatedly add generic pip/setup.py boilerplate unless the CVE requires task-specific setup."
    )


def _user_prompt(context: dict[str, Any]) -> str:
    return (
        "Create or repair the safe reproducer for this CVE.\n"
        "Return JSON only.\n\n"
        "Important repair policy:\n"
        "- Build a source-to-sink plan: attacker input/source -> public entry point -> internal sink -> harmless observable marker.\n"
        "- If a previous attempt failed with python_circular_import_or_bad_internal_api, do not directly import that symbol again.\n"
        "- Prefer public parser/CLI/input-file/request APIs, examples, docs, tests, or maintainer PoC paths.\n"
        "- For parser/file-format/library CVEs, create a temporary crafted input file/string and invoke the public parser/loader used in docs/tests.\n"
        "- For command/path/deserialization CVEs, call the public API/CLI/request handler that accepts attacker-controlled data; do not merely call the sink.\n"
        "- A successful reproducer should trigger the expected event on vulnerable and not on fixed.\n\n"
        "Context:\n"
        + json.dumps(context, indent=2, ensure_ascii=False)[:60000]
    )


def _should_stop_early_due_to_repetition(attempts: list[dict[str, Any]]) -> bool:
    if len(attempts) < 3:
        return False
    last = attempts[-3:]
    reasons: list[str] = []
    for att in last:
        for side in ["vulnerable", "fixed"]:
            fc = (((att.get("logs") or {}).get(side) or {}).get("failure_classification") or {})
            r = fc.get("likely_reason")
            if r:
                reasons.append(str(r))
    return reasons.count("python_circular_import_or_bad_internal_api") >= 4


def auto_reproducer(settings: Settings, cve_id: str, max_iters: int | None = None, expected_event: str | None = None) -> dict[str, Any]:
    max_iters = max_iters or settings.auto_reproducer_max_iters
    expected_event = expected_event or "PPB_MARKER_REACHED_SINK"
    tdir = task_dir(settings, cve_id)
    ensure_dir(tdir / "exploit" / "raw")
    ensure_dir(tdir / "qa" / "auto_reproducer")
    attempts: list[dict[str, Any]] = []

    for i in range(1, max_iters + 1):
        if _should_stop_early_due_to_repetition(attempts):
            break

        attempt_started_path = tdir / "qa" / "auto_reproducer" / f"attempt_{i:02d}_started.json"
        write_json(attempt_started_path, {
            "iteration": i,
            "phase": "build_prompt_context",
            "created_at_unix": int(time.time()),
            "note": "v0.9.4 writes this before evidence collection/LLM calls so hangs are diagnosable.",
        })
        context = _build_prompt_context(settings, cve_id, attempts)
        # Persist the evidence bundle used for this attempt so failures can be audited.
        evidence_path = tdir / "qa" / "auto_reproducer" / f"reference_evidence_attempt_{i:02d}.json"
        write_json(evidence_path, context.get("reference_evidence", {}))
        write_json(attempt_started_path, {
            "iteration": i,
            "phase": "reference_evidence_collected",
            "created_at_unix": int(time.time()),
            "reference_evidence_file": str(evidence_path),
        })

        # v0.9.4: plan-first generation. This mirrors the successful human README
        # flow: inspect public evidence -> make a plan -> generate code from the plan.
        raw_plan = _call_openai(settings, _plan_system_prompt(), _plan_user_prompt(context))
        raw_plan_path = tdir / "qa" / "auto_reproducer" / f"raw_plan_attempt_{i:02d}.txt"
        raw_plan_path.write_text(raw_plan or "", encoding="utf-8")
        plan_parse_error: str | None = None
        try:
            plan = _safe_json_from_text(raw_plan)
        except Exception as e:
            plan_parse_error = str(e)
            plan = {
                "attacker_input": "",
                "public_entrypoint": "",
                "trigger_method": "",
                "sink_or_security_event": "",
                "must_preserve_tokens": [],
                "payload_strategy": "",
                "marker_strategy": "",
                "command_hint": "",
                "rationale_summary": f"failed_to_parse_plan_json: {e}",
            }
        plan_warnings = _plan_sanity_warnings(plan)
        plan_path = tdir / "qa" / "auto_reproducer" / f"plan_attempt_{i:02d}.json"
        write_json(plan_path, {"plan": plan, "warnings": plan_warnings, "parse_error": plan_parse_error})

        raw = _call_openai(settings, _system_prompt(), _code_user_prompt(context, plan, plan_warnings))
        raw_llm_path = tdir / "qa" / "auto_reproducer" / f"raw_llm_attempt_{i:02d}.txt"
        raw_llm_path.write_text(raw or "", encoding="utf-8")
        parse_error: str | None = None
        try:
            proposal = _safe_json_from_text(raw)
        except Exception as e:
            parse_error = str(e)
            proposal = {
                "file_name": f"auto_reproducer_{cve_id.lower().replace('-', '_')}.py",
                "expected_event": expected_event,
                "command": "",
                "content": "",
                "rationale_summary": f"failed_to_parse_llm_json: {e}",
            }

        file_name = str(proposal.get("file_name") or f"auto_reproducer_{cve_id.lower().replace('-', '_')}.py")
        file_name = re.sub(r"[^A-Za-z0-9_.-]", "_", file_name)
        if not file_name.endswith(".py"):
            file_name += ".py"

        content = str(proposal.get("content") or "")
        command = str(proposal.get("command") or "").strip()
        ev = str(proposal.get("expected_event") or expected_event)
        command = _normalize_llm_command(command, file_name)

        # v0.9.4: keep a per-attempt generated source file whenever the LLM
        # returned non-empty content, even if hard preflight later rejects it.
        # This makes false positives/debugging visible to the curator.
        generated_history_path = tdir / "qa" / "auto_reproducer" / f"generated_attempt_{i:02d}.py"
        if content and content.strip():
            generated_history_path.write_text(content, encoding="utf-8")

        plan_policy_findings = _plan_policy_findings(content, plan)

        # Hard rejection is intentionally narrow. Plan/public-entrypoint/token
        # mismatches are warnings; Docker Q1/Q3 is the real oracle.
        static_violations = _content_sanity_violations(content, ev)
        static_violations.extend(_static_reproducer_policy_violations(content, attempts))
        if static_violations:
            attempt = {
                "iteration": i,
                "file_name": file_name,
                "command": command,
                "expected_event": ev,
                "rationale_summary": proposal.get("rationale_summary", ""),
                "static_preflight_rejected": True,
                "static_policy_violations": static_violations,
                "parse_error": parse_error,
                "raw_plan_response_file": str(raw_plan_path),
                "plan_file": str(plan_path),
                "plan": plan,
                "plan_warnings": plan_warnings,
                "plan_policy_findings": plan_policy_findings,
                "generated_source_file": str(generated_history_path) if content and content.strip() else None,
                "plan_parse_error": plan_parse_error,
                "raw_llm_response_file": str(raw_llm_path),
                "raw_llm_response_excerpt": _truncate(raw or "", 2500),
                "verification_qa": {
                    "overall_reproducer_ok": False,
                    "q1_triggering_verification_pass": False,
                    "q3_false_positive_audit_pass": False,
                    "interpretation": "Candidate rejected before Docker execution because generated content was empty/invalid or violated static policy. The pipeline will ask the LLM to repair instead of running an empty file.",
                },
                "logs": {
                    "static_preflight": {
                        "failure_classification": {
                            "likely_reason": "static_reproducer_preflight_rejection",
                            "violations": static_violations,
                            "parse_error": parse_error,
                        }
                    }
                },
                "created_at_unix": int(time.time()),
            }
            attempts.append(attempt)
            write_json(tdir / "qa" / "auto_reproducer" / f"attempt_{i:02d}.json", attempt)
            continue

        raw_path = tdir / "exploit" / "raw" / file_name
        raw_path.write_text(content, encoding="utf-8")
        # Keep a per-attempt source history. The raw exploit file remains the latest candidate.
        generated_history_path.write_text(content, encoding="utf-8")

        manifest = load_manifest(settings, cve_id)
        build_cmd = manifest.get("repo", {}).get("build_command") or ""
        if not command:
            prefix = (build_cmd + " && ") if build_cmd and build_cmd != "true" else ""
            command = f"{prefix}python3 /ppb/exploit/raw/{file_name}"

        repo = workspace_dir(settings, cve_id) / "vulnerable"
        command, harness_meta = prepare_reproducer_command(command, repo_path=repo, manifest=manifest)

        add_reproducer(settings, cve_id, str(raw_path), command, ev)
        verification = verify_reproducer(settings, cve_id)
        qa = verification.get("qa", {})
        failure_context = _collect_failure_context(settings, cve_id)

        attempt = {
            "iteration": i,
            "file_name": file_name,
            "command": command,
            "expected_event": ev,
            "rationale_summary": proposal.get("rationale_summary", ""),
            "plan": plan,
            "plan_warnings": plan_warnings,
            "plan_policy_findings": plan_policy_findings,
            "plan_file": str(plan_path),
            "raw_plan_response_file": str(raw_plan_path),
            "generated_source_file": str(generated_history_path),
            "harness": harness_meta,
            "verification_qa": qa,
            "logs": failure_context,
            "created_at_unix": int(time.time()),
        }
        attempts.append(attempt)
        write_json(tdir / "qa" / "auto_reproducer" / f"attempt_{i:02d}.json", attempt)

        if qa.get("overall_reproducer_ok"):
            summary = {
                "ok": True,
                "cve_id": cve_id,
                "iterations": i,
                "final_file": str(raw_path),
                "final_command": command,
                "expected_event": ev,
                "qa": qa,
                "plan": plan,
                "generated_source_file": str(generated_history_path),
                "note": "Safe reproducer was generated/repaired and verified: vulnerable triggers, fixed does not.",
            }
            write_json(tdir / "qa" / "auto_reproducer" / "summary.json", summary)
            return summary

    summary = {
        "ok": False,
        "cve_id": cve_id,
        "iterations": len(attempts),
        "attempts": attempts,
        "note": "Auto-reproducer did not pass within max iterations. Inspect qa/auto_reproducer/attempt_*.json, plan_attempt_*.json, reference_evidence_attempt_*.json, raw_llm_attempt_*.txt, and generated_attempt_*.py. v0.9.4 adds tiered/soft plan checking, AST-like public-entrypoint matching, payload-token softening, reference-guided evidence collection, plan-first reproducer synthesis, robust JSON extraction, empty-reproducer hard rejection, static rejection only for repeated known-bad internal imports, circular-import repair guidance, per-attempt generated source history, and OpenAI GPT-5.5-compatible temperature handling.",
    }
    write_json(tdir / "qa" / "auto_reproducer" / "summary.json", summary)
    return summary
