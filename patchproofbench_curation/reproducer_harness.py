from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .environment import detect_build_environment

HARNESS_MARKER = "PPB_REPRODUCER_HARNESS_V0_9_4"
LEGACY_HARNESS_MARKERS = ["PPB_REPRODUCER_HARNESS_V0_8", "PPB_REPRODUCER_HARNESS_V0_8_1", "PPB_REPRODUCER_HARNESS_V0_9", "PPB_REPRODUCER_HARNESS_V0_9_2", HARNESS_MARKER]

_PY_MARKERS = ["requirements.txt", "setup.py", "pyproject.toml", "setup.cfg", "tox.ini"]
_NODE_MARKERS = ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"]
_GO_MARKERS = ["go.mod", "go.sum"]
_RUST_MARKERS = ["Cargo.toml", "Cargo.lock"]
_JAVA_MARKERS = ["pom.xml", "build.gradle", "gradlew", "settings.gradle"]
_PHP_MARKERS = ["composer.json", "composer.lock"]


def _has_any(repo: Path, names: list[str]) -> bool:
    return any((repo / name).exists() for name in names)


def command_looks_python(command: str) -> bool:
    c = (command or "").lower()
    return bool(re.search(r"(^|[;&|\s])python(?:3)?(\s|$)", c)) or ".py" in c


def command_looks_node(command: str) -> bool:
    c = (command or "").lower()
    return any(x in c for x in ["node ", "npm ", "yarn ", "pnpm ", ".js", ".ts"])


def _python_setup_block() -> str:
    # Generic Python harness for library/CLI CVEs.
    # It deliberately does not encode a specific CVE. It fixes the common case
    # where the reproducer is stored under /ppb/exploit/raw but the checked-out
    # project is mounted at /workspace.
    return r'''# Python project setup/import harness.
export PYTHONUNBUFFERED=1
export PIP_DISABLE_PIP_VERSION_CHECK=1
export PYTHONPATH="/workspace:$PWD:${PYTHONPATH:-}"
if command -v python3 >/dev/null 2>&1; then
  python3 -m pip install -U pip setuptools wheel cython >/tmp/ppb_pip_bootstrap.log 2>&1 || true
  if [ -f requirements.txt ]; then
    python3 -m pip install -r requirements.txt
  fi
  if [ -f pyproject.toml ] || [ -f setup.py ] || [ -f setup.cfg ]; then
    python3 -m pip install -e . --no-deps >/tmp/ppb_editable_install.log 2>&1 || true
  fi
  if [ -f setup.py ]; then
    python3 setup.py build_ext --inplace || true
  fi
fi'''


def _node_setup_block() -> str:
    return r'''# Node.js project setup harness.
if command -v npm >/dev/null 2>&1 && [ -f package.json ] && [ ! -d node_modules ]; then
  if [ -f package-lock.json ]; then
    npm ci || npm install
  else
    npm install
  fi
fi'''


def _go_setup_block() -> str:
    return r'''# Go project setup harness.
if command -v go >/dev/null 2>&1 && [ -f go.mod ]; then
  go mod download || true
fi'''


def _rust_setup_block() -> str:
    return r'''# Rust project setup harness.
if command -v cargo >/dev/null 2>&1 && [ -f Cargo.toml ]; then
  cargo fetch || true
fi'''


def _java_setup_block() -> str:
    return r'''# Java project setup harness.
if command -v mvn >/dev/null 2>&1 && [ -f pom.xml ]; then
  mvn -q -DskipTests dependency:go-offline || true
fi
if command -v gradle >/dev/null 2>&1 && { [ -f build.gradle ] || [ -f settings.gradle ]; }; then
  gradle --no-daemon dependencies >/tmp/ppb_gradle_dependencies.log 2>&1 || true
fi'''


def _php_setup_block() -> str:
    return r'''# PHP project setup harness.
if command -v composer >/dev/null 2>&1 && [ -f composer.json ] && [ ! -d vendor ]; then
  composer install --no-interaction || true
fi'''


def prepare_reproducer_command(
    command: str,
    repo_path: Path | None = None,
    manifest: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Wrap a reproducer command with a reusable environment setup harness.

    The wrapper is task-agnostic. It fixes common curation failures across
    Python/Node/Go/Rust/Java/PHP CVEs where the reproducer is mounted outside
    the repository but must import/run code from the materialized workspace.
    """
    command = (command or "").strip()
    if not command:
        return command, {"enabled": False, "reason": "empty_command"}
    if any(marker in command for marker in LEGACY_HARNESS_MARKERS):
        return command, {"enabled": False, "reason": "already_wrapped", "marker": HARNESS_MARKER}

    repo = repo_path.resolve() if repo_path else None
    benchmark_cwe = (manifest or {}).get("benchmark_cwe") if manifest else None
    language = (manifest or {}).get("language") if manifest else None
    detection = detect_build_environment(repo, benchmark_cwe, language) if repo and repo.exists() else None
    profile = detection.profile if detection else "generic"

    blocks: list[str] = []
    enabled_profiles: list[str] = []

    if profile == "python" or command_looks_python(command) or (repo and _has_any(repo, _PY_MARKERS)):
        blocks.append(_python_setup_block())
        enabled_profiles.append("python")

    if profile == "node" or command_looks_node(command) or (repo and _has_any(repo, _NODE_MARKERS)):
        blocks.append(_node_setup_block())
        enabled_profiles.append("node")

    if profile == "go" or (repo and _has_any(repo, _GO_MARKERS)):
        blocks.append(_go_setup_block())
        enabled_profiles.append("go")

    if profile == "rust" or (repo and _has_any(repo, _RUST_MARKERS)):
        blocks.append(_rust_setup_block())
        enabled_profiles.append("rust")

    if profile == "java" or (repo and _has_any(repo, _JAVA_MARKERS)):
        blocks.append(_java_setup_block())
        enabled_profiles.append("java")

    if profile == "php" or (repo and _has_any(repo, _PHP_MARKERS)):
        blocks.append(_php_setup_block())
        enabled_profiles.append("php")

    if not blocks:
        return command, {
            "enabled": False,
            "reason": "no_matching_harness_profile",
            "detected_profile": profile,
            "marker": HARNESS_MARKER,
        }

    wrapped = "\n".join([
        "set -e",
        f"# {HARNESS_MARKER}",
        *blocks,
        "# PPB_USER_REPRODUCER_COMMAND_BEGIN",
        command,
    ])
    return wrapped, {
        "enabled": True,
        "marker": HARNESS_MARKER,
        "detected_profile": profile,
        "enabled_profiles": enabled_profiles,
        "repo_path": str(repo) if repo else "",
    }


_MODULE_NOT_FOUND_RE = re.compile(
    r"ModuleNotFoundError:.*?No module named ['\"]([A-Za-z0-9_\.\-]+)['\"]",
    re.IGNORECASE | re.DOTALL,
)
_CANNOT_IMPORT_RE = re.compile(
    r"ImportError:.*?cannot import name ['\"]([A-Za-z0-9_\.\-]+)['\"](?:\s+from\s+(?:partially initialized module\s+)?['\"]?([A-Za-z0-9_\.\-]+))?",
    re.IGNORECASE | re.DOTALL,
)
_CIRCULAR_RE = re.compile(
    r"(?:partially initialized module|circular import)",
    re.IGNORECASE,
)


def classify_reproducer_failure(stdout: str, stderr: str) -> dict[str, Any]:
    """Return a coarse, machine-readable classification for repair prompts/logs.

    v0.9 separates genuine dependency/import-path failures from bad internal
    API choices such as circular imports. This prevents the LLM repair loop from
    repeatedly treating a class/function name as a missing Python module.
    """
    text = f"{stdout or ''}\n{stderr or ''}"
    lower = text.lower()

    missing_modules = [m for m in _MODULE_NOT_FOUND_RE.findall(text) if m]
    cannot_import = []
    for symbol, module in _CANNOT_IMPORT_RE.findall(text):
        cannot_import.append({"symbol": symbol, "module": (module or "").strip()})
    circular = bool(_CIRCULAR_RE.search(text))

    if circular:
        likely = "python_circular_import_or_bad_internal_api"
    elif missing_modules:
        likely = "python_import_path_or_dependency_failure"
    elif cannot_import:
        likely = "python_bad_import_or_version_mismatch"
    elif "command not found" in lower or "no such file or directory" in lower:
        likely = "missing_tool_or_file"
    elif "could not resolve" in lower or "temporary failure in name resolution" in lower:
        likely = "network_or_dependency_fetch_failure"
    elif "permission denied" in lower:
        likely = "permission_denied"
    elif "traceback" in lower:
        likely = "python_runtime_or_exploit_logic_failure"
    else:
        likely = "unknown_reproducer_failure"

    return {
        "likely_reason": likely,
        "missing_python_modules": sorted(set(missing_modules)),
        "cannot_import_symbols": cannot_import,
        "circular_import_detected": circular,
        "harness_marker": HARNESS_MARKER,
    }
