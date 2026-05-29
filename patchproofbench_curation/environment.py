from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


MEMORY_SAFETY_CWES = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-124",
    "CWE-125", "CWE-126", "CWE-127", "CWE-787", "CWE-788", "CWE-416",
}

CPP_LANGS = {"c", "c++", "cpp", "cxx", "cc"}


@dataclass
class BuildEnvDetection:
    profile: str = "generic"
    language: str = "unknown"
    build_systems: list[str] = field(default_factory=list)
    detected_files: list[str] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    reason: str = "fallback_generic"
    confidence: str = "low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "language": self.language,
            "build_systems": self.build_systems,
            "detected_files": self.detected_files,
            "required_tools": self.required_tools,
            "reason": self.reason,
            "confidence": self.confidence,
        }


def _exists(root: Path, name: str) -> bool:
    return (root / name).exists()


def _detect_files(root: Path, names: list[str]) -> list[str]:
    return [name for name in names if _exists(root, name)]


def detect_build_environment(repo: Path, benchmark_cwe: str | None = None, language_hint: str | None = None) -> BuildEnvDetection:
    """Infer the most likely build/runtime profile from repository files.

    This does not prove that the image is sufficient. It only selects a sensible
    first Docker image. verify-build remains the authoritative check.
    """
    repo = repo.resolve()
    cwe = (benchmark_cwe or "").strip()
    lang_hint = (language_hint or "").strip().lower()

    # C/C++ memory-safety tasks need ASan/Valgrind even if the language was not inferred.
    cpp_files = _detect_files(repo, ["CMakeLists.txt", "Makefile", "configure", "configure.ac", "meson.build"])
    if cwe in MEMORY_SAFETY_CWES or lang_hint in CPP_LANGS:
        return BuildEnvDetection(
            profile="cpp_asan",
            language="c/c++" if lang_hint in CPP_LANGS or cwe in MEMORY_SAFETY_CWES else lang_hint or "unknown",
            build_systems=["cmake/make/autotools/meson"] if cpp_files else ["c/c++-memory-safety"],
            detected_files=cpp_files,
            required_tools=["gcc", "g++", "clang", "make", "cmake", "valgrind"],
            reason="memory_safety_cwe_or_cpp_language",
            confidence="high" if cpp_files or cwe in MEMORY_SAFETY_CWES else "medium",
        )

    checks: list[tuple[str, str, list[str], list[str], list[str], str]] = [
        ("java", "java", ["pom.xml"], ["maven"], ["mvn", "java", "javac"], "detected_pom_xml"),
        ("java", "java", ["build.gradle", "gradlew", "settings.gradle"], ["gradle"], ["gradle", "java", "javac"], "detected_gradle_files"),
        ("node", "javascript", ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"], ["npm/yarn/pnpm"], ["node", "npm"], "detected_package_json"),
        ("php", "php", ["composer.json", "composer.lock"], ["composer"], ["php", "composer"], "detected_composer_json"),
        ("rust", "rust", ["Cargo.toml", "Cargo.lock"], ["cargo"], ["rustc", "cargo"], "detected_cargo_toml"),
        ("go", "go", ["go.mod", "go.sum"], ["go"], ["go"], "detected_go_mod"),
        ("python", "python", ["requirements.txt", "setup.py", "pyproject.toml", "setup.cfg", "tox.ini"], ["pip/pytest"], ["python", "pip", "pytest"], "detected_python_project_files"),
        ("cpp_asan", "c/c++", ["CMakeLists.txt", "Makefile", "configure", "configure.ac", "meson.build"], ["cmake/make/autotools/meson"], ["gcc", "g++", "clang", "make", "cmake", "valgrind"], "detected_cpp_build_files"),
    ]
    for profile, lang, markers, systems, tools, reason in checks:
        files = _detect_files(repo, markers)
        if files:
            return BuildEnvDetection(
                profile=profile,
                language=lang,
                build_systems=systems,
                detected_files=files,
                required_tools=tools,
                reason=reason,
                confidence="high",
            )

    if lang_hint in {"java", "javascript", "js", "node", "php", "rust", "go", "python"}:
        profile = "node" if lang_hint in {"javascript", "js", "node"} else lang_hint
        lang = "javascript" if profile == "node" else profile
        tools_by_profile = {
            "java": ["mvn", "gradle", "java", "javac"],
            "node": ["node", "npm"],
            "php": ["php", "composer"],
            "rust": ["rustc", "cargo"],
            "go": ["go"],
            "python": ["python", "pip", "pytest"],
        }
        return BuildEnvDetection(
            profile=profile,
            language=lang,
            build_systems=["language_hint"],
            detected_files=[],
            required_tools=tools_by_profile.get(profile, []),
            reason="language_hint",
            confidence="medium",
        )

    return BuildEnvDetection(
        profile="generic",
        language=lang_hint or "unknown",
        build_systems=[],
        detected_files=[],
        required_tools=["bash", "git", "python"],
        reason="fallback_generic_no_build_markers_detected",
        confidence="low",
    )


_MISSING_TOOL_PATTERNS: list[tuple[str, str]] = [
    ("python", r"python:?:?\s*(?:command not found|not found)|No such file or directory: 'python'"),
    ("python3", r"python3:?:?\s*(?:command not found|not found)|No such file or directory: 'python3'"),
    ("pip", r"pip:?:?\s*(?:command not found|not found)|No module named pip"),
    ("mvn", r"(?:mvn|maven):?\s*(?:command not found|not found)|No such file or directory: 'mvn'"),
    ("gradle", r"gradle:?\s*(?:command not found|not found)|No such file or directory: 'gradle'"),
    ("java", r"java:?\s*(?:command not found|not found)|No such file or directory: 'java'"),
    ("javac", r"javac:?\s*(?:command not found|not found)"),
    ("node", r"node:?\s*(?:command not found|not found)|No such file or directory: 'node'"),
    ("npm", r"npm:?\s*(?:command not found|not found)|No such file or directory: 'npm'"),
    ("yarn", r"yarn:?\s*(?:command not found|not found)"),
    ("pnpm", r"pnpm:?\s*(?:command not found|not found)"),
    ("php", r"php:?\s*(?:command not found|not found)|No such file or directory: 'php'"),
    ("composer", r"composer:?\s*(?:command not found|not found)|No such file or directory: 'composer'"),
    ("cargo", r"cargo:?\s*(?:command not found|not found)|No such file or directory: 'cargo'"),
    ("rustc", r"rustc:?\s*(?:command not found|not found)"),
    ("go", r"go:?\s*(?:command not found|not found)|No such file or directory: 'go'"),
    ("gcc", r"gcc:?\s*(?:command not found|not found)"),
    ("g++", r"g\+\+:?\s*(?:command not found|not found)"),
    ("clang", r"clang:?\s*(?:command not found|not found)"),
    ("make", r"make:?\s*(?:command not found|not found)"),
    ("cmake", r"cmake:?\s*(?:command not found|not found)"),
    ("valgrind", r"valgrind:?\s*(?:command not found|not found)"),
    ("pytest", r"pytest:?\s*(?:command not found|not found)|No module named pytest"),
]

_TOOL_TO_PROFILE = {
    "python": "python",
    "python3": "python",
    "pip": "python",
    "mvn": "java",
    "gradle": "java",
    "java": "java",
    "javac": "java",
    "node": "node",
    "npm": "node",
    "yarn": "node",
    "pnpm": "node",
    "php": "php",
    "composer": "php",
    "cargo": "rust",
    "rustc": "rust",
    "go": "go",
    "gcc": "cpp_asan",
    "g++": "cpp_asan",
    "clang": "cpp_asan",
    "make": "cpp_asan",
    "cmake": "cpp_asan",
    "valgrind": "cpp_asan",
    "pytest": "python",
}


def analyze_build_failure(stdout: str, stderr: str) -> dict[str, Any]:
    text = f"{stdout or ''}\n{stderr or ''}"
    missing: list[str] = []
    matched: list[dict[str, str]] = []
    for tool, pattern in _MISSING_TOOL_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            if tool not in missing:
                missing.append(tool)
            matched.append({"tool": tool, "pattern": pattern})

    profile_votes: dict[str, int] = {}
    for tool in missing:
        profile = _TOOL_TO_PROFILE.get(tool)
        if profile:
            profile_votes[profile] = profile_votes.get(profile, 0) + 1
    suggested_profile = None
    if profile_votes:
        suggested_profile = sorted(profile_votes.items(), key=lambda x: x[1], reverse=True)[0][0]

    missing_python_modules = sorted(set(re.findall(r"(?:ModuleNotFoundError: )?No module named ['\"]([^'\"]+)['\"]", text, flags=re.IGNORECASE)))
    dependency_failure = bool(re.search(r"No module named|ModuleNotFoundError|ImportError|Could not find artifact|Could not resolve|package .* not found", text, re.IGNORECASE))

    if missing:
        likely_reason = "missing_toolchain"
    elif missing_python_modules:
        likely_reason = "python_import_path_or_dependency_failure"
    elif dependency_failure:
        likely_reason = "missing_dependency_or_package"
    elif re.search(r"permission denied", text, re.IGNORECASE):
        likely_reason = "permission_denied"
    elif re.search(r"network is unreachable|temporary failure|could not resolve host|failed to fetch", text, re.IGNORECASE):
        likely_reason = "network_or_dependency_fetch_failure"
    else:
        likely_reason = "build_command_failed"

    return {
        "likely_reason": likely_reason,
        "missing_tools": missing,
        "matched_patterns": matched,
        "suggested_profile": suggested_profile,
        "dependency_failure_detected": dependency_failure,
        "missing_python_modules": missing_python_modules,
    }


def image_for_profile(settings: Any, profile: str) -> str:
    return {
        "generic": settings.docker_image,
        "python": settings.docker_python_image,
        "cpp_asan": settings.docker_cpp_asan_image,
        "java": settings.docker_java_image,
        "node": settings.docker_node_image,
        "php": settings.docker_php_image,
        "rust": settings.docker_rust_image,
        "go": settings.docker_go_image,
    }.get(profile, settings.docker_image)


def docker_image_digest(image: str) -> str | None:
    """Best-effort local image digest. May be None for locally-built, unpushed tags."""
    try:
        p = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{json .RepoDigests}}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if p.returncode != 0:
            return None
        raw = (p.stdout or "").strip()
        if not raw or raw == "null":
            return None
        import json
        arr = json.loads(raw)
        if isinstance(arr, list) and arr:
            return str(arr[0])
    except Exception:
        return None
    return None
