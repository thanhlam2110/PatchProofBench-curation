from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from .environment import MEMORY_SAFETY_CWES, CPP_LANGS, detect_build_environment, image_for_profile


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return float(raw)


def _str(name: str, default: str) -> str:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip()


@dataclass(frozen=True)
class Settings:
    root: Path
    crawl_output_dir: Path
    candidates_file: str
    curated_dir: Path
    workspaces_dir: Path
    finalized_tasks_dir: Path
    logs_dir: Path
    runner: str
    docker_image: str
    docker_python_image: str
    docker_cpp_asan_image: str
    docker_java_image: str
    docker_node_image: str
    docker_php_image: str
    docker_rust_image: str
    docker_go_image: str
    docker_image_cwe_map: dict[str, str]
    timeout_clone: int
    timeout_build: int
    timeout_reproducer: int
    timeout_regression: int
    timeout_command: int
    docker_network: str
    docker_fetch_network: str
    docker_build_network: str
    docker_reproducer_network: str
    docker_regression_network: str
    docker_memory: str
    docker_cpus: str
    default_build_command: str
    default_test_command: str
    default_reproducer_command: str
    default_expected_event: str
    qa_replay_count: int
    mutant_target: int
    min_mutant_jaccard: float
    openai_api_key: str
    openai_model: str
    openai_base_url: str
    openai_temperature: float
    openai_max_output_tokens: int
    auto_reproducer_max_iters: int

    @classmethod
    def load(cls) -> "Settings":
        load_dotenv()
        root = Path(os.getenv("PPB_ROOT", ".")).resolve()
        cwe_map_raw = os.getenv("PPB_DOCKER_IMAGE_CWE_MAP", "{}").strip() or "{}"
        try:
            cwe_map = json.loads(cwe_map_raw)
            if not isinstance(cwe_map, dict):
                cwe_map = {}
        except Exception:
            cwe_map = {}

        def p(name: str, default: str) -> Path:
            val = os.getenv(name, default)
            path = Path(val)
            return path if path.is_absolute() else (root / path).resolve()

        return cls(
            root=root,
            crawl_output_dir=p("PPB_CRAWL_OUTPUT_DIR", "../PatchProofBench-crawl-CVE-v2/output"),
            candidates_file=os.getenv("PPB_CANDIDATES_FILE", "selected_candidates.jsonl"),
            curated_dir=p("PPB_CURATED_DIR", "curation_tasks"),
            workspaces_dir=p("PPB_WORKSPACES_DIR", "workspaces"),
            finalized_tasks_dir=p("PPB_FINALIZED_TASKS_DIR", "finalized_tasks"),
            logs_dir=p("PPB_LOGS_DIR", "logs"),
            runner=os.getenv("PPB_RUNNER", "local").strip().lower(),
            docker_image=_str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04"),
            docker_python_image=_str("PPB_DOCKER_PYTHON_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_cpp_asan_image=_str("PPB_DOCKER_CPP_ASAN_IMAGE", "patchproofbench-cpp-asan:ubuntu22.04"),
            docker_java_image=_str("PPB_DOCKER_JAVA_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_node_image=_str("PPB_DOCKER_NODE_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_php_image=_str("PPB_DOCKER_PHP_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_rust_image=_str("PPB_DOCKER_RUST_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_go_image=_str("PPB_DOCKER_GO_IMAGE", _str("PPB_DOCKER_IMAGE", "patchproofbench-curation:ubuntu22.04")),
            docker_image_cwe_map={str(k): str(v) for k, v in cwe_map.items()},
            timeout_clone=_int("PPB_TIMEOUT_CLONE", 900),
            timeout_build=_int("PPB_TIMEOUT_BUILD", 1200),
            timeout_reproducer=_int("PPB_TIMEOUT_REPRODUCER", 120),
            timeout_regression=_int("PPB_TIMEOUT_REGRESSION", 1200),
            timeout_command=_int("PPB_TIMEOUT_COMMAND", 600),
            docker_network=os.getenv("PPB_DOCKER_NETWORK", "none"),
            docker_fetch_network=os.getenv("PPB_DOCKER_FETCH_NETWORK", os.getenv("PPB_DOCKER_MATERIALIZE_NETWORK", "bridge")),
            docker_build_network=os.getenv("PPB_DOCKER_BUILD_NETWORK", os.getenv("PPB_DOCKER_FETCH_NETWORK", "bridge")),
            docker_reproducer_network=os.getenv("PPB_DOCKER_REPRODUCER_NETWORK", "auto"),
            docker_regression_network=os.getenv("PPB_DOCKER_REGRESSION_NETWORK", os.getenv("PPB_DOCKER_NETWORK", "none")),
            docker_memory=os.getenv("PPB_DOCKER_MEMORY", "6g"),
            docker_cpus=os.getenv("PPB_DOCKER_CPUS", "2"),
            default_build_command=os.getenv("PPB_DEFAULT_BUILD_COMMAND", "true"),
            default_test_command=os.getenv("PPB_DEFAULT_TEST_COMMAND", "true"),
            default_reproducer_command=os.getenv("PPB_DEFAULT_REPRODUCER_COMMAND", ""),
            default_expected_event=os.getenv("PPB_DEFAULT_EXPECTED_EVENT", ""),
            qa_replay_count=_int("PPB_QA_REPLAY_COUNT", 3),
            mutant_target=_int("PPB_MUTANT_TARGET", 8),
            min_mutant_jaccard=_float("PPB_MIN_MUTANT_JACCARD", 0.4),
            openai_api_key=_str("OPENAI_API_KEY", ""),
            openai_model=_str("OPENAI_MODEL", "gpt-4o-mini"),
            openai_base_url=_str("OPENAI_BASE_URL", ""),
            openai_temperature=_float("OPENAI_TEMPERATURE", 0.0),
            openai_max_output_tokens=_int("OPENAI_MAX_OUTPUT_TOKENS", 4096),
            auto_reproducer_max_iters=_int("PPB_AUTO_REPRODUCER_MAX_ITERS", 5),
        )

    @property
    def candidates_path(self) -> Path:
        return self.crawl_output_dir / self.candidates_file

    def docker_image_for_cwe(self, benchmark_cwe: str | None, language: str | None = None, manifest_image: str | None = None) -> str:
        """Backward-compatible default selector. Prefer docker_image_for_task when a repo path is available."""
        if manifest_image and str(manifest_image).strip():
            return str(manifest_image).strip()

        cwe = (benchmark_cwe or "").strip()
        if cwe and cwe in self.docker_image_cwe_map:
            return self.docker_image_cwe_map[cwe]

        lang = (language or "").strip().lower()
        if lang in CPP_LANGS or cwe in MEMORY_SAFETY_CWES:
            return self.docker_cpp_asan_image
        if lang in {"java"}:
            return self.docker_java_image
        if lang in {"javascript", "js", "node"}:
            return self.docker_node_image
        if lang in {"php"}:
            return self.docker_php_image
        if lang in {"rust"}:
            return self.docker_rust_image
        if lang in {"go", "golang"}:
            return self.docker_go_image
        if lang in {"python", "py"}:
            return self.docker_python_image
        return self.docker_image

    def docker_image_for_task(
        self,
        benchmark_cwe: str | None,
        language: str | None = None,
        repo_path: Path | None = None,
        manifest_docker: dict | None = None,
    ) -> tuple[str, dict]:
        """Select a Docker image and return both image and selection metadata.

        Normal users do not need PPB_DOCKER_IMAGE_CWE_MAP. The map is only an
        advanced override. The normal path is: manifest manual/verified image,
        then build-system/language/CWE auto-detection, then generic fallback.
        """
        docker = manifest_docker or {}
        manifest_image = str(docker.get("image") or "").strip()
        selection_source = str(docker.get("selection_source") or "").strip()
        verified = bool(docker.get("verified"))

        if manifest_image and (verified or selection_source == "manual_override"):
            return manifest_image, {
                "image": manifest_image,
                "profile": docker.get("profile") or "manifest",
                "selection_source": "manifest_verified" if verified else "manual_override",
                "reason": docker.get("selection_reason") or selection_source or "manifest_image",
                "confidence": "high" if verified else "manual",
            }

        cwe = (benchmark_cwe or "").strip()
        if cwe and cwe in self.docker_image_cwe_map:
            image = self.docker_image_cwe_map[cwe]
            return image, {
                "image": image,
                "profile": "custom_cwe_override",
                "selection_source": "PPB_DOCKER_IMAGE_CWE_MAP",
                "reason": f"custom override for {cwe}",
                "confidence": "manual",
            }

        detection = detect_build_environment(repo_path, cwe, language) if repo_path and repo_path.exists() else None
        if detection:
            image = image_for_profile(self, detection.profile)
            meta = detection.to_dict()
            meta.update({"image": image, "selection_source": "auto_build_environment_detection"})
            return image, meta

        image = self.docker_image_for_cwe(cwe, language)
        return image, {
            "image": image,
            "profile": "default_cwe_language_rule",
            "selection_source": "auto_cwe_language_rule",
            "reason": "no repository path available for build-system detection",
            "confidence": "medium" if cwe or language else "low",
        }
