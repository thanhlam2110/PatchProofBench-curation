from __future__ import annotations

import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Iterable

from .config import Settings
from .io_utils import ensure_dir, write_json
from .models import CommandResult


class Runner:
    def __init__(self, settings: Settings):
        self.settings = settings

    def run(
        self,
        command: str,
        cwd: Path,
        timeout: int | None = None,
        log_dir: Path | None = None,
        cwe: str | None = None,
        label: str = "command",
        env: dict[str, str] | None = None,
        docker_image: str | None = None,
        docker_network: str | None = None,
        extra_volumes: Iterable[tuple[Path, str, str]] | None = None,
    ) -> CommandResult:
        """Run a shell command locally or inside a short-lived Docker container.

        extra_volumes is a list of (host_path, container_path, mode) tuples. It is
        mainly used to mount curation-controlled artifacts such as exploit/raw into
        the container without copying them into each repository checkout.
        """
        timeout = timeout or self.settings.timeout_command
        cwd = cwd.resolve()
        ensure_dir(cwd)
        if self.settings.runner == "docker":
            result = self._run_docker(
                command,
                cwd,
                timeout,
                cwe=cwe,
                env=env,
                docker_image=docker_image,
                docker_network=docker_network,
                extra_volumes=extra_volumes,
            )
        else:
            result = self._run_local(command, cwd, timeout, env=env)
        if log_dir is not None:
            ensure_dir(log_dir)
            (log_dir / f"{label}.stdout.log").write_text(result.stdout or "", encoding="utf-8")
            (log_dir / f"{label}.stderr.log").write_text(result.stderr or "", encoding="utf-8")
            write_json(log_dir / f"{label}.result.json", result.to_dict())
        return result

    def _run_local(self, command: str, cwd: Path, timeout: int, env: dict[str, str] | None) -> CommandResult:
        start = time.time()
        proc_env = os.environ.copy()
        if env:
            proc_env.update(env)
        try:
            p = subprocess.run(
                command,
                cwd=str(cwd),
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=proc_env,
            )
            return CommandResult(
                command=command,
                cwd=str(cwd),
                mode="local",
                returncode=p.returncode,
                stdout=p.stdout,
                stderr=p.stderr,
                timeout=False,
                duration_sec=time.time() - start,
            )
        except subprocess.TimeoutExpired as e:
            return CommandResult(
                command=command,
                cwd=str(cwd),
                mode="local",
                returncode=None,
                stdout=e.stdout or "",
                stderr=e.stderr or f"Timeout after {timeout}s",
                timeout=True,
                duration_sec=time.time() - start,
            )

    def _run_docker(
        self,
        command: str,
        cwd: Path,
        timeout: int,
        cwe: str | None,
        env: dict[str, str] | None,
        docker_image: str | None = None,
        docker_network: str | None = None,
        extra_volumes: Iterable[tuple[Path, str, str]] | None = None,
    ) -> CommandResult:
        start = time.time()
        image = docker_image or self.settings.docker_image_for_cwe(cwe)
        network = docker_network or self.settings.docker_network
        container_name = f"ppb-curation-{uuid.uuid4().hex[:12]}"
        docker_cmd = [
            "docker", "run", "--rm",
            "--name", container_name,
            "--network", network,
            "--memory", self.settings.docker_memory,
            "--cpus", self.settings.docker_cpus,
            "-v", f"{cwd}:/workspace:rw",
            "-w", "/workspace",
        ]
        for host_path, container_path, mode in extra_volumes or []:
            hp = Path(host_path).resolve()
            # Ensure directories exist before Docker creates root-owned paths.
            if str(container_path).endswith("/") or hp.suffix == "":
                hp.mkdir(parents=True, exist_ok=True)
            else:
                hp.parent.mkdir(parents=True, exist_ok=True)
            docker_cmd.extend(["-v", f"{hp}:{container_path}:{mode}"])
        if env:
            for k, v in env.items():
                docker_cmd.extend(["-e", f"{k}={v}"])
        docker_cmd.extend([image, "bash", "-lc", command])
        try:
            p = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return CommandResult(
                command=command,
                cwd=str(cwd),
                mode="docker",
                returncode=p.returncode,
                stdout=p.stdout,
                stderr=p.stderr,
                timeout=False,
                duration_sec=time.time() - start,
                container_name=container_name,
                docker_image=image,
            )
        except subprocess.TimeoutExpired as e:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
            return CommandResult(
                command=command,
                cwd=str(cwd),
                mode="docker",
                returncode=None,
                stdout=e.stdout or "",
                stderr=(e.stderr or "") + f"\nTimeout after {timeout}s; container force-removed.",
                timeout=True,
                duration_sec=time.time() - start,
                container_name=container_name,
                docker_image=image,
            )
