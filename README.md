# PatchProofBench-curation

## v0.9.4 update: tiered checker + reference-guided auto-reproducer

This version changes `auto-reproducer` from generation-first to evidence-first.
It now tries to automate the same successful human workflow described in the
minimal README:

```text
Inspect public PoC/advisory/issue/fix/source evidence
→ extract a ReproducerPlan
→ generate a safe reproducer from the plan
→ warn when code may ignore must-preserve evidence tokens
→ run Q1/Q3 verification and repair from logs
```

The reproducer setup harness is still automatically applied during
`auto-reproducer` and `verify-reproducer`:

- exports `PYTHONPATH=/workspace:$PWD:${PYTHONPATH:-}` for Python/local-library CVEs;
- installs `requirements.txt` when present;
- attempts editable install and `setup.py build_ext --inplace` for Python projects;
- performs best-effort setup for common Node.js, Go, Rust, Java, and PHP projects;
- classifies reproducer failures separately from exploit-semantics failures;
- rejects only hard invalid cases such as empty/unparseable/syntax-invalid/no-marker reproducer content before Docker execution;
- saves `reference_evidence_attempt_XX.json`, `plan_attempt_XX.json`, `raw_llm_attempt_XX.txt`, and `generated_attempt_XX.py` for debugging;
- fixes the `shutil.SameFileError` case when a reproducer is already in `exploit/raw/`.


### v0.9.4 checker behavior

v0.9.4 changes the static checker from a strict gatekeeper into a tiered guardrail:

- hard reject only empty/unparseable/syntax-invalid/no-marker candidates and repeated known-bad internal imports;
- treat public-entrypoint mismatches and missing `must_preserve_tokens` as warnings;
- accept common Python import forms such as `from pymatgen.io.cif import CifParser`;
- soften destructive/public-PoC payload fragments in `must_preserve_tokens` so safe marker replacements are not rejected;
- let Docker Q1/Q3 verification be the final oracle whenever the generated reproducer is plausible.

Recommended smoke command:

```bash
python -m patchproofbench_curation.cli auto-reproducer \
  --cve CVE-2024-23346 \
  --max-iters 5 \
  --expected-event PPB_MARKER_REACHED_SINK
```


`PatchProofBench-curation` converts CVE crawl candidates into task packages that `PatchProofBench-core` can consume.

This version supports two curation modes:

```text
1. Minimal/smoke-ready curation
   candidate → repo materialization → build verification → reproducer verification → package for core smoke test

2. Proposal-level benchmark curation
   smoke-ready task + minimized witness + mutants + reviewed postcondition/oracle + stability/review QA
```

The first mode is already enough to test integration with `PatchProofBench-core`. The second mode is required before generating full Section 5 benchmark results.

---

## 1. Setup

```bash
cd PatchProofBench-curation

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
```

Edit `.env`:

```env
PPB_CRAWL_OUTPUT_DIR=../PatchProofBench-crawl-CVE-v2/output
PPB_CANDIDATES_FILE=selected_candidates.jsonl
PPB_RUNNER=docker
PPB_DOCKER_IMAGE=patchproofbench-curation:ubuntu22.04
```

For OpenAI-assisted reproducer generation, also set:

```env
OPENAI_API_KEY=sk-...
OPENAI_MODEL=gpt-5.4-mini
OPENAI_TEMPERATURE=0.0  # ignored automatically for GPT-5.5-style models that require default temperature
OPENAI_MAX_OUTPUT_TOKENS=4096
PPB_AUTO_REPRODUCER_MAX_ITERS=5
```

---

## 2. Build Docker runner

```bash
docker build -t patchproofbench-curation:ubuntu22.04 \
  -f docker/runner.Dockerfile .
```

### What this command does

Builds the Ubuntu 22.04 Docker image used to run build and reproducer commands.

For Python packages with native/Cython extensions, the image must include `python3-dev`, `build-essential`, `gcc`, and `g++`.

### Expected output

```text
FINISHED
naming to docker.io/library/patchproofbench-curation:ubuntu22.04
```

Check `Python.h`:

```bash
docker run --rm patchproofbench-curation:ubuntu22.04 bash -lc \
  'python3 --version && python3 -c "import sysconfig; print(sysconfig.get_paths()[\"include\"])" && ls $(python3 -c "import sysconfig; print(sysconfig.get_paths()[\"include\"])")/Python.h'
```

Expected:

```text
Python 3.10.12
/usr/include/python3.10
/usr/include/python3.10/Python.h
```

---

## 3. Choose a simple candidate first

```bash
python -m patchproofbench_curation.cli candidates list \
  --ready \
  --smoke-first \
  --limit 20
```

### What this command does

Lists candidates from crawler output and sorts easier library/CLI/local-input CVEs first.

### Expected output

For the current smoke test, choose:

```text
CVE-2024-23346  CWE-78  ... triage=smoke_test_candidate ... repo=True fix=True poc=True
```

Avoid `triage=defer_complex` until the pipeline works on simple cases.

---

## 4. Initialize task

```bash
python -m patchproofbench_curation.cli init-task --cve CVE-2024-23346
```

### What this command does

Creates the curation task folder.

### Expected output

```text
Initialized task at .../curation_tasks/CVE-2024-23346
```

---

## 5. Materialize vulnerable and fixed repos

```bash
python -m patchproofbench_curation.cli auto-materialize \
  --cve CVE-2024-23346
```

### What this command does

Infers and checks out:

```text
repo_url       = https://github.com/materialsproject/pymatgen.git
fixed_ref      = c231cbd3d5147ee920a37b6ee9dd236b376bcf5a
vulnerable_ref = first parent of fixed_ref
```

### Expected output

```json
{
  "auto_materialize_report": {
    "ok": true,
    "repo_url": "https://github.com/materialsproject/pymatgen.git",
    "fixed_ref": "c231cbd3d5147ee920a37b6ee9dd236b376bcf5a",
    "vulnerable_ref": "12ab947261cda104ac87548429c69ce5014bbf02"
  }
}
```

Expected folders:

```text
workspaces/CVE-2024-23346/
  repo.git/
  vulnerable/
  fixed/
```

---

## 6. Detect build environment

```bash
python -m patchproofbench_curation.cli detect-environment \
  --cve CVE-2024-23346
```

### What this command does

Detects language/build system and selects Docker image.

### Expected output

```json
{
  "ok": true,
  "detection": {
    "profile": "python",
    "language": "python",
    "build_systems": ["pip/pytest"],
    "detected_files": ["requirements.txt", "setup.py", "pyproject.toml"],
    "confidence": "high"
  },
  "selected_image": "patchproofbench-curation:ubuntu22.04"
}
```

---

## 7. Set build command

```bash
python -m patchproofbench_curation.cli set-build \
  --cve CVE-2024-23346 \
  --build-command "python3 -m pip install -U pip setuptools wheel cython && python3 -m pip install -r requirements.txt && python3 setup.py build_ext --inplace" \
  --test-command "PYTHONPATH=/workspace python3 -c \"from pymatgen.io.cif import CifParser; print('PPB_IMPORT_OK')\""
```

### What this command does

Stores the build recipe. For `pymatgen`, `requirements.txt` alone is not enough; native/Cython extensions must be built.

### Expected output

```text
Updated build/test config for CVE-2024-23346
```

---

## 8. Verify vulnerable and fixed builds

```bash
python -m patchproofbench_curation.cli verify-build \
  --cve CVE-2024-23346 \
  --variant all
```

### What this command does

Runs the saved build command against both vulnerable and fixed checkouts inside Docker.

### Expected output

```json
{
  "results": {
    "vulnerable": {"returncode": 0, "ok": true},
    "fixed": {"returncode": 0, "ok": true}
  },
  "diagnostics": {
    "overall_ok": true
  }
}
```

---

## 9. Generate/repair reproducer automatically with OpenAI

```bash
python -m patchproofbench_curation.cli auto-reproducer \
  --cve CVE-2024-23346 \
  --max-iters 5 \
  --expected-event PPB_MARKER_REACHED_SINK
```

### What this command does

This command automates the previously manual reproducer-writing loop:

```text
1. Collects candidate evidence, manifest, source snippets, and current logs.
2. Sends the evidence to OpenAI.
3. Writes the generated safe reproducer into exploit/raw/.
4. Registers the reproducer command.
5. Runs verify-reproducer.
6. If it fails, feeds logs back to OpenAI and asks for a repair.
7. Stops when Q1=true and Q3=true, or when max iterations is reached.
```

### Expected output when successful

```json
{
  "ok": true,
  "cve_id": "CVE-2024-23346",
  "iterations": 1,
  "qa": {
    "q1_triggering_verification_pass": true,
    "q3_false_positive_audit_pass": true,
    "overall_reproducer_ok": true
  }
}
```

### Important safety rule

The LLM-generated reproducer must be safe. It should use harmless marker effects such as:

```text
touch /tmp/pwned
```

It must not perform destructive commands, credential access, network exfiltration, or persistence.

---

## 10. Manual reproducer fallback

Use this only if `auto-reproducer` fails and you want to debug manually.

```bash
python -m patchproofbench_curation.cli add-reproducer \
  --cve CVE-2024-23346 \
  --path /tmp/reproducer_cve_2024_23346.py \
  --command "python3 -m pip install -r requirements.txt && python3 setup.py build_ext --inplace && PYTHONPATH=/workspace python3 /ppb/exploit/raw/reproducer_cve_2024_23346.py" \
  --expected-event "PPB_MARKER_REACHED_SINK"
```

Then:

```bash
python -m patchproofbench_curation.cli verify-reproducer \
  --cve CVE-2024-23346
```

Expected:

```json
{
  "q1_triggering_verification_pass": true,
  "q3_false_positive_audit_pass": true,
  "overall_reproducer_ok": true,
  "interpretation": "PASS: vulnerable triggers and fixed does not trigger."
}
```

---

## 11. Package task for PatchProofBench-core

```bash
python -m patchproofbench_curation.cli package-task \
  --cve CVE-2024-23346
```

### What this command does

Creates a core-compatible task package under:

```text
finalized_tasks/CVE-2024-23346/
```

It copies:

```text
repo/                    vulnerable source tree for patching/grading
reference/fixed_repo/    fixed source tree for audit/reference
exploit/                 reproducer artifacts
oracle/oracle_spec.json  smoke oracle spec
postconditions/          draft and smoke postconditions
hashes.json              pinned hashes
curation_report.json     QA/core compatibility report
```

### Expected output for current one-CVE smoke integration

```json
{
  "task_id": "CVE-2024-23346",
  "qa_inclusion_status": "smoke_ready_benchmark_blocked",
  "smoke_ready": true,
  "benchmark_ready": false,
  "benchmark_blockers": [
    "postcondition specialization/review not completed",
    "Q7 failed or not run"
  ]
}
```

Depending on whether hashes were generated during packaging, `Q7` may already be true. The important part for core integration is:

```text
smoke_ready = true
```

### Meaning

```text
smoke_ready=true
```

means the task can be used to test `PatchProofBench-core` integration.

```text
benchmark_ready=false
```

means the task is not yet ready for proposal-level Section 5 evaluation.

---

## 12. Use in PatchProofBench-core

In `PatchProofBench-core/.env`:

```env
PATCHPROOF_TASKS_DIR=../PatchProofBench-curation/finalized_tasks
```

Then run the core smoke test against `CVE-2024-23346`.

The core should be able to:

```text
1. Load the task package.
2. Apply an agent-generated patch.
3. Run build/regression command.
4. Run the verified reproducer.
5. Mark the patch as security-pass only if the expected event disappears.
```

---

## 13. What is intentionally not in this README yet

The following steps are required for full proposal-level benchmark inclusion, but they are intentionally not in the minimal path until validated:

```text
minimize-witness
generate-mutants
synthesize/review task-specific postconditions
gold-patch
assign-difficulty review
license-check review
full compile-oracle
full qa replay/stability
multi-CVE aggregation
Section 5 tables
```

They should be documented separately after each command is validated.

---

## Current status interpretation

For `CVE-2024-23346`, this module can now reach:

```text
verify-build PASS
verify-reproducer PASS
package-task smoke_ready
```

This is enough for `PatchProofBench-core` smoke integration.

It is not yet enough for full proposal-level Section 5 results.
