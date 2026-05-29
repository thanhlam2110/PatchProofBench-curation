from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .candidates import classify_curation_complexity, find_candidate, load_candidates, sort_for_smoke_testing
from .config import Settings
from .io_utils import ensure_dir, read_json, safe_task_id
from .auto_reproducer import auto_reproducer
from .task_ops import (
    add_reproducer,
    assign_difficulty,
    auto_materialize,
    compile_oracle,
    detect_environment,
    generate_gold_patch,
    generate_mutants,
    init_task,
    license_check,
    materialize,
    minimize_witness,
    package_task,
    qa,
    set_build,
    synthesize_postcondition,
    task_dir,
    verify_build,
    verify_reproducer,
)


def _settings() -> Settings:
    s = Settings.load()
    ensure_dir(s.curated_dir)
    ensure_dir(s.workspaces_dir)
    ensure_dir(s.finalized_tasks_dir)
    ensure_dir(s.logs_dir)
    return s


def cmd_candidates_list(args: argparse.Namespace) -> None:
    s = _settings()
    rows = load_candidates(s)
    if args.ready:
        rows = [r for r in rows if r.curation_status == "precurated_candidate_ready_for_reproducer_verification"]
    if args.smoke_first:
        rows = sort_for_smoke_testing(rows)
    if args.simple:
        rows = [r for r in rows if classify_curation_complexity(r)["tier"] == "smoke_test_candidate"]
    if args.defer_complex:
        rows = [r for r in rows if classify_curation_complexity(r)["tier"] != "defer_complex"]
    if args.complex:
        rows = [r for r in rows if classify_curation_complexity(r)["tier"] == "defer_complex"]
    rows = rows[: args.limit]
    for c in rows:
        cx = classify_curation_complexity(c)
        print(
            f"{c.cve_id}\t{c.benchmark_cwe}\tscore={c.candidate_score:.2f}"
            f"\tstatus={c.curation_status}\ttriage={cx['tier']}"
            f"\trepo={bool(c.github_repos)}\tfix={bool(c.fix_commits)}"
            f"\tpoc={bool(c.poc_refs or c.reproducer_refs)}\treasons={','.join(cx['reasons'])}"
        )


def cmd_candidates_show(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    cand = find_candidate(s, args.cve)
    print(json.dumps(cand.to_dict(), indent=2, ensure_ascii=False))


def cmd_init(args: argparse.Namespace) -> None:
    s = _settings()
    t = init_task(s, args.cve)
    print(f"Initialized task at {t}")


def cmd_materialize(args: argparse.Namespace) -> None:
    s = _settings()
    out = materialize(s, args.cve, repo_url=args.repo_url, vulnerable_ref=args.vulnerable_ref, fixed_ref=args.fixed_ref)
    print(f"Materialized workspace: {out['workspace']}")


def cmd_auto_materialize(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = auto_materialize(
        s,
        args.cve,
        repo_url=args.repo_url,
        fixed_ref=args.fixed_ref,
        vulnerable_ref=args.vulnerable_ref,
    )
    print(json.dumps({
        "workspace": out.get("workspace"),
        "auto_materialize_report": out.get("auto_materialize_report"),
    }, indent=2, ensure_ascii=False))


def cmd_detect_environment(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = detect_environment(s, args.cve, variant=args.variant)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_set_build(args: argparse.Namespace) -> None:
    s = _settings()
    set_build(s, args.cve, args.build_command, args.test_command, args.docker_image)
    print(f"Updated build/test config for {args.cve}")


def cmd_verify_build(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = verify_build(s, args.cve, variant=args.variant)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_add_reproducer(args: argparse.Namespace) -> None:
    s = _settings()
    add_reproducer(s, args.cve, args.path, args.command, args.expected_event or "")
    print(f"Added reproducer spec for {args.cve}")


def cmd_verify_reproducer(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = verify_reproducer(s, args.cve)
    print(json.dumps(out.get("qa", out), indent=2, ensure_ascii=False))


def cmd_auto_reproducer(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = auto_reproducer(
        s,
        args.cve,
        max_iters=args.max_iters,
        expected_event=args.expected_event,
    )
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_minimize_witness(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = minimize_witness(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_generate_mutants(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = generate_mutants(s, args.cve, args.n)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_synthesize_postcondition(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = synthesize_postcondition(s, args.cve, overwrite=args.overwrite)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_gold_patch(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = generate_gold_patch(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_assign_difficulty(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = assign_difficulty(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_license_check(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = license_check(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_compile_oracle(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = compile_oracle(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_qa(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out = qa(s, args.cve)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_package(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    out_dir = Path(args.out).resolve() if args.out else None
    out = package_task(s, args.cve, out_dir=out_dir)
    print(json.dumps(out, indent=2, ensure_ascii=False))


def cmd_status(args: argparse.Namespace) -> None:
    import json
    s = _settings()
    t = task_dir(s, args.cve)
    files = {
        "task_dir": str(t),
        "manifest": (t / "manifest.yaml").exists(),
        "candidate": (t / "candidate" / "candidate.json").exists(),
        "build_verification": (t / "qa" / "build_verification.json").exists(),
        "reproducer_verification": (t / "qa" / "reproducer_verification.json").exists(),
        "witness_spec": (t / "exploit" / "witness" / "witness_spec.json").exists(),
        "mutant_manifest": (t / "mutants" / "mutant_manifest.yaml").exists(),
        "postconditions": (t / "postconditions" / "phi_block.spdsl").exists(),
        "gold_patch": (t / "gold_patch" / "gold.patch").exists(),
        "oracle_spec": (t / "oracle" / "oracle_spec.json").exists(),
        "hashes": (t / "hashes.json").exists(),
        "qa_report": (t / "qa" / "qa_report.json").exists(),
    }
    print(json.dumps(files, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchproofbench-curation", description="PatchProofBench curation layer: convert crawl candidates into core-compatible benchmark tasks.")
    sub = p.add_subparsers(required=True)

    cands = sub.add_parser("candidates", help="Inspect candidates from PatchProofBench-crawl-CVE-v2 output")
    csub = cands.add_subparsers(required=True)
    ls = csub.add_parser("list")
    ls.add_argument("--limit", type=int, default=20)
    ls.add_argument("--ready", action="store_true")
    ls.add_argument("--smoke-first", action="store_true", help="Sort easy-to-curate library/CLI-like candidates first")
    ls.add_argument("--simple", action="store_true", help="Show only candidates recommended for first pipeline smoke tests")
    ls.add_argument("--defer-complex", action="store_true", help="Hide bot/service/browser/database-style candidates that need custom harnesses")
    ls.add_argument("--complex", action="store_true", help="Show only candidates that should be deferred until the pipeline is stable")
    ls.set_defaults(func=cmd_candidates_list)
    show = csub.add_parser("show")
    show.add_argument("--cve", required=True)
    show.set_defaults(func=cmd_candidates_show)

    init = sub.add_parser("init-task")
    init.add_argument("--cve", required=True)
    init.set_defaults(func=cmd_init)

    mat = sub.add_parser("materialize", help="Clone/check out repository snapshots using explicit refs")
    mat.add_argument("--cve", required=True)
    mat.add_argument("--repo-url")
    mat.add_argument("--vulnerable-ref")
    mat.add_argument("--fixed-ref")
    mat.set_defaults(func=cmd_materialize)

    amat = sub.add_parser("auto-materialize", help="Infer repo-url, fixed-ref, and vulnerable-ref from crawler evidence, then materialize")
    amat.add_argument("--cve", required=True)
    amat.add_argument("--repo-url", help="Optional override if crawler picked the wrong repo")
    amat.add_argument("--fixed-ref", help="Optional override if crawler did not find the fixing commit")
    amat.add_argument("--vulnerable-ref", help="Optional override; otherwise the first parent of fixed-ref is used")
    amat.set_defaults(func=cmd_auto_materialize)

    de = sub.add_parser("detect-environment", help="Auto-detect build system/language and select Docker image without manual CWE map")
    de.add_argument("--cve", required=True)
    de.add_argument("--variant", choices=["vulnerable", "fixed"], default="vulnerable")
    de.set_defaults(func=cmd_detect_environment)

    sb = sub.add_parser("set-build")
    sb.add_argument("--cve", required=True)
    sb.add_argument("--build-command")
    sb.add_argument("--test-command")
    sb.add_argument("--docker-image")
    sb.set_defaults(func=cmd_set_build)

    vb = sub.add_parser("verify-build")
    vb.add_argument("--cve", required=True)
    vb.add_argument("--variant", choices=["all", "vulnerable", "fixed"], default="all")
    vb.set_defaults(func=cmd_verify_build)

    ar = sub.add_parser("add-reproducer")
    ar.add_argument("--cve", required=True)
    ar.add_argument("--path", help="Optional local PoC/input file to copy into exploit/raw")
    ar.add_argument("--command", required=True, help="Command to run from repository root")
    ar.add_argument("--expected-event", default="", help="Marker/tag expected in stdout/stderr to indicate exploit event")
    ar.set_defaults(func=cmd_add_reproducer)

    vr = sub.add_parser("verify-reproducer")
    vr.add_argument("--cve", required=True)
    vr.set_defaults(func=cmd_verify_reproducer)

    auto = sub.add_parser("auto-reproducer", help="Use OpenAI to generate/repair a safe reproducer, run it, feed logs back, and iterate until Q1/Q3 pass or max iterations is reached")
    auto.add_argument("--cve", required=True)
    auto.add_argument("--max-iters", type=int, default=None)
    auto.add_argument("--expected-event", default="PPB_MARKER_REACHED_SINK")
    auto.set_defaults(func=cmd_auto_reproducer)

    mw = sub.add_parser("minimize-witness")
    mw.add_argument("--cve", required=True)
    mw.set_defaults(func=cmd_minimize_witness)

    gm = sub.add_parser("generate-mutants")
    gm.add_argument("--cve", required=True)
    gm.add_argument("--n", type=int, default=None)
    gm.set_defaults(func=cmd_generate_mutants)

    sp = sub.add_parser("synthesize-postcondition")
    sp.add_argument("--cve", required=True)
    sp.add_argument("--overwrite", action="store_true")
    sp.set_defaults(func=cmd_synthesize_postcondition)

    gp = sub.add_parser("gold-patch")
    gp.add_argument("--cve", required=True)
    gp.set_defaults(func=cmd_gold_patch)

    ad = sub.add_parser("assign-difficulty")
    ad.add_argument("--cve", required=True)
    ad.set_defaults(func=cmd_assign_difficulty)

    lc = sub.add_parser("license-check")
    lc.add_argument("--cve", required=True)
    lc.set_defaults(func=cmd_license_check)

    co = sub.add_parser("compile-oracle")
    co.add_argument("--cve", required=True)
    co.set_defaults(func=cmd_compile_oracle)

    q = sub.add_parser("qa")
    q.add_argument("--cve", required=True)
    q.set_defaults(func=cmd_qa)

    pkg = sub.add_parser("package-task")
    pkg.add_argument("--cve", required=True)
    pkg.add_argument("--out")
    pkg.set_defaults(func=cmd_package)

    st = sub.add_parser("status")
    st.add_argument("--cve", required=True)
    st.set_defaults(func=cmd_status)

    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
