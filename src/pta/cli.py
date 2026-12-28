"""Command-line entry point: `pta <command>`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from pta import __version__
from pta.cage import (
    REGISTRY,
    AuditError,
    AuditLog,
    CageExecutor,
    registry_fingerprint,
    verify_chain,
)
from pta.cage.executor import ProcResult, interruptible_runner, subprocess_runner
from pta.cage.policy import PACES
from pta.config import RunConfig, load_config

PACE_NAMES = tuple(PACES)

KUSTO_URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")
OLLAMA_URL = os.environ.get("PTA_OLLAMA_URL", "http://127.0.0.1:11434")


def _dry_runner(argv: list[str], timeout_s: float) -> ProcResult:
    print("  [dry-run] " + " ".join(argv))
    return ProcResult(argv, 0, "", "dry-run", 0.0)


def cmd_actions(_: argparse.Namespace) -> int:
    print(f"registry sha256: {registry_fingerprint()}\n")
    for spec in REGISTRY.values():
        print(f"{spec.name:<16} {','.join(spec.mitre):<18} {spec.description}")
    return 0


def cmd_check_config(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    print(f"config OK; scope = {cfg.scope}")
    _warn_cve_list(args.config)
    return 0


def _warn_cve_list(config: str) -> None:
    from pta.planner import vulns
    warning = vulns.status(vulns.path_for(config))
    if warning:
        print(f"warning: {warning}", file=sys.stderr)


def cmd_verify_audit(args: argparse.Namespace) -> int:
    ok, msg = verify_chain(args.path)
    print(msg)
    return 0 if ok else 1


def _sensor_dir(cfg: RunConfig) -> Path:
    """Dolos's own Zeek logs, which passive_discovery reads (and nothing else)."""
    return Path("out") / ("lab" if cfg.environment == "lab" else "field") / "zeek"


def _breach_credential(cfg: RunConfig, args: argparse.Namespace) -> tuple[Any, str]:
    """(credential, problem) for --assumed-breach. The account only ever comes from the config
    block, so its checks (acknowledged, the named domain controllers, the CA) cannot be skipped."""
    if not args.assumed_breach:
        return None, ""
    credential = cfg.build_credential()
    if credential is None:
        return None, ("--assumed-breach needs an `assumed_breach:` block in the config "
                      "(see docs/features/assumed-breach.md)")
    problem = None if args.dry_run else credential.file_problem()
    return (None, f"assumed-breach mode: {problem}") if problem else (credential, "")


def cmd_exec(args: argparse.Namespace) -> int:
    """Send one proposal through the cage. Handy for testing the boundary by hand."""
    cfg = load_config(args.config)
    credential, problem = _breach_credential(cfg, args)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    executor = CageExecutor(
        cfg.build_scope(),
        AuditLog(cfg.audit_path),
        runner=_dry_runner if args.dry_run else subprocess_runner,
        policy=cfg.build_policy(),
        sensor_dir=_sensor_dir(cfg),
        credential=credential,
    )
    executor.start_run(mode="manual", dry_run=args.dry_run)
    outcome = executor.execute(args.action, json.loads(args.params))
    executor.end_run()
    if not outcome.allowed:
        print(f"DENIED: {outcome.reason}")
        return 2
    for r in outcome.results:
        if not args.dry_run:
            print(f"$ {' '.join(r.argv)}  (rc={r.returncode}, {r.duration_s:.1f}s)")
            print(r.stdout)
    return 0


def cmd_normalize(args: argparse.Namespace) -> int:
    """Normalize a lab run's sensor logs to ASIM JSON Lines files."""
    from pta.telemetry import SOURCE_SETS, normalize, write_jsonl

    result = normalize(args.log_dir, SOURCE_SETS[args.sources])
    for name, n in result.counts.items():
        print(f"  {name:<10} {n:>6} rows")
    for name in result.missing:
        print(f"  {name:<10}      - (no log file)")
    for path in write_jsonl(result, args.out):
        print(f"wrote {path} ({len(result.tables[path.stem])} rows)")
    return 0


def cmd_load_kusto(args: argparse.Namespace) -> int:
    """Normalize a lab run's sensor logs and load them into Kusto."""
    from pta.telemetry import SOURCE_SETS, normalize
    from pta.telemetry.kusto import Kusto, load

    result = normalize(args.log_dir, SOURCE_SETS[args.sources])
    kusto = Kusto(args.url)
    kusto.wait_ready()
    for table, n in load(kusto, result.tables, replace=not args.append).items():
        print(f"  {table:<30} {n:>6} rows")
    return 0


def cmd_kql(args: argparse.Namespace) -> int:
    """Run one KQL query and print the rows as JSON lines."""
    from pta.telemetry.kusto import Kusto, KustoError

    try:
        rows = Kusto(args.url).query(args.query)
    except KustoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for row in rows:
        print(json.dumps(row, default=str))
    return 0


def _evaluate_rules(url: str, detections: str, audit: str):
    """Run every shipped rule in Kusto against the loaded telemetry."""
    from pta.detections import evaluate, load_rules
    from pta.telemetry.kusto import Kusto

    return evaluate(Kusto(url), load_rules(detections), audit)


def _write_report(report, out_dir: str):
    """Print what the report says and write report.md, report.json and report.html."""
    from pathlib import Path

    from pta.dashboard.export import write_html
    from pta.detections import to_markdown

    out = Path(out_dir)
    report.soc = _soc_of(out, report.run.run_id if report.run else None)

    run = report.run
    if run:
        print(f"planner: {run.label}")
        if run.findings:
            open_ = sum(1 for f in run.findings if f.get("ports") or f.get("udp_ports"))
            print(f"found: {len(run.findings)} live hosts, {open_} with open ports")
        if run.paths is not None:
            print(f"to close: {len(run.paths)} route(s)")
    if report.soc:
        seen = sum(1 for t in report.soc.get("techniques") or [] if t.get("verdict") == "detected")
        print(f"your SOC: your SIEM saw {seen} of {len(report.soc.get('techniques') or [])} "
              "techniques")
    else:
        print(f"your SOC: not checked yet; run {out_dir}/sentinel_query.kql (or the .spl / "
              ".esql) in your SIEM, export it, then `dolos compare export.csv`")
    if report.rules:
        _print_rules(report)

    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(to_markdown(report, query_dir=out_dir), encoding="utf-8")
    (out / "report.json").write_text(report.to_json(), encoding="utf-8")
    write_html(out / "report.json")
    print(f"\nwrote {out / 'report.html'} (open or print it), {out / 'report.md'} and "
          f"{out / 'report.json'}")
    return report


def _print_rules(report) -> None:
    print("\nDolos rule pack on Dolos's own sensor (appendix A; not a verdict on your SOC):")
    for r in report.rules:
        if r.error:
            status = "ERROR"
        elif r.fired:
            status = "FIRES"
        else:
            status = "-" if r.telemetry else "NO DATA"
        print(f"  {status:<7} {r.key:<28} {r.rows:>4} rows  {r.name}")
        if r.error:
            print(f"         {r.error}")
    if report.coverage:
        print("\nrule pack coverage of executed techniques:")
        for c in report.coverage:
            print(f"  {c.technique:<11} {c.verdict.upper():<13} by "
                  f"{', '.join(c.rules_fired) or '-'}  (executed by {', '.join(c.actions)})")
        if report.gaps:
            print(f"\nwhere the rule pack falls short ({len(report.gaps)}):")
            for c in report.gaps:
                print(f"  {c.technique:<11} {c.gap:<18} {c.todo}")


def _soc_of(out: Path, run_id: str | None) -> dict | None:
    """compare.json in `out`, if it is this run's: what the user's SIEM saw."""
    try:
        data = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if run_id and (data.get("run") or {}).get("run_id") == run_id else None


def _add_soc_to_report(out: Path, compare_json: str) -> bool:
    """Render report.md again with part 2 filled in, if report.json is the same run's."""
    from pta.dashboard.export import write_html
    from pta.detections import to_markdown
    from pta.detections.evaluate import Report

    try:
        report = Report.from_json((out / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return False
    soc = json.loads(compare_json)
    if not report.run or report.run.run_id != (soc.get("run") or {}).get("run_id"):
        return False
    report.soc = soc
    (out / "report.md").write_text(to_markdown(report, query_dir=str(out)), encoding="utf-8")
    (out / "report.json").write_text(report.to_json(), encoding="utf-8")
    write_html(out / "report.json")
    return True


def cmd_evaluate(args: argparse.Namespace) -> int:
    """Run every detection against the loaded telemetry; report fires / does not fire."""
    report = _write_report(_evaluate_rules(args.url, args.detections, args.audit), args.out)
    if any(r.error for r in report.rules):
        return 1
    missing = [k for k in args.require if not any(r.key == k and r.fired for r in report.rules)]
    if missing:
        print(f"required rules did not fire: {', '.join(missing)}", file=sys.stderr)
        return 3
    return 0


def cmd_siem_query(args: argparse.Namespace) -> int:
    """Print (or write) the query that finds this run's alerts in your own SIEM."""
    from pathlib import Path

    from pta.detections.siem import SiemError, correlation_query, load_run

    try:
        run = load_run(args.audit, args.run_id)
        query = correlation_query(run, args.source_ip, args.siem)
    except SiemError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(query, encoding="utf-8")
        print(f"wrote {args.out} (run {run.run_id}); paste it into {args.siem}")
    else:
        print(query, end="")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    """Put a SIEM export of the correlation query next to what the run executed."""
    from pathlib import Path

    from pta.detections import load_rules
    from pta.detections.siem import (
        LOGS,
        SiemError,
        add_advice,
        compare,
        load_alerts,
        load_rows,
        load_run,
        to_markdown,
    )

    try:
        mapping = dict(m.split("=", 1) for m in args.map or [])
    except ValueError:
        print("error: --map takes role=column, e.g. --map start=EventTime", file=sys.stderr)
        return 2
    try:
        run = load_run(args.audit, args.run_id)
        alerts = load_alerts(args.alerts, load_rules(args.detections), mapping)
        rows = load_rows(args.alerts)
    except (SiemError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = compare(run, alerts, rows)
    # The field run's own report, if it is this run's: what Dolos's sensor recorded.
    visibility = None
    report_json = Path(args.out) / "report.json"
    if report_json.is_file():
        try:
            data = json.loads(report_json.read_text(encoding="utf-8"))
        except ValueError:
            data = {}
        if (data.get("run") or {}).get("run_id") == run.run_id:
            visibility = {c["technique"]: c for c in data.get("coverage") or []}
    add_advice(result, load_rules(args.detections), visibility)
    print(f"run {run.run_id}: {len(run.steps)} steps, {len(alerts)} alerts on the Dolos host")
    for t in result.techniques:
        print(f"  {t.technique:<11} {t.verdict.upper():<9} {', '.join(t.alerts) or '-'}"
              f"  (executed by {', '.join(t.actions)})")
        if t.logs:
            print(f"              logs: {LOGS[t.logs]}")
        if t.todo:
            print(f"              to do: {t.todo}")
    if result.unmatched:
        print(f"  {len(result.unmatched)} alert(s) fit no step: see the report")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "compare.md").write_text(to_markdown(result), encoding="utf-8")
    (out / "compare.json").write_text(result.to_json(), encoding="utf-8")
    print(f"\nwrote {out / 'compare.md'} and {out / 'compare.json'}")
    if _add_soc_to_report(out, result.to_json()):
        print(f"updated {out / 'report.md'}: part 2 now shows what your SIEM saw")
    return 0


def cmd_eval_moments(args: argparse.Namespace) -> int:
    """Play fixed moments against a fake network and judge the model's next choice."""
    import tempfile

    from pta.planner import moments
    from pta.planner.llm import DEFAULT_MODEL, OllamaClient

    chosen = [m for m in moments.load_moments(args.moments)
              if not args.only or m.name in args.only]
    client = OllamaClient(OLLAMA_URL, args.model or DEFAULT_MODEL)
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for m in chosen:
            r = moments.play(m, client, Path(tmp), args.seed, args.turns)
            results.append(r)
            print(f"{m.name}: {f'good step in turn {r.hit}' if r.hit else 'no good step'}, "
                  f"{r.lost} lost, {r.seconds:.0f}s", flush=True)
            for step in r.steps:
                print(f"    {step[:400]}", flush=True)
            for e in r.events:
                print(f"    ({e['kind']}: {str(e.get('problem') or e.get('leads'))[:300]})",
                      flush=True)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    text = moments.markdown(results)
    (out / "agent_moments.md").write_text(text + "\n")
    (out / "agent_moments.json").write_text(json.dumps(
        [{"moment": r.moment.name, "hit": r.hit, "lost": r.lost, "seconds": round(r.seconds),
          "steps": r.steps, "events": r.events} for r in results], indent=1, default=str) + "\n")
    print("\n" + text)
    return 0


def cmd_replay_recon(args: argparse.Namespace) -> int:
    """Take the recon steps of an earlier run again without the model, then let it go on."""
    import random

    from pta.planner import replay
    from pta.planner.llm import LlmError, OllamaClient
    from pta.planner.run import Pacer, run_scenario

    cfg = load_config(args.config)
    if cfg.environment == "production":
        print("replay-recon is for a practice lab or a test network, not for production",
              file=sys.stderr)
        return 2
    if Path(args.log).resolve() == Path(args.audit).resolve():
        print("--log must be another file than --audit", file=sys.stderr)
        return 2
    policy, scope = cfg.build_policy(), cfg.build_scope()
    if blocked := policy.blocked():
        print(f"not starting: {blocked}", file=sys.stderr)
        return 2
    try:
        recorded = replay.recon_steps(args.audit, cfg.scope, args.run_id, args.whole)
        client = OllamaClient(OLLAMA_URL, args.model or cfg.llm.model,
                              timeout_s=cfg.llm.timeout_s, num_ctx=cfg.llm.num_ctx)
    except (ValueError, OSError, LlmError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rng = random.Random(args.seed)  # noqa: S311 - simulation, must be seedable
    executor = CageExecutor(scope, AuditLog(args.log), runner=interruptible_runner,
                            policy=policy)
    planner = replay.ReplayPlanner(
        list(scope.networks), rng, scope.excluded, client=client, seed=args.seed,
        recorded=recorded, readings=args.readings,
        model_s=args.minutes * 60 if args.minutes else None, warm_up=True,
        max_steps=len(recorded) + args.steps,
        max_invalid=cfg.llm.max_invalid, traceroute=cfg.segments.traceroute,
        passive=cfg.segments.passive,
        ipv6_interface=cfg.segments.interface if cfg.segments.ipv6 else None)
    print(f"replaying {len(recorded)} recorded steps, then "
          + (f"{args.readings} readings" if args.readings else f"at most {args.steps} steps")
          + f" by {client.model}", flush=True)

    def show(step) -> None:
        verdict = "" if step.allowed else f"  DENIED: {step.reason}"
        print(f"[{step.t:6.1f}s] {step.n:>2}. {step.proposal.action:<16} "
              f"{json.dumps({k: v for k, v in step.proposal.params.items() if v})[:120]} "
              f"{step.proposal.note}{verdict}", flush=True)

    summary = run_scenario(
        executor, planner, Pacer(rng, 10.0), seed=args.seed, max_duration_s=cfg.max_duration_s,
        max_steps=len(recorded) + args.steps, on_step=show, attack_paths=False,
        log_marker=False, meta={"replayed_steps": len(recorded)})
    for n, (leads, seconds) in enumerate(planner.read, start=1):
        print(f"reading {n} ({seconds:.0f}s): {', '.join(leads) or 'no lead'}")
    if not args.readings:
        print("leads: " + (", ".join(
            f"{lead} ({'checked' if planner._checked(lead) else 'open'})"
            for lead in planner.leads) or "none"))
    print(f"done: {len(summary.steps)} steps in {summary.duration_s:.0f}s ({summary.stopped})")
    return 0


def cmd_eval_agent(args: argparse.Namespace) -> int:
    """Score runs against a lab's known facts: coverage, efficiency, adaptivity, discipline."""
    from pathlib import Path

    from pta.planner.scorecard import load_facts, score_audit, to_json, to_markdown

    scores = score_audit(args.audit, load_facts(args.facts), args.run_id or None)
    if args.last:
        scores = scores[-args.last:]
    if not scores:
        print("no scenario runs to score in " + args.audit, file=sys.stderr)
        return 2
    md = to_markdown(scores)
    print(md, end="")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "agent_scorecard.md").write_text(md, encoding="utf-8")
    (out / "agent_scorecard.json").write_text(to_json(scores), encoding="utf-8")
    print(f"\nwrote {out / 'agent_scorecard.md'} and {out / 'agent_scorecard.json'}")
    return 0


def _write_siem_queries(audit_path: str) -> None:
    """After a run: leave the query for each built-in SIEM next to the audit log."""
    from pathlib import Path

    from pta.detections.siem import SIEMS, SiemError, correlation_query, load_run, marker_query

    try:
        run = load_run(audit_path)
        for siem, name in SIEMS.items():
            Path(audit_path).with_name(name).write_text(correlation_query(run, siem=siem),
                                                        encoding="utf-8")
        marker = marker_query(run)
        if marker:
            Path(audit_path).with_name("marker_search.kql").write_text(marker, encoding="utf-8")
    except (SiemError, OSError) as exc:
        print(f"no SIEM queries written: {exc}", file=sys.stderr)
        return
    folder = Path(audit_path).parent
    print(f"SIEM: run {folder}/sentinel_query.kql (or the .spl / .esql next to it) in your "
          "SIEM, export CSV, then `pta compare <file.csv>`")


def _terminal_gate(results, seconds_left):
    """`pta run` in a terminal with approve_followups on: ask on stdin."""
    from pta.planner.run import Approval, StopRequested

    answer = input("\nContinue with the follow-ups? [Enter = yes, IPs = skip those hosts, "
                   "q = stop] ").strip()
    if answer.lower() in {"q", "quit", "stop", "n", "no"}:
        raise StopRequested
    return Approval(by="operator", skip_hosts=answer.replace(",", " ").split())


SCRIPT_STEPS = 60   # the scripted planner's step limit, and the room it gets after a model


def _step_limit(given: int | None, cfg: RunConfig) -> int:
    """The run's hard step limit. With a model, its budget can grow to llm.step_cap; the room
    after that is for the script to port-scan what the model left."""
    if given is not None:
        return given
    return cfg.llm.step_cap + SCRIPT_STEPS if cfg.planner == "llm" else SCRIPT_STEPS


def cmd_run(args: argparse.Namespace) -> int:
    """Run a scenario: nmap scan, results, (approval), follow-ups by open port."""
    import random
    from datetime import UTC, datetime, timedelta

    from pta.control import (
        RunDir,
        file_gate,
        format_paths,
        format_results,
        install_stop_handler,
    )
    from pta.planner.run import Pacer, StopRequested, run_scenario
    from pta.planner.subnet_recon import SubnetReconPlanner

    run_dir = RunDir(args.run_dir) if args.run_dir else None
    if run_dir:
        install_stop_handler()
    cfg = load_config(args.config)
    if args.planner:   # chosen at start (CLI or dashboard) instead of in the config
        cfg = cfg.model_copy(update={"planner": args.planner})
    if getattr(args, "pace", None):   # chosen at start instead of in the config
        cfg = RunConfig.model_validate({**cfg.model_dump(), "pace": args.pace})
    # A fixed seed replays a run exactly; without one, pick a seed and report it.
    seed = args.seed if args.seed is not None else cfg.seed
    if seed is None:
        seed = random.SystemRandom().randrange(2**31)
    rng = random.Random(seed)  # noqa: S311 - simulation, not cryptography; must be seedable
    scope = cfg.build_scope()
    runner = _dry_runner if args.dry_run else interruptible_runner
    policy = cfg.build_policy()
    blocked = policy.blocked()
    if blocked and not args.dry_run:
        print(f"not starting: {blocked}", file=sys.stderr)
        return 2
    from pta.planner import vulns

    kev = vulns.load(vulns.path_for(args.config))
    # Assumed-breach mode is opt-in at launch, not just in the config: it runs only when the
    # explicit flag is given (set by `dolos assumedbreach`), even if the config has the block.
    credential, problem = _breach_credential(cfg, args)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    if credential is None and cfg.assumed_breach is not None:
        print("note: the config has an assumed_breach: block, but this run is credential-free; "
              "start it with `dolos assumedbreach` (or pta run --assumed-breach) to enable it",
              flush=True)
    executor = CageExecutor(scope, AuditLog(cfg.audit_path), runner=runner, policy=policy,
                            sensor_dir=_sensor_dir(cfg), kev=kev, credential=credential)
    if credential is not None:
        print(f"assumed-breach mode: authenticated read-only AD reads as {credential.bind_dn}; "
              "one supplied account, no password is logged", flush=True)
    segment_opts = {
        "traceroute": cfg.segments.traceroute,
        "passive": cfg.segments.passive,
        "ipv6_interface": cfg.segments.interface if cfg.segments.ipv6 else None,
    }
    if cfg.planner == "llm":
        from pta.planner.llm import LlmError, LlmPlanner, OllamaClient

        try:
            client = OllamaClient(OLLAMA_URL, cfg.llm.model, timeout_s=cfg.llm.timeout_s,
                                  num_ctx=cfg.llm.num_ctx)
        except LlmError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        planner = LlmPlanner(list(scope.networks), rng, scope.excluded, client=client,
                             seed=seed, max_steps=cfg.llm.max_steps,
                             extra_steps_per_10_hosts=cfg.llm.extra_steps_per_10_hosts,
                             step_cap=cfg.llm.step_cap,
                             max_invalid=cfg.llm.max_invalid,
                             recon_s=cfg.max_duration_s / 2, **segment_opts)
    else:
        planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded,
                                     **segment_opts)
    started = datetime.now(UTC)

    if cfg.approve_followups:
        if run_dir:
            gate = file_gate(run_dir)
        elif sys.stdin.isatty():
            gate = _terminal_gate
        else:
            print("approve_followups is on, but there is no terminal to ask: use `dolos start` "
                  "(then `dolos approve`), or set approve_followups: false", file=sys.stderr)
            return 2
    else:
        gate = None

    recent: list[dict] = []

    def show(step) -> None:
        p = step.proposal
        verdict = "" if step.allowed else f"  DENIED: {step.reason}"
        print(f"[{step.t:6.1f}s] {step.n:>2}. {p.action:<16} {p.note}{verdict}", flush=True)
        if run_dir:
            recent.append({"n": step.n, "t": round(step.t, 1), "phase": step.phase,
                           "action": p.action, "host": p.host, "note": p.note,
                           "thought": p.thought, "explain": p.explain,
                           "allowed": step.allowed,
                           "reason": step.reason})
            del recent[:-25]
            run_dir.update_state(phase=planner.phase, step_count=step.n, steps=recent,
                                 hosts=sorted(planner.hosts))

    def on_results(results) -> None:
        print("\n" + format_results(results) + "\n", flush=True)
        if run_dir:
            run_dir.write_results(results)
            run_dir.update_state(phase="results")

    meta = {"approve_followups": cfg.approve_followups}
    if cfg.authorization:
        meta["authorization"] = cfg.authorization.model_dump(mode="json")
    if run_dir:
        run_dir.update_state(status="running", phase="scan", pid=os.getpid(), seed=seed,
                             planner=cfg.planner,
                             llm_model=cfg.llm.model if cfg.planner == "llm" else None,
                             scope=cfg.scope, exclude=cfg.exclude, config=args.config,
                             started=started.strftime("%Y-%m-%dT%H:%M:%SZ"))

    if cfg.planner == "llm":
        print(f"planner: local LLM agent {cfg.llm.model} at {OLLAMA_URL}; it chooses every "
              "step", flush=True)
    else:
        print("planner: scripted (no AI)", flush=True)
    print(f"scenario {planner.name}, seed {seed}, scope {cfg.scope}"
          + (f", excluding {cfg.exclude}" if cfg.exclude else ""), flush=True)
    summary = run_scenario(
        executor, planner, Pacer(rng, args.speed * PACES[cfg.pace].speed), seed=seed,
        max_duration_s=cfg.max_duration_s, approval_wait_s=cfg.approval_wait_s,
        max_steps=_step_limit(args.max_steps, cfg), on_step=show,
        on_results=on_results, gate=gate, meta=meta, attack_paths=cfg.attack_paths,
        log_marker=cfg.log_marker,
    )
    print(f"done: {len(summary.steps)} steps in {summary.duration_s:.0f}s ({summary.stopped}); "
          f"hosts found: {', '.join(sorted(planner.hosts)) or 'none'}", flush=True)
    for line in format_paths((summary.results or {}).get("paths")):
        print(line, flush=True)
    if summary.results is not None and run_dir:
        run_dir.write_results(summary.results)
    if run_dir:
        # A run that ran out of leads is done; one that was stopped keeps the phase it was in.
        end_phase = {"phase": "done"} if summary.stopped == "no more leads" else {}
        run_dir.update_state(status="stopped" if summary.stopped == "operator" else "finished",
                             stopped=summary.stopped, hosts=sorted(planner.hosts), **end_phase)

    if not args.dry_run:
        _write_siem_queries(cfg.audit_path)
    report = args.report or ("field" if cfg.sink != "none" and run_dir else "none")
    if report == "none" or summary.stopped == "operator" or args.dry_run:
        return 0
    try:
        if run_dir:
            run_dir.update_state(status="reporting")
        print(f"waiting {args.report_delay:.0f}s for the sensor to flush, then reporting",
              flush=True)
        time.sleep(args.report_delay)
        since = (started - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        # The report's telemetry ends where the log marker began: it is not part of the run.
        until = (summary.marker or {}).get("started")
        log_dir = args.log_dir or f"out/{report}"
        if report == "lab":     # the lab also checks the shipped rules, in Kusto
            _load(log_dir, report, KUSTO_URL, since=since, until=until)
            _write_report(_evaluate_rules(KUSTO_URL, args.detections, cfg.audit_path), "out")
        else:
            from pta.detections import field_report
            from pta.telemetry import SOURCE_SETS, normalize

            tables = normalize(log_dir, SOURCE_SETS[report], since=since, until=until).tables
            _write_report(field_report(tables, cfg.audit_path), "out")
        if run_dir:
            run_dir.update_state(status="finished", report="out/report.md")
    except StopRequested:
        if run_dir:
            run_dir.update_state(status="stopped", report_error="stopped by the operator")
    except Exception as exc:  # noqa: BLE001 - the run itself succeeded; say why the report did not
        print(f"report failed: {exc}", file=sys.stderr)
        if run_dir:
            run_dir.update_state(status="finished", report_error=str(exc))
        return 1
    return 0


def _load(log_dir: str, sources: str, url: str, since: str | None = None,
          until: str | None = None) -> None:
    from pta.telemetry import SOURCE_SETS, normalize
    from pta.telemetry.kusto import Kusto, load

    result = normalize(log_dir, SOURCE_SETS[sources], since=since, until=until)
    kusto = Kusto(url)
    kusto.wait_ready()
    for table, n in load(kusto, result.tables, replace=True).items():
        print(f"  {table:<30} {n:>6} rows")


def cmd_start(args: argparse.Namespace) -> int:
    from pta.control import ControlError, RunDir, start_checked

    try:
        pid, cfg = start_checked(args.config, RunDir(args.run_dir), seed=args.seed,
                                 speed=args.speed, report=args.report, planner=args.planner,
                                 pace=args.pace, assumed_breach=args.assumed_breach)
    except ControlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    planner = args.planner or cfg.planner
    print(f"started run {pid} ({'local LLM ' + cfg.llm.model if planner == 'llm' else 'scripted'}"
          f" planner): scope {', '.join(cfg.scope)}"
          + (f", excluding {', '.join(cfg.exclude)}" if cfg.exclude else ""))
    if args.assumed_breach:
        print(f"assumed-breach mode: authenticated read-only AD reads as "
              f"{cfg.assumed_breach.bind}; one supplied account, no password is logged")
    print("follow it with `dolos status`; stop it at any time with `dolos stop`")
    _warn_cve_list(args.config)
    if cfg.approve_followups:
        print("after the nmap scan it waits for `dolos approve`")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from pta.control import RunDir, format_status

    print(format_status(RunDir(args.run_dir)))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    from pta.control import ControlError, RunDir, approve

    try:
        approve(RunDir(args.run_dir), args.skip_host)
    except (ControlError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("approved" + (f"; skipping {', '.join(args.skip_host)}" if args.skip_host else ""))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    from pta.control import RunDir, stop

    print(stop(RunDir(args.run_dir)))
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    from pta.dashboard import link, serve

    token_file = f"{args.run_dir}/dashboard-token"
    if args.link or args.new_link:
        return link(token_file, args.port, new=args.new_link)
    return serve(args.config, run_dir=args.run_dir, bind=args.bind, port=args.port,
                 token_file=token_file if args.always_on else None)


def cmd_purge(args: argparse.Namespace) -> int:
    """Delete run output older than retention_days (or --older-than)."""
    from pta.control import ACTIVE, RunDir
    from pta.retention import execute_purge, plan_purge

    cfg = load_config(args.config)
    days = args.older_than if args.older_than is not None else cfg.retention_days
    if days < 0:
        print("--older-than must be 0 or more days", file=sys.stderr)
        return 2
    if RunDir(args.run_dir).read_state().get("status") in ACTIVE:
        print("a run is active: purge after it has finished", file=sys.stderr)
        return 1
    root = Path(cfg.audit_path).parent
    plan = plan_purge(root, days)
    if not plan.files:
        print(f"nothing in {root}/ is older than {days} days")
        return 0
    for path in plan.files:
        print(f"  {path}")
    print(f"{len(plan.files)} files ({plan.size / 1e6:.1f} MB) in {root}/ are older than "
          f"{days} days")
    if not args.yes:
        print("nothing deleted: add --yes to delete them")
        return 0
    print(f"deleted {execute_purge(plan)} files")
    return 0


def cmd_update_cve(args: argparse.Namespace) -> int:
    """Fetch (or read) the list of known exploited vulnerabilities for vuln_scan."""
    from pathlib import Path

    from pta.planner import vulns

    if args.from_files:
        try:
            *nvd_files, kev_file = args.from_files
            pages = [json.loads(Path(f).read_text(encoding="utf-8")) for f in nvd_files]
            kev = json.loads(Path(kev_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        print("Downloading the public list of known exploited vulnerabilities from:")
        print(f"  {vulns.NVD_URL}?hasKev")
        print(f"  {vulns.KEV_URL}")
        print("The requests name nothing of your network: everyone gets the same list.")
        if not args.yes:
            print("add --yes to download (./dolos update-cve asks first)")
            return 1
        try:
            pages, kev = vulns.download()
        except (OSError, ValueError) as exc:
            print(f"error: download failed: {exc}. Without internet: pta update-cve --from "
                  "NVD.json KEV.json, with files fetched elsewhere.", file=sys.stderr)
            return 2
    data = vulns.build(pages, kev)
    if not data["cves"]:
        print("error: the list is empty; nothing written", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    tmp.replace(out)
    kev_list = vulns.load(out)
    print(f"wrote {out}: {len(data['cves'])} known exploited vulnerabilities "
          f"(fetched {data['fetched']}, sha256 {kev_list.sha256[:12] if kev_list else '?'})")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from pta import setup_wizard

    return setup_wizard.main(args)


def cmd_model(args: argparse.Namespace) -> int:
    from pta import setup_wizard

    return setup_wizard.model_main(args)


def main(argv: list[str] | None = None) -> int:
    prog = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else "pta"
    prog = prog if prog in {"pta", "dolos"} else "pta"
    parser = argparse.ArgumentParser(prog=prog, description="Dolos (Purple Team Agent)")
    parser.add_argument("--version", action="version", version=f"{prog} {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("actions", help="list the fixed action registry").set_defaults(func=cmd_actions)

    p = sub.add_parser("check-config", help="validate a run config")
    p.add_argument("config")
    p.set_defaults(func=cmd_check_config)

    p = sub.add_parser("verify-audit", help="verify the audit log hash chain")
    p.add_argument("path")
    p.set_defaults(func=cmd_verify_audit)

    p = sub.add_parser("exec", help="send one action proposal through the cage")
    p.add_argument("config")
    p.add_argument("action")
    p.add_argument("params", help='JSON, e.g. \'{"target": "10.66.2.10", "top_ports": 20}\'')
    p.add_argument("--dry-run", action="store_true", help="print argv instead of running")
    p.add_argument("--assumed-breach", action="store_true",
                   help="allow the credentialed AD reads, with the account in the config's "
                        "assumed_breach: block")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("run", help="run a recon scenario through the cage")
    p.add_argument("config")
    p.add_argument("--scenario", default="subnet_recon", choices=["subnet_recon"])
    p.add_argument("--seed", type=int, help="replay a run (default: the config's seed)")
    p.add_argument("--pace", choices=list(PACE_NAMES),
                   help="fast, normal, slow or crawl (low and slow); default: the config's")
    # Fine-tuning on top of the pace, for tests and the lab. Hidden.
    p.add_argument("--speed", type=float, default=1.0, help=argparse.SUPPRESS)
    p.add_argument("--max-steps", type=int,
                   help="hard step limit (default: 60, or llm.step_cap + 60 with a model)")
    p.add_argument("--dry-run", action="store_true", help="print argv instead of running")
    p.add_argument("--run-dir", help="keep state for `status`/`approve`/`stop` here")
    p.add_argument("--assumed-breach", action="store_true",
                   help="enable assumed-breach mode (needs an assumed_breach: block in the "
                        "config); credentialed read-only AD recon with the supplied account")
    # Test infrastructure: the scripted planner (no AI) for CI and the scorecard. Hidden.
    p.add_argument("--planner", choices=["scripted", "llm"], help=argparse.SUPPRESS)
    p.add_argument("--report", choices=["none", "lab", "field"],
                   help="after the run: read the sensor's logs and write the report "
                        "(lab: also check the shipped rules, in Kusto)")
    p.add_argument("--report-delay", type=float, default=15.0,
                   help="seconds to let the sensors flush before reporting (default 15)")
    p.add_argument("--log-dir", help="sensor logs for the report (default: out/<report>)")
    p.add_argument("--detections", default="detections", help="rule directory")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("purge", help="delete run output older than retention_days")
    p.add_argument("config", nargs="?", default="config/scope.yaml")
    p.add_argument("--older-than", type=int, metavar="DAYS",
                   help="instead of retention_days from the config")
    p.add_argument("--run-dir", default="out/run")
    p.add_argument("--yes", action="store_true", help="delete (default: only list)")
    p.set_defaults(func=cmd_purge)

    p = sub.add_parser("init", help="write config/scope.yaml for your own network")
    p.add_argument("--out", default="config/scope.yaml")
    p.add_argument("--sensor-env", default="config/sensor.env",
                   help="where to write ZEEK_INTERFACE (default: config/sensor.env)")
    p.add_argument("--scope", nargs="+", metavar="CIDR", help="networks to scan")
    p.add_argument("--exclude", nargs="+", metavar="IP", help="addresses never to touch")
    p.add_argument("--interface", help="network interface for the Zeek sensor")
    p.add_argument("--no-approve", action="store_true",
                   help="do not wait for approval after the nmap scan")
    p.add_argument("--no-passive", action="store_true",
                   help="do not read back the names devices announce (segments.passive)")
    p.add_argument("--ipv6", action="store_true",
                   help="list devices that answer an IPv6 multicast ping (segments.ipv6)")
    p.add_argument("--traceroute", action="store_true",
                   help="also trace the route to the hosts found (segments.traceroute)")
    p.add_argument("--pace", choices=list(PACE_NAMES),
                   help="fast, normal, slow or crawl (default normal)")
    p.add_argument("--max-duration", type=int,
                   help="seconds (default 1800; 3600 with a model larger than the 3B)")
    p.add_argument("--llm-model",
                   help="local model that drives the runs (default qwen3.5:4b)")
    p.add_argument("--authorized-by", help="your name: you are authorized to scan the scope")
    p.add_argument("--reference", help="engagement letter or change ticket of the authorization")
    p.add_argument("--valid-until", metavar="YYYY-MM-DD",
                   help="last day the authorization covers (default: 30 days from today)")
    p.add_argument("--environment", choices=["production", "test"],
                   help="production (scan window, -T3) or test (no window, -T4); "
                        "default: ask, or production with --yes")
    p.add_argument("--window", metavar="'DAYS HH:MM-HH:MM'",
                   help="when runs may act, e.g. 'mon-fri 09:00-17:00' (the default)")
    p.add_argument("--timezone", help="time zone of the window (default Europe/Amsterdam)")
    p.add_argument("--note", help="free text: SOC informed, contact, ...")
    p.add_argument("--yes", action="store_true", help="no questions; needs --authorized-by")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("update-cve",
                       help="fetch the list of known exploited vulnerabilities for vuln_scan")
    p.add_argument("--out", default="config/cve/known_exploited.json")
    p.add_argument("--from", dest="from_files", nargs="+", metavar="FILE",
                   help="no download: NVD hasKev page(s), then CISA's KEV JSON, fetched elsewhere")
    p.add_argument("--yes", action="store_true", help="download without asking")
    p.set_defaults(func=cmd_update_cve)

    p = sub.add_parser("model", help="choose which local model drives LLM runs")
    p.add_argument("name", nargs="?", help="model name or menu number (default: ask)")
    p.add_argument("--config", default="config/scope.yaml")
    p.set_defaults(func=cmd_model)

    p = sub.add_parser("start", help="start a run in the background")
    p.add_argument("config", nargs="?", default="config/scope.yaml")
    p.add_argument("--seed", type=int)
    p.add_argument("--pace", choices=list(PACE_NAMES),
                   help="fast, normal, slow or crawl (low and slow); default: the config's")
    p.add_argument("--speed", type=float, default=1.0, help=argparse.SUPPRESS)
    p.add_argument("--report", choices=["none", "lab", "field"],
                   help="report source set (default: field, unless the config's sink is none)")
    p.add_argument("--assumed-breach", action="store_true",
                   help="enable assumed-breach mode (needs an assumed_breach: block in the config)")
    # Test infrastructure: the scripted planner (no AI) for CI and the scorecard. Hidden.
    p.add_argument("--planner", choices=["scripted", "llm"], help=argparse.SUPPRESS)
    p.add_argument("--run-dir", default="out/run")
    p.set_defaults(func=cmd_start)

    p = sub.add_parser("dashboard", help="local web dashboard: start, follow, approve, stop")
    p.add_argument("config", nargs="?", default="config/scope.yaml")
    p.add_argument("--bind", default="127.0.0.1",
                   help="address to listen on (default 127.0.0.1: this host only)")
    p.add_argument("--port", type=int,
                   default=int(os.environ.get("DOLOS_DASHBOARD_PORT") or 8765))
    p.add_argument("--run-dir", default="out/run")
    p.add_argument("--always-on", action="store_true",
                   help="serve with a token that stays the same (deploy/ runs it this way)")
    p.add_argument("--link", action="store_true", help="show the link of the always-on dashboard")
    p.add_argument("--new-link", action="store_true", help="replace that link; the old one stops")
    p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("status", help="show the running (or last) run")
    p.add_argument("--run-dir", default="out/run")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("approve", help="continue after the scan results")
    p.add_argument("--skip-host", nargs="+", default=[], metavar="IP",
                   help="no follow-ups for these hosts")
    p.add_argument("--run-dir", default="out/run")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("stop", help="emergency stop: end the run and kill its running tool")
    p.add_argument("--run-dir", default="out/run")
    p.set_defaults(func=cmd_stop)

    p = sub.add_parser("normalize", help="normalize lab sensor logs to ASIM tables (JSON Lines)")
    p.add_argument("--log-dir", default="out/lab", help="lab log directory (default: out/lab)")
    p.add_argument("--sources", choices=["lab", "field"], default="lab")
    p.add_argument("--out", default="out/asim", help="output directory (default: out/asim)")
    p.set_defaults(func=cmd_normalize)

    p = sub.add_parser("load-kusto", help="normalize lab sensor logs and load them into Kusto")
    p.add_argument("--log-dir", default="out/lab", help="lab log directory (default: out/lab)")
    p.add_argument("--sources", choices=["lab", "field"], default="lab")
    p.add_argument("--url", default=KUSTO_URL, help=f"Kusto endpoint (default: {KUSTO_URL})")
    p.add_argument("--append", action="store_true", help="keep rows already in the tables")
    p.set_defaults(func=cmd_load_kusto)

    p = sub.add_parser("kql", help="run a KQL query against Kusto")
    p.add_argument("query")
    p.add_argument("--url", default=KUSTO_URL, help=f"Kusto endpoint (default: {KUSTO_URL})")
    p.set_defaults(func=cmd_kql)

    p = sub.add_parser("evaluate", help="run the detections against Kusto and report coverage")
    p.add_argument("--detections", default="detections",
                   help="rule directory (default: detections)")
    p.add_argument("--audit", default="out/audit.jsonl", help="audit log of the run")
    p.add_argument("--out", default="out", help="where report.md and report.json go")
    p.add_argument("--url", default=KUSTO_URL, help=f"Kusto endpoint (default: {KUSTO_URL})")
    p.add_argument("--require", nargs="*", default=[], metavar="RULE",
                   help="exit non-zero unless these rules (file names without .yaml) fire")
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser("eval-agent", help="score runs against the lab's known facts")
    p.add_argument("--audit", default="out/audit.jsonl", help="audit log with the runs")
    p.add_argument("--facts", default="lab/facts.yaml", help="what the lab holds")
    p.add_argument("--run-id", nargs="*", help="only these runs (default: every scenario run)")
    p.add_argument("--last", type=int, help="only the last N runs")
    p.add_argument("--out", default="out", help="where agent_scorecard.md/json go")
    p.set_defaults(func=cmd_eval_agent)

    p = sub.add_parser("eval-moments",
                       help="a quick test of the model's choices at fixed moments (no network)")
    p.add_argument("--moments", default="lab/moments.yaml", help="the moments to play")
    p.add_argument("--only", nargs="*", help="only these moments, by name")
    p.add_argument("--model", help="the model to test (default: the default model)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--turns", type=int, default=2, help="how many choices it gets per moment")
    p.add_argument("--out", default="out", help="where agent_moments.md/json go")
    p.set_defaults(func=cmd_eval_moments)

    p = sub.add_parser("replay-recon",
                       help="lab: repeat a run's recon without the model, then test part 2")
    p.add_argument("config", help="the config of the recorded run (not a production one)")
    p.add_argument("--audit", default="out/audit.jsonl", help="audit log with the recorded run")
    p.add_argument("--run-id", help="which run (default: the last one whose recon ended)")
    p.add_argument("--whole", action="store_true",
                   help="also replay the steps after recon, and go on where that run ended")
    p.add_argument("--log", default="out/replay.jsonl", help="audit log of the replay itself")
    p.add_argument("--readings", type=int, default=0,
                   help="only read the results, this many times, each with another seed")
    p.add_argument("--steps", type=int, default=10, help="steps the model gets after recon")
    p.add_argument("--minutes", type=float,
                   help="stop asking the model after this long (the replay does not count)")
    p.add_argument("--model", help="the model to test (default: the config's)")
    p.add_argument("--seed", type=int, default=1)
    p.set_defaults(func=cmd_replay_recon)

    p = sub.add_parser("siem-query", aliases=["sentinel-query"],
                       help="the query that finds a run's alerts in your own SIEM")
    p.add_argument("--siem", choices=["sentinel", "splunk", "elastic"], default="sentinel",
                   help="which query language (default: sentinel)")
    p.add_argument("--audit", default="out/audit.jsonl", help="audit log of the run")
    p.add_argument("--run-id", help="which run (default: the last one)")
    p.add_argument("--source-ip", nargs="+", metavar="IP",
                   help="the Dolos host's IP as the SIEM sees it (default: from the audit log)")
    p.add_argument("--out", help="write the query to this file instead of printing it")
    p.set_defaults(func=cmd_siem_query)

    p = sub.add_parser("compare",
                       help="compare a SIEM export of that query with what the run did")
    p.add_argument("alerts", nargs="+",
                   help="CSV or JSON export(s) of the `siem-query` result: alerts, and the "
                        "chain's telemetry rows (in the same file or a second one)")
    p.add_argument("--map", nargs="+", metavar="ROLE=COLUMN",
                   help="name columns the defaults miss: start, end, name, techniques, "
                        "severity, product, incident, created (e.g. start=EventTime "
                        "name=Offense)")
    p.add_argument("--audit", default="out/audit.jsonl", help="audit log of the run")
    p.add_argument("--run-id", help="which run (default: the last one)")
    p.add_argument("--detections", default="detections",
                   help="rule directory, to recognize imported Dolos rules (default: detections)")
    p.add_argument("--out", default="out", help="where compare.md and compare.json go")
    p.set_defaults(func=cmd_compare)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
