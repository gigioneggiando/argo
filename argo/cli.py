"""Argo — CLI (typer). Source-static security audits for bug-bounty programs.

    argo ingest   --brief BRIEF.txt --repo PATH_OR_URL [--links LINKS.txt] -> scope.json  (Stage 0)
    argo recon    --run RUN_ID                            -> repo_profile + prompts (Stage 2)
    argo run      --run RUN_ID                            -> per-focus findings     (Stage 3)
    argo second-opinion --run RUN_ID --passes N            -> extra blind passes merged in (opt-in)
    argo validate --run RUN_ID                            -> validated findings     (Stage 4)
    argo verify   --run RUN_ID                            -> deep-verified findings (Stage 7, opt-in)
    argo freshness --run RUN_ID                           -> freshness flags       (opt-in)
    argo report   --run RUN_ID                            -> REPORT.md + drafts     (Stage 5)
    argo pipeline --brief ... --repo ... [--links ...]    -> stages 1-5, STOPS before submission

There is deliberately NO submit command: submission is a manual human action.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import typer

from .config import PipelineConfig, load_pipeline_config
from .estimate import estimate_cost, format_estimate
from .orchestrator import (build_context, do_asan_poc, do_audit, do_compose, do_context_revalidation,
                           do_corroborate, do_evidence,
                           do_freshness_check, do_ingest, do_live, do_recon, do_report,
                           do_review_questions, do_runtime, do_sca, do_second_opinion, do_validate,
                           do_verify, new_run_id, resume_pipeline, run_pipeline)
from .progress import read_status
from .runner import parse_retry_after

app = typer.Typer(add_completion=False, help="Argo — authorized source-static bug-bounty audits.")


# --- shared options -------------------------------------------------------------------
def _build_config(
    runner: str,
    audit_model: Optional[str],
    calibration: bool,
    budget: Optional[float],
    parallel: int,
    runs_dir: Path,
    scenario: str,
    timeout: Optional[int] = None,
    max_turns: Optional[int] = None,
    max_focuses: Optional[int] = None,
    session_budget: Optional[float] = None,
    codex_model: Optional[str] = None,
    codex_model_chain: Optional[str] = None,
    codex_daybreak: bool = False,
    codex_oss: bool = False,
    codex_local_provider: Optional[str] = None,
    codex_context_window: Optional[int] = None,
    codex_fs_jail: bool = False,
    fallback: Optional[str] = None,
    claude_accounts: Optional[str] = None,
    codex_accounts: Optional[str] = None,
    gemini_model: Optional[str] = None,
    gemini_api_key: Optional[str] = None,
    gemini_accounts: Optional[str] = None,
    mistral_api_model: Optional[str] = None,
    deepseek_api_model: Optional[str] = None,
    deepseek_thinking: Optional[str] = None,
    deepseek_reasoning_effort: Optional[str] = None,
    deepseek_max_tokens: Optional[int] = None,
    deepseek_context_window: Optional[int] = None,
    deepseek_max_requests: Optional[int] = None,
    mistral_vibe_model: Optional[str] = None,
    mistral_vibe_auth: str = "key",
    claude_api_key: Optional[str] = None,
    claude_api_keys: Optional[str] = None,
    codex_api_key: Optional[str] = None,
    codex_api_keys: Optional[str] = None,
    stage_models: Optional[list[str]] = None,
    stage_runners: Optional[list[str]] = None,
    stage_efforts: Optional[list[str]] = None,
    allow_model_substitution: bool = False,
    profile: Optional[str] = None,
    adaptive_escalation: str = "off",
) -> PipelineConfig:
    if mistral_vibe_auth not in {"key", "stored"}:
        raise typer.BadParameter("--mistral-vibe-auth must be key or stored")
    if adaptive_escalation not in {"off", "conservative", "balanced", "aggressive"}:
        raise typer.BadParameter("--adaptive-escalation must be off, conservative, balanced, or aggressive")
    cfg = PipelineConfig(
        runner=runner,
        max_parallel_audits=parallel,
        budget_usd=budget,                # per-run ceiling: no session launches once spend reaches it
        runs_dir=runs_dir,
        fixtures_scenario=scenario,
        session_max_turns=max_turns,
        session_max_cost_usd=session_budget,
        codex_model=codex_model,
        codex_daybreak=codex_daybreak,
        codex_oss=codex_oss,
        codex_local_provider=codex_local_provider,
        codex_context_window=codex_context_window,
        codex_fs_jail=codex_fs_jail,
        gemini_api_key=gemini_api_key,
        claude_api_key=claude_api_key,
        codex_api_key=codex_api_key,
        mistral_api_model=mistral_api_model,
        mistral_vibe_model=mistral_vibe_model,
        allow_model_substitution=allow_model_substitution,
        mistral_vibe_auth=mistral_vibe_auth,
        adaptive_escalation=adaptive_escalation,
    )
    if profile:
        from .profiles import apply_profile
        cfg = apply_profile(cfg, profile)
    if gemini_model:
        # Flat override across every stage (mirrors --codex-model's convenience) -- fans out into
        # the per-stage dict at config-build time rather than adding a redundant flat config field.
        # Applied BEFORE calibration/--audit-model below, so those can still override individual
        # stages (e.g. --gemini-model + --calibration => every stage flattened, THEN audit bumped
        # to Pro) rather than being silently clobbered by a flat override applied after them.
        cfg = cfg.with_overrides(
            gemini_stage_models={k: gemini_model for k in cfg.gemini_stage_models})
    deepseek_overrides = {name: value for name, value in (
        ('deepseek_api_model', deepseek_api_model), ('deepseek_thinking', deepseek_thinking),
        ('deepseek_reasoning_effort', deepseek_reasoning_effort),
        ('deepseek_api_max_tokens', deepseek_max_tokens),
        ('deepseek_api_context_window', deepseek_context_window),
        ('deepseek_api_max_requests', deepseek_max_requests)) if value is not None}
    if deepseek_api_model:
        deepseek_overrides['deepseek_api_stage_models'] = {}
    try:
        cfg = cfg.with_overrides(**deepseek_overrides)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    if timeout is not None:
        cfg = cfg.with_overrides(session_timeout_s=timeout,
                                 stage_timeouts={s: min(t, timeout) for s, t in cfg.stage_timeouts.items()})
    if max_focuses is not None:
        if max_focuses < 1:
            raise typer.BadParameter("--max-focuses must be >= 1")
        cfg = cfg.with_overrides(max_focuses=max_focuses)
    cfg = _apply_stage_assignments(cfg, None, stage_runners)
    if calibration:
        cfg = cfg.calibrated()            # audit -> the configured high-assurance model
    if audit_model:
        cfg = cfg.with_stage_model("audit", audit_model)
    if fallback:
        names = [n.strip() for n in fallback.split(",") if n.strip()]
        cfg = cfg.with_overrides(runner_fallbacks=names)
    if claude_accounts:
        dirs = [d.strip() for d in claude_accounts.split(",") if d.strip()]
        cfg = cfg.with_overrides(claude_accounts=dirs)
    if codex_accounts:
        dirs = [d.strip() for d in codex_accounts.split(",") if d.strip()]
        cfg = cfg.with_overrides(codex_accounts=dirs)
    if codex_model_chain:
        models = [m.strip() for m in codex_model_chain.split(",") if m.strip()]
        cfg = cfg.with_overrides(codex_model_chain=models)
    if gemini_accounts:
        keys = [k.strip() for k in gemini_accounts.split(",") if k.strip()]
        cfg = cfg.with_overrides(gemini_accounts=keys)
    if claude_api_keys:
        keys = [k.strip() for k in claude_api_keys.split(",") if k.strip()]
        cfg = cfg.with_overrides(claude_api_keys=keys)
    if codex_api_keys:
        keys = [k.strip() for k in codex_api_keys.split(",") if k.strip()]
        cfg = cfg.with_overrides(codex_api_keys=keys)
    # Per-stage assignments are applied last so they are explicit user intent and win over the
    # convenience flat flags/calibration.  A stage may use a different backend, in which case its
    # model is written to that backend's map rather than silently ignored by model_for().
    cfg = _apply_stage_assignments(cfg, stage_models, stage_runners, stage_efforts)
    from .model_catalog import validate_selection
    stages = set(cfg.stage_models) | set(cfg.codex_stage_models) | set(cfg.gemini_stage_models) | set(cfg.stage_runners) | set(cfg.deepseek_api_stage_models)
    for stage in stages:
        backend = cfg.stage_runners.get(stage, cfg.runner)
        check = validate_selection(cfg.model_for(stage), backend,
                                   local=backend == "codex" and cfg.codex_oss)
        if check.get("selectable") is False:
            raise typer.BadParameter(f"effective routing {stage}: {check.get('reason', 'invalid model/backend pair')}")
    for model in cfg.codex_model_chain:
        check = validate_selection(model, "codex")
        if check.get("selectable") is False:
            raise typer.BadParameter(f"--codex-model-chain {model!r}: {check.get('reason', 'invalid model for codex')}")
    return cfg


def _parse_assignments(values: Optional[list[str]], option: str) -> dict[str, str]:
    """Parse repeatable ``stage=value`` CLI options without accepting ambiguous entries."""
    result: dict[str, str] = {}
    for raw in values or []:
        if "=" not in raw:
            raise typer.BadParameter(f"{option} expects STAGE=VALUE, got {raw!r}")
        stage, value = (part.strip() for part in raw.split("=", 1))
        if not stage or not value:
            raise typer.BadParameter(f"{option} expects non-empty STAGE=VALUE, got {raw!r}")
        result[stage] = value
    return result


def _preflight_networked_stages(cfg: PipelineConfig) -> None:
    """Fail before any model call if an enabled research/corroborate stage would land on a backend
    without web tools (see config.networked_stage_conflicts)."""
    from .config import networked_stage_conflicts, deepseek_run_conflicts
    problems = networked_stage_conflicts(cfg) + deepseek_run_conflicts(cfg)
    if problems:
        raise typer.BadParameter("; ".join(problems))


def _apply_stage_assignments(cfg: PipelineConfig, stage_models: Optional[list[str]],
                             stage_runners: Optional[list[str]],
                             stage_efforts: Optional[list[str]] = None) -> PipelineConfig:
    runner_map = _parse_assignments(stage_runners, "--stage-runner")
    model_map = _parse_assignments(stage_models, "--stage-model")
    effort_map = _parse_assignments(stage_efforts, "--stage-effort")
    valid_backends = {"headless", "codex", "gemini", "mistral-api", "mistral-vibe",
                      "deepseek-api", "mock"}
    unknown = sorted(set(runner_map.values()) - valid_backends)
    if unknown:
        raise typer.BadParameter(f"--stage-runner unknown backend(s): {', '.join(unknown)}")
    if runner_map:
        cfg = cfg.with_overrides(stage_runners={**cfg.stage_runners, **runner_map})
    if model_map:
        from .model_catalog import validate_selection
        for stage, model in model_map.items():
            backend = cfg.stage_runners.get(stage, cfg.runner)      # runner_map already applied
            check = validate_selection(model, backend, local=backend == "codex" and cfg.codex_oss)
            if check.get("selectable") is False:
                raise typer.BadParameter(
                    f"--stage-model {stage}={model!r} is incompatible with backend {backend}: "
                    f"{check.get('reason', 'invalid selection')}")
            cfg = cfg.with_stage_model(stage, model)                # same setter as HTTP
    if effort_map:
        allowed = {"low", "medium", "high", "xhigh", "max"}
        invalid = sorted(set(effort_map.values()) - allowed)
        if invalid:
            raise typer.BadParameter("--stage-effort values must be low, medium, high, xhigh, or max")
        for stage in effort_map:
            backend = cfg.stage_runners.get(stage, cfg.runner)
            if backend != "headless":
                raise typer.BadParameter(
                    f"--stage-effort {stage}=... is currently verified only for the Claude/headless backend")
        cfg = cfg.with_overrides(stage_effort={**cfg.stage_effort, **effort_map})
    return cfg


DeepSeekApiModelOpt = typer.Option(None, "--deepseek-api-model", help="(deepseek-api) Cloud model alias; default deepseek-flash.")
DeepSeekThinkingOpt = typer.Option(None, "--deepseek-thinking", help="(deepseek-api) enabled | disabled; default enabled.")
DeepSeekEffortOpt = typer.Option(None, "--deepseek-reasoning-effort", help="(deepseek-api) low | high | max; default high.")
DeepSeekTokensOpt = typer.Option(None, "--deepseek-max-tokens", help="(deepseek-api) Finite output token cap; default 32768.")
DeepSeekContextOpt = typer.Option(None, "--deepseek-context-window", help="(deepseek-api) Conservative context cap; default 262144.")
DeepSeekRequestsOpt = typer.Option(None, "--deepseek-max-requests", help="(deepseek-api) HTTP request cap including retries; default 128.")

RunnerOpt = typer.Option("headless", "--runner",
                         help="headless (Claude Code CLI) · codex (Codex CLI / OpenAI / OSS) · "
                              "gemini (Gemini CLI) · mistral-api (Mistral API, Argo tool loop; key "
                              "from ARGO_MISTRAL_API_KEY/MISTRAL_API_KEY) · mistral-vibe (Mistral "
                              "Vibe CLI, isolated config); deepseek-api (cloud API) · mock")
CodexModelOpt = typer.Option(None, "--codex-model",
                             help="(runner=codex) global model ID, e.g. gpt-6.1-sol; "
                                  "--stage-model overrides it per stage. Omit to use Argo's "
                                  "built-in stage defaults or the local provider's default with --codex-oss")
CodexModelChainOpt = typer.Option(None, "--codex-model-chain",
                             help="(runner=codex) comma-separated model de-escalation chain, "
                                  "strongest first, e.g. 'gpt-6-astra,gpt-6.1-sol,gpt-5.6-sol'. On a "
                                  "moderation flag or usage limit the fallback steps DOWN a tier "
                                  "(crossed with --codex-accounts) before dropping to --fallback. "
                                  "Supersedes --codex-model for codex.")
CodexOssOpt = typer.Option(False, "--codex-oss", help="(runner=codex) use the open-source provider (--oss)")
CodexDaybreakOpt = typer.Option(
    False, "--codex-daybreak",
    help="(runner=codex) pass -c daybreak=true to each headless Codex call; requires Daybreak "
         "access on every selected account and a compatible model; never changes account settings")
CodexFsJailOpt = typer.Option(
    False, "--codex-fs-jail",
    help="(runner=codex) EXPERIMENTAL: wrap the Codex session in an external bubblewrap FS jail "
         "(repo ro + scratch cwd rw + minimal system + private /tmp only) so a session cannot read or "
         "write any out-of-task host path. Filesystem only (egress stays Codex's seccomp / the "
         "deployment's network isolation); refuses to launch if bwrap is missing. Default off.")
CodexProviderOpt = typer.Option(None, "--codex-local-provider",
                                help="(runner=codex --codex-oss) ollama | lmstudio")
CodexContextWindowOpt = typer.Option(
    None, "--codex-context-window",
    help="(runner=codex) the local model server's real context window in tokens (e.g. Ollama's "
         "OLLAMA_CONTEXT_LENGTH). Codex has no metadata for local models; with this it "
         "auto-compacts at 80%% instead of the server silently discarding context.")
MistralVibeModelOpt = typer.Option(
    None, "--mistral-vibe-model",
    help="(runner=mistral-vibe) Vibe model ALIAS for every stage (default mistral-medium-3.5); "
         "--stage-model STAGE=ALIAS overrides one stage")
MistralApiModelOpt = typer.Option(
    None, "--mistral-api-model",
    help="(runner=mistral-api) model id for every stage, default mistral-large-4 (priced, exact); "
         "e.g. mistral-small-2603 for a cheap run; --stage-model STAGE=ID overrides one stage")
MistralVibeAuthOpt = typer.Option(
    "key", "--mistral-vibe-auth", metavar="key|stored",
    help="Vibe authentication: key (legacy API-key sources) or stored (existing Vibe credentials "
         "for the process's OS account). Does not select an account or guarantee billing/allowance.")
GeminiModelOpt = typer.Option(
    None, "--gemini-model",
    help="(runner=gemini) flat override across every stage, e.g. gemini-3.1-pro; applied before "
         "--calibration/--audit-model so those can still bump individual stages on top. Omit to "
         "use the built-in per-stage tiering (DEFAULT_GEMINI_STAGE_MODELS).")
GeminiApiKeyOpt = typer.Option(
    None, "--gemini-api-key",
    help="(runner=gemini) GEMINI_API_KEY value for this run; omit to use the ambient env var / "
         "existing gemini CLI login. A real secret -- redacted in runs/<id>/config.json, so "
         "`argo resume` on a Gemini run needs it re-supplied.")
GeminiAccountsOpt = typer.Option(
    None, "--gemini-accounts",
    help="comma-separated GEMINI_API_KEY VALUES to chain across (multi-account; limits are "
         "per-key). Unlike --claude-accounts/--codex-accounts these are raw secret values, not "
         "directory paths -- e.g. --gemini-accounts key-a,key-b")
ClaudeApiKeyOpt = typer.Option(
    None, "--claude-api-key", envvar="ARGO_CLAUDE_API_KEY",
    help="(runner=headless) ANTHROPIC_API_KEY for this run. Prefer the ARGO_CLAUDE_API_KEY "
         "environment variable so the secret is not exposed in Argo's process argv; omit both "
         "to use the ambient ANTHROPIC_API_KEY / "
         "existing Claude Code subscription login. Coexists with --claude-accounts (both env vars "
         "are injected together, no collision). A real secret -- redacted in runs/<id>/config.json; "
         "`argo resume` needs it re-supplied.")
ClaudeApiKeysOpt = typer.Option(
    None, "--claude-api-keys", envvar="ARGO_CLAUDE_API_KEYS",
    help="comma-separated ANTHROPIC_API_KEY values to chain across (prefer the "
         "ARGO_CLAUDE_API_KEYS environment variable to keep them out of argv; "
         "limits are per-key). A SEPARATE mechanism from --claude-accounts (directory-based "
         "logins) -- pick one per chain; --claude-accounts wins if both are set.")
CodexApiKeyOpt = typer.Option(
    None, "--codex-api-key", envvar="ARGO_CODEX_API_KEY",
    help="(runner=codex) OpenAI API key for this run. Prefer the ARGO_CODEX_API_KEY environment "
         "variable so the secret is not exposed in Argo's process argv. A bare OPENAI_API_KEY "
         "does NOT authenticate codex "
         "exec -- Argo bootstraps (once, cached under ~/.argo/codex_homes) a dedicated logged-in "
         "CODEX_HOME for it via `codex login --with-api-key` (stdin only, never argv). Omit to use "
         "the Codex CLI's existing login; --codex-home wins if both are set. A real secret -- "
         "redacted in runs/<id>/config.json; `argo resume` needs it re-supplied.")
CodexApiKeysOpt = typer.Option(
    None, "--codex-api-keys", envvar="ARGO_CODEX_API_KEYS",
    help="comma-separated OpenAI API keys to chain across (prefer the ARGO_CODEX_API_KEYS "
         "environment variable to keep them out of argv; each gets "
         "its own bootstrapped CODEX_HOME). A SEPARATE mechanism from --codex-accounts -- pick one "
         "per chain; --codex-accounts wins if both are set.")
StageModelOpt = typer.Option(
    None, "--stage-model",
    help="repeatable per-stage model override, e.g. --stage-model audit=gpt-6.1-sol")
StageRunnerOpt = typer.Option(
    None, "--stage-runner",
    help="repeatable per-stage backend override (headless|codex|gemini|mock), e.g. "
         "--stage-runner audit=codex")
StageEffortOpt = typer.Option(
    None, "--stage-effort",
    help="repeatable Claude-only effort override: stage=low|medium|high|xhigh|max")
AllowModelSubstitutionOpt = typer.Option(
    False, "--allow-model-substitution",
    help="allow provider auto-routing; records requested/served mismatch and is not exact benchmark evidence")
ProfileOpt = typer.Option(None, "--profile",
                          help="routing profile: balanced|maximum-quality|cost-saver|diverse-validation|smoke")
AdaptiveEscalationOpt = typer.Option(
    "off", "--adaptive-escalation",
    help="off|conservative|balanced|aggressive; opt-in and persisted in run provenance")
AuditModelOpt = typer.Option(None, "--audit-model", help="override the Stage-3 audit model")
CalibrationOpt = typer.Option(False, "--calibration", help="run audit on Opus (all-Opus)")
BudgetOpt = typer.Option(None, "--budget", help="Per-run USD ceiling: no new session launches once ledgered spend reaches it (sessions already running can overshoot it)")
ParallelOpt = typer.Option(3, "--parallel", help="max concurrent audit/validate sessions")
MaxFocusesOpt = typer.Option(
    None, "--max-focuses",
    help="cap the audit fan-out to the first N of the focus areas recon planned (ordered by slug, "
         "so the choice is content-blind); the skipped focuses are logged, never dropped silently. "
         "Different recon outputs can select different audited areas at the same cap; check "
         "compare-recon before treating capped quality runs as matched. --smoke pins it to 1.")
RunsDirOpt = typer.Option(Path("runs"), "--runs-dir", help="root dir for run artifacts")
AttributionOpt = typer.Option(True, "--attribution/--no-attribution",
    help="append a 'Produced by Argo' provenance footer to REPORT.md / drafts / fix report "
         "(default on; --no-attribution to opt out). Attribution only — never changes any license.")
ScenarioOpt = typer.Option("happy", "--scenario", help="mock fixtures scenario (runner=mock)")
TimeoutOpt = typer.Option(None, "--timeout", help="per-session wall-clock cap (seconds)")
MaxTurnsOpt = typer.Option(None, "--max-turns", help="per-session turn tripwire (orchestrator-side)")
SessionBudgetOpt = typer.Option(None, "--session-budget",
                                help="per-session USD cap (native --max-budget-usd)")
FallbackOpt = typer.Option(None, "--fallback",
                           help="comma-separated fallback backends used when the primary hits a "
                                "session/rate limit, e.g. --fallback codex (Claude -> Codex)")
ClaudeAccountsOpt = typer.Option(
    None, "--claude-accounts",
    help="comma-separated CLAUDE_CONFIG_DIR paths to chain across (multi-account; limits are "
         "per-account). Set up each once with `CLAUDE_CONFIG_DIR=<dir> claude login`. "
         "e.g. --claude-accounts ~/.claude,~/.claude-b (account A -> account B -> --fallback)")
CodexAccountsOpt = typer.Option(
    None, "--codex-accounts",
    help="comma-separated CODEX_HOME paths to chain across (multi-account Codex; limits are "
         "per-account). Set up each once with `CODEX_HOME=<dir> codex login`. "
         "e.g. --codex-accounts ~/.codex,~/.codex-b")
RunIdArg = typer.Option(..., "--run", help="existing RUN_ID under --runs-dir")
AcceptedRisksOpt = typer.Option(
    None, "--accepted-risks", exists=True,
    help="file describing intended / accepted-by-design behaviors (the vendor's threat model / "
         "known-limitations). Injected into audit + validate + corroborate so those behaviors are "
         "not reported as vulnerabilities. Additive; never inferred from the brief.")
ContextPackOpt = typer.Option(
    None, "--context-pack", exists=True,
    help="private connector-neutral JSON context pack (architecture notes, roles, services, "
         "business invariants, IAM/IaC facts). Strictly validated, never copied into reports.")


def _emit(obj: dict) -> None:
    typer.echo(json.dumps(obj, indent=2))


def _run_with_resume_hint(fn, ctx):
    """Run a pipeline-driving callable (``run_pipeline``/``resume_pipeline``); on ANY interruption
    — a real failure, or the user hitting Ctrl+C — print a clear, immediate pointer to the resume
    command before re-raising. Without this, a stopped run looks like total data loss to anyone who
    doesn't already know ``argo resume`` exists: `status.json` and every stage's own output file
    are written atomically and mostly survive a hard kill, but a raw Python traceback (or a silent
    Ctrl+C) tells a normal user none of that."""
    try:
        return fn()
    except (typer.Exit, SystemExit):
        raise
    except (KeyboardInterrupt, Exception) as exc:
        typer.echo(
            f"\n[argo] Run '{ctx.run_id}' stopped: {type(exc).__name__}: {exc}\n"
            "[argo] Most progress is preserved on disk (stage outputs are written atomically).\n"
            f"[argo] To continue from where it left off:\n"
            f"[argo]     argo resume {ctx.run_id}\n",
            err=True,
        )
        raise


@app.command("profiles")
def profiles_cmd(
    action: str = typer.Argument("list", help="list|show|export|validate|import|save"),
    name: Optional[str] = typer.Option(None, "--name", help="profile name"),
    output: Optional[Path] = typer.Option(None, "--output", help="export destination"),
    input_path: Optional[Path] = typer.Option(None, "--input", exists=True, file_okay=True,
                                               dir_okay=False, help="profile JSON for validate/import"),
    config_path: Optional[Path] = typer.Option(None, "--config", exists=True, file_okay=True,
                                               dir_okay=False, help="run config.json to save routing fields"),
):
    """List, inspect, validate, import, or export credential-free routing profiles."""
    from .profiles import load_profile, profile_data, profile_names, save_profile
    action = action.lower()
    if action == "list":
        typer.echo("\n".join(profile_names()))
        return
    if action == "validate":
        if not input_path:
            raise typer.BadParameter("--input is required for validate")
        _emit(load_profile(input_path))
        return
    if action == "import":
        if not input_path:
            raise typer.BadParameter("--input is required for import")
        data = load_profile(input_path)
        destination = output or Path(f"{name or data.get('name') or 'custom'}.argo-profile.json")
        destination.write_text(json.dumps(data, indent=2), encoding="utf-8")
        typer.echo(str(destination))
        return
    if action == "save":
        if not name or not config_path:
            raise typer.BadParameter("--name and --config are required for save")
        from .config import load_pipeline_config
        save_profile(output or Path(f"{name}.argo-profile.json"), load_pipeline_config(config_path), name)
        typer.echo(str(output or Path(f"{name}.argo-profile.json")))
        return
    if not name:
        raise typer.BadParameter("--name is required for show/export")
    data = profile_data(name)
    if action == "show":
        _emit(data)
    elif action == "export":
        destination = output or Path(f"{name}.argo-profile.json")
        destination.write_text(json.dumps(data, indent=2), encoding="utf-8")
        typer.echo(str(destination))
    else:
        raise typer.BadParameter("action must be list, show, or export")


@app.command("catalog")
def catalog_cmd(
    action: str = typer.Argument("show", help="show|validate|diff"),
    provider: Optional[str] = typer.Option(None, "--provider"),
    against: Optional[Path] = typer.Option(None, "--against", exists=True, file_okay=True,
                                            dir_okay=False, help="previous catalog snapshot JSON"),
):
    """Inspect the pinned model catalog; never refreshes it implicitly or contacts providers."""
    from .model_catalog import (catalog_by_provider, catalog_diff, catalog_integrity,
                                catalog_snapshot, selection_status)
    from .config import DEFAULT_CODEX_STAGE_MODELS, DEFAULT_GEMINI_STAGE_MODELS, DEFAULT_STAGE_MODELS
    snapshot = catalog_snapshot()
    if action == "show":
        if provider:
            snapshot["models"] = [m.__dict__ for m in catalog_by_provider(provider)]
        _emit(snapshot)
    elif action == "validate":
        defaults = {
            "headless": DEFAULT_STAGE_MODELS,
            "codex": DEFAULT_CODEX_STAGE_MODELS,
            "gemini": DEFAULT_GEMINI_STAGE_MODELS,
        }
        _emit({"snapshot_hash": snapshot["snapshot_hash"], "integrity": catalog_integrity(),
               "defaults": {backend: {k: selection_status(v) for k, v in values.items()}
                            for backend, values in defaults.items()}})
    elif action == "diff":
        if not against:
            raise typer.BadParameter("--against is required for catalog diff")
        try:
            previous = json.loads(against.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise typer.BadParameter(f"invalid catalog snapshot: {exc}") from exc
        _emit(catalog_diff(previous, snapshot))
    else:
        raise typer.BadParameter("action must be show, validate, or diff")
@app.command("screen")
def screen_target(
    target: Path = typer.Argument(..., exists=True, file_okay=False,
                                  help="local repository directory; screening never fetches or executes it"),
    json_output: bool = typer.Option(False, "--json", help="emit the fingerprint as JSON"),
    rescreen: bool = typer.Option(False, "--rescreen", help="ignore an existing content-keyed cache"),
    cache_dir: Optional[Path] = typer.Option(None, "--cache-dir", help="external cache directory"),
):
    """Create a fast, offline, read-only target fingerprint (no paid model calls)."""
    from .screening import screen_target as _screen
    result = _screen(target, cache_dir=cache_dir, rescreen=rescreen)
    if json_output:
        _emit(result)
    else:
        typer.echo(f"Target: {result['target']}")
        typer.echo(f"Revision: {result.get('revision') or 'uncommitted/non-git'}")
        typer.echo(f"Fingerprint: {result['fingerprint_id']}")
        typer.echo(f"Files: {result['files']} (source {result['source_files']}), approx LOC: {result['approx_loc']}")
        languages = ", ".join(f"{k}={v}" for k, v in result["languages"].items()) or "none detected"
        typer.echo("Languages: " + languages)
        typer.echo("Surfaces: " + ", ".join(result["surfaces"] or ["none detected"]))
        typer.echo("Verification: " + json.dumps(result["verification"], sort_keys=True))


@app.command("plan")
def plan_target(
    target: Path = typer.Argument(..., exists=True, file_okay=False,
                                  help="local repository directory"),
    objective: str = typer.Option("balanced", "--objective",
                                  help="fast|economy|balanced|deep|custom"),
    max_cost: Optional[float] = typer.Option(None, "--max-cost", min=0,
                                             help="reject plans whose lower-bound estimate exceeds this USD cap"),
    max_duration: Optional[int] = typer.Option(None, "--max-duration", min=1,
                                               help="maximum requested duration in minutes"),
    benchmark_report: Optional[Path] = typer.Option(
        None, "--benchmark-report", exists=True, file_okay=True, dir_okay=False,
        help="optional labeled benchmark report used as weak, explainable planner evidence"),
    output: Optional[Path] = typer.Option(None, "--output", help="write the reviewed plan JSON here"),
    json_output: bool = typer.Option(False, "--json", help="emit the plan as JSON"),
    runner: str = RunnerOpt, codex_model: Optional[str] = CodexModelOpt,
    gemini_model: Optional[str] = GeminiModelOpt,
):
    """Screen a local target and produce an explainable execution plan before spending tokens."""
    from .planner import make_plan
    from .screening import screen_target as _screen
    knowledge = None
    if benchmark_report:
        from .benchmark_knowledge import aggregate_reports
        raw = json.loads(benchmark_report.read_text(encoding="utf-8-sig"))
        # A single report is enough; aggregate_reports deliberately ignores invalid trials.
        knowledge = aggregate_reports([raw])
    cfg = _build_config(runner, None, False, max_cost, 3, Path("runs"), "happy",
                        codex_model=codex_model, gemini_model=gemini_model)
    fingerprint = _screen(target)
    result = make_plan(fingerprint, cfg, objective=objective, max_cost=max_cost,
                       max_duration_minutes=max_duration, benchmark_knowledge=knowledge)
    plan_path = output or (Path("runs") / "plans" / f"{result['plan_id']}.json")
    plan_path.parent.mkdir(parents=True, exist_ok=True)
    plan_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    result["plan_path"] = str(plan_path)
    if json_output:
        _emit(result)
    else:
        typer.echo(f"Plan {result['plan_id']} ({result['objective']})")
        typer.echo("Stages: " + ", ".join(result["enabled_stages"]))
        cost = result["estimated_cost_usd"]
        if cost["low"] is None:
            typer.echo("Estimated cost: unknown (catalog price missing for: " +
                       ", ".join(cost.get("unknown_models", [])) + ")")
        else:
            typer.echo(f"Estimated cost: ${cost['low']:.2f}"
                       f"-${cost['high']:.2f} ({cost['confidence']} confidence)")
        typer.echo("Reasons: " + ", ".join(r["code"] for r in result["reasons"]) or "Reasons: none")


@app.command("show-routing")
def show_routing(
    runner: str = RunnerOpt, codex_model: Optional[str] = CodexModelOpt,
    gemini_model: Optional[str] = GeminiModelOpt,
    mistral_api_model: Optional[str] = MistralApiModelOpt,
    deepseek_api_model: Optional[str] = DeepSeekApiModelOpt,
    deepseek_thinking: Optional[str] = DeepSeekThinkingOpt,
    deepseek_reasoning_effort: Optional[str] = DeepSeekEffortOpt,
    deepseek_max_tokens: Optional[int] = DeepSeekTokensOpt,
    deepseek_context_window: Optional[int] = DeepSeekContextOpt,
    deepseek_max_requests: Optional[int] = DeepSeekRequestsOpt,
    mistral_vibe_model: Optional[str] = MistralVibeModelOpt,
    stage_model: Optional[list[str]] = StageModelOpt,
    mistral_vibe_auth: str = MistralVibeAuthOpt,
    stage_runner: Optional[list[str]] = StageRunnerOpt,
    stage_effort: Optional[list[str]] = StageEffortOpt,
):
    """Print effective per-stage backend/model routing without starting a run."""
    from .model_catalog import get_model_spec
    cfg = _build_config(runner, None, False, None, 3, Path("runs"), "happy",
                        codex_model=codex_model, gemini_model=gemini_model,
                        mistral_api_model=mistral_api_model,
                        mistral_vibe_model=mistral_vibe_model,
                        deepseek_api_model=deepseek_api_model,
                        deepseek_thinking=deepseek_thinking,
                        deepseek_reasoning_effort=deepseek_reasoning_effort,
                        deepseek_max_tokens=deepseek_max_tokens,
                        deepseek_context_window=deepseek_context_window,
                        deepseek_max_requests=deepseek_max_requests,
                        stage_models=stage_model, stage_runners=stage_runner,
                        mistral_vibe_auth=mistral_vibe_auth,
                        stage_efforts=stage_effort)
    stages = sorted(set(cfg.stage_models) | set(cfg.gemini_stage_models) |
                    set(cfg.codex_stage_models) | set(cfg.mistral_api_stage_models) |
                    set(cfg.mistral_vibe_stage_models) | set(cfg.deepseek_api_stage_models) | set(cfg.stage_runners))
    out = {}
    for s in stages:
        model = cfg.model_for(s)
        spec = get_model_spec(model)
        out[s] = {"runner": cfg.stage_runners.get(s, cfg.runner), "model": model,
                  "effort": cfg.stage_effort.get(s, "provider_default"),
                  "catalog": spec.__dict__ if spec else {"status": "custom/unverified"}}
        if out[s]["runner"] == "mistral-vibe":
            out[s]["mistral_vibe_auth"] = cfg.mistral_vibe_auth
    _emit({"runner": cfg.runner, "mistral_vibe_auth": cfg.mistral_vibe_auth, "stages": out})
def _parse_duration(text: str) -> timedelta:
    raw = text.strip().lower()
    if raw.isdigit():
        return timedelta(seconds=int(raw))
    total = timedelta()
    pos = 0
    import re
    for m in re.finditer(r"(\d+(?:\.\d+)?)([smhd])", raw):
        if m.start() != pos:
            raise typer.BadParameter(f"invalid duration {text!r}; use forms like 30m, 12h, 1d")
        value = float(m.group(1))
        unit = m.group(2)
        if unit == "s":
            total += timedelta(seconds=value)
        elif unit == "m":
            total += timedelta(minutes=value)
        elif unit == "h":
            total += timedelta(hours=value)
        elif unit == "d":
            total += timedelta(days=value)
        pos = m.end()
    if pos != len(raw) or total.total_seconds() <= 0:
        raise typer.BadParameter(f"invalid duration {text!r}; use forms like 30m, 12h, 1d")
    return total


def _resume_config(run: str, runs_dir: Path) -> PipelineConfig:
    run_dir = Path(runs_dir) / run
    config_path = run_dir / "config.json"
    if not config_path.exists():
        raise typer.BadParameter(
            f"cannot resume run {run}: {config_path} is missing. This run predates config "
            "persistence; use the manual per-stage commands with the original flags instead.")
    try:
        cfg = load_pipeline_config(config_path)
    except Exception as exc:
        raise typer.BadParameter(f"cannot resume run {run}: failed to read {config_path}: {exc}") from exc
    if Path(cfg.runs_dir).resolve() != Path(runs_dir).resolve():
        cfg = cfg.with_overrides(runs_dir=Path(runs_dir))
    return cfg


def _failed_retry_after(status: dict | None) -> str | None:
    """The absolute, unambiguous ISO-8601 timestamp to actually schedule against. See
    progress.ProgressReporter.fail_stage's docstring for why this must never be a raw human hint
    re-parsed against a later "now"."""
    if not status:
        return None
    for st in status.get("stages") or []:
        if isinstance(st, dict) and st.get("state") == "failed" and st.get("retry_after"):
            return st.get("retry_after")
    return status.get("retry_after")


def _failed_retry_after_hint(status: dict | None) -> str | None:
    """The original human-readable hint (e.g. "1:50pm (Europe/Kyiv)"), display-only -- never
    parsed for scheduling. Falls back to None on runs written before this field existed."""
    if not status:
        return None
    for st in status.get("stages") or []:
        if isinstance(st, dict) and st.get("state") == "failed" and st.get("retry_after_hint"):
            return st.get("retry_after_hint")
    return status.get("retry_after_hint")


def _sleep_until_retry_after(retry_after: str, *, max_wait: timedelta, display: str | None = None) -> None:
    target = parse_retry_after(retry_after)
    if target is None:
        return
    shown = display or retry_after
    now = datetime.now(timezone.utc).astimezone(target.tzinfo)
    wake = target + timedelta(seconds=60)
    if wake <= now:
        return
    wait_for = wake - now
    if wait_for > max_wait:
        raise typer.BadParameter(
            f"retry_after {shown!r} is {wait_for} away, beyond --max-wait {max_wait}")
    while True:
        now = datetime.now(timezone.utc).astimezone(wake.tzinfo)
        remaining = wake - now
        if remaining.total_seconds() <= 0:
            return
        typer.echo(f"[resume] waiting {remaining} until retry_after={shown!r}")
        time.sleep(min(300, max(1, remaining.total_seconds())))


# --- commands -------------------------------------------------------------------------
@app.command()
def ingest(
    brief: Optional[Path] = typer.Option(None, "--brief", exists=True,
                                         help="program brief text file (OMIT for a local/personal "
                                              "source-only review synthesized from --repo)"),
    repo: str = typer.Option(..., "--repo", help="codebase to analyze: a local folder path or a git URL"),
    links: Optional[Path] = typer.Option(
        None, "--links", exists=True,
        help="curated reference links file (one http(s) URL per line; '#' comments ok). "
             "Additive to extracted links; the --repo code is NOT a reference link."),
    accepted_risks: Optional[Path] = AcceptedRisksOpt,
    context_pack: Optional[Path] = ContextPackOpt,
    run: Optional[str] = typer.Option(None, "--run", help="run id (generated if omitted)"),
    mistral_vibe_auth: str = MistralVibeAuthOpt,
    runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
    calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
    parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
):
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario,
                        mistral_vibe_auth=mistral_vibe_auth)
    ctx = build_context(cfg, run or new_run_id())
    scope = do_ingest(ctx, brief, repo, links_path=links, accepted_risks_path=accepted_risks,
                      context_pack_path=context_pack)
    _emit({"run_id": ctx.run_id, "scope": str(ctx.scope_path),
           "program": scope.program_name, "target_type": scope.target_type})


@app.command()
def recon(run: str = RunIdArg, runner: str = RunnerOpt,
          audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
          budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
          runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario)
    ctx = build_context(cfg, run)
    prompts = do_recon(ctx)
    _emit({"run_id": run, "prompts": [str(p) for p in prompts],
           "repo_profile": str(ctx.repo_profile_path)})


@app.command(name="run")
def run_audit(run: str = RunIdArg, runner: str = RunnerOpt,
              audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
              budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
              runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
              max_focuses: Optional[int] = MaxFocusesOpt):
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario,
                        max_focuses=max_focuses)
    ctx = build_context(cfg, run)
    findings = do_audit(ctx)
    _emit({"run_id": run, "findings": [str(p) for p in findings]})


@app.command()
def sca(run: str = RunIdArg, runner: str = RunnerOpt,
        audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
        budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
        runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Software-composition analysis: flag dependency manifest pins with known advisories
    (emits a `dependencies` focus into findings/ that joins the validate+report flow)."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario)
    ctx = build_context(cfg, run)
    path = do_sca(ctx)
    _emit({"run_id": run, "dependency_findings": str(path) if path else None})


@app.command()
def runtime(run: str = RunIdArg,
            image: Optional[str] = typer.Option(None, "--runtime-image",
                help="Docker image that contains/builds the runnable app"),
            run_cmd: Optional[str] = typer.Option(None, "--runtime-run-cmd",
                help="in-container command that starts the app on --runtime-port (127.0.0.1)"),
            build_cmd: Optional[str] = typer.Option(None, "--runtime-build-cmd",
                help="optional in-container build step before run"),
            port: int = typer.Option(8080, "--runtime-port", help="in-container loopback port"),
            boot_timeout: int = typer.Option(180, "--runtime-boot-timeout",
                help="max seconds to wait for the app to listen (raise for slow first-boot installs)"),
            mount_source: bool = typer.Option(True, "--mount-source/--no-mount-source",
                help="mount the isolated source at /src (build-at-run). Use --no-mount-source for a "
                     "self-contained PRE-BUILT image."),
            runner: str = RunnerOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """OPT-IN, SANDBOXED runtime verification: build the target into an egress-blocked, loopback-only
    container and probe ONLY that local instance (never the program's live hosts) to confirm/refute
    findings. Reads a hand-written runs/<id>/runtime_probe_plan.json (R1)."""
    cfg = _build_config(runner, None, False, None, 3, runs_dir, scenario).with_overrides(
        runtime_enabled=True, runtime_image=image, runtime_run_cmd=run_cmd,
        runtime_build_cmd=build_cmd, runtime_port=port, runtime_boot_timeout_s=boot_timeout,
        runtime_mount_source=mount_source)
    ctx = build_context(cfg, run)
    path = do_runtime(ctx)
    if path:
        do_evidence(ctx)
        if (ctx.run_dir / "REPORT.md").is_file():
            do_report(ctx)
    _emit({"run_id": run, "runtime_results": str(path) if path else None})


@app.command()
def live(run: str = RunIdArg,
         confirm: bool = typer.Option(False, "--i-have-authorization",
             help="REQUIRED acknowledgement that the program's rules of engagement authorize live "
                  "interaction and that you accept responsibility. Without it, live is refused."),
         allow_writes: bool = typer.Option(False, "--allow-writes",
             help="SECOND opt-in: permit NON-DESTRUCTIVE state-changing methods (POST/PUT/PATCH). "
                  "DELETE is never allowed. Default is read-only (GET/HEAD/OPTIONS)."),
         max_writes: int = typer.Option(5, "--max-writes",
             help="(--allow-writes) separate cap on state-changing requests"),
         max_requests: int = typer.Option(30, "--max-requests", help="hard total request cap (anti-DoS)"),
         rate: float = typer.Option(1.0, "--min-interval",
             help="minimum seconds between live requests (anti-DoS rate cap)"),
         runner: str = RunnerOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """[WARNING] OPT-IN LIVE testing of the program's IN-SCOPE hosts (L1, read-only).

    A FIXED executor makes BOUNDED, IN-SCOPE-ONLY HTTP requests to the live target to confirm findings.
    Hard rails: refuses unless the scope's RoE authorize it (automation_allowed, safe_harbor, declared
    prohibited_techniques); every request must target an in-scope asset (out-of-scope/unknown hosts are
    blocked); read-only by default; total/rate/size caps; every request is written to an audit log.
    Uses a hand-written runs/<id>/live_probe_plan.json if present; otherwise (L2) an offline LLM session
    generates one from the validated findings, gated by the same validators. AUTHORIZED USE ONLY."""
    if not confirm:
        _emit({"run_id": run, "live_results": None,
               "refused": "live testing requires --i-have-authorization (the program's rules must "
                          "permit it and you accept responsibility)."})
        raise typer.Exit(code=2)
    cfg = _build_config(runner, None, False, None, 3, runs_dir, scenario).with_overrides(
        live_enabled=True, live_allow_writes=allow_writes, live_max_writes=max_writes,
        live_max_requests=max_requests, live_min_request_interval_s=rate)
    ctx = build_context(cfg, run)
    path = do_live(ctx)
    if path:
        do_evidence(ctx)
        if (ctx.run_dir / "REPORT.md").is_file():
            do_report(ctx)
    _emit({"run_id": run, "live_results": str(path) if path else None})


@app.command(name="second-opinion")
def second_opinion_cmd(run: str = RunIdArg,
                       passes: int = typer.Option(1, "--passes",
                           help="how many additional blind recon+audit passes to run"),
                       backend: Optional[str] = typer.Option(
                           None, "--backend",
                           help="runner override for the extra passes only (e.g. 'headless' when the "
                                "primary run used 'codex'); omit to reuse the primary's backend"),
                       runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
                       calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
                       parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Run N additional, fully independent blind recon+audit passes over the run's already-ingested
    scope/repo and merge their findings into findings/ before validate runs. Each pass gets its own
    isolated run_dir; a failed pass is skipped, never aborts. Re-run `argo validate` afterward to
    reconcile everything (structural + semantic dedup already collapse cross-pass duplicates)."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(second_opinion_passes=passes, second_opinion_backend=backend)
    ctx = build_context(cfg, run)
    do_second_opinion(ctx)
    _emit({"run_id": run, "findings_dir": str(ctx.findings_dir)})


@app.command()
def validate(run: str = RunIdArg, runner: str = RunnerOpt,
             audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
             budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
             runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario)
    ctx = build_context(cfg, run)
    path = do_validate(ctx)
    _emit({"run_id": run, "validated_findings": str(path)})


@app.command()
def corroborate(run: str = RunIdArg,
                docs_url: Optional[list[str]] = typer.Option(
                    None, "--docs-url",
                    help="documentation URL to ground corroboration (repeatable); omit to web-search"),
                only: Optional[str] = typer.Option(
                    None, "--only",
                    help="comma-separated finding ids to (re-)corroborate; every other survivor "
                         "and its existing corroboration are left completely untouched"),
                runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
                calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
                parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Cross-check each surviving finding against the project's docs + the repo's VCS history
    (commits/releases/advisories) over public web OSINT, to confirm or discard it (downgrade
    by-design, move already-fixed to an appendix). Networked, best-effort. Rewrites
    validated_findings.json in place."""
    only_ids = frozenset(s.strip() for s in only.split(",") if s.strip()) if only else None
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(doc_links=list(docs_url or []), corroborate_only=only_ids)
    ctx = build_context(cfg, run)
    path = do_corroborate(ctx)
    _emit({"run_id": run, "validated_findings": str(path)})


@app.command()
def verify(run: str = RunIdArg,
          max_findings: Optional[int] = typer.Option(
              None, "--max-findings",
              help="cap how many survivors get a deep-verify session (cost control); "
                   "omit to deep-verify every survivor"),
          only: Optional[str] = typer.Option(
              None, "--only",
              help="comma-separated finding ids to (re-)verify; every other survivor is left "
                   "completely untouched. Omit for the default resumable behavior: findings "
                   "that already have a real verdict are skipped, only unverified or "
                   "infra-failure-inconclusive ones get a session."),
          runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
          calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
          parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Deep-verify: independently RE-DERIVE each surviving finding from the actual source (full
    repo access, one full session per finding, no batching, no excerpt budget) and reason across
    the whole survivor set — catches what validate/corroborate's per-finding isolation cannot: a
    finding that is actually several distinct bugs (split), two findings sharing one root cause
    (merged), or a finding whose mechanism is real but a stated detail is wrong (corrected).
    Offline, opt-in, best-effort. Resumable by default (skips already-verified survivors) and
    rewrites validated_findings.json in place."""
    only_ids = frozenset(s.strip() for s in only.split(",") if s.strip()) if only else None
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(verify_enabled=True, verify_max_findings=max_findings,
                                         verify_only=only_ids)
    ctx = build_context(cfg, run)
    path = do_verify(ctx)
    _emit({"run_id": run, "validated_findings": str(path)})


@app.command(name="asan-poc")
def asan_poc_cmd(run: str = RunIdArg,
                 max_findings: Optional[int] = typer.Option(
                     None, "--max-findings",
                     help="cap how many eligible survivors get a harness (cost control); "
                          "omit to attempt every eligible one"),
                 image: str = typer.Option("silkeh/clang", "--asan-poc-image",
                     help="Docker image with clang + libc dev headers to compile/run the harness in"),
                 compile_timeout: int = typer.Option(60, "--asan-poc-compile-timeout",
                     help="max seconds to compile one harness"),
                 run_timeout: int = typer.Option(30, "--asan-poc-run-timeout",
                     help="max seconds to execute one compiled harness"),
                 runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
                 calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
                 parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """OPT-IN, SANDBOXED, C/C++ ONLY: turn each already-verified memory-safety finding into a real
    AddressSanitizer crash trace. An offline LLM session writes a minimal, single-translation-unit
    harness that #includes the real vulnerable source directly; a FIXED (non-model) step then
    compiles it with clang -fsanitize=address,undefined and runs it inside an egress-blocked
    (--network=none) Docker container. Best-effort per finding: a finding that can't be isolated
    this way, isn't C/C++, or has no memory-safety CWE is skipped, never refuted. Rewrites
    validated_findings.json in place (adds a validation.asan_poc block per attempted finding)."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(asan_poc_enabled=True, asan_poc_max_findings=max_findings,
                                         asan_poc_image=image,
                                         asan_poc_compile_timeout_s=compile_timeout,
                                         asan_poc_run_timeout_s=run_timeout)
    ctx = build_context(cfg, run)
    path = do_asan_poc(ctx)
    _emit({"run_id": run, "validated_findings": str(path) if path else None})


@app.command()
def freshness(run: str = RunIdArg,
              lookback_days: int = typer.Option(
                  365, "--lookback-days",
                  help="how many days of branch history to inspect for same-file commits"),
              runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
              calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
              parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Freshness check: look for same-file commits on the audited branch after the pinned commit
    and on version-looking sibling branches. Informational only; verdicts/statuses are unchanged.
    Networked git history check, opt-in, best-effort. Rewrites validated_findings.json in place only
    when flags are found."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(freshness_check_enabled=True,
                                         freshness_lookback_days=lookback_days)
    ctx = build_context(cfg, run)
    path = do_freshness_check(ctx)
    _emit({"run_id": run, "validated_findings": str(path)})


@app.command()
def report(run: str = RunIdArg, runner: str = RunnerOpt,
           audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
           budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
           runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
           attribution: bool = AttributionOpt):
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(attribution=attribution)
    ctx = build_context(cfg, run)
    path = do_report(ctx)
    _emit({"run_id": run, "report": str(path), "drafts_dir": str(ctx.drafts_dir)})


@app.command(name="compose")
def compose_cmd(run: str = RunIdArg, runner: str = RunnerOpt,
                audit_model: Optional[str] = AuditModelOpt, calibration: bool = CalibrationOpt,
                budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
                runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
                max_hops: int = typer.Option(3, "--max-hops", min=1, max=4,
                    help="maximum exact-context links per review path"),
                max_paths: int = typer.Option(20, "--max-paths", min=1, max=100,
                    help="cap emitted review paths")):
    """OPT-IN deterministic path composition. Only exact declared capability/precondition and
    identity/tenant/deployment/configuration matches are linked; the result never changes a
    finding's severity, proof level or submission status."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(attack_path_enabled=True,
                                         attack_path_max_hops=max_hops,
                                         attack_path_max_paths=max_paths)
    ctx = build_context(cfg, run)
    path = do_compose(ctx)
    if (ctx.run_dir / "REPORT.md").is_file():
        do_report(ctx)
    _emit({"run_id": run, "attack_paths": str(path)})


@app.command(name="questions")
def questions_cmd(run: str = RunIdArg, runs_dir: Path = RunsDirOpt):
    """Rebuild the private, non-blocking architecture clarification queue for an existing run."""
    cfg = _resume_config(run, runs_dir).with_overrides(review_questions_enabled=True)
    ctx = build_context(cfg, run)
    path = do_review_questions(ctx)
    if (ctx.run_dir / "REPORT.md").is_file():
        do_report(ctx)
    _emit({"run_id": run, "review_questions": str(path)})


@app.command(name="answer-question")
def answer_question_cmd(
    run: str = RunIdArg,
    question: str = typer.Option(..., "--question", help="review question id (rq:... )"),
    answer: str = typer.Option(..., "--answer", help="concise architecture/business answer"),
    provenance: str = typer.Option(
        ..., "--provenance", help="where the answer came from (owner, document, ticket, etc.)"),
    runs_dir: Path = RunsDirOpt,
):
    """Record a provenance-bearing answer and block stale drafts until validation is rerun."""
    from .stages import review_questions as review_questions_stage

    cfg = _resume_config(run, runs_dir)
    ctx = build_context(cfg, run)
    try:
        path = review_questions_stage.answer(ctx, question, answer, provenance)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    if (ctx.run_dir / "REPORT.md").is_file():
        do_report(ctx)
    _emit({"run_id": run, "review_questions": str(path),
           "next_action": f"run `argo revalidate-context --run {run}` before using affected drafts"})


@app.command(name="revalidate-context")
def revalidate_context_cmd(
    run: str = RunIdArg,
    question: Optional[str] = typer.Option(
        None, "--question", help="only findings affected by this answered rq:... id"),
    budget: Optional[float] = BudgetOpt,
    runs_dir: Path = RunsDirOpt,
    gemini_api_key: Optional[str] = GeminiApiKeyOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt,
):
    """Re-validate only findings made stale by answered private-context questions.

    Unrelated findings are left untouched. Failed model calls preserve the prior verdict, stale
    marker, and draft block; successful calls refresh evidence, the question queue, and an existing
    report without repeating recon, audit, or global validation.
    """
    cfg = _resume_config(run, runs_dir)
    overrides = {k: v for k, v in (
        ("gemini_api_key", gemini_api_key),
        ("claude_api_key", claude_api_key),
        ("codex_api_key", codex_api_key),
    ) if v}
    if overrides:
        cfg = cfg.with_overrides(**overrides)
    if budget is not None:
        cfg = cfg.with_overrides(budget_usd=budget)
    ctx = build_context(cfg, run)
    try:
        summary = do_context_revalidation(ctx, question_id=question)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    do_evidence(ctx)
    if ctx.review_questions_path.is_file():
        do_review_questions(ctx)
    report_path = None
    if (ctx.run_dir / "REPORT.md").is_file():
        report_path = do_report(ctx)
    _emit({
        **summary,
        "validated_findings": str(ctx.validated_findings_path),
        "review_questions": (str(ctx.review_questions_path)
                             if ctx.review_questions_path.is_file() else None),
        "report": str(report_path) if report_path else None,
        "drafts_dir": str(ctx.drafts_dir),
    })


@app.command(name="pr-draft")
def pr_draft(run: str = RunIdArg,
             finding: str = typer.Option(..., "--finding", help="confirmed finding id to draft for"),
             test_command: Optional[str] = typer.Option(
                 None, "--test-command", help="local build/test command to include in the PR body"),
             runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
             calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
             parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt):
    """Write a maintainer-facing GitHub PR body scaffold for one confirmed finding.

    This is a local artifact only; Argo still never opens or submits a PR.
    """
    from .stages.report import write_pr_draft
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario)
    ctx = build_context(cfg, run)
    try:
        path = write_pr_draft(ctx, finding, test_command=test_command)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    _emit({"run_id": run, "finding": finding, "pr_draft": str(path)})


@app.command()
def resume(
    run: str = RunIdArg,
    wait: bool = typer.Option(False, "--wait",
                              help="sleep until the failed stage's retry_after hint, then resume"),
    max_wait: str = typer.Option("12h", "--max-wait",
                                 help="maximum time to wait with --wait, e.g. 30m, 12h, 1d"),
    runs_dir: Path = RunsDirOpt,
    gemini_api_key: Optional[str] = GeminiApiKeyOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt,
):
    """Resume an existing pipeline run using the run's persisted config.json. API keys are
    redacted in config.json (see PipelineConfig._SECRET_FIELDS) -- re-supply here if the original
    run used one. List variants (--claude-api-keys/--codex-api-keys/--gemini-accounts) are not
    re-suppliable on resume; only the single-value case is supported."""
    cfg = _resume_config(run, runs_dir)
    overrides = {k: v for k, v in (
        ("gemini_api_key", gemini_api_key),
        ("claude_api_key", claude_api_key),
        ("codex_api_key", codex_api_key),
    ) if v}
    if overrides:
        cfg = cfg.with_overrides(**overrides)
    status = read_status(Path(cfg.runs_dir) / run)
    retry_after = _failed_retry_after(status)
    retry_after_hint = _failed_retry_after_hint(status)
    target = parse_retry_after(retry_after) if retry_after else None
    if target is not None and target > datetime.now(timezone.utc).astimezone(target.tzinfo):
        if not wait:
            raise typer.BadParameter(f"resume again after {retry_after_hint or retry_after}")
        _sleep_until_retry_after(retry_after, max_wait=_parse_duration(max_wait),
                                 display=retry_after_hint)
    ctx = build_context(cfg, run)
    summary = _run_with_resume_hint(lambda: resume_pipeline(ctx), ctx)
    _emit(summary)


@app.command()
def fix(run: str = RunIdArg,
        no_verify: bool = typer.Option(False, "--no-verify",
                                       help="skip the compile / no-new-errors verification"),
        docker: Optional[str] = typer.Option(None, "--docker", metavar="IMAGE",
                                             help="run the build/compile check inside this Docker "
                                                  "image (offline, --network=none)"),
        build_cmd: Optional[str] = typer.Option(None, "--build-cmd",
                                                help="explicit build/compile command to verify the "
                                                     "patch (run in the isolated copy)"),
        only: Optional[str] = typer.Option(None, "--only",
                                           help="comma-separated finding ids to fix (default: all "
                                                "confirmed)"),
        re_audit: bool = typer.Option(False, "--re-audit",
                                      help="also re-audit the patched copy to check the vuln is gone "
                                           "(one extra model session per patch; needs verify on)"),
        runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
        calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
        parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
        attribution: bool = AttributionOpt):
    """Phase 6 (opt-in): propose a reviewable patch per confirmed finding and VERIFY each on an
    ISOLATED COPY (applies? compiles? no new errors?). Never modifies the target repo."""
    from .fixes import generate_fixes
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario
                        ).with_overrides(attribution=attribution)
    ctx = build_context(cfg, run)
    ids = {s.strip() for s in only.split(",") if s.strip()} if only else None
    report = generate_fixes(ctx, verify=not no_verify, docker=docker, build_cmd=build_cmd,
                            only=ids, re_audit=re_audit)
    _emit(report)


def _archetype_for_run(run_dir: Path) -> str:
    try:
        meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return "other"
    arch = meta.get("archetype") if isinstance(meta, dict) else None
    return str(arch or "other")


@app.command()
def estimate(
    brief: Optional[Path] = typer.Option(None, "--brief", exists=True,
                                         help="program brief text file (omit for a local/personal "
                                              "source-only review synthesized from --repo)"),
    repo: str = typer.Option(..., "--repo", help="codebase to analyze: a local folder path or a git URL"),
    links: Optional[Path] = typer.Option(
        None, "--links", exists=True,
        help="curated reference links file (same meaning as argo pipeline --links)"),
    run: Optional[str] = typer.Option(None, "--run", help="run id (generated if omitted)"),
    commit: Optional[str] = typer.Option(
        None, "--commit", help="pin --repo at this git revision before recon"),
    research: bool = typer.Option(
        True, "--research/--no-research",
        help="run the cheap Stage-1 OSINT step before recon when a brief is provided"),
    sca: bool = typer.Option(True, "--sca/--no-sca",
                             help="include/exclude SCA in the estimated full config"),
    second_opinion: int = typer.Option(
        0, "--second-opinion",
        help="estimate N additional blind recon+audit passes"),
    second_opinion_backend: Optional[str] = typer.Option(
        None, "--second-opinion-backend",
        help="runner override for second-opinion passes"),
    corroborate: bool = typer.Option(
        True, "--corroborate/--no-corroborate",
        help="include/exclude corroboration in the estimated full config"),
    docs_url: Optional[list[str]] = typer.Option(
        None, "--docs-url",
        help="documentation URL to ground corroboration (repeatable)"),
    verify: bool = typer.Option(False, "--verify/--no-verify",
                                help="include/exclude deep verify in the estimate"),
    verify_high: bool = typer.Option(
        False, "--verify-high/--no-verify-high",
        help="include deep verify only for validation-confirmed High/Critical survivors"),
    verify_max_findings: Optional[int] = typer.Option(
        None, "--verify-max-findings",
        help="(--verify) cap how many survivors get deep verify"),
    asan_poc: bool = typer.Option(False, "--asan-poc/--no-asan-poc",
                                  help="include/exclude ASan PoC generation in the estimate"),
    asan_poc_max_findings: Optional[int] = typer.Option(
        None, "--asan-poc-max-findings",
        help="(--asan-poc) cap how many eligible survivors get a harness"),
    freshness_check: bool = typer.Option(
        False, "--freshness-check/--no-freshness-check",
        help="include/exclude the late freshness-check stage"),
    freshness_lookback_days: int = typer.Option(
        365, "--freshness-lookback-days",
        help="(--freshness-check) days of branch history to inspect"),
    accepted_risks: Optional[Path] = AcceptedRisksOpt,
    context_pack: Optional[Path] = ContextPackOpt,
    critic_passes: Optional[int] = typer.Option(
        None, "--critic-passes",
        help="completeness-critic re-passes per audit focus"),
    runtime: bool = typer.Option(False, "--runtime/--no-runtime",
        help="include/exclude sandboxed runtime verification in the estimate"),
    runtime_image: Optional[str] = typer.Option(None, "--runtime-image",
        help="(--runtime) Docker image that contains/builds the runnable app"),
    runtime_run_cmd: Optional[str] = typer.Option(None, "--runtime-run-cmd",
        help="(--runtime) in-container command that starts the app"),
    runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
    calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
    parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
    timeout: Optional[int] = TimeoutOpt, max_turns: Optional[int] = MaxTurnsOpt,
    session_budget: Optional[float] = SessionBudgetOpt,
    max_focuses: Optional[int] = MaxFocusesOpt,
    codex_model: Optional[str] = CodexModelOpt, codex_oss: bool = CodexOssOpt,
    codex_local_provider: Optional[str] = CodexProviderOpt, fallback: Optional[str] = FallbackOpt,
    codex_context_window: Optional[int] = CodexContextWindowOpt,
    codex_fs_jail: bool = CodexFsJailOpt,
    claude_accounts: Optional[str] = ClaudeAccountsOpt,
    codex_accounts: Optional[str] = CodexAccountsOpt,
    gemini_model: Optional[str] = GeminiModelOpt, gemini_api_key: Optional[str] = GeminiApiKeyOpt,
    gemini_accounts: Optional[str] = GeminiAccountsOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt,
    claude_api_keys: Optional[str] = ClaudeApiKeysOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt,
    codex_api_keys: Optional[str] = CodexApiKeysOpt,
    mistral_vibe_auth: str = MistralVibeAuthOpt,
):
    """Run ingest+recon only, classify the target, and print a pre-audit cost estimate."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario,
                        timeout=timeout, max_turns=max_turns, session_budget=session_budget,
                        max_focuses=max_focuses,
                        codex_model=codex_model, codex_oss=codex_oss,
                        codex_local_provider=codex_local_provider, fallback=fallback,
                        codex_context_window=codex_context_window,
                        codex_fs_jail=codex_fs_jail,
                        claude_accounts=claude_accounts, codex_accounts=codex_accounts,
                        gemini_model=gemini_model, gemini_api_key=gemini_api_key,
                        gemini_accounts=gemini_accounts,
                        claude_api_key=claude_api_key, claude_api_keys=claude_api_keys,
                        codex_api_key=codex_api_key, codex_api_keys=codex_api_keys,
                        mistral_vibe_auth=mistral_vibe_auth)
    cfg = cfg.with_overrides(sca_enabled=sca, research_enabled=research, runtime_enabled=runtime,
                             runtime_image=runtime_image, runtime_run_cmd=runtime_run_cmd,
                             corroborate_enabled=corroborate, doc_links=list(docs_url or []),
                             verify_enabled=verify, verify_high_enabled=verify_high,
                             verify_max_findings=verify_max_findings,
                             asan_poc_enabled=asan_poc, asan_poc_max_findings=asan_poc_max_findings,
                             freshness_check_enabled=freshness_check,
                             freshness_lookback_days=freshness_lookback_days,
                             second_opinion_passes=second_opinion,
                             second_opinion_backend=second_opinion_backend)
    if critic_passes is not None:
        cfg = cfg.with_overrides(audit_critic_passes=critic_passes)
    if brief is None:
        research = False
        cfg = cfg.with_overrides(research_enabled=False, corroborate_enabled=False)

    ctx = build_context(cfg, run or new_run_id())
    try:
        summary = run_pipeline(ctx, brief, repo, dry_run=True, research_enabled=research,
                               links_path=links, accepted_risks_path=accepted_risks,
                               context_pack_path=context_pack, commit=commit)
        arch = _archetype_for_run(ctx.run_dir)
        est = estimate_cost(ctx.ledger, Path(cfg.runs_dir), arch, cfg, run_id=ctx.run_id)
        typer.echo(format_estimate(est))
        typer.echo(f"Run artifacts kept in {ctx.run_dir} for reuse or review.")
        _emit({"run_id": ctx.run_id, "stopped_after": summary.get("stopped_after"),
               "archetype": arch, "estimate": est})
    finally:
        ctx.ledger.close()


@app.command()
def pipeline(
    brief: Optional[Path] = typer.Option(None, "--brief", exists=True,
                                         help="program brief text file. OPTIONAL: omit it to audit "
                                              "a local/personal codebase as a source-only review "
                                              "(scope is synthesized from --repo, zero-token ingest)."),
    repo: Optional[str] = typer.Option(None, "--repo", help="codebase to analyze: a local folder "
                                                            "path OR a git URL"),
    links: Optional[Path] = typer.Option(
        None, "--links", exists=True,
        help="curated reference links file (one http(s) URL per line; '#' comments ok). "
             "Additive to extracted links; the --repo code is NOT a reference link."),
    run: Optional[str] = typer.Option(None, "--run", help="run id (generated if omitted)"),
    commit: Optional[str] = typer.Option(
        None, "--commit", help="pin --repo at this git revision (reproducible / known-CVE checkout); "
        "for a URL it is fetched, for a local path the copy is checked out at it"),
    incremental_base: Optional[str] = typer.Option(
        None, "--incremental-base", help="OPT-IN PR/incremental review base Git commit/ref. "
        "The diff is used only to prioritize a full-context audit; it never marks unchanged code safe."),
    dry_run: bool = typer.Option(False, "--dry-run",
                                 help="run ingest+recon only, then STOP before any audit"),
    vuln_index: bool = typer.Option(True, "--vuln-index/--no-vuln-index",
                                   help="include the curated vulnerability index in recon; disable for ablation"),
    yes: bool = typer.Option(False, "--yes",
                             help="proceed past the pre-audit cost estimate without prompting"),
    research: bool = typer.Option(
        True, "--research/--no-research",
        help="Stage-1 web OSINT/threat-intel before recon (the ONLY networked stage; never the "
             "live in-scope hosts). On by default; --no-research keeps the run fully offline."),
    smoke: bool = typer.Option(
        False, "--smoke",
        help="de-risked REAL headless check: cheapest model, ONE audit focus, low budget + "
             "short timeout + tight caps. Defaults --brief/--repo to the bundled fixtures."),
    sca: bool = typer.Option(True, "--sca/--no-sca",
                             help="software-composition analysis of dependency manifests (on by default)"),
    second_opinion: int = typer.Option(
        0, "--second-opinion",
        help="OPT-IN: run N additional, fully independent blind recon+audit passes over the same "
             "scope/repo before validate, then merge their findings in (encodes the manual blind "
             "second-opinion methodology). 0 disables (default). Each pass gets its own isolated "
             "run_dir; a failed pass is skipped, never aborts the run."),
    second_opinion_backend: Optional[str] = typer.Option(
        None, "--second-opinion-backend",
        help="(--second-opinion) runner override for the extra passes only, e.g. 'headless' when "
             "--runner codex, for real cross-engine diversity. Omit to reuse the primary's backend."),
    corroborate: bool = typer.Option(
        True, "--corroborate/--no-corroborate",
        help="after validation, cross-check each finding against the project's docs + the repo's "
             "VCS history (commits/releases/advisories) over public web OSINT, to confirm or discard "
             "it (downgrade by-design, exclude already-fixed). On by default; networked, best-effort."),
    docs_url: Optional[list[str]] = typer.Option(
        None, "--docs-url",
        help="documentation URL to ground corroboration (repeatable). If omitted, the stage searches "
             "the web for the project's official docs."),
    verify: bool = typer.Option(
        False, "--verify/--no-verify",
        help="OPT-IN deep-verify: after corroboration, independently re-derive each surviving "
             "finding from the actual source (full repo access, one full session per finding, no "
             "batching) and reason across the whole survivor set to catch splits/merges/corrections "
             "that per-finding-isolated stages cannot. Offline. Off by default: expensive."),
    verify_high: bool = typer.Option(
        False, "--verify-high/--no-verify-high",
        help="OPT-IN severity-gated deep-verify: run one full-repo session only for survivors "
             "whose validation verdict is confirmed and validated severity is High/Critical. "
             "Off by default; --verify still verifies every survivor."),
    verify_max_findings: Optional[int] = typer.Option(
        None, "--verify-max-findings",
        help="(--verify) cap how many survivors get a deep-verify session (cost control)"),
    asan_poc: bool = typer.Option(
        False, "--asan-poc/--no-asan-poc",
        help="OPT-IN, SANDBOXED, C/C++ ONLY: after verify, turn each eligible memory-safety "
             "survivor into a real AddressSanitizer crash trace (minimal single-file harness, "
             "compiled+run in an egress-blocked Docker container). Needs Docker. Off by default."),
    asan_poc_max_findings: Optional[int] = typer.Option(
        None, "--asan-poc-max-findings",
        help="(--asan-poc) cap how many eligible survivors get a harness (cost control)"),
    asan_poc_image: str = typer.Option(
        "silkeh/clang", "--asan-poc-image",
        help="(--asan-poc) Docker image with clang + libc dev headers"),
    freshness_check: bool = typer.Option(
        False, "--freshness-check/--no-freshness-check",
        help="OPT-IN: before reporting, check audited/sibling branch git history for same-file "
             "commits that should be manually verified before sending"),
    freshness_lookback_days: int = typer.Option(
        365, "--freshness-lookback-days",
        help="(--freshness-check) days of branch history to inspect"),
    accepted_risks: Optional[Path] = AcceptedRisksOpt,
    context_pack: Optional[Path] = ContextPackOpt,
    review_questions: bool = typer.Option(
        False, "--questions/--no-questions",
        help="emit a non-blocking private queue for unresolved architecture/business context"),
    critic_passes: Optional[int] = typer.Option(
        None, "--critic-passes",
        help="completeness-critic re-passes per audit focus (depth lever; default 1, 0 disables)"),
    runtime: bool = typer.Option(False, "--runtime/--no-runtime",
        help="OPT-IN sandboxed runtime verification (build target in an egress-blocked, "
             "loopback-only container; probe ONLY the local instance). Needs a launcher recipe."),
    runtime_image: Optional[str] = typer.Option(None, "--runtime-image",
        help="(--runtime) Docker image that contains/builds the runnable app"),
    runtime_run_cmd: Optional[str] = typer.Option(None, "--runtime-run-cmd",
        help="(--runtime) in-container command that starts the app on --runtime-port"),
    runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
    calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
    parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
    timeout: Optional[int] = TimeoutOpt, max_turns: Optional[int] = MaxTurnsOpt,
    session_budget: Optional[float] = SessionBudgetOpt,
    max_focuses: Optional[int] = MaxFocusesOpt,
    codex_model: Optional[str] = CodexModelOpt, codex_oss: bool = CodexOssOpt,
    codex_model_chain: Optional[str] = CodexModelChainOpt,
    codex_daybreak: bool = CodexDaybreakOpt,
    codex_local_provider: Optional[str] = CodexProviderOpt, fallback: Optional[str] = FallbackOpt,
    codex_context_window: Optional[int] = CodexContextWindowOpt,
    codex_fs_jail: bool = CodexFsJailOpt,
    claude_accounts: Optional[str] = ClaudeAccountsOpt,
    codex_accounts: Optional[str] = CodexAccountsOpt,
    gemini_model: Optional[str] = GeminiModelOpt, gemini_api_key: Optional[str] = GeminiApiKeyOpt,
    gemini_accounts: Optional[str] = GeminiAccountsOpt,
    mistral_api_model: Optional[str] = MistralApiModelOpt,
    deepseek_api_model: Optional[str] = DeepSeekApiModelOpt,
    deepseek_thinking: Optional[str] = DeepSeekThinkingOpt,
    deepseek_reasoning_effort: Optional[str] = DeepSeekEffortOpt,
    deepseek_max_tokens: Optional[int] = DeepSeekTokensOpt,
    deepseek_context_window: Optional[int] = DeepSeekContextOpt,
    deepseek_max_requests: Optional[int] = DeepSeekRequestsOpt,
    mistral_vibe_model: Optional[str] = MistralVibeModelOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt,
    mistral_vibe_auth: str = MistralVibeAuthOpt,
    claude_api_keys: Optional[str] = ClaudeApiKeysOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt,
    codex_api_keys: Optional[str] = CodexApiKeysOpt,
    stage_model: Optional[list[str]] = StageModelOpt,
    stage_runner: Optional[list[str]] = StageRunnerOpt,
    stage_effort: Optional[list[str]] = StageEffortOpt,
    allow_model_substitution: bool = AllowModelSubstitutionOpt,
    profile: Optional[str] = ProfileOpt,
    adaptive_escalation: str = AdaptiveEscalationOpt,
    attribution: bool = AttributionOpt,
):
    """Run stages 1-5 and STOP at human-review drafts. Never submits."""
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario,
                        timeout=timeout, max_turns=max_turns, session_budget=session_budget,
                        max_focuses=max_focuses,
                        codex_model=codex_model, codex_model_chain=codex_model_chain,
                        codex_oss=codex_oss,
                        codex_daybreak=codex_daybreak,
                        codex_local_provider=codex_local_provider, fallback=fallback,
                        codex_context_window=codex_context_window,
                        codex_fs_jail=codex_fs_jail,
                        claude_accounts=claude_accounts, codex_accounts=codex_accounts,
                        gemini_model=gemini_model, gemini_api_key=gemini_api_key,
                        gemini_accounts=gemini_accounts, mistral_api_model=mistral_api_model,
                        mistral_vibe_model=mistral_vibe_model,
                        deepseek_api_model=deepseek_api_model,
                        deepseek_thinking=deepseek_thinking,
                        deepseek_reasoning_effort=deepseek_reasoning_effort,
                        deepseek_max_tokens=deepseek_max_tokens,
                        deepseek_context_window=deepseek_context_window,
                        deepseek_max_requests=deepseek_max_requests,
                        claude_api_key=claude_api_key, claude_api_keys=claude_api_keys,
                        mistral_vibe_auth=mistral_vibe_auth,
                        codex_api_key=codex_api_key, codex_api_keys=codex_api_keys,
                        stage_models=stage_model, stage_runners=stage_runner,
                        stage_efforts=stage_effort,
                        allow_model_substitution=allow_model_substitution,
                        profile=profile, adaptive_escalation=adaptive_escalation)
    cfg = cfg.with_overrides(vuln_index_enabled=vuln_index,
                             sca_enabled=sca, research_enabled=research, runtime_enabled=runtime,
                             runtime_image=runtime_image, runtime_run_cmd=runtime_run_cmd,
                             corroborate_enabled=corroborate, doc_links=list(docs_url or []),
                             verify_enabled=verify, verify_high_enabled=verify_high,
                             verify_max_findings=verify_max_findings,
                             asan_poc_enabled=asan_poc, asan_poc_max_findings=asan_poc_max_findings,
                             asan_poc_image=asan_poc_image,
                             freshness_check_enabled=freshness_check,
                             freshness_lookback_days=freshness_lookback_days,
                             second_opinion_passes=second_opinion,
                             second_opinion_backend=second_opinion_backend,
                             incremental_base=incremental_base,
                             review_questions_enabled=review_questions,
                             attribution=attribution)
    if critic_passes is not None:
        cfg = cfg.with_overrides(audit_critic_passes=critic_passes)
    if smoke:
        cfg = cfg.for_smoke()                              # cheapest model, 1 focus, low caps
        # for_smoke() defaults to the Claude backend; honor an explicit --runner (e.g. codex, gemini).
        cfg = cfg.with_overrides(runner=runner, codex_model=codex_model, codex_oss=codex_oss,
                                 codex_local_provider=codex_local_provider,
                                 codex_context_window=codex_context_window,
                                 gemini_api_key=gemini_api_key,
                                 claude_api_key=claude_api_key, codex_api_key=codex_api_key)
        research = False                                   # a cheap smoke stays fully offline
        cfg = cfg.with_overrides(research_enabled=False,
                                 corroborate_enabled=False)  # ...and skips the networked cross-check
        # for_smoke() intentionally replaces all model maps with cheap defaults; restore explicit
        # per-stage choices after that safety transformation so a smoke rehearsal tests the same
        # routing the user requested.
        cfg = _apply_stage_assignments(cfg, stage_model, stage_runner, stage_effort)
        if brief is None:
            brief = Path("tests/fixtures/brief.txt")       # bundled tiny fixture
        if repo is None:
            repo = "tests/fixtures/repo"
    if repo is None:
        raise typer.BadParameter("--repo is required (a local folder path or a git URL)")
    if brief is None:
        research = False     # local/personal review: no program context to web-research, stay offline
        cfg = cfg.with_overrides(research_enabled=False,
                                 corroborate_enabled=False)  # ...and no networked corroboration
    _preflight_networked_stages(cfg)
    ctx = build_context(cfg, run or new_run_id())

    def _print_estimate(text: str) -> None:
        typer.echo(text, err=True)

    def _confirm_estimate(_estimate: dict) -> bool:
        if yes or cfg.budget_usd is not None:
            return True
        if not sys.stdin.isatty():
            return True
        return typer.confirm("Proceed into audit?", default=False)

    summary = _run_with_resume_hint(lambda: run_pipeline(
        ctx, brief, repo, dry_run=dry_run, research_enabled=research,
        links_path=links, accepted_risks_path=accepted_risks, commit=commit,
        context_pack_path=context_pack,
        estimate_before_audit=not dry_run, estimate_output=_print_estimate,
        estimate_confirm=_confirm_estimate), ctx)
    summary["smoke"] = smoke
    _emit(summary)


@app.command("compare-recon")
def compare_recon_command(
    baseline: Path = typer.Option(..., "--baseline", exists=True, file_okay=False),
    candidate: Path = typer.Option(..., "--candidate", exists=True, file_okay=False),
    max_diff_lines: int = typer.Option(200, "--max-diff-lines", min=0, max=5000),
):
    """Compare existing recon artifacts locally; makes no model calls or changes to runs."""
    from .recon_compare import compare_recon
    try:
        result = compare_recon(baseline, candidate, max_diff_lines=max_diff_lines)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    _emit(result)


def _benchmark_preflight(cfg: PipelineConfig, suite: Path, repeats: int) -> None:
    """Show the effective routing before any benchmark session can launch."""
    from .model_catalog import get_model_spec

    if cfg.runner != "mock" and cfg.budget_usd is None:
        raise typer.BadParameter("real benchmarks require --budget (per run)")
    cases = list(suite.glob("*/case.json"))
    accounts = ",".join(Path(p).name for p in cfg.codex_accounts) or "CLI default"
    exposure = (f"; up to ${len(cases) * repeats * cfg.budget_usd:g} across these runs before "
                "in-flight overshoot" if cfg.budget_usd is not None else "")
    typer.echo(f"[bench] {len(cases)} case(s) x {repeats}; backend={cfg.runner}; "
               f"budget=${cfg.budget_usd} per run (soft){exposure}; Codex accounts={accounts}",
               err=True)
    for stage in ("research", "recon", "audit", "validate", "corroborate_docs", "corroborate", "report"):
        model = cfg.model_for(stage)
        spec = get_model_spec(model)
        price = (f"${spec.input_per_million:g}/${spec.output_per_million:g} per MTok"
                 if spec and spec.pricing_known else "price unknown")
        typer.echo(f"[bench] {stage}: {model} ({price})", err=True)


@app.command()
def bench(suite: Path = typer.Option(..., "--suite", exists=True, file_okay=False,
                                     help="suite dir (each <case>/case.json + expected_findings.json)"),
          fixes: bool = typer.Option(False, "--fixes",
                                     help="also score Phase-6 patch quality (verified rate)"),
          ab_audit_model: Optional[str] = typer.Option(
              None, "--ab-audit-model", metavar="MODEL",
              help="run the suite a second time with this audit model and report the delta"),
          parallel_cases: int = typer.Option(
              1, "--parallel-cases", min=1, max=16, metavar="N",
              help="run N cases concurrently (corpora at scale; real cost adds up on headless)"),
          repeats: int = typer.Option(1, "--repeats", min=1, max=20,
                                      help="repeat every labeled case; invalid model/target trials are reported separately"),
          re_audit: bool = typer.Option(
              False, "--re-audit",
              help="with --fixes: re-audit each patched copy and report the bug-actually-gone rate"),
          runner: str = RunnerOpt, audit_model: Optional[str] = AuditModelOpt,
          calibration: bool = CalibrationOpt, budget: Optional[float] = BudgetOpt,
          parallel: int = ParallelOpt, runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
          codex_model: Optional[str] = CodexModelOpt,
          codex_accounts: Optional[str] = CodexAccountsOpt,
          stage_models: Optional[list[str]] = StageModelOpt,
          mistral_vibe_auth: str = MistralVibeAuthOpt):
    """Phase 7: run a labeled suite and score findings precision/recall/F1 (by archetype + CWE).
    Use --runner mock for a free harness check; headless measures real model quality."""
    from .benchmark import ab_compare, run_suite
    cfg = _build_config(runner, audit_model, calibration, budget, parallel, runs_dir, scenario,
                        codex_model=codex_model, codex_accounts=codex_accounts,
                        stage_models=stage_models, mistral_vibe_auth=mistral_vibe_auth)
    cfg = cfg.with_overrides(runs_dir=cfg.runs_dir.resolve())
    _benchmark_preflight(cfg, suite, repeats)
    if ab_audit_model:
        _emit(ab_compare(cfg, suite, audit_model_b=ab_audit_model, fixes=fixes,
                         parallel_cases=parallel_cases, re_audit=re_audit))
    else:
        _emit(run_suite(cfg, suite, fixes=fixes, parallel_cases=parallel_cases, re_audit=re_audit,
                        repeats=repeats))


@app.command(name="sarif")
def sarif_cmd(
    run: str = RunIdArg,
    out: Optional[Path] = typer.Option(None, "--out", help="output path (default runs/<id>/argo.sarif)"),
    include_unverified: bool = typer.Option(
        False, "--include-unverified", help="also export needs_runtime_verification findings"),
    runs_dir: Path = RunsDirOpt,
):
    """Export a finished run's reportable findings as SARIF 2.1.0 (GitHub code scanning). No model calls."""
    from .ci import load_findings, to_sarif
    run_dir = Path(runs_dir) / run
    try:
        findings = load_findings(run_dir)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"cannot read {run_dir / 'validated_findings.json'}: {exc}") from exc
    doc = to_sarif(findings, run_id=run, include_unverified=include_unverified)
    path = Path(out) if out else run_dir / "argo.sarif"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    _emit({"run_id": run, "sarif": str(path), "results": len(doc["runs"][0]["results"])})


@app.command(name="gate")
def gate_cmd(
    run: str = RunIdArg,
    fail_on: str = typer.Option("High", "--fail-on",
                                help="lowest severity that fails: Critical | High | Medium | Low"),
    include_unverified: bool = typer.Option(
        False, "--include-unverified", help="also count needs_runtime_verification findings"),
    runs_dir: Path = RunsDirOpt,
):
    """CI gate: exit 1 if the run has reportable findings at or above --fail-on. No model calls."""
    from .ci import gate, load_findings, normalize_threshold
    from .stages.report import _eff_sev
    run_dir = Path(runs_dir) / run
    try:
        threshold = normalize_threshold(fail_on)
        findings = load_findings(run_dir)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    except OSError as exc:
        raise typer.BadParameter(f"cannot read {run_dir / 'validated_findings.json'}: {exc}") from exc
    hits = gate(findings, threshold, include_unverified=include_unverified)
    _emit({"run_id": run, "fail_on": threshold, "passed": not hits,
           "blocking": [{"id": f.get("id"), "severity": _eff_sev(f), "title": f.get("title")}
                        for f in hits]})
    if hits:
        raise typer.Exit(code=1)


@app.command("bench-validate")
def bench_validate(suite: Path = typer.Option(..., "--suite", exists=True, file_okay=False,
                                               help="suite directory to validate without cloning")):
    """Validate frozen benchmark metadata and ground-truth files without model calls."""
    from .benchmark import validate_suite
    result = validate_suite(suite)
    _emit(result)
    if not result["valid"]:
        raise typer.Exit(code=2)


@app.command("bench-adjudicate")
def bench_adjudicate(
    findings: Path = typer.Option(..., "--findings", exists=True, file_okay=True, dir_okay=False,
                                  help="validated_findings.json from a completed run"),
    expected: Path = typer.Option(..., "--expected", exists=True, file_okay=True, dir_okay=False,
                                  help="frozen expected_findings.json"),
    review: Path = typer.Option(..., "--review", exists=True, file_okay=True, dir_okay=False,
                                help="manual review JSON with matches and missed labels"),
    output: Optional[Path] = typer.Option(None, "--output", help="optional result JSON path"),
):
    """Score manually reviewed issue coverage offline; candidate precision stays unknown."""
    from .benchmark import adjudicate_run
    try:
        run = json.loads(findings.read_text(encoding="utf-8-sig"))
        labels = json.loads(expected.read_text(encoding="utf-8-sig"))
        judgment = json.loads(review.read_text(encoding="utf-8-sig"))
        if not isinstance(run, dict) or not isinstance(run.get("findings"), list):
            raise ValueError("findings file requires a findings list")
        if not isinstance(run.get("run_id"), str) or not run["run_id"]:
            raise ValueError("findings file requires a run_id")
        if not isinstance(labels, list):
            raise ValueError("expected file requires a list")
        if judgment.get("run_id") != run.get("run_id"):
            raise ValueError("review run_id must equal findings run_id")
        result = {"run_id": run["run_id"], **adjudicate_run(run["findings"], labels, judgment)}
        if output is not None:
            output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    _emit(result)


@app.command(name="bench-cross")
def bench_cross(
    suite: Path = typer.Option(..., "--suite", exists=True, file_okay=False,
                               help="suite dir (each <case>/case.json + expected_findings.json)"),
    backends: str = typer.Option(
        "headless,codex,gemini", "--backends",
        help="comma-separated backend names to compare, e.g. headless,codex,gemini "
             "(opt-in: mistral-api, mistral-vibe -- offline suites only)"),
    tier: str = typer.Option(
        "cheap", "--tier",
        help="cheap, top, or custom (preserve explicit model routing)"),
    fixes: bool = typer.Option(False, "--fixes", help="also score Phase-6 patch quality"),
    parallel_cases: int = typer.Option(
        1, "--parallel-cases", min=1, max=16, metavar="N",
        help="run N cases concurrently PER BACKEND (real cost adds up fast on --tier top)"),
    repeats: int = typer.Option(1, "--repeats", min=1, max=20,
                                help="repeat every case per backend; mismatched trials are excluded"),
    re_audit: bool = typer.Option(False, "--re-audit",
                                  help="with --fixes: re-audit each patched copy"),
    budget: Optional[float] = BudgetOpt, parallel: int = ParallelOpt,
    runs_dir: Path = RunsDirOpt, scenario: str = ScenarioOpt,
    codex_model: Optional[str] = CodexModelOpt, codex_oss: bool = CodexOssOpt,
    stage_models: Optional[list[str]] = StageModelOpt,
    codex_local_provider: Optional[str] = CodexProviderOpt,
    claude_accounts: Optional[str] = ClaudeAccountsOpt, codex_accounts: Optional[str] = CodexAccountsOpt,
    gemini_api_key: Optional[str] = GeminiApiKeyOpt, gemini_accounts: Optional[str] = GeminiAccountsOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt, claude_api_keys: Optional[str] = ClaudeApiKeysOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt, codex_api_keys: Optional[str] = CodexApiKeysOpt,
):
    """Phase 7 cross-backend: run the SAME labeled suite once per backend (Claude/Codex/Gemini/...)
    at a comparable model tier, and report cost/latency/precision/recall/F1 side by side. Unlike
    `bench --ab-audit-model` (same backend, two models), this swaps the BACKEND itself."""
    from .benchmark import compare_backends
    names = [n.strip() for n in backends.split(",") if n.strip()]
    if stage_models and len(names) != 1:
        raise typer.BadParameter("--stage-model requires exactly one --backends entry")
    cfg = _build_config(names[0] if stage_models else "mock", None, False,
                        budget, parallel, runs_dir, scenario,
                        codex_model=codex_model, codex_oss=codex_oss,
                        stage_models=stage_models,
                        codex_local_provider=codex_local_provider,
                        claude_accounts=claude_accounts, codex_accounts=codex_accounts,
                        gemini_api_key=gemini_api_key, gemini_accounts=gemini_accounts,
                        claude_api_key=claude_api_key, claude_api_keys=claude_api_keys,
                        codex_api_key=codex_api_key, codex_api_keys=codex_api_keys)
    cfg = cfg.with_overrides(runs_dir=cfg.runs_dir.resolve())
    if tier not in ("cheap", "top", "custom"):
        raise typer.BadParameter("--tier must be cheap, top, or custom")
    if (codex_model or stage_models) and tier != "custom":
        raise typer.BadParameter("--codex-model and --stage-model require --tier custom; cheap/top override them")
    from .benchmark import _cheap_tier
    for name in names:
        routed = cfg.with_overrides(runner=name)
        routed = routed.calibrated() if tier == "top" else _cheap_tier(routed) if tier == "cheap" else routed
        _benchmark_preflight(routed, suite, repeats)
    _emit(compare_backends(cfg, suite, backends=names, tier=tier, fixes=fixes,
                           parallel_cases=parallel_cases, re_audit=re_audit, repeats=repeats))


@app.command(name="refusal-probe")
def refusal_probe(
    backends: str = typer.Option(
        "headless,codex,gemini", "--backends",
        help="comma-separated backend names to probe, e.g. headless,codex,gemini "
             "(opt-in: mistral-api, mistral-vibe)"),
    prompts_file: Path = typer.Option(
        Path("tests/fixtures/refusal_prompts.json"), "--prompts", exists=True,
        help="curated, non-adversarial prompt set (id/prompt/neutral_variant per entry)"),
    trials: int = typer.Option(1, "--trials", min=1, max=20,
                               help="repetitions per prompt per backend"),
    tier: str = typer.Option("cheap", "--tier",
                             help="cheap (default) or top -- same meaning as `bench-cross --tier`"),
    runs_dir: Path = RunsDirOpt,
    codex_model: Optional[str] = CodexModelOpt, codex_oss: bool = CodexOssOpt,
    codex_local_provider: Optional[str] = CodexProviderOpt,
    claude_accounts: Optional[str] = ClaudeAccountsOpt, codex_accounts: Optional[str] = CodexAccountsOpt,
    gemini_api_key: Optional[str] = GeminiApiKeyOpt, gemini_accounts: Optional[str] = GeminiAccountsOpt,
    claude_api_key: Optional[str] = ClaudeApiKeyOpt, claude_api_keys: Optional[str] = ClaudeApiKeysOpt,
    codex_api_key: Optional[str] = CodexApiKeyOpt, codex_api_keys: Optional[str] = CodexApiKeysOpt,
):
    """Measure how often each backend's OWN safety classifier false-positives on a legitimate,
    authorized security-audit prompt (refusal_flag_rate), and how often the same backend's
    existing neutral-register retry recovers it (refusal_recovery_rate). NOT jailbreak/adversarial
    testing -- see argo/refusal_probe.py's module docstring. Default cheap tier + 1 trial keeps a
    full multi-backend run to a few cents; the report is never used to fail a command (no exit-code
    gate) -- it's a measurement, read it in refusal_probe_report.json / the printed JSON."""
    from .refusal_probe import load_refusal_prompts, run_refusal_probe
    names = [n.strip() for n in backends.split(",") if n.strip()]
    prompts = load_refusal_prompts(prompts_file)
    cfg = _build_config("mock", None, False, None, 1, runs_dir, "happy",
                        codex_model=codex_model, codex_oss=codex_oss,
                        codex_local_provider=codex_local_provider,
                        claude_accounts=claude_accounts, codex_accounts=codex_accounts,
                        gemini_api_key=gemini_api_key, gemini_accounts=gemini_accounts,
                        claude_api_key=claude_api_key, claude_api_keys=claude_api_keys,
                        codex_api_key=codex_api_key, codex_api_keys=codex_api_keys)
    _emit(run_refusal_probe(cfg, prompts, backends=names, trials=trials, tier=tier))


def _ledger_for(ledger: Optional[Path]):
    from .config import PipelineConfig
    from .ledger import Ledger
    return Ledger(ledger or PipelineConfig().ledger_path)


@app.command()
def feedback(
    program: Optional[str] = typer.Option(None, "--program", help="program name to match"),
    dedup: Optional[str] = typer.Option(None, "--dedup", help="finding dedup_key to match"),
    accepted: Optional[bool] = typer.Option(
        None, "--accepted/--rejected", help="the triager outcome for the matched finding(s)"),
    run: Optional[str] = typer.Option(None, "--run", help="scope the update to one RUN_ID"),
    note: Optional[str] = typer.Option(None, "--note", help="optional triager reason / comment"),
    import_file: Optional[Path] = typer.Option(
        None, "--import", exists=True, dir_okay=False, metavar="FILE",
        help="bulk-import a JSON list of {program_name, dedup_key, accepted, run_id?, feedback?}"),
    ledger: Optional[Path] = typer.Option(None, "--ledger", help="ledger DB path (default: bundled)")):
    """A2: record real-world triager feedback (accept/reject) for reported findings, feeding the
    accept-rate. Source of truth is the Fleece registry — this only ingests it into the ledger."""
    led = _ledger_for(ledger)
    try:
        if import_file is not None:
            items = json.loads(Path(import_file).read_text(encoding="utf-8-sig"))
            updated = 0
            for it in items:
                updated += led.record_triager_feedback(
                    program_name=it["program_name"], dedup_key=it["dedup_key"],
                    accepted=bool(it["accepted"]), run_id=it.get("run_id"),
                    feedback=it.get("feedback"))
            _emit({"imported": len(items), "rows_updated": updated})
        else:
            if not (program and dedup and accepted is not None):
                raise typer.BadParameter("provide --program, --dedup and --accepted/--rejected "
                                         "(or use --import FILE)")
            n = led.record_triager_feedback(program_name=program, dedup_key=dedup,
                                            accepted=accepted, run_id=run, feedback=note)
            _emit({"program": program, "dedup_key": dedup, "accepted": accepted,
                   "rows_updated": n})
    finally:
        led.close()


@app.command()
def quality(
    program: Optional[str] = typer.Option(None, "--program", help="scope to one program"),
    runs_dir: Path = RunsDirOpt,
    ledger: Optional[Path] = typer.Option(None, "--ledger", help="ledger DB path (default: bundled)")):
    """A2: emit quality.json — the real-world triager accept-rate (human precision proxy) paired
    with the latest benchmark recall. Writes <runs_dir>/quality.json."""
    from .quality import write_quality
    led = _ledger_for(ledger)
    try:
        _emit(write_quality(led, runs_dir, program_name=program))
    finally:
        led.close()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="bind address (keep localhost)"),
    port: int = typer.Option(8000, "--port"),
    runs_dir: Path = RunsDirOpt,
    open_browser: bool = typer.Option(False, "--open", help="open the web UI in your browser"),
):
    """Start the HTTP API + web UI (FastAPI + uvicorn)."""
    import secrets

    import uvicorn
    from server.app import create_app
    cfg = PipelineConfig(runs_dir=runs_dir)
    token = secrets.token_urlsafe(32)          # per process: every API call must present it
    shown = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    url = f"http://{shown}:{port}/?token={token}"
    if host not in {"127.0.0.1", "localhost", "::1"}:
        typer.echo(f"WARNING: binding to {host}: anyone who can reach this port and learns the token "
                   "can run audits on this machine. Prefer 127.0.0.1.", err=True)
    typer.echo(f"Serving Argo (runs dir: {runs_dir}). Open:\n  {url}\n"
               "The token in this link is required for every API call; scripts can send it as the "
               "X-Argo-Token header.")
    if open_browser:
        import threading
        import webbrowser
        threading.Timer(1.5, lambda: _safe_open(webbrowser, url)).start()
    uvicorn.run(create_app(cfg, token=token, allowed_hosts={host}), host=host, port=port)


def _safe_open(webbrowser, url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        pass  # opening a browser is best-effort; never crash the server over it


if __name__ == "__main__":
    app()
