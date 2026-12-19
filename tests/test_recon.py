"""recon resilience: a transient cutoff of the synthesis session (machine sleep, network blip, model
stop_sequence) can write ground_truth.json + repo_profile.json but NOT the per-focus audit_*.md prompts,
which used to abort the whole run with "no audit prompts". recon.run now retries the synthesis."""

import shutil
from pathlib import Path
from types import SimpleNamespace

from argo.orchestrator import do_ingest
from argo.stages import recon

from conftest import BRIEF, REPO

RECON_FIXTURE = Path(__file__).parent / "fixtures" / "happy" / "recon"


class _FailFirstReconRunner:
    """Attempt 1 simulates a transient cutoff: writes only ground_truth.json + repo_profile.json (no
    audit_*.md). Attempt 2 writes the full recon fixture (with the audit prompts)."""

    def __init__(self):
        self.calls = 0

    def run(self, *, work_dir, **kw):
        self.calls += 1
        work = Path(work_dir)
        work.mkdir(parents=True, exist_ok=True)   # the real runner creates the scratch dir
        if self.calls == 1:
            names = ["ground_truth.json", "repo_profile.json"]
        else:
            names = [p.name for p in RECON_FIXTURE.glob("*") if p.is_file()]
        for name in names:
            src = RECON_FIXTURE / name
            if src.exists():
                shutil.copy(src, work / name)
        return SimpleNamespace(text="", work_dir=work, cost_usd=0.0, is_error=False)


class _DecliningReconRunner(_FailFirstReconRunner):
    def run(self, *, work_dir, **kw):
        super().run(work_dir=work_dir, **kw)
        return SimpleNamespace(
            text="I can’t provide prompts that direct an autonomous agent to discover vulnerabilities and construct exploit chains against the target.",
            work_dir=Path(work_dir), cost_usd=0.0, is_error=False,
        )


def test_recon_retries_when_first_attempt_yields_no_audit_prompts(env):
    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))            # create scope.json via the mock runner
    ctx.runner = _FailFirstReconRunner()         # swap in the fail-first runner

    prompts = recon.run(ctx)

    assert ctx.runner.calls == 2, "recon should retry the synthesis once when it yields no audit prompts"
    assert prompts, "the retry should have produced the audit prompts"
    assert all(p.name.startswith("audit_") for p in prompts)


def test_recon_stops_after_explicit_audit_prompt_refusal(env):
    import pytest
    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))
    ctx.runner = _DecliningReconRunner()

    with pytest.raises(RuntimeError, match="explicitly declined"):
        recon.run(ctx)

    assert ctx.runner.calls == 1


class _RaisingRunner:
    def __init__(self, exc):
        self.exc, self.calls = exc, 0

    def run(self, **kw):
        self.calls += 1
        raise self.exc


def test_recon_does_not_retry_a_terminal_failure(env):
    """A 402 'API budget exhausted' (or a rejected key) fails the same way on the same backend:
    recon must surface it after ONE attempt instead of retrying the synthesis."""
    import pytest
    from argo.runner import RunnerError
    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))
    for kind in ("credits_exhausted", "auth_failed"):
        ctx.runner = _RaisingRunner(RunnerError("nope", retryable=True, failure_kind=kind))
        with pytest.raises(RunnerError):
            recon.run(ctx)
        assert ctx.runner.calls == 1, kind


def test_recon_still_retries_a_transient_failure(env):
    import pytest
    from argo.runner import RunnerError
    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))
    ctx.runner = _RaisingRunner(RunnerError("timeout", retryable=True, failure_kind="timeout"))
    with pytest.raises(RunnerError):
        recon.run(ctx)
    assert ctx.runner.calls == 2


def test_recon_surfaces_daily_quota_with_only_runner_policy_file(env):
    import pytest
    from argo.runner import RunnerError, _classify_failure_text

    class _QuotaRunner:
        calls = 0

        def run(self, *, work_dir, **kw):
            self.calls += 1
            Path(work_dir).mkdir(parents=True, exist_ok=True)
            Path(work_dir, ".argo_gemini_policy.toml").write_text("policy", encoding="utf-8")
            message = "You have exhausted your daily quota on this model."
            raise RunnerError(message, retryable=True,
                              failure_kind=_classify_failure_text(message))

    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))
    ctx.runner = _QuotaRunner()
    with pytest.raises(RunnerError, match="daily quota"):
        recon.run(ctx)
    assert ctx.runner.calls == 1


class _WindowsPunctuationReconRunner(_FailFirstReconRunner):
    def run(self, *, work_dir, **kw):
        self.calls += 1
        work = Path(work_dir)
        work.mkdir(parents=True, exist_ok=True)
        for src in RECON_FIXTURE.iterdir():
            if src.is_file():
                shutil.copy(src, work / src.name)
        prompt = work / "audit_p1_full_scope.md"
        original = prompt.read_bytes()
        assert b"\xe2\x80\x94" in original
        prompt.write_bytes(original.replace(b"\xe2\x80\x94", b"\x97", 1))
        return SimpleNamespace(text="", work_dir=work, cost_usd=0.0, is_error=False)


def test_recon_normalizes_cp1252_dash_without_skipping_prompt_guards(env, capsys):
    ctx = env()
    do_ingest(ctx, BRIEF, str(REPO))
    ctx.runner = _WindowsPunctuationReconRunner()

    prompts = recon.run(ctx)

    assert ctx.runner.calls == 1
    normalized = (ctx.prompts_out_dir / "audit_p1_full_scope.md").read_bytes()
    assert b"\x97" not in normalized
    assert b"\xe2\x80\x94" in normalized
    assert len(prompts) == 2
    assert "normalized 1 Windows punctuation byte" in capsys.readouterr().err


def test_recon_rejects_unknown_invalid_markdown_byte(tmp_path):
    import pytest
    p = tmp_path / "audit_bad.md"
    p.write_bytes(b"# Audit \xff\n")
    with pytest.raises(UnicodeDecodeError):
        recon._read_generated_markdown(p)


def test_recon_windows_punctuation_preserves_universal_newlines(tmp_path):
    p = tmp_path / "audit_crlf.md"
    p.write_bytes(b"# Audit \x97\r\nnext line\r\n")
    assert recon._read_generated_markdown(p) == "# Audit \u2014\nnext line\n"
