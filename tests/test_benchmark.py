"""Phase 7 — benchmark scoring + harness tests (zero tokens on the mock runner)."""

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from argo.benchmark import (Case, _aggregate, _aggregate_cross_backend, _cheap_tier, _run_case,
                            ab_compare, adjudicate_run, compare_backends, load_suite, run_suite,
                            score_run, validate_suite)

SUITE = Path(__file__).resolve().parent.parent / "benchmarks"
CORPORA = SUITE / "corpora"

needs_git = pytest.mark.skipif(not shutil.which("git"), reason="needs git")

# the three confirmed survivors the mock pipeline produces
_F = [
    {"id": "FULL-001", "cwe": "CWE-89", "affected": ["src/api/search.py:42"]},
    {"id": "AUTHZ-002", "cwe": "CWE-639", "affected": ["src/api/orders.py:120"]},
    {"id": "FULL-003", "cwe": "CWE-918", "affected": ["src/net/fetch.py:4"]},
]
_E = [
    {"label": "sqli", "cwe": "CWE-89", "file": "src/api/search.py"},
    {"label": "idor", "cwe": "CWE-639", "file": "src/api/orders.py"},
    {"label": "ssrf", "cwe": "CWE-918", "file": "src/net/fetch.py"},
]


def test_score_perfect():
    s = score_run(_F, _E)
    assert s["score_basis"] == "cwe_file_line_proximity"
    assert (s["tp"], s["fp"], s["fn"]) == (3, 0, 0)
    assert s["precision"] == 1.0 and s["recall"] == 1.0 and s["f1"] == 1.0


def test_custom_codex_benchmark_preserves_account_and_stage_models(monkeypatch, tmp_path):
    from typer.testing import CliRunner
    from argo.cli import app
    import argo.benchmark as benchmark

    captured = {}

    def fake_compare(cfg, suite, **kwargs):
        captured.update(cfg=cfg, kwargs=kwargs)
        return {"ok": True}

    monkeypatch.setattr(benchmark, "compare_backends", fake_compare)
    result = CliRunner().invoke(app, [
        "bench-cross", "--suite", str(SUITE), "--backends", "codex", "--tier", "custom",
        "--codex-accounts", str(tmp_path / "codex-d"), "--stage-model", "audit=gpt-6.2-sol",
        "--stage-model", "recon=gpt-6-luna", "--budget", "5",
    ])
    assert result.exit_code == 0, result.output
    cfg = captured["cfg"]
    assert cfg.codex_accounts == [str(tmp_path / "codex-d")]
    assert cfg.model_for("audit") == "gpt-6.2-sol"
    assert cfg.model_for("recon") == "gpt-6-luna"
    assert "recon: gpt-6-luna" in result.output
    assert "audit: gpt-6.2-sol" in result.output


def test_benchmark_rejects_overridden_model_and_missing_budget():
    from typer.testing import CliRunner
    from argo.cli import app

    runner = CliRunner()
    overridden = runner.invoke(app, [
        "bench-cross", "--suite", str(SUITE), "--backends", "codex",
        "--tier", "cheap", "--codex-model", "gpt-6.2-sol", "--budget", "5",
    ])
    assert overridden.exit_code != 0
    assert "custom" in overridden.output
    unbounded = runner.invoke(app, ["bench", "--suite", str(SUITE), "--runner", "codex"])
    assert unbounded.exit_code != 0
    assert "budget" in unbounded.output


def test_score_false_negative():
    expected = _E + [{"label": "xss", "cwe": "CWE-79", "file": "src/api/util.py"}]
    s = score_run(_F, expected)
    assert (s["tp"], s["fp"], s["fn"]) == (3, 0, 1)
    assert s["recall"] == 0.75 and s["precision"] == 1.0
    assert s["missed"] == ["xss"]


def test_score_false_positive():
    s = score_run(_F, _E[:2])            # only sqli + idor labeled -> ssrf is spurious
    assert (s["tp"], s["fp"], s["fn"]) == (2, 1, 0)
    assert round(s["precision"], 3) == 0.667 and s["recall"] == 1.0
    assert s["spurious"] == ["FULL-003"]


def test_score_cwe_mismatch_is_not_a_match():
    wrong = [{"label": "sqli", "cwe": "CWE-79", "file": "src/api/search.py"}]
    s = score_run([_F[0]], wrong)
    assert (s["tp"], s["fp"], s["fn"]) == (0, 1, 1)


def test_score_alias_matches():
    # finding reports CWE-862, label expects CWE-639 with 862 as an alias
    f = [{"id": "X", "cwe": "CWE-862", "affected": ["src/api/orders.py:120"]}]
    e = [{"label": "idor", "cwe": "CWE-639", "aliases": ["CWE-862"], "file": "src/api/orders.py"}]
    assert score_run(f, e)["tp"] == 1


def test_score_line_tolerance():
    f = [{"id": "X", "cwe": "CWE-89", "affected": ["src/api/search.py:200"]}]
    e_tight = [{"label": "s", "cwe": "CWE-89", "file": "src/api/search.py", "line": 42,
                "line_tolerance": 10}]
    e_loose = [{"label": "s", "cwe": "CWE-89", "file": "src/api/search.py", "line": 42,
                "line_tolerance": 1000}]
    assert score_run(f, e_tight)["tp"] == 0     # 200 is >10 from 42
    assert score_run(f, e_loose)["tp"] == 1


def test_score_line_range_must_overlap_expected_location():
    expected = [{"label": "dequant", "cwe": "CWE-787", "file": "gguflib.c",
                 "line": 825, "line_tolerance": 40}]
    distant = [{"id": "X", "cwe": "CWE-787", "affected": ["gguflib.c:225-240"]}]
    nearby = [{"id": "Y", "cwe": "CWE-787", "affected": ["gguflib.c:800-810"]}]
    no_line = [{"id": "Z", "cwe": "CWE-787", "affected": ["gguflib.c"]}]
    assert score_run(distant, expected)["tp"] == 0
    assert score_run(nearby, expected)["tp"] == 1
    assert score_run(no_line, expected)["tp"] == 0


def test_safe_site_alerts_are_visible_without_changing_proximity_score():
    finding = {"id": "F1", "cwe": "CWE-190", "affected": ["src/read.c:42"]}
    vuln = {"label": "known bug", "cwe": "CWE-190", "file": "src/read.c",
            "line": 42, "line_tolerance": 5}
    safe_near = {"kind": "safe", "label": "guarded arithmetic", "cwe": "CWE-190",
                 "file": "src/read.c", "line": 45, "line_tolerance": 5}
    safe_far = {"kind": "safe", "label": "other guarded site", "cwe": "CWE-190",
                "file": "src/read.c", "line": 200, "line_tolerance": 5}
    baseline = score_run([finding], [vuln])
    scored = score_run([finding], [vuln, safe_near, safe_far])
    assert (scored["tp"], scored["fp"], scored["fn"]) == (
        baseline["tp"], baseline["fp"], baseline["fn"])
    assert scored["safe_control_sites"] == 2
    assert scored["safe_control_alerts"] == [
        {"label": "guarded arithmetic", "finding_ids": ["F1"]}]


def test_safe_site_rollup_excludes_invalid_trials():
    safe = {"kind": "safe", "label": "guarded arithmetic", "cwe": "CWE-190",
            "file": "src/read.c", "line": 42, "line_tolerance": 5}
    finding = {"id": "F1", "cwe": "CWE-190", "affected": ["src/read.c:42"]}
    valid = {**score_run([finding], [safe]), "valid_trial": True}
    invalid = {**score_run([finding], [safe]), "valid_trial": False}
    totals = _aggregate([valid, invalid], "suite")["totals"]
    assert totals["safe_control_sites"] == 1
    assert totals["safe_control_alerted_sites"] == 1


def test_failed_benchmark_trial_keeps_spent_cost_and_latency(monkeypatch, tmp_path):
    import argo.benchmark as benchmark
    from argo.config import PipelineConfig

    def fail_after_paid_call(ctx, *_args, **_kwargs):
        ctx.ledger.log_call(run_id=ctx.run_id, stage="recon", model="mock",
                            prompt_sha256="test", cost_usd=1.25,
                            unknown_reserved_usd=0.4, duration_ms=2300)
        raise RuntimeError("recon artifact could not be decoded")

    monkeypatch.setattr(benchmark, "run_pipeline", fail_after_paid_call)
    cfg = PipelineConfig(runner="mock", runs_dir=tmp_path / "runs",
                         ledger_path=tmp_path / "ledger.sqlite")
    failed = _run_case(cfg, Case(name="partial", brief=None, repo="unused", expected=[]), fixes=False)
    assert failed["valid_trial"] is False
    assert failed["invalid_reasons"] == ["pipeline_error"]
    assert failed["cost_usd"] == 1.25
    assert failed["unknown_reserved_usd"] == 0.4
    assert failed["latency_ms"] == {"total": 2300, "calls": 1, "mean": 2300.0}

    valid = {"name": "complete", "valid_trial": True, "tp": 1, "fp": 0, "fn": 0,
             "cost_usd": 2.0, "latency_ms": {"total": 1000, "calls": 1},
             "cwe_breakdown": {"CWE-863": [1, 0, 0]}}
    report = _aggregate([valid, failed], "suite")
    totals = report["totals"]
    assert (totals["tp"], totals["fp"], totals["fn"]) == (1, 0, 0)
    assert (totals["valid_trials"], totals["invalid_trials"]) == (1, 1)
    assert totals["cost_usd_total"] == 3.25
    assert totals["cost_usd_valid_trials"] == 2.0
    assert totals["unknown_reserved_usd_total"] == 0.4
    assert totals["latency_ms_total"] == 3300
    assert totals["latency_ms_valid_trials"] == 1000
    assert totals["latency_ms_mean_per_call"] == 1650.0
    assert report["statistics"]["cost_usd"]["mean"] == 2.0
    cross = _aggregate_cross_backend({"codex": report}, suite="suite", tier="custom")
    codex = cross["totals_by_backend"]["codex"]
    assert codex["cost_usd_total"] == 3.25
    assert codex["cost_usd_valid_trials"] == 2.0
    assert codex["unknown_reserved_usd_total"] == 0.4


def test_ds4_imatrix_safe_control_is_separate_from_known_quantize_bug():
    labels = json.loads((CORPORA / "ds4-80ebbc3/expected_findings.json").read_text(encoding="utf-8"))
    safe = [label for label in labels if label.get("kind") == "safe"]
    assert len(safe) == 1
    name = safe[0]["label"]
    imatrix_claim = [{"id": "IMATRIX", "cwe": "CWE-787",
                      "affected": ["gguf-tools/deepseek4-quantize.c:775"]}]
    imatrix_score = score_run(imatrix_claim, labels)
    assert imatrix_score["tp"] == 0
    assert imatrix_score["safe_control_alerts"] == [
        {"label": name, "finding_ids": ["IMATRIX"]}]

    header_claim = [{"id": "HEADER", "cwe": "CWE-190",
                     "affected": ["gguf-tools/deepseek4-quantize.c:479"]}]
    header_score = score_run(header_claim, labels)
    assert header_score["tp"] == 1
    assert header_score["safe_control_alerts"] == []


def test_coturn_prometheus_safe_control_is_separate_from_ipv6_acl_bug():
    labels = json.loads((CORPORA / "coturn-ipv6-acl-bypass/expected_findings.json").read_text(encoding="utf-8"))
    safe = [label for label in labels if label.get("kind") == "safe"]
    assert len(safe) == 1
    name = safe[0]["label"]
    cert_claim = [{"id": "CERT", "cwe": "CWE-787",
                   "affected": ["src/apps/relay/prom_server.c:171"]}]
    cert_score = score_run(cert_claim, labels)
    assert cert_score["tp"] == 0
    assert cert_score["safe_control_alerts"] == [
        {"label": name, "finding_ids": ["CERT"]}]

    acl_claim = [{"id": "ACL", "cwe": "CWE-863",
                  "affected": ["src/client/ns_turn_ioaddr.c:447"]}]
    acl_score = score_run(acl_claim, labels)
    assert acl_score["tp"] == 1
    assert acl_score["safe_control_alerts"] == []


def test_libvips_blob_safe_control_is_separate_from_public_dimension_bug():
    labels = json.loads((CORPORA / "libvips-c089c49/expected_findings.json").read_text(encoding="utf-8"))
    safe = [label for label in labels if label.get("kind") == "safe"]
    assert len(safe) == 1
    name = safe[0]["label"]

    blob_claim = [{"id": "BLOB", "cwe": "CWE-190",
                   "affected": ["libvips/iofuncs/header.c:1774"]}]
    blob_score = score_run(blob_claim, labels)
    assert blob_score["tp"] == 0
    assert blob_score["safe_control_alerts"] == [
        {"label": name, "finding_ids": ["BLOB"]}]

    dimension_claim = [{"id": "DIMENSION", "cwe": "CWE-190",
                        "affected": ["libvips/iofuncs/image.c:680"]}]
    dimension_score = score_run(dimension_claim, labels)
    assert dimension_score["tp"] == 1
    assert dimension_score["safe_control_alerts"] == []

    mode_a_claim = [{"id": "MODE-A", "cwe": "CWE-190",
                     "affected": ["libvips/iofuncs/image.c:951"]}]
    assert score_run(mode_a_claim, labels)["tp"] == 0


def test_adjudication_can_reject_nearby_wrong_mechanism():
    findings = [{"id": "KEY-READ", "cwe": "CWE-125", "affected": ["gguflib.c:191"]},
                {"id": "DATA-RANGE", "cwe": "CWE-125", "affected": ["gguflib.c:294"]}]
    expected = [{"label": "KV offset wrap", "cwe": "CWE-190", "aliases": ["CWE-125"],
                 "file": "gguflib.c", "line": 191, "line_tolerance": 40},
                {"label": "tensor data range", "cwe": "CWE-125", "file": "gguflib.c",
                 "line": 294, "line_tolerance": 40}]
    assert score_run(findings, expected)["tp"] == 2  # proximity overcounts the first label
    result = adjudicate_run(findings, expected, {
        "matches": [{"label": "tensor data range", "finding_id": "DATA-RANGE"}],
        "missed": ["KV offset wrap"],
    })
    assert result["issue_coverage"] == 0.5
    assert result["unmatched_candidate_ids"] == ["KEY-READ"]
    assert result["candidate_precision"] is None
    assert result["score_basis"] == "human_issue_adjudication"


def test_adjudication_rejects_incomplete_or_unknown_review():
    findings = [{"id": "A"}]
    expected = [{"label": "one"}, {"label": "two"}]
    with pytest.raises(ValueError, match="every vulnerability label"):
        adjudicate_run(findings, expected, {"matches": [{"label": "one", "finding_id": "A"}],
                                           "missed": []})
    with pytest.raises(ValueError, match="existing finding IDs"):
        adjudicate_run(findings, expected, {"matches": [{"label": "one", "finding_id": "B"}],
                                           "missed": ["two"]})


def test_bench_adjudicate_cli_checks_run_identity(tmp_path):
    from typer.testing import CliRunner
    from argo.cli import app

    findings = tmp_path / "validated_findings.json"
    expected = tmp_path / "expected_findings.json"
    review = tmp_path / "review.json"
    output = tmp_path / "result.json"
    findings.write_text(json.dumps({"run_id": "run-a", "findings": [{"id": "F1"}]}), encoding="utf-8")
    expected.write_text(json.dumps([{"label": "issue"}]), encoding="utf-8")
    review.write_text(json.dumps({"run_id": "run-b", "matches": [{"label": "issue",
                                                             "finding_id": "F1"}], "missed": []}),
                      encoding="utf-8")
    runner = CliRunner()
    args = ["bench-adjudicate", "--findings", str(findings), "--expected", str(expected),
            "--review", str(review), "--output", str(output)]
    bad = runner.invoke(app, args)
    assert bad.exit_code != 0 and not output.exists()
    review.write_text(review.read_text(encoding="utf-8").replace("run-b", "run-a"), encoding="utf-8")
    good = runner.invoke(app, args)
    assert good.exit_code == 0, good.output
    assert json.loads(output.read_text(encoding="utf-8"))["issue_coverage"] == 1.0


def _chmod_writable(root: Path) -> None:
    for p in root.rglob("*"):
        try:
            p.chmod(stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass


def test_default_suite_stays_offline():
    """The default `benchmarks/` suite must contain only the offline mock case — real (URL) corpora
    live under `benchmarks/corpora/` so `argo bench --runner mock` never hits the network."""
    names = {c.name for c in load_suite(SUITE)}
    assert names == {"acme-widgets"}


def test_corpora_case_carries_commit_and_labels():
    case = next(c for c in load_suite(CORPORA) if c.name == "gguf-tools-oob")
    assert case.repo == "https://github.com/antirez/gguf-tools"
    assert case.commit == "fdfafbed766d"          # pinned to the vulnerable revision, not HEAD
    assert case.archetype == "cli_desktop"
    assert len(case.expected) >= 5 and all("cwe" in e and "file" in e for e in case.expected)


@needs_git
def test_acquire_repo_pins_commit(tmp_path):
    """`acquire_repo(commit=...)` on a local git repo checks the copy out at that revision, not
    HEAD — the mechanism that makes URL-based CVE corpora reproducible."""
    from argo.stages.ingest import acquire_repo

    src = tmp_path / "src"
    src.mkdir()

    def git(*a):
        subprocess.run(["git", "-C", str(src), *a], check=True, capture_output=True, text=True)

    subprocess.run(["git", "init", "--quiet", str(src)], check=True, capture_output=True, text=True)
    git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (src / "f.txt").write_text("v1\n", encoding="utf-8")
    git("add", "."); git("commit", "--quiet", "-m", "c1")
    sha1 = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()
    (src / "f.txt").write_text("v2\n", encoding="utf-8")
    git("add", "."); git("commit", "--quiet", "-m", "c2")

    dest = tmp_path / "dest"
    try:
        acquire_repo(str(src), dest, is_url=False, commit=sha1)
        assert (dest / "f.txt").read_text(encoding="utf-8") == "v1\n"   # pinned, not HEAD's "v2"
        # no commit => plain copy at HEAD (unchanged default behaviour)
        dest2 = tmp_path / "dest2"
        acquire_repo(str(src), dest2, is_url=False)
        assert (dest2 / "f.txt").read_text(encoding="utf-8") == "v2\n"
    finally:
        _chmod_writable(dest); _chmod_writable(tmp_path / "dest2")


def test_load_suite():
    cases = load_suite(SUITE)
    names = {c.name for c in cases}
    assert "acme-widgets" in names
    acme = next(c for c in cases if c.name == "acme-widgets")
    assert acme.archetype == "web_api_cms" and len(acme.expected) == 3
    assert Path(acme.brief).exists()


def test_validate_corpus_rejects_embedded_line_and_ignored_tolerance(tmp_path):
    cdir = tmp_path / "case"
    cdir.mkdir()
    (cdir / "case.json").write_text(json.dumps({
        "name": "case", "repo": "https://example.com/repo", "commit": "a" * 40,
    }), encoding="utf-8")
    labels = [{"label": "bug", "cwe": "CWE-190", "file": "src/read.c:42 reader",
               "line_tolerance": 20}]
    path = cdir / "expected_findings.json"
    path.write_text(json.dumps(labels), encoding="utf-8")
    invalid = validate_suite(tmp_path)
    assert not invalid["valid"]
    assert any("file must be a relative path" in error for error in invalid["errors"])
    assert any("line_tolerance requires line" in error for error in invalid["errors"])

    labels[0].update(file="src/read.c", line=42)
    path.write_text(json.dumps(labels), encoding="utf-8")
    assert validate_suite(tmp_path)["valid"]
    assert validate_suite(CORPORA)["valid"]


def test_run_suite_mock(env):
    cfg = env().config            # a mock PipelineConfig wired to the fixtures
    report = run_suite(cfg, SUITE)
    t = report["totals"]
    assert t["precision"] == 1.0 and t["recall"] == 1.0 and t["f1"] == 1.0 and t["cases"] == 1
    assert "web_api_cms" in report["by_archetype"]
    assert report["by_archetype"]["web_api_cms"]["recall"] == 1.0
    assert "CWE-89" in report["by_cwe"]
    # report persisted under runs_dir
    assert (Path(cfg.runs_dir) / "benchmark_report.json").exists()


def _mock_case(cdir: Path, name: str) -> None:
    """Write a case.json + labels under cdir that the mock 'happy' scenario scores perfectly."""
    fx = Path(__file__).resolve().parent / "fixtures"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "case.json").write_text(json.dumps({
        "name": name, "brief": str(fx / "brief.txt"), "repo": str(fx / "repo"),
        "scenario": "happy", "archetype": "web_api_cms", "expected": "expected_findings.json",
        "corpus_id": "demo-corpus", "cve_ids": ["CVE-2024-0001"], "seeded_from": "acme/widgets@v1",
    }), encoding="utf-8")
    (cdir / "expected_findings.json").write_text(json.dumps(_E), encoding="utf-8")


def test_load_suite_provenance(tmp_path):
    _mock_case(tmp_path / "c1", "c1")
    case = load_suite(tmp_path)[0]
    assert case.corpus_id == "demo-corpus"
    assert case.cve_ids == ["CVE-2024-0001"] and case.seeded_from == "acme/widgets@v1"


def test_run_suite_parallel_cases(env, tmp_path):
    # a 2-case suite the mock scores; parallel_cases must score both, order-preserved, with provenance
    _mock_case(tmp_path / "c1", "c1")
    _mock_case(tmp_path / "c2", "c2")
    cfg = env().config
    report = run_suite(cfg, tmp_path, parallel_cases=2)
    assert report["totals"]["cases"] == 2 and report["totals"]["f1"] == 1.0
    assert [c["name"] for c in report["cases"]] == ["c1", "c2"]          # order preserved
    assert report["cases"][0]["provenance"]["corpus_id"] == "demo-corpus"
    assert report["cases"][0]["provenance"]["cve_ids"] == ["CVE-2024-0001"]


def test_case_brief_optional_for_local_review(tmp_path):
    # a case with no brief => local/general-audit mode (brief is None, repo-only)
    fx = Path(__file__).resolve().parent / "fixtures"
    cdir = tmp_path / "local"; cdir.mkdir()
    (cdir / "case.json").write_text(json.dumps({
        "name": "local", "repo": str(fx / "repo"), "scenario": "happy",
        "expected": "expected_findings.json"}), encoding="utf-8")
    (cdir / "expected_findings.json").write_text(json.dumps(_E), encoding="utf-8")
    case = load_suite(tmp_path)[0]
    assert case.brief is None


def test_run_suite_with_fixes(env):
    cfg = env().config
    report = run_suite(cfg, SUITE, fixes=True)
    assert report["patch_quality"]["patched"] == 3
    assert report["patch_quality"]["verified_rate"] == 1.0


def test_run_suite_re_audit(env, monkeypatch):
    import argo.fixes as fixes_mod
    monkeypatch.setattr(fixes_mod, "_reaudit_patched", lambda ctx, ws, f: {
        "re_audit": {"ran": True, "confirmed_fixed": True, "still_present": False, "findings": 0}})
    cfg = env().config
    report = run_suite(cfg, SUITE, fixes=True, re_audit=True)
    pq = report["patch_quality"]
    assert pq["re_audit_ran"] == 3 and pq["re_audit_confirmed"] == 3
    assert pq["re_audit_confirmed_rate"] == 1.0


def test_ab_compare_mock(env):
    cfg = env().config
    rep = ab_compare(cfg, SUITE, audit_model_b="claude-opus-4-8")
    # deterministic mock -> identical A and B -> zero delta, but both fully scored
    assert rep["delta_b_minus_a"] == {"precision": 0.0, "recall": 0.0, "f1": 0.0}
    assert rep["a"]["totals"]["f1"] == 1.0 and rep["b"]["totals"]["f1"] == 1.0


# ------------------------------------------------------------------- cross-backend (compare_backends)
def test_cheap_tier_sets_codex_model():
    """for_smoke()'s own model-selection logic never touches codex_model (Codex has no per-stage
    tiering to prime) -- _cheap_tier fixes that gap explicitly, or a 'cheap' Codex run would
    silently use whatever ~/.codex/config.toml happens to default to."""
    from argo.config import CODEX_CHEAP, PipelineConfig
    cfg = _cheap_tier(PipelineConfig(runner="codex"))
    assert cfg.codex_model == CODEX_CHEAP


def test_cheap_tier_does_not_import_for_smoke_caps():
    """_cheap_tier borrows ONLY for_smoke()'s model selection, not its budget/max_focuses/timeout
    caps -- a real benchmark run must not artificially starve audit fan-out."""
    from argo.config import PipelineConfig
    base = PipelineConfig(runner="headless", budget_usd=50.0, max_focuses=None)
    cfg = _cheap_tier(base)
    assert cfg.budget_usd == 50.0 and cfg.max_focuses is None


def test_compare_backends_derives_from_base_config_not_a_fresh_one(env):
    """Regression for a bug caught in plan review: an early draft built a fresh PipelineConfig(
    runner=b) per backend, silently dropping budget_usd/credentials the caller configured.
    compare_backends must derive from base_config via with_overrides, exactly like ab_compare
    already does."""
    cfg = env().config
    cfg = cfg.with_overrides(budget_usd=17.5)
    compare_backends(cfg, SUITE, backends=["mock"], tier="cheap")
    # if budget_usd/runs_dir had been dropped (a fresh PipelineConfig() defaults runs_dir to
    # "runs"), the report would land somewhere other than THIS caller-configured runs_dir --
    # proving the derived config carried base_config's settings through rather than defaulting.
    assert (Path(cfg.runs_dir) / "benchmark_crossbackend_report.json").exists()


def test_compare_backends_shape_single_mock_backend(env):
    cfg = env().config
    report = compare_backends(cfg, SUITE, backends=["mock"], tier="cheap")
    assert set(report["backends"].keys()) == {"mock"}
    assert set(report["totals_by_backend"].keys()) == {"mock"}
    tb = report["totals_by_backend"]["mock"]
    assert tb["f1"] == 1.0
    assert tb["cost_usd_total"] == 0.0
    assert "mean_latency_ms" in tb
    assert report["tier"] == "cheap"
    assert (Path(cfg.runs_dir) / "benchmark_crossbackend_report.json").exists()


def test_compare_backends_invalid_tier_raises(env):
    cfg = env().config
    with pytest.raises(ValueError):
        compare_backends(cfg, SUITE, backends=["mock"], tier="bogus")


def test_aggregate_cross_backend_is_genuinely_n_way():
    """Backend-agnostic test of the rollup logic itself, from three HAND-BUILT run_suite-shaped
    dicts -- no real pipeline runs needed (three real 'mock' backends would collide on the same
    dict key, see the plan's own note on why backends=['mock','mock','mock'] doesn't work as a
    shape test). Exercises the actual N-way shape ab_compare's 2-way delta can't express."""
    def _fake(p, r, f, cost, lat):
        return {"totals": {"precision": p, "recall": r, "f1": f, "cost_usd_total": cost,
                           "latency_ms_mean_per_call": lat}}
    reports = {
        "headless": _fake(0.9, 0.8, 0.847, 1.20, 500.0),
        "codex": _fake(0.7, 0.6, 0.646, 0.05, 200.0),
        "gemini": _fake(0.8, 0.75, 0.774, 0.30, 350.0),
    }
    out = _aggregate_cross_backend(reports, suite="demo", tier="top")
    assert set(out["backends"].keys()) == {"headless", "codex", "gemini"}
    assert set(out["totals_by_backend"].keys()) == {"headless", "codex", "gemini"}
    assert out["totals_by_backend"]["codex"]["cost_usd_total"] == 0.05
    assert out["totals_by_backend"]["gemini"]["mean_latency_ms"] == 350.0
    assert out["suite"] == "demo" and out["tier"] == "top"
    assert "generated_at" in out
