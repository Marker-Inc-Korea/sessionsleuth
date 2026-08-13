from scripts.run_requirement_proof_benchmark import DEFAULT_SUITE, run_suite


def test_public_requirement_proof_benchmark_matches_expected_verdicts() -> None:
    result = run_suite(DEFAULT_SUITE)

    assert result["scope"] == "deterministic-proof-regression-not-llm-accuracy"
    assert result["summary"] == {"matched": 4, "total": 4, "passed": True}
