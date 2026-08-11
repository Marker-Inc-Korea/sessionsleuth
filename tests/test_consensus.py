from sessionsleuth.reviewers import ReviewerResult, consensus_reviewer_results


def _result(agent: str, verdict: str) -> ReviewerResult:
    return ReviewerResult(
        agent=agent,
        model=None,
        output={
            "model_overall_verdict": verdict,
            "overall_verdict": verdict,
            "summary": f"{agent} returned {verdict}",
            "criteria": [
                {
                    "id": "C1",
                    "verdict": verdict,
                    "reason": f"{agent} reason",
                    "evidence": ["app.py:1"],
                }
            ],
            "risks": [],
            "recommended_actions": [],
        },
        reason_codes=(),
    )


def test_consensus_downgrades_cross_vendor_disagreement() -> None:
    result = consensus_reviewer_results(
        [_result("codex", "pass"), _result("claude-code", "fail")],
        criterion_ids=["C1"],
    )

    assert result.agent == "consensus"
    assert result.output["overall_verdict"] == "indeterminate"
    assert result.output["criteria"][0]["verdict"] == "indeterminate"
    assert result.reason_codes == ("reviewer_disagreement",)
    assert [item["agent"] for item in result.members] == ["codex", "claude-code"]


def test_consensus_keeps_agreed_failure() -> None:
    result = consensus_reviewer_results(
        [_result("codex", "fail"), _result("claude-code", "fail")],
        criterion_ids=["C1"],
    )

    assert result.output["overall_verdict"] == "fail"
    assert result.reason_codes == ()
