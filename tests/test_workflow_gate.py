from __future__ import annotations

from novyx_blast_radius import GitHubWorkflowAnalyzer, Verdict, build_change_ticket


def test_workflow_allows_pinned_read_only_ci():
    report = GitHubWorkflowAnalyzer().analyze(
        """
        name: ci
        on: [pull_request]
        permissions:
          contents: read
        jobs:
          test:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - run: pytest -q
        """,
        path=".github/workflows/ci.yml",
    )

    assert report.verdict == Verdict.AUTO_ALLOW
    assert report.flagged == []
    assert "no dangerous workflow" in report.explanation


def test_workflow_blocks_pull_request_target_secret_exposure():
    report = GitHubWorkflowAnalyzer().analyze(
        """
        name: release-preview
        on:
          pull_request_target:
        permissions:
          contents: write
        jobs:
          deploy:
            runs-on: ubuntu-latest
            environment: production
            steps:
              - uses: actions/checkout@v4
              - name: deploy
                run: fly deploy --remote-only
                env:
                  FLY_API_TOKEN: ${{ secrets.FLY_API_TOKEN }}
        """,
        path=".github/workflows/release-preview.yml",
    )

    assert report.verdict == Verdict.BLOCK
    assert {item.kind for item in report.flagged} == {
        "workflow_permission_escalation",
        "workflow_pr_deploy",
        "workflow_secret_exposure",
    }
    assert all(item.impact_unit == "sensitive workflow surfaces" for item in report.flagged)


def test_workflow_requires_approval_for_unpinned_third_party_action():
    report = GitHubWorkflowAnalyzer().analyze(
        """
        name: publish
        on:
          push:
            branches: [main]
        permissions:
          contents: read
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - uses: vendor/deploy-action@main
        """,
        path=".github/workflows/publish.yml",
    )

    assert report.verdict == Verdict.REQUIRES_APPROVAL
    assert report.flagged[0].kind == "workflow_unpinned_action"
    assert "full commit SHA" in report.flagged[0].rationale


def test_workflow_change_ticket_uses_non_row_impact_units():
    report = GitHubWorkflowAnalyzer().analyze(
        """
        name: prod
        on: [pull_request]
        jobs:
          deploy:
            runs-on: ubuntu-latest
            environment: production
            steps:
              - run: kubectl apply -f k8s/
        """,
        path=".github/workflows/prod.yml",
    )

    ticket = build_change_ticket(
        report,
        action_name="github.workflow.update",
        ticket_id="chg_workflow_001",
    )
    markdown = ticket.render_markdown()

    assert ticket.to_dict()["impact"]["verdict"] == Verdict.BLOCK.value
    assert ticket.to_dict()["impact"]["flagged_statements"][0]["impact_unit"] == (
        "sensitive workflow surfaces"
    )
    assert "sensitive workflow surfaces" in markdown
    assert "rows" not in markdown
    assert "protected branch or manual environment gate" in markdown
