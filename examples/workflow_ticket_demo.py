"""Demo: Novyx Change Ticket for an AI-authored GitHub Actions workflow change."""

from __future__ import annotations

from novyx_blast_radius import GitHubWorkflowAnalyzer, build_change_ticket


WORKFLOW = """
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
"""


def main() -> None:
    report = GitHubWorkflowAnalyzer().analyze(
        WORKFLOW,
        path=".github/workflows/release-preview.yml",
    )
    ticket = build_change_ticket(
        report,
        ticket_id="chg_workflow_demo_001",
        action_name="github.workflow.update",
        agent_id="coding-agent",
    )
    print(ticket.render_text())


if __name__ == "__main__":
    main()
