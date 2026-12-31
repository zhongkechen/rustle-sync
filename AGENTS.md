# Rustle Sync instructions for AI assistants

These instructions apply throughout the repository. Before starting work, read and follow [CONTRIBUTING.md](CONTRIBUTING.md) ([Simplified Chinese](CONTRIBUTING.zh-CN.md)), including [GitHub issue and PR labels](CONTRIBUTING.md#github-issue-and-pr-labels). For test layout and commands, see [docs/development.md](docs/development.md#test-organization). Keep rules shared by human and AI contributors in the contribution guides.

- Use the user's request to determine scope. Check the current code and tests before treating plans, examples or assumptions from earlier conversations as implemented behavior.
- Fix discrepancies with the contribution guides that fall within scope. Report remaining differences and their impact. Do not change product goals, architecture or compatibility commitments to simplify the task.
- Before responding, review the final diff for regressions. Report what changed, which checks ran, their results and what remains unverified and why. Never cite generated code, simulated output or unrun tests as evidence of success.
- Requests to write code, prepare release notes or verify builds do not authorize publishing releases, triggering release workflows or deploying to production.
