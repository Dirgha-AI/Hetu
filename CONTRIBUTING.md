# Contributing to Hetu

## Ground rules

- Keep pull requests focused: one concern per pull request.
- Every code change includes appropriate test coverage.
- Sign commits with the Developer Certificate of Origin: `git commit -s`.
- Do not bypass pre-commit hooks or CI checks with `--no-verify`. If a check fails, fix the underlying issue.

## Workflow

1. Create a branch from the default branch: `feat/<slug>`, `fix/<slug>`, or `docs/<slug>`.
2. Make your change and keep commits atomic.
3. Run `python3 -m unittest discover tests` and `python3 conformance/run.py --vectors conformance/vectors` from `hetu-subnet/`, and confirm they pass before opening a pull request. Current results are recorded in CI.
4. Open a pull request and complete the pull request template, including the commands you ran and their results.

## Conduct and security

Participation is governed by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md); report concerns to [hello@dirgha.ai](mailto:hello@dirgha.ai). For vulnerabilities, see [`SECURITY.md`](SECURITY.md) — do not open public issues. For other questions, see [`SUPPORT.md`](SUPPORT.md).

## Licensing

Hetu is licensed under Apache-2.0 (see [`LICENSE`](LICENSE)). Contributions are accepted under the repository's existing license.
