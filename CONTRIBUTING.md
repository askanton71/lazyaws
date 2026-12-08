# Contributing to LazyAWS

Thanks for your interest!

## Setup
1. Fork and clone the repo
2. Create a virtualenv and install deps:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```

## Development
- Keep PRs small and focused.
- Follow project style (PEP8-ish). Add docstrings for public functions.
- Add/adjust tests for behavior changes. Run `python -m unittest discover -s tests -v`.
- Tests use synthetic responses and botocore Stubber; they do not need AWS credentials.

## Commit & PR
- Use clear commit messages (conventional style encouraged).
- Fill out the PR template.
- Link related issues, include before/after output screenshots when applicable.
