# Tallybook

Tallybook is a small invoicing API written in Python 3.12 with FastAPI and Postgres.

## Commands

- Install: `uv sync`
- Run the server: `uv run fastapi dev tallybook/main.py`
- Tests: `uv run pytest -q`
- Lint: `uv run ruff check .`

## Conventions

- Type hints on every public function.
- Money is stored as integer cents, never as floats.
- One database migration per pull request, named `NNNN_short_description.py`.
- Keep route handlers thin and put logic in `tallybook/services/`.

## Before you open a pull request

1. Run the tests and the linter.
2. Update `CHANGELOG.md` under Unreleased.
