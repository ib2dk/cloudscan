# Contributing to cloudscan

## Setup

```bash
git clone https://github.com/ib2dk/cloudscan.git
cd cloudscan
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m pytest tests/ -v
```

## Adding a New Check

1. Create `checks/your_check_name.py` with a function that accepts a `boto3.Session` and returns a list of `Finding` objects (see `core/finding.py` for the dataclass)
2. Register it in `core/registry.py`
3. Add a test file `tests/test_your_check_name.py` using `moto` mocks — no live AWS calls in tests
4. Document the check in `README.md`

## Running Tests

```bash
python -m pytest tests/ -v
# Run a single test file:
python -m pytest tests/test_s3_public.py -v
```

Tests use `moto` to mock AWS — you do not need AWS credentials to run them.

## Guidelines

- **Read-only only** — checks must never mutate AWS resources (no create/delete/update API calls)
- **No credentials in tests** — use moto; never hardcode keys or rely on a real AWS account
- **One finding per resource** — emit one `Finding` per affected resource, not one per check run
- **Severity levels** — use `Severity.CRITICAL` for open network exposure, `HIGH` for access control gaps, `MEDIUM` for configuration weaknesses, `LOW` for best-practice deviations

## Submitting Changes

1. Fork the repo and create a branch: `git checkout -b check/your-check-name`
2. Ensure all tests pass: `python -m pytest tests/ -v`
3. Open a pull request with a description of what the check detects and why it matters
