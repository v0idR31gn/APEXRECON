# Contributing

Thanks for helping improve APEXRECON. Keep changes focused, explain the user impact, and never include target data, secrets, or credentials in a patch.

## Local setup

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Pull requests

- Describe the change and the reason for it.
- Add or update offline tests for behavior changes. Tests must not probe public targets.
- Keep network-facing behavior scoped, time-bounded, and configurable where practical.
- Update documentation and `CHANGELOG.md` when user-visible behavior changes.
- Avoid committing generated files, local configuration, API keys, reports, or unapproved third-party assets.

By submitting a contribution, you agree that it may be distributed under the project's MIT License.
