# How we would like patches made

Follow `CONTRIBUTING.md`. In particular:

- Make the smallest change that fixes the problem, and reuse existing
  helpers.
- Ground the behaviour in the text of the relevant RFC, and cite the
  section in a short comment where the reason is not obvious.
- Prefer plain, readable Python.
- Add a regression test to the existing file under `tests`, and insert it
  in alphabetical order.
- Do not update the changelog.
- Describe the change neutrally in the commit message and the comments,
  without mentioning an attack or a vulnerability.

Run the unit tests, `ruff check`, `ruff format --check` and `mypy`.
