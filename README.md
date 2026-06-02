# logredactor

`logredactor` is a zero-dependency Python library for masking sensitive data in
nested objects and in the stdlib `logging` pipeline with minimal boilerplate.

## Features

- Redacts nested dict/list/tuple/set structures.
- Supports case-insensitive key-based masking.
- Supports regex-based text masking.
- Ships with Brazil-friendly default patterns: `cpf`, `cnpj`, `credit_card`, `email`.
- Integrates directly with `logging` through `Redactor.as_filter()`.
- Thread-safe design (no mutable shared state during redaction).

## Installation

```bash
pip install logredactor
```

## Quickstart

```python
import logging

from logredactor import DEFAULT_PATTERNS, Redactor

redactor = Redactor(
    keys=["password", "token", "cpf", "card_number"],
    patterns=[DEFAULT_PATTERNS["cpf"]],
    mask="***",
)

print(redactor.redact({"user": "joao", "password": "1234"}))
# {'user': 'joao', 'password': '***'}

logging.getLogger().addFilter(redactor.as_filter())
```

## API

### `Redactor(keys, patterns, mask="***", partial=False)`

- `keys: list[str]`: key names to redact in dictionaries (case-insensitive).
- `patterns: list[str | re.Pattern]`: regexes to redact in text. A string item
  may be either a regex itself or one of the names from `DEFAULT_PATTERNS`.
- `mask: str`: replacement text.
- `partial: bool`: when `True`, keep the last 4 chars of each masked match/value.

### `redact(obj)`

Returns a deep-copied redacted version of `obj` (does not mutate the original).

### `redact_text(s: str) -> str`

Applies only regex-based masking to `s`.

### `as_filter() -> logging.Filter`

Returns a `logging.Filter` that redacts `record.msg` (for `str`, `dict`, `list`,
`tuple`, `set`) and `record.args`.

## Default patterns

`DEFAULT_PATTERNS` exports:

- `cpf`
- `cnpj`
- `credit_card`
- `email`

## Running tests

```bash
pip install -e .[dev]
pytest
```

## Build and publish to PyPI

1. Configure credentials (recommended with API token):

```bash
python -m pip install --upgrade build twine
```

Create `~/.pypirc`:

```ini
[pypi]
username = __token__
password = pypi-<YOUR_API_TOKEN>
```

2. Build distributions:

```bash
python -m build
```

3. Upload to TestPyPI (optional first step):

```bash
twine upload --repository testpypi dist/*
```

4. Upload to PyPI:

```bash
twine upload dist/*
```

5. Verify install:

```bash
pip install logredactor
```

## License

MIT. See [LICENSE](LICENSE).
