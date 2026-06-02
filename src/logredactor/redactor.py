"""Utilities to redact sensitive information from Python objects and log records."""

from __future__ import annotations

import copy
import logging
import re
from typing import Any, Final, Pattern

DEFAULT_PATTERNS: Final[dict[str, str]] = {
    "cpf": r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b",
    "cnpj": r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b",
    "credit_card": r"\b(?:\d[ -]*?){13,19}\b",
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
}


class Redactor:
    """Mask sensitive values in nested objects and logging records."""

    _PARTIAL_VISIBLE_CHARS: Final[int] = 4

    def __init__(
        self,
        keys: list[str],
        patterns: list[str | Pattern[str]],
        mask: str = "***",
        partial: bool = False,
    ) -> None:
        """Create a new redactor.

        Args:
            keys: Dictionary key names to redact (case-insensitive).
            patterns: Regex patterns to redact in text. Each item may be a raw
                regex, a pre-compiled ``re.Pattern``, or a name from
                ``DEFAULT_PATTERNS`` (for example, ``"cpf"``).
            mask: Replacement string used for masked values.
            partial: When ``True``, preserve the last four characters of each
                masked value.
        """
        self._keys = frozenset(key.lower() for key in keys)
        self._mask = mask
        self._partial = partial
        self._compiled_patterns = tuple(self._compile_pattern(item) for item in patterns)

    @property
    def mask(self) -> str:
        return self._mask

    @property
    def partial(self) -> bool:
        return self._partial

    def redact(self, obj: Any) -> Any:
        """Return a deep-copied, redacted version of ``obj``.

        The original object is never mutated.

        Args:
            obj: Any object, including nested dict/list structures.

        Returns:
            A deep copy with sensitive values and pattern matches masked.
        """
        copied = copy.deepcopy(obj)
        return self._redact_recursive(copied)

    def redact_text(self, s: str) -> str:
        """Apply configured regex redaction to a string.

        Args:
            s: Input text.

        Returns:
            Redacted text.
        """
        redacted = s
        for pattern in self._compiled_patterns:
            redacted = pattern.sub(self._replace_match, redacted)
        return redacted

    def as_filter(self) -> logging.Filter:
        """Create a ``logging.Filter`` that redacts ``record.msg`` and ``record.args``.

        Returns:
            A logging filter instance that can be attached to loggers or handlers.
        """

        class _RedactorFilter(logging.Filter):
            def __init__(self, redactor: Redactor) -> None:
                super().__init__()
                self._redactor = redactor

            def filter(self, record: logging.LogRecord) -> bool:
                if isinstance(record.msg, str):
                    record.msg = self._redactor.redact_text(record.msg)
                elif isinstance(record.msg, (dict, list, tuple, set)):
                    record.msg = self._redactor.redact(record.msg)

                if record.args:
                    if isinstance(record.args, dict):
                        record.args = self._redactor.redact(record.args)
                    elif isinstance(record.args, tuple):
                        record.args = tuple(self._redactor.redact(arg) for arg in record.args)
                    else:
                        record.args = self._redactor.redact(record.args)

                return True

        return _RedactorFilter(self)

    def _compile_pattern(self, item: str | Pattern[str]) -> Pattern[str]:
        if isinstance(item, str):
            resolved = DEFAULT_PATTERNS.get(item, item)
            return re.compile(resolved)
        return item

    def _replace_match(self, match: re.Match[str]) -> str:
        matched_text = match.group(0)
        return self._mask_text(matched_text)

    def _mask_text(self, value: str) -> str:
        if not self.partial:
            return self.mask

        if len(value) <= self._PARTIAL_VISIBLE_CHARS:
            return self.mask

        return f"{self.mask}{value[-self._PARTIAL_VISIBLE_CHARS:]}"

    def _mask_value(self, value: Any) -> str:
        return self._mask_text(str(value))

    def _redact_recursive(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            redacted: dict[Any, Any] = {}
            for key, value in obj.items():
                if isinstance(key, str) and key.lower() in self._keys:
                    redacted[key] = self._mask_value(value)
                else:
                    redacted[key] = self._redact_recursive(value)
            return redacted

        if isinstance(obj, list):
            return [self._redact_recursive(item) for item in obj]

        if isinstance(obj, tuple):
            return tuple(self._redact_recursive(item) for item in obj)

        if isinstance(obj, set):
            return {self._redact_recursive(item) for item in obj}

        if isinstance(obj, str):
            return self.redact_text(obj)

        return obj
