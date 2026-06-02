import logging

from logredactor import DEFAULT_PATTERNS, Redactor


def test_redact_simple_dict_key() -> None:
    redactor = Redactor(keys=["password"], patterns=[])
    data = {"user": "joao", "password": "1234"}

    result = redactor.redact(data)

    assert result == {"user": "joao", "password": "***"}


def test_redact_nested_dict_inside_list() -> None:
    redactor = Redactor(keys=["token"], patterns=[])
    data = {"items": [{"name": "api", "token": "abcdef"}]}

    result = redactor.redact(data)

    assert result == {"items": [{"name": "api", "token": "***"}]}


def test_redact_does_not_mutate_original() -> None:
    redactor = Redactor(keys=["password"], patterns=[])
    original = {"user": "joao", "password": "1234"}

    redacted = redactor.redact(original)

    assert original == {"user": "joao", "password": "1234"}
    assert redacted == {"user": "joao", "password": "***"}


def test_redact_text_masks_default_cpf_and_email() -> None:
    redactor = Redactor(keys=[], patterns=["cpf", "email"])
    text = "cpf=123.456.789-01 email=joao.silva@example.com"

    result = redactor.redact_text(text)

    assert "123.456.789-01" not in result
    assert "joao.silva@example.com" not in result
    assert result.count("***") == 2


def test_key_matching_is_case_insensitive() -> None:
    redactor = Redactor(keys=["password"], patterns=[])
    data = {"Password": "1234", "PASSword": "abcd"}

    result = redactor.redact(data)

    assert result["Password"] == "***"
    assert result["PASSword"] == "***"


def test_as_filter_integrates_with_logging(caplog) -> None:
    redactor = Redactor(keys=["password"], patterns=[])
    logger = logging.getLogger("logredactor.tests.filter")
    logger.setLevel(logging.INFO)

    redaction_filter = redactor.as_filter()
    logger.addFilter(redaction_filter)

    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            logger.info({"user": "joao", "password": "1234"})
    finally:
        logger.removeFilter(redaction_filter)

    assert "'password': '***'" in caplog.text
    assert "1234" not in caplog.text


def test_partial_mode_preserves_last_digits() -> None:
    redactor = Redactor(keys=["card_number"], patterns=[], partial=True)
    data = {"card_number": "4111111111111111"}

    result = redactor.redact(data)

    assert result["card_number"] == "***1111"


def test_default_patterns_are_exported() -> None:
    assert "cpf" in DEFAULT_PATTERNS
    assert "cnpj" in DEFAULT_PATTERNS
    assert "credit_card" in DEFAULT_PATTERNS
    assert "email" in DEFAULT_PATTERNS
