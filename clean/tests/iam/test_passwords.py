"""Rule codes (AC1) and the 72 byte bcrypt input limit (AC3)."""

from __future__ import annotations

import base64
import hashlib
from importlib.resources import files

import bcrypt
import pytest

from app.iam import passwords, weak_list
from app.iam.weak_list import WEAK_LIST_FILENAME, WEAK_LIST_PACKAGE, load_weak_passwords
from tests.support import VALID_STRONG

SHARED_PREFIX = "A" * 72


def _weak_file_lines() -> list[str]:
    """Return the raw lines of the bundled weak password asset."""

    resource = files(WEAK_LIST_PACKAGE).joinpath(WEAK_LIST_FILENAME)
    return resource.read_text(encoding="utf-8").splitlines()


def test_each_rejection_scenario_returns_its_own_rule_code(make_user):
    """AC1: the five rejection scenarios each surface one specific code."""

    cases = [
        ("Ab1!xy", passwords.RULE_TOO_SHORT),
        ("plmoknijbuhv", passwords.RULE_TOO_SIMPLE),
        ("Member.Alpha#2024", passwords.RULE_CONTAINS_IDENTITY),
        ("Password1!", passwords.RULE_WEAK_LIST),
        (VALID_STRONG, passwords.RULE_REUSED),
    ]
    user = make_user(with_history=(VALID_STRONG,))
    for candidate, expected_code in cases:
        result = passwords.validate_password(user, candidate)
        assert result == [expected_code], (candidate, result)


def test_rejection_samples_do_not_overlap_other_rules(make_user):
    """Each sample only fails the rule it is meant to demonstrate."""

    entries = load_weak_passwords()
    for candidate in ["Ab1!xy", "Member.Alpha#2024", VALID_STRONG]:
        assert candidate.strip().lower() not in entries
        assert passwords.character_class_count(candidate) >= 3
    assert passwords.character_class_count("plmoknijbuhv") < 3
    assert "plmoknijbuhv" not in entries
    assert "password1!" in entries


def test_two_rules_are_reported_together(make_user):
    """AC1: every violated rule is returned, not only the first one."""

    user = make_user()
    assert passwords.validate_password(user, "abc") == [
        passwords.RULE_TOO_SHORT,
        passwords.RULE_TOO_SIMPLE,
    ]


def test_long_password_reports_the_upper_bound_code(make_user):
    """The upper length bound has its own code so the UI can explain it."""

    user = make_user()
    result = passwords.validate_password(user, "Aa1!" * 20)
    assert passwords.RULE_TOO_LONG in result
    assert passwords.RULE_TOO_SHORT not in result


def test_valid_password_returns_an_empty_list(make_user):
    """A compliant password produces no codes at all."""

    user = make_user()
    assert passwords.validate_password(user, VALID_STRONG) == []


def test_rule_code_constant_matches_the_ticket_and_the_suite():
    """AC1: the exported code list and the tested codes agree in both directions."""

    ticket_codes = {
        "too_short",
        "too_simple",
        "contains_identity",
        "weak_list",
        "reused",
    }
    assert ticket_codes <= set(passwords.RULE_ORDER)
    assert set(passwords.RULE_ORDER) - {"too_long"} == ticket_codes
    assert passwords.PWD_RULE_CODES == frozenset(passwords.RULE_ORDER)


def test_weak_list_has_a_thousand_unique_clean_entries():
    """The bundled list is large enough, deduplicated and whitespace free."""

    raw_lines = _weak_file_lines()
    assert len(raw_lines) >= 1000
    assert len(raw_lines) == len(set(raw_lines))
    assert all(line == line.strip() for line in raw_lines)
    assert all(line for line in raw_lines)
    assert all(line.isascii() for line in raw_lines)
    assert max(len(line) for line in raw_lines) <= 64
    entries = load_weak_passwords()
    assert len(entries) == len(raw_lines)


def test_weak_list_is_read_once_per_process(monkeypatch):
    """The asset is loaded a single time and then served from the cache."""

    calls = {"count": 0}
    original = weak_list._read_weak_file

    def counting_reader() -> str:
        calls["count"] += 1
        return original()

    monkeypatch.setattr(weak_list, "_read_weak_file", counting_reader)
    load_weak_passwords.cache_clear()
    try:
        first = load_weak_passwords()
        second = load_weak_passwords()
    finally:
        load_weak_passwords.cache_clear()
    assert calls["count"] == 1
    assert first is second


def test_identity_checks_login_name_and_mobile_tail_case_insensitively(make_user):
    """Both identity forms are caught and the login name is case insensitive."""

    user = make_user(username="halcyon.member", mobile="13911112222")
    assert passwords.validate_password(user, "Halcyon.Member#2024") == [
        passwords.RULE_CONTAINS_IDENTITY
    ]
    assert passwords.validate_password(user, "Xy112222Z!") == [
        passwords.RULE_CONTAINS_IDENTITY
    ]
    assert passwords.validate_password(user, "Unrelated Passw0rd!8") == []


def test_hash_embeds_the_configured_cost_and_rejects_a_wrong_password():
    """The stored hash carries its cost and verification is exact."""

    hashed = passwords.hash_password(VALID_STRONG, cost=4)
    assert hashed.startswith("$2b$04$")
    assert passwords.extract_cost(hashed) == 4
    assert passwords.verify_password(VALID_STRONG, hashed).password_ok is True
    assert passwords.verify_password("Unrelated Passw0rd!9", hashed).password_ok is False


def test_random_salt_makes_two_hashes_of_one_password_different():
    """Two hashes of the same password differ and both verify."""

    first = passwords.hash_password(VALID_STRONG, cost=4)
    second = passwords.hash_password(VALID_STRONG, cost=4)
    assert first != second
    assert passwords.verify_password(VALID_STRONG, first).password_ok is True
    assert passwords.verify_password(VALID_STRONG, second).password_ok is True


def test_unparseable_hash_is_rejected_without_raising():
    """A corrupt stored value fails closed."""

    result = passwords.verify_password(VALID_STRONG, "not-a-bcrypt-hash")
    assert result.password_ok is False
    assert result.needs_rehash is False
    assert result.stored_cost is None


def test_prehash_is_44_bytes_for_short_long_and_huge_passwords():
    """The bcrypt input length is constant, independent of the password length."""

    for candidate in ["k" * 10, "m" * 72, "n" * 200, "成员空间密码" * 40]:
        digest = hashlib.sha256(candidate.encode("utf-8")).digest()
        expected = base64.b64encode(digest)
        encoded = passwords.prehash(candidate)
        assert len(encoded) == 44
        assert encoded == expected


def test_bcrypt_receives_exactly_44_bytes(monkeypatch):
    """No password reaches bcrypt in its raw form."""

    observed: list[int] = []
    original = bcrypt.hashpw

    def spy(password: bytes, salt: bytes) -> bytes:
        observed.append(len(password))
        return original(password, salt)

    monkeypatch.setattr(passwords.bcrypt, "hashpw", spy)
    for candidate in ["k" * 10, "m" * 72, "n" * 200]:
        passwords.hash_password(candidate, cost=4)
    assert observed == [44, 44, 44]


def test_two_passwords_with_identical_first_72_bytes_verify_independently():
    """AC3: the shared 72 byte prefix must not make the passwords interchangeable."""

    first = SHARED_PREFIX + "X"
    second = SHARED_PREFIX + "Y" * 24
    assert first[:72] == second[:72]
    assert len(first) != len(second)
    first_hash = passwords.hash_password(first, cost=4)
    second_hash = passwords.hash_password(second, cost=4)
    assert passwords.verify_password(first, first_hash).password_ok is True
    assert passwords.verify_password(second, second_hash).password_ok is True
    assert passwords.verify_password(first, second_hash).password_ok is False
    assert passwords.verify_password(second, first_hash).password_ok is False
    assert passwords.verify_password(SHARED_PREFIX, first_hash).password_ok is False
    assert passwords.prehash(first) != passwords.prehash(second)


def test_raw_bcrypt_treats_the_two_passwords_as_equal():
    """Reverse control: without the pre-hash step bcrypt truncates and collides."""

    first = SHARED_PREFIX + "X"
    second = SHARED_PREFIX + "Y" * 24
    salt = bcrypt.gensalt(rounds=4)
    truncated_hash = bcrypt.hashpw(second.encode("utf-8")[:72], salt)
    assert bcrypt.checkpw(first.encode("utf-8")[:72], truncated_hash) is True
    with pytest.raises(ValueError):
        bcrypt.hashpw(second.encode("utf-8"), bcrypt.gensalt(rounds=4))

