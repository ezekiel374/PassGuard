from PassGuard import (
    evaluate_password,
    estimate_entropy,
    is_common_password,
    has_keyboard_sequence,
    has_numeric_sequence,
    has_repeated_characters,
    has_year_pattern
)
import hashlib
from unittest.mock import Mock, patch

import PassGuard


def test_weak_password():
    result = evaluate_password("abc")

    assert result["strength"] == "Weak"


def test_medium_password():
    result = evaluate_password("Abcdefgh123")

    assert result["strength"] == "Medium"


def test_strong_password():
    result = evaluate_password("Abcdefghij12!")

    assert result["strength"] == "Strong"


def test_common_password():
    assert is_common_password("PASSWORD")


def test_password2024_is_flagged():
    result = evaluate_password("Password2024!")

    assert result["strength"] == "Medium"
    assert result["score"] < result["base_score"]
    assert "Common dictionary word" in result["patterns"]
    assert "Year pattern" in result["patterns"]


def test_keyboard_sequence():
    assert has_keyboard_sequence("MyQwertyPass!")


def test_numeric_sequence():
    assert has_numeric_sequence("MyPassword1234!")


def test_repeated_characters():
    assert has_repeated_characters("MyPassAAAAword1!")


def test_year_pattern():
    assert has_year_pattern("MyPassword2024!")


def test_entropy_estimation():
    entropy = estimate_entropy("abc")

    assert entropy > 0
    assert entropy == 14.1


def test_empty_password_entropy():
    assert estimate_entropy("") == 0.0


def test_strong_password_has_no_patterns():
    result = evaluate_password("Abcdefghij12!")

    assert result["patterns"] == []
    assert result["score"] == 5


# WEEK 3 MOCKED HIBP TESTS

def test_password_reports_breach_count():

    password = "password"

    # Generating the hash locally for the test.
    password_hash = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = password_hash[:5]
    suffix = password_hash[5:]

    # Simulatiing an HIBP response.
    mock_response = Mock()

    mock_response.text = f"{suffix}:7\r\n"

    mock_response.raise_for_status.return_value = None

    # Replacing the real network request with the mock.
    with patch(
        "PassGuard.requests.get",
        return_value=mock_response
    ):

        result = PassGuard.check_breach(password)

    assert result["checked"] is True
    assert result["count"] == 7
    assert result["error"] is None


def test_only_five_character_prefix_is_requested():

    password = "password"

    password_hash = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = password_hash[:5]
    suffix = password_hash[5:]

    mock_response = Mock()

    mock_response.text = f"{suffix}:7\r\n"

    mock_response.raise_for_status.return_value = None

    with patch(
        "PassGuard.requests.get",
        return_value=mock_response
    ) as mocked_get:

        PassGuard.check_breach(password)

    # Inspecting the URL sent to the mocked service.
    requested_url = mocked_get.call_args.args[0]

    expected_url = (
        PassGuard.HIBP_RANGE_URL + prefix
    )

    assert requested_url == expected_url

    # Confirming that exactly five hash characters were sent.
    requested_prefix = requested_url.rsplit("/", 1)[-1]

    assert len(requested_prefix) == 5

    # Confirm that neither the password nor suffix was sent.
    assert password not in requested_prefix
    assert suffix not in requested_prefix

    # Confirm that the timeout was included.
    assert mocked_get.call_args.kwargs["timeout"] == 10


def test_password_not_found_in_breach_response():

    password = "AnotherSamplePassword!92"

    mock_response = Mock()

    # identifying that No matching suffix is returned.
    mock_response.text = (
        "ABCDEF1234567890:5\r\n"
    )

    mock_response.raise_for_status.return_value = None

    with patch(
        "PassGuard.requests.get",
        return_value=mock_response
    ):

        result = PassGuard.check_breach(password)

    assert result["checked"] is True
    assert result["count"] == 0


def test_network_timeout_is_handled():

    password = "AnotherSamplePassword!92"

    with patch(
        "PassGuard.requests.get",
        side_effect=PassGuard.requests.exceptions.Timeout
    ):

        result = PassGuard.check_breach(password)

    assert result["checked"] is False
    assert result["count"] is None
    assert result["error"] is not None
