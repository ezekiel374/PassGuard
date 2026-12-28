from PassGuard import (
    evaluate_password,
    estimate_entropy,
    is_common_password,
    has_keyboard_sequence,
    has_numeric_sequence,
    has_repeated_characters,
    has_year_pattern
)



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