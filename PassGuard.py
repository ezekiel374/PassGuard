
"""
PassGuard: Password Strength & Breach Checker
password never save or print.

Week 1:
Password length and character checks,Password strength scoring, and Secure password input.
Week 2:
Entropy estimation, Common password detection, and Predictable pattern detection.
Week 3:
SHA-1 hashing for HIBP range lookup, k-anonymity, Breach count detection, and Network error handling.

"""

import getpass
import hashlib
import math
import re
from pathlib import Path

import requests


# CONFIGURATION

MIN_LENGTH = 12

# Using the existing Week 2 common password file.
COMMON_PASSWORD_FILE = Path(__file__).with_name("common.txt")

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
REQUEST_TIMEOUT = 10


# WEEK 1 PASSWORD STRENGTH CHECKS

def check_length(pw):
    """Check whether the password meets minimum length."""
    return int(len(pw) >= MIN_LENGTH)


def check_lowercase(pw):
    """Check for lowercase letters."""
    return int(any(char.islower() for char in pw))


def check_uppercase(pw):
    """Check for uppercase letters."""
    return int(any(char.isupper() for char in pw))


def check_digits(pw):
    """Check for digits."""
    return int(any(char.isdigit() for char in pw))


def check_symbols(pw):
    """Check for special symbols."""
    return int(any(not char.isalnum() for char in pw))


# WEEK 2 ENTROPY ESTIMATION

def estimate_entropy(pw):
    """Estimate password entropy in bits."""

    if not pw:
        return 0.0

    pool_size = 0

    if any(char.islower() for char in pw):
        pool_size += 26

    if any(char.isupper() for char in pw):
        pool_size += 26

    if any(char.isdigit() for char in pw):
        pool_size += 10

    if any(not char.isalnum() for char in pw):
        pool_size += 32

    if pool_size == 0:
        return 0.0

    entropy = len(pw) * math.log2(pool_size)

    return round(entropy, 2)


# WEEK 2 COMMON PASSWORD DETECTION

def is_common_password(pw):
    """Check the existing local common-password list."""

    if not COMMON_PASSWORD_FILE.exists():
        return False

    with COMMON_PASSWORD_FILE.open(
        "r", encoding="utf-8"
    ) as file:

        common_passwords = {
            line.strip().casefold()
            for line in file
            if line.strip()
        }

    return pw.strip().casefold() in common_passwords


# WEEK 2 PREDICTABLE PATTERN DETECTION

KEYBOARD_SEQUENCES = [
    "qwerty",
    "asdf",
    "zxcv",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm"
]


def has_keyboard_sequence(pw):
    """Detect common keyboard sequences."""

    pw = pw.lower()

    return any(
        sequence in pw
        for sequence in KEYBOARD_SEQUENCES
    )


def has_numeric_sequence(pw):
    """Detect four or more consecutive ascending
    or descending digits."""

    ascending = "0123456789"
    descending = ascending[::-1]

    return any(
        sequence in pw
        for sequence in (
            ascending[i:i + 4]
            for i in range(len(ascending) - 3)
        )
    ) or any(
        sequence in pw
        for sequence in (
            descending[i:i + 4]
            for i in range(len(descending) - 3)
        )
    )


def has_repeated_characters(pw):
    """Detect three or more consecutive repeated characters."""

    return bool(re.search(r"(.)\1{2,}", pw))


def has_year_pattern(pw):
    """Detect years between 1900 and 2099."""

    return bool(re.search(r"(19|20)\d{2}", pw))


COMMON_WORDS = {
    "password",
    "welcome",
    "admin",
    "letmein",
    "login",
    "iloveyou",
    "monkey",
    "dragon"
}


def has_dictionary_word(pw):
    """Detect common dictionary words."""

    pw = pw.lower()

    return any(
        word in pw
        for word in COMMON_WORDS
    )


def detect_patterns(pw):
    """Collect all predictable patterns."""

    findings = []

    if has_dictionary_word(pw):
        findings.append("Common dictionary word")

    if has_keyboard_sequence(pw):
        findings.append("Keyboard sequence")

    if has_numeric_sequence(pw):
        findings.append("Consecutive numeric sequence")

    if has_repeated_characters(pw):
        findings.append("Repeated characters")

    if has_year_pattern(pw):
        findings.append("Year pattern")

    return findings



# WEEK 2 PASSWORD STRENGTH EVALUATION


def evaluate_password(pw):
    """
    Evaluate password strength using Week 1 checks
    and Week 2 predictable-pattern detection.
    """

    checks = {
        "length": check_length(pw),
        "lowercase": check_lowercase(pw),
        "uppercase": check_uppercase(pw),
        "digits": check_digits(pw),
        "symbols": check_symbols(pw)
    }

    base_score = sum(checks.values())

    common = is_common_password(pw)

    patterns = detect_patterns(pw)

    if common:
        adjusted_score = 0

    else:
        adjusted_score = max(
            0,
            base_score - len(patterns)
        )

    if adjusted_score <= 2:
        strength = "Weak"

    elif adjusted_score <= 4:
        strength = "Medium"

    else:
        strength = "Strong"

    tips = []

    if checks["length"] == 0:
        tips.append("Use at least 12 characters.")

    if checks["lowercase"] == 0:
        tips.append("Include lowercase letters.")

    if checks["uppercase"] == 0:
        tips.append("Include uppercase letters.")

    if checks["digits"] == 0:
        tips.append("Include at least one number.")

    if checks["symbols"] == 0:
        tips.append("Include at least one special symbol.")

    if common:
        tips.append(
            "This password appears in the common-password "
            "list. Choose another password."
        )

    for pattern in patterns:
        tips.append(
            f"Avoid predictable patterns: {pattern}."
        )

    entropy = estimate_entropy(pw)

    return {
        "checks": checks,
        "base_score": base_score,
        "score": adjusted_score,
        "strength": strength,
        "common": common,
        "patterns": patterns,
        "entropy": entropy,
        "tips": tips
    }



# WEEK 3 SHA-1 HASHING


def generate_sha1_hash(pw):
    """Generate an uppercase SHA-1 hash for HIBP lookup."""

    return hashlib.sha1(
        pw.encode("utf-8")
    ).hexdigest().upper()



# WEEK 3: K-ANONYMITY SPLIT


def split_hash(pw):
    """Split SHA-1 hash into a five-character prefix
    and a 35-character suffix."""

    password_hash = generate_sha1_hash(pw)

    prefix = password_hash[:5]
    suffix = password_hash[5:]

    return prefix, suffix



# WEEK 3 HAVE I BEEN PWNED BREACH CHECK


def check_breach(pw):
    """
    Check a password against the HIBP Pwned Passwords
    range API.

    Only the five-character SHA-1 prefix is sent.
    The remaining suffix is compared locally.
    """

    prefix, suffix = split_hash(pw)

    url = HIBP_RANGE_URL + prefix

    try:

        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT
        )

        response.raise_for_status()

        for line in response.text.splitlines():

            parts = line.strip().split(":", 1)

            if len(parts) != 2:
                continue

            returned_suffix = parts[0].upper()
            count_text = parts[1]

            if returned_suffix == suffix:

                try:
                    count = int(count_text)

                except ValueError:
                    continue

                return {
                    "checked": True,
                    "count": count,
                    "error": None
                }

        return {
            "checked": True,
            "count": 0,
            "error": None
        }

    except requests.exceptions.RequestException:

        return {
            "checked": False,
            "count": None,
            "error": (
                "Unable to check breach status. "
                "Please check your internet connection "
                "and try again."
            )
        }


# MAIN APPLICATION

def main():

    print("=" * 50)
    print("       PASSGUARD SECURITY CHECKER")
    print("=" * 50)

    print("\nEnter a sample password to evaluate.")
    print("Your password will not be displayed.")

    # Collecting the actual password entered by the user.
    password = getpass.getpass("\nEnter password: ")

    if not password:
        print("\nNo password was entered.")
        return

    # Performing Week 1 and Week 2 evaluation.
    result = evaluate_password(password)

    # Performing Week 3 breach checking.
    breach_result = check_breach(password)

    print("\n" + "-" * 50)
    print("           SECURITY REPORT")
    print("-" * 50)

    # Existing strength information.
    print(f"Password Score: {result['score']}/5")
    print(f"Strength Level: {result['strength']}")

    print(
        f"Estimated Entropy: {result['entropy']} bits"
    )

    # Existing common password result.
    if result["common"]:
        print("Common Password Check: Match found")

    else:
        print("Common Password Check: No match found")

    # Week 3 breach result.
    print("\nBREACH CHECK RESULT")

    if not breach_result["checked"]:

        print(
            "Breach Status: "
            "Could not complete the online check."
        )

        print(f"Message: {breach_result['error']}")

    elif breach_result["count"] > 0:

        print("Breach Status: BREACHED")

        print(
            f"Breach Count: {breach_result['count']}"
        )

    else:

        print("Breach Status: No match found")

        print("Breach Count: 0")

    # Existing predictable-pattern results.
    if result["patterns"]:

        print("\nPredictable Patterns Detected:")

        for pattern in result["patterns"]:
            print(f"- {pattern}")

    # Existing improvement recommendations.
    if result["tips"]:

        print("\nImprovement Recommendations:")

        for number, tip in enumerate(
            result["tips"], start=1
        ):
            print(f"{number}. {tip}")

    else:

        print("\nAll five original password checks passed.")

    print("\nPassword evaluation completed.")
    print("Your password was not printed or saved.")

    print("=" * 50)


if __name__ == "__main__":
    main()
