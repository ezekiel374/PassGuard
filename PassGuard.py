
"""
The project 

Checks password length.
Checks lowercase and uppercase letters.
Checks digits and symbols.
Calculates password strength.
Gives improvement recommendations.
i also created i file called "checkoassword" that has list sample of common password.

"""

import getpass
from pathlib import Path
import math
import re

# Minimum recommended length use.
MIN_LENGTH = 12
pw = "@Candfada7bbb"

# Calculating entropy
def estimate_entropy(pw):
    """
    Estimating password entropy in bits.

    """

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

#common  password fxn

COMMON_PASSWORD_FILE = Path(__file__).with_name("common.txt")


def is_common_password(pw):
    """
    Checking whether a password appears in common.txt.
    Comparison ignores uppercase and lowercase differences.
    """

    if not COMMON_PASSWORD_FILE.exists():
        return False

    with COMMON_PASSWORD_FILE.open(
        "r", encoding="utf-8"
    ) as file:

        common_passwords = {
            line.strip().lower()
            for line in file
            if line.strip()
        }

    return pw.strip().lower() in common_passwords

#Detecting predictable pw pattern 

KEYBOARD_SEQUENCES = [
    "qwerty",
    "asdf",
    "zxcv",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm"
]


def has_keyboard_sequence(pw):
    """
    Detect common keyboard sequences.
    """

    pw = pw.lower()

    return any(
        sequence in pw
        for sequence in KEYBOARD_SEQUENCES
    )

#Detecting numerical run
def has_numeric_sequence(pw):
    """
    Detect four or more consecutive ascending
    or descending digits.
    """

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

#Detecting repeated characters

def has_repeated_characters(pw):
    """
    Detect three or more consecutive repeated characters.
    """

    return bool(re.search(r"(.)\1{2,}", pw))

#Detecting Year Patterns
def has_year_pattern(pw):
    """
    Detect years between 1900 and 2099.
    """

    return bool(re.search(r"(19|20)\d{2}", pw))

#Detecting Dictionary Words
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
    """
    Detecting common dictionary words within a password.
    """

    pw = pw.lower()

    return any(
        word in pw
        for word in COMMON_WORDS
    )

#Combinig all patterns check

def detect_patterns(pw):
    """
    Collecting all predictable patterns found
    in the supplied password.
    """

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



# Locate the common password file in this project folder.
PASSWORD_FILE = Path(__file__).with_name("checkpassword")

# PASSWORD LENGTH CHECK

def check_length(pw):
    """Return 1 if password meets the minimum length, otherwise 0."""

    if len(pw) >= MIN_LENGTH:
        return 1

    return 0


# CHARACTER CHECKS

def check_lowercase(pw):
    """Checking whether the password contains lowercase letters."""

    return int(any(char.islower() for char in pw))


def check_uppercase(pw):
    """Checking whether the password contains uppercase letters."""

    return int(any(char.isupper() for char in pw))


def check_digits(pw):
    """Checking whether the password contains digits."""

    return int(any(char.isdigit() for char in pw))


def check_symbols(pw):
    """Checking whether the password contains special symbols."""

    return int(any(not char.isalnum() for char in pw))

# COMMON PASSWORD CHECK

def is_common_password(pw):
    """
    Checking whether a password appears in the local
    checkpassword file list.

    The comparison ignores uppercase/lowercase differences.
    """

    if not PASSWORD_FILE.exists():
        return False

    with PASSWORD_FILE.open("r", encoding="utf-8") as file:
        common_passwords = {
            line.strip().casefold()
            for line in file
            if line.strip()
        }

    return pw.casefold() in common_passwords

# PASSWORD STRENGTH EVALUATION upd

def evaluate_password(pw):
    """
    Evaluating password strength using Week 1 checks
    and Week 2 predictable-pattern detection.
    """

    checks = {
        "length": check_length(pw),
        "lowercase": check_lowercase(pw),
        "uppercase": check_uppercase(pw),
        "digits": check_digits(pw),
        "symbols": check_symbols(pw)
    }

    # Original Week 1 score.
    base_score = sum(checks.values())

    # Week 2 pattern checks.
    common = is_common_password(pw)
    patterns = detect_patterns(pw)
 
    # Calculate pattern penalty.
    if common:
        adjusted_score = 0
    else:
        adjusted_score = max(
            0,
            base_score - len(patterns)
        )

    # Determining the rating.

    if adjusted_score <= 2:
        strength = "Weak"

    elif adjusted_score <= 4:
        strength = "Medium"

    else:
        strength = "Strong"

    # Collecting recommendations.
    tips = []

    if checks["length"] == 0:
        tips.append(
            "Use at least 12 characters."
        )

    if checks["lowercase"] == 0:
        tips.append(
            "Include lowercase letters."
        )

    if checks["uppercase"] == 0:
        tips.append(
            "Include uppercase letters."
        )

    if checks["digits"] == 0:
        tips.append(
            "Include at least one number."
        )

    if checks["symbols"] == 0:
        tips.append(
            "Include at least one special symbol."
        )

    if common:
        tips.append(
            "This password appears in the common-password list. Choose another password."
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

    # A known common password in the checkpassword is always classified as Weak.
    common = is_common_password(pw)

    if common:
        strength = "Weak"
        tips.insert(
            0,
            "This password appears in the local common-password list. "
            "Choose a different, less predictable password."
        )

    elif score <= 2:
        strength = "Weak"

    elif score <= 4:
        strength = "Medium"

    else:
        strength = "Strong"

    return score, strength, tips, common

# MAIN APPLICATION

def main():
    password = getpass.getpass("\nEnter password: ")

    if not password:
        print("\nNo password was entered.")
        return

    # Evaluate the password.
result = evaluate_password(pw)

print("\n" + "-" * 45)
print("       PASSGUARD SECURITY REPORT")
print("-" * 45)

print(f"Password Score: {result['score']}/5")
print(f"Strength Level: {result['strength']}")

print(
    f"Estimated Entropy: {result['entropy']} bits"
)

if result["common"]:
    print("Common Password Check: Match found")
else:
    print("Common Password Check: No match found")

if result["patterns"]:
    print("\nPredictable Patterns Detected:")

    for pattern in result["patterns"]:
        print(f"- {pattern}")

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
print("-" * 45)


# Run the program only when this file is executed directly.
if __name__ == "__main__":
    main()