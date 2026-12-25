
"""
PassGuard: Password Strength & Breach Checker

A local-only beginner cybersecurity project.

The program:
- Checks password length.
- Checks lowercase and uppercase letters.
- Checks digits and symbols.
- Calculates password strength.
- Gives improvement recommendations.
- Optionally checks a local common-password list.

Passwords are never printed, logged, or saved.
"""

import getpass
from pathlib import Path


# Minimum recommended length for this project.
MIN_LENGTH = 12

# Locate the common password file in this project folder.
PASSWORD_FILE = Path(__file__).with_name("checkpassword")


# --------------------------------------------------
# 1. PASSWORD LENGTH CHECK
# --------------------------------------------------

def check_length(pw):
    """Return 1 if password meets the minimum length, otherwise 0."""

    if len(pw) >= MIN_LENGTH:
        return 1

    return 0


# --------------------------------------------------
# 2. CHARACTER TYPE CHECKS
# --------------------------------------------------

def check_lowercase(pw):
    """Check whether the password contains lowercase letters."""

    return int(any(char.islower() for char in pw))


def check_uppercase(pw):
    """Check whether the password contains uppercase letters."""

    return int(any(char.isupper() for char in pw))


def check_digits(pw):
    """Check whether the password contains digits."""

    return int(any(char.isdigit() for char in pw))


def check_symbols(pw):
    """Check whether the password contains special symbols."""

    return int(any(not char.isalnum() for char in pw))


# --------------------------------------------------
# 3. COMMON PASSWORD CHECK
# --------------------------------------------------

def is_common_password(pw):
    """
    Check whether a password appears in the local
    common-password list.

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


# --------------------------------------------------
# 4. PASSWORD STRENGTH EVALUATION
# --------------------------------------------------

def evaluate_password(pw):
    """Calculate password score, classification and recommendations."""

    checks = {
        "length": check_length(pw),
        "lowercase": check_lowercase(pw),
        "uppercase": check_uppercase(pw),
        "digits": check_digits(pw),
        "symbols": check_symbols(pw),
    }

    score = sum(checks.values())

    tips = []

    if checks["length"] == 0:
        tips.append(f"Use at least {MIN_LENGTH} characters.")

    if checks["lowercase"] == 0:
        tips.append("Include lowercase letters.")

    if checks["uppercase"] == 0:
        tips.append("Include uppercase letters.")

    if checks["digits"] == 0:
        tips.append("Include at least one number.")

    if checks["symbols"] == 0:
        tips.append("Include at least one special symbol.")

    # A known common password is always classified as Weak.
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


# --------------------------------------------------
# 5. MAIN APPLICATION
# --------------------------------------------------

def main():

    print("=" * 45)
    print("       PASSGUARD PASSWORD CHECKER")
    print("=" * 45)

    print("\nEnter a sample password to evaluate.")
    print("Your password will not be displayed.")

    # Securely collect the password without displaying it.
    password = getpass.getpass("\nEnter password: ")

    if not password:
        print("\nNo password was entered.")
        return

    # Evaluate the password.
    score, strength, tips, common = evaluate_password(password)

    print("\n" + "-" * 45)
    print("           SECURITY REPORT")
    print("-" * 45)

    # Display the result, never the password itself.
    print(f"Password Score: {score}/5")
    print(f"Strength Level: {strength}")

    if common:
        print("Common Password Check: Match found")

    else:
        print("Common Password Check: No match found")

    if tips:
        print("\nImprovement Recommendations:")

        for number, tip in enumerate(tips, start=1):
            print(f"{number}. {tip}")

    else:
        print("\nAll five password checks passed.")

    print("\nPassword evaluation completed.")
    print("Your password was not printed or saved.")
    print("=" * 45)


# Run the program only when this file is executed directly.
if __name__ == "__main__":
    main()