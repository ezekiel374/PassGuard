
# PassGuard(password Strength & Breach Checker)

## Project Overview

PassGuard is local-only Python
command line(CL) application developed as part of WEEK 1 and WEEk 2
of my remote cybersecurity internship at SkillMe.
The application evaluates password characteristics
and provides recommendations for improving password
strength.It  supports a small local list of common passwords i named (checkpassword).

It also estimate password entropy and check for common passwords, dictionary words, keyboard sequences, numeric run,repeated characters and year patterns.

## My project objective

Understand password security fundamentals.
Evaluate password length and character variety.
Identify common passwords using a local text file.
Generate password improvement recommendations.
Practice secure password input using Python getpass.
Automated testing security.
Estimate password Entropy.
Dectionary word, Common passwords, Ketboard Sequency,Numeric sequency, and Repeatable Character detection.

## Features

Minimum password length validation.
Lowercase letter detection.
Uppercase letter detection.
Digit detection.
Special symbol detection.
Password scoring and classification.
Improvement recommendations.
Optional local common-password checking.
Hidden password input using getpass.
Estimate passwords entropy.
Common password detection.
Dictionary word detection.
keyboard sequence detection.
Repeatable character detection.
Numeric sequence detection.
Automated testing using pytest.

## Technologies Used

Python 3
Git
GitHub
Visual Studio Code
Python getpass
Python virtual environment (venv)
pytest

## The Structure of my project

PassGuard
passguard.py
Test_PassGuard.py
checkpassword file (for sample password list)
README.md
.gitignore
common.txt

## Installation and Usage

Clone the repository.
Navigate into the project directory.
Create a Python virtual environment.
Activate the environment.
Run the application.
python passguard.py
intall pytest
initializing git

## Password Security

PassGuard uses a simplified five-point scoring model.

Minimum length of 12 characters.
Lowercase letters.
Uppercase letters.
Numbers.
Special symbols.
Estimate passwords entropy.
Common password detection.
Dictionary word detection.
keyboard sequence detection.
Repeatable character detection.
Numeric sequence detection.
Automated testing using pytest.

## Privacy and Security
Passwords are entered using Python's getpass module.
The application does not intentionally print, log,
or save entered passwords.
Password evaluation takes place locally on the
user's machine.
