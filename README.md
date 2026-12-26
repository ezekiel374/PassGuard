
# PassGuard(password Strength & Breach Checker)

## Project Overview

PassGuard is local-only Python
command line(CL) application developed as part of Week 1
of my remote cybersecurity internship at SkillMe.
The application evaluates password characteristics
and provides recommendations for improving password
strength.
It also supports a small local list of common passwords i named (checkpassword).

## My project objective

Understand password security fundamentals.
Evaluate password length and character variety.
Identify common passwords using a local text file.
Generate password improvement recommendations.
Practice secure password input using Python getpass.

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

## Technologies Used

Python 3
Git
GitHub
Visual Studio Code
Python getpass
Python virtual environment (venv)

## The Structure of my project

PassGuard
passguard.py
checkpassword file (for sample password list)
README.md
.gitignore

## Installation and Usage

Clone the repository.
Navigate into the project directory.
Create a Python virtual environment.
Activate the environment.
Run the application.
python passguard.py

## Password Security

PassGuard uses a simplified five-point scoring model.

Minimum length of 12 characters.
Lowercase letters.
Uppercase letters.
Numbers.
Special symbols.

## Privacy and Security
Passwords are entered using Python's getpass module.
The application does not intentionally print, log,
or save entered passwords.
Password evaluation takes place locally on the
user's machine.
