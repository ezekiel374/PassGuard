
# PassGuard(password Strength & Breach Checker)

## Project Overview

PassGuard is local-only Python
command line(CL) application developed as part of my WEEK 1, 2,3, and WEEk 4
of my remote cybersecurity internship at SkillMe.
The application evaluates password characteristics
and provides recommendations for improving password
strength.It  supports a small local list of common passwords i named (common.txt).
It also estimate password entropy and check for common passwords, dictionary words, keyboard sequences, numeric run,repeated characters and year patterns,
Generated passphrases are assessed using the same security
functions as manually entered passwords

## My project objective

Understand password security fundamentals.
Evaluate password length and character variety.
Identify common passwords using a local text file.
Generate password improvement recommendations.
Practice secure password input using Python getpass.
Automated testing security.
Estimate password Entropy.
Dectionary word, Common passwords, Ketboard Sequency,Numeric sequency, and Repeatable Character detection.
Displays HIBP breach results and improvement tips.
Generates passphrases using Python's secrets module.
Allows configurable word counts.
Allows configurable separators.
Uses a Streamlit web interface

## following modules are included in Python:
import....

secrets
getpass
hashlib
math
re
pathlib
ast
inspect
from unittest.mock import patch

import passphrase.....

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
Generates passphrases using Python's secrets module.
Allows configurable word counts.
Allows configurable separators.
Uses a Streamlit web interface.
Displays password strength and entropy.
Displays common-password and predictable-pattern results.
Displays HIBP breach results and improvement tips.

## Technologies Used

Python 3
Git
GitHub
Visual Studio Code
Python getpass
Python virtual environment (venv)
pytest
requests
Streamlit

## The Structure of my project

PassGuard
passguard.py
Test_PassGuard.py
checkpassword file (for sample password list)
README.md
.gitignore
common.txt
passphrase
app.py
.venv/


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


## Week 3 Safe Breach Check with k-Anonymity

Week 3 extends PassGuard with a privacy preserving
password breach check using the Have I Been Pwned
(HIBP) Pwned Passwords range API.

## New Features
SHA-1 hashing using Python hashlib.
Five-character hash-prefix extraction.
k-anonymity-based HIBP range API lookup.
Local matching of returned hash suffixes.
Breach count reporting.
Request timeouts and network error handling.
Offline automated tests using unittest.mock.

# Privacy and Security

PassGuard does not send plaintext passwords to HIBP.
The application:

Generates a SHA-1 hash locally.
Extracts the first five characters.
Sends only those five characters to the HIBP range endpoint.
Receives matching hash suffixes.
Compares the remaining hash locally.

The complete password and complete SHA-1 hash are
never sent to the HIBP service.

SHA-1 is used strictly for the HIBP lookup process.
It is not used for password storage.

### Technologies

Python 3
hashlib
requests
getpass
unittest.mock
pytest
Git and GitHub

### Week 3 Testing

The automated tests verify:

Breached-password detection.
Correct breach-count retrieval.
Five-character prefix-only requests.
Handling of missing breach matches.
Network timeout handling.

The tests use mocked network responses and do not
require an active internet connection.
### Week 4: Passphrase Generator and Web UI

Generates passphrases using Python's secrets module.
Allows configurable word counts.
Allows configurable separators.
Uses a Streamlit web interface.
Displays password strength and entropy.
Displays common-password and predictable-pattern results.
Displays HIBP breach results and improvement tips.
