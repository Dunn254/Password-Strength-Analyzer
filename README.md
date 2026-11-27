# Password Strength Analyzer

A Python tool that checks how strong a password is and reports problems it finds.
Built as a final project for a security automation class.

**Status:** Week 3 progress version (about halfway complete).

## Features completed
- Length and character variety checks (lowercase, uppercase, numbers, symbols)
- Common password check using a leaked-password list (also catches swaps like `p@ssw0rd`)
- Pattern detection for sequences (`abcd`, `1234`) and repeated characters (`aaa`)
- Command-line interface with hidden password input
- Simple Weak / Moderate / Strong rating (first version)

## Still to come
- Keyboard pattern detection (`qwerty`) and year detection (`2024`)
- Final scoring system and specific improvement tips
- Brute-force time estimate
- Batch mode (check a file of passwords) and a larger common password list
- Testing, final report, and demo

## How to run
Requires Python 3. No extra libraries are needed.

```
python password_analyzer.py
```

Type a password when prompted (the characters stay hidden). Type `quit` to exit.

## Files
- `password_analyzer.py` - the main program
- `common_passwords.txt` - list of common passwords used for the dictionary check

## Safety note
Passwords are never saved or sent anywhere. Use example passwords for testing, not real ones.
