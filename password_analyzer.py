import getpass
import os
import string

# The common password list lives in the same folder as this script.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
COMMON_FILE = os.path.join(SCRIPT_DIR, "common_passwords.txt")

# Attackers often swap letters for look-alike symbols (p@ssw0rd).
# We undo those swaps before checking the common password list.
LEET_MAP = {"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
            "0": "o", "$": "s", "5": "s", "7": "t"}


def load_common_passwords(path=COMMON_FILE):
    """Read the common password file into a set for fast lookups."""
    try:
        with open(path, encoding="utf-8") as file:
            return {line.strip().lower() for line in file if line.strip()}
    except FileNotFoundError:
        print(f"Warning: could not find {path}. Skipping the common password check.")
        return set()


def check_character_types(password):
    """Return which kinds of characters the password contains."""
    return {
        "lowercase": any(c in string.ascii_lowercase for c in password),
        "uppercase": any(c in string.ascii_uppercase for c in password),
        "numbers": any(c in string.digits for c in password),
        "symbols": any(c in string.punctuation for c in password),
    }


def is_common_password(password, common_passwords):
    """True if the password (or its 'leetspeak' version) is on the common list."""
    lowered = password.lower()
    undone_leet = "".join(LEET_MAP.get(c, c) for c in lowered)
    return lowered in common_passwords or undone_leet in common_passwords


def has_sequence(password, run_length=4):
    """Detect runs like 'abcd', '1234', or 'dcba' (going up or down)."""
    text = password.lower()
    for i in range(len(text) - run_length + 1):
        chunk = text[i:i + run_length]
        if not chunk.isalnum():
            continue
        steps = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(run_length - 1)]
        if all(step == 1 for step in steps) or all(step == -1 for step in steps):
            return True
    return False


def has_repeats(password, run_length=3):
    """Detect the same character repeated, like 'aaa' or '1111'."""
    for i in range(len(password) - run_length + 1):
        if len(set(password[i:i + run_length])) == 1:
            return True
    return False


def analyze_password(password, common_passwords):
    """Run the checks so far and return a score, rating, and problems found."""
    score = 0
    issues = []

    # Length: up to 40 points
    length = len(password)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 32
    elif length >= 8:
        score += 20
    else:
        score += length * 2
        issues.append(f"Too short ({length} characters).")

    # Variety: 10 points per character type (up to 40)
    types = check_character_types(password)
    score += 10 * sum(types.values())
    for kind, present in types.items():
        if not present:
            issues.append(f"Missing {kind}.")

    # 20 bonus points that are removed if weak patterns are found
    score += 20
    if has_sequence(password):
        score -= 15
        issues.append("Contains a sequence like 'abcd' or '1234'.")
    if has_repeats(password):
        score -= 15
        issues.append("Repeats the same character (like 'aaa').")

    # A common password is always weak, no matter how it scores above.
    if is_common_password(password, common_passwords):
        score = min(score, 10)
        issues.append("This password appears in common password lists.")

    score = max(0, min(100, score))
    if score < 50:
        rating = "Weak"
    elif score < 75:
        rating = "Moderate"
    else:
        rating = "Strong"
    return {"score": score, "rating": rating, "issues": issues}


def print_report(result):
    """Show the results in a readable format."""
    print("\n--- Password Report ---")
    print(f"Rating: {result['rating']} ({result['score']}/100)")
    if result["issues"]:
        print("\nProblems found:")
        for issue in result["issues"]:
            print(f"  - {issue}")
    else:
        print("\nNo problems found.")
    print()


def main():
    common_passwords = load_common_passwords()
    print("Password Strength Analyzer (type 'quit' to exit)")
    print("Your password is not saved or sent anywhere.\n")
    while True:
        try:
            # getpass hides what you type.
            password = getpass.getpass("Enter a password: ")
        except (EOFError, KeyboardInterrupt):
            break
        if password.lower() == "quit":
            break
        if not password:
            print("Please enter a password.")
            continue
        print_report(analyze_password(password, common_passwords))
    print("Goodbye!")


if __name__ == "__main__":
    main()
