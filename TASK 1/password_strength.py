"""A small command-line password strength checker."""

from getpass import getpass


def evaluate_password(password: str) -> tuple[str, list[str]]:
    """Return a heuristic strength rating and actionable improvement tips."""
    has_uppercase = any(character.isupper() for character in password)
    has_lowercase = any(character.islower() for character in password)
    has_number = any(character.isdigit() for character in password)
    has_special = any(
        not character.isalnum() and not character.isspace()
        for character in password
    )
    character_types = sum(
        (has_uppercase, has_lowercase, has_number, has_special)
    )

    if len(password) >= 12 and character_types == 4:
        rating = "Strong"
    elif len(password) >= 8 and character_types >= 3:
        rating = "Moderate"
    else:
        rating = "Weak"

    feedback = []
    if len(password) < 12:
        feedback.append("Use at least 12 characters; longer passphrases are better.")
    if not has_uppercase:
        feedback.append("Add an uppercase letter.")
    if not has_lowercase:
        feedback.append("Add a lowercase letter.")
    if not has_number:
        feedback.append("Add a number.")
    if not has_special:
        feedback.append("Add a special character, such as !, #, or %.")
    feedback.append("Use a unique password that you do not reuse on other accounts.")

    return rating, feedback


def main() -> None:
    password = getpass("Enter a password to check (input is hidden): ")
    rating, feedback = evaluate_password(password)

    print(f"\nStrength: {rating}")
    print("Suggestions:")
    for suggestion in feedback:
        print(f"- {suggestion}")


if __name__ == "__main__":
    main()
