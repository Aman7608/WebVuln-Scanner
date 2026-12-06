"""
Admin tools you run in a terminal on the computer (or server) where the app runs.

    python manage.py list-users
    python manage.py reset-password you@example.com

reset-password is the emergency key for an ADMIN who forgot their password:
  1. It asks for the admin's 4-digit recovery PIN (typing is hidden).
     You set the PIN on your Account page. If no PIN is set yet, you are
     asked to choose one first.
  2. It prints a random temporary password.
  3. You log in with it and must choose a new password straight away.

Only someone who can open a terminal on this machine can run this, so it is
not reachable from the internet. Normal users who forget their password are
reset by an admin on Admin > Users instead.
"""

import argparse
import getpass
import secrets
import sys

from config import settings
from dashboard.security import hash_password, password_matches, pin_problem
from database import db

MAX_PIN_TRIES = 3


def ask(prompt):
    """Read hidden input (like a password prompt). Kept separate so tests can replace it."""
    return getpass.getpass(prompt)


def list_users(db_path):
    users = db.list_users(db_path)
    if not users:
        print("There are no accounts yet. Open the app and sign up: the first account becomes the admin.")
        return 0
    for user in users:
        roles = ["admin" if user["is_admin"] else "user"]
        if user["is_blocked"]:
            roles.append("blocked")
        print(f"{user['id']:>3}  {user['email']:<40} {', '.join(roles)}")
    return 0


def choose_new_pin(db_path, user):
    print("This admin account has no recovery PIN yet. Choose one now.")
    print("You will need it the next time you use this tool, so keep it somewhere safe.")
    pin = ask("New 4-digit PIN: ")
    problem = pin_problem(pin)
    if problem:
        print(problem)
        return False
    if ask("Type the PIN again: ") != pin:
        print("The two PINs are not the same. Nothing was changed.")
        return False
    db.set_recovery_pin(db_path, user["id"], hash_password(pin))
    db.log_event(db_path, "recovery_pin_set", user=user, detail="from the command line")
    print("Recovery PIN saved.")
    return True


def check_pin(db_path, user):
    for attempt in range(1, MAX_PIN_TRIES + 1):
        if password_matches(user["recovery_pin_hash"], ask("Recovery PIN: ")):
            return True
        left = MAX_PIN_TRIES - attempt
        print(f"Wrong PIN.{f' {left} tries left.' if left else ''}")
    db.log_event(db_path, "password_reset_cli_failed", user=user, detail="wrong recovery PIN")
    return False


def reset_password(db_path, email):
    user = db.get_user_by_email(db_path, (email or "").strip().lower())
    if user is None:
        print(f"No account with the email '{email}'. Run 'python manage.py list-users' to see the accounts.")
        return 1
    if not user["is_admin"]:
        print("This tool is only for admin accounts. Reset normal users on the website: Admin > Users > Reset password.")
        return 1

    if user["recovery_pin_hash"]:
        if not check_pin(db_path, user):
            print("Too many wrong PINs. Nothing was changed.")
            return 1
    elif not choose_new_pin(db_path, user):
        return 1

    temporary = secrets.token_urlsafe(12)
    db.set_temporary_password(db_path, user["id"], hash_password(temporary))
    db.log_event(db_path, "password_reset_cli", user=user, detail="from the command line")
    print()
    print(f"Temporary password for {user['email']}:")
    print(f"    {temporary}")
    print()
    print("Log in with it now. The app will ask you to choose a new password straight away.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="WebVuln Scanner admin tools")
    parser.add_argument("--database", default=settings.DATABASE_PATH,
                        help="SQLite file or PostgreSQL URL (default: the app's own database)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list-users", help="show all accounts")
    reset = commands.add_parser("reset-password", help="emergency password reset for an admin (needs the PIN)")
    reset.add_argument("email")
    args = parser.parse_args(argv)

    db.init_db(args.database)
    if args.command == "list-users":
        return list_users(args.database)
    return reset_password(args.database, args.email)


if __name__ == "__main__":
    sys.exit(main())
