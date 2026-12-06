"""
Admin tools you run in a terminal on the computer (or server) where the app runs.

    python manage.py list-users
    python manage.py reset-password you@example.com

reset-password is the emergency key for an ADMIN who forgot their password.
It uses two things only the real admin has:

  1. Something you KNOW:  your 4-digit recovery PIN (set it on your Account page)
  2. Something you HAVE:  your email inbox - the tool emails you a 6-digit code

You type them together as one "complete code": the PIN first, then the email
code (10 digits). Example: PIN 4827 + email code 193052 -> 4827193052.
The email code works once and expires after 10 minutes. 3 tries.

If email is not set up on this computer (see README, "Forgot a password?"),
only the PIN is checked and the tool warns you about it.

Only someone who can open a terminal on this machine can run this, so it is
not reachable from the internet. Normal users who forget their password are
reset by an admin on Admin > Users instead.
"""

import argparse
import getpass
import hmac
import re
import secrets
import sys
import time

from config import settings
from dashboard.security import hash_password, password_matches, pin_problem
from database import db
from scanner.engine import notify

MAX_TRIES = 3
CODE_MINUTES = 10


def ask(prompt):
    """Read hidden input (like a password prompt). Kept separate so tests can replace it."""
    return getpass.getpass(prompt)


def masked(email):
    """amanc@gmail.com -> a****@gmail.com (so the code's destination is shown but not the whole address)."""
    name, _, domain = email.partition("@")
    return f"{name[:1]}{'*' * max(len(name) - 1, 3)}@{domain}"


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
    print("You will need it every time you use this tool, so keep it somewhere safe.")
    pin = ask("New 4-digit PIN: ")
    problem = pin_problem(pin)
    if problem:
        print(problem)
        return None
    if ask("Type the PIN again: ") != pin:
        print("The two PINs are not the same. Nothing was changed.")
        return None
    pin_hash = hash_password(pin)
    db.set_recovery_pin(db_path, user["id"], pin_hash)
    db.log_event(db_path, "recovery_pin_set", user=user, detail="from the command line")
    print("Recovery PIN saved.")
    return pin_hash


def check_pin_only(user):
    for attempt in range(1, MAX_TRIES + 1):
        if password_matches(user["recovery_pin_hash"], ask("Recovery PIN: ")):
            return True
        left = MAX_TRIES - attempt
        print(f"Wrong PIN.{f' {left} tries left.' if left else ''}")
    return False


def check_pin_and_email_code(db_path, user):
    """Email a code, then ask for PIN + code typed together."""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    try:
        notify.send_reset_code(user["email"], code, CODE_MINUTES)
    except Exception as error:  # wrong SMTP settings, no internet, ...
        print(f"Could not send the email code: {error}")
        print("Check the email settings in your .env file and try again. Nothing was changed.")
        return False
    db.log_event(db_path, "password_reset_code_sent", user=user, detail="from the command line")
    expires = time.monotonic() + CODE_MINUTES * 60
    print(f"We emailed a 6-digit code to {masked(user['email'])} (valid for {CODE_MINUTES} minutes).")
    print("Now type your 4-digit PIN followed by that code, as one number (10 digits).")

    for attempt in range(1, MAX_TRIES + 1):
        typed = re.sub(r"\s", "", ask("Complete code (PIN + email code): "))
        if time.monotonic() > expires:
            print("The email code has expired. Run the command again for a new one.")
            return False
        pin, email_code = typed[:4], typed[4:]
        right = (len(typed) == 10
                 and password_matches(user["recovery_pin_hash"], pin)
                 and hmac.compare_digest(email_code, code))
        if right:
            return True
        left = MAX_TRIES - attempt
        print(f"Wrong code.{f' {left} tries left.' if left else ''}")
    return False


def reset_password(db_path, email):
    user = db.get_user_by_email(db_path, (email or "").strip().lower())
    if user is None:
        print(f"No account with the email '{email}'. Run 'python manage.py list-users' to see the accounts.")
        return 1
    if not user["is_admin"]:
        print("This tool is only for admin accounts. Reset normal users on the website: Admin > Users > Reset password.")
        return 1

    just_chose_pin = False
    if not user["recovery_pin_hash"]:
        if choose_new_pin(db_path, user) is None:
            return 1
        user = db.get_user(db_path, user["id"])
        just_chose_pin = True

    if notify.email_enabled():
        verified = check_pin_and_email_code(db_path, user)
    else:
        print("Note: email is not set up on this computer, so only your PIN is checked.")
        print("Set up email (README, 'Forgot a password?') to also require a code sent to your inbox.")
        # No need to type a PIN you chose a few seconds ago
        verified = just_chose_pin or check_pin_only(user)

    if not verified:
        db.log_event(db_path, "password_reset_cli_failed", user=user, detail="wrong PIN or email code")
        print("Too many wrong tries. Nothing was changed.")
        return 1

    temporary = secrets.token_urlsafe(12)
    db.set_temporary_password(db_path, user["id"], hash_password(temporary))
    db.log_event(db_path, "password_reset_cli", user=user,
                 detail="PIN + email code" if notify.email_enabled() else "PIN only (no email set up)")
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
    reset = commands.add_parser("reset-password",
                                help="emergency password reset for an admin (PIN + email code)")
    reset.add_argument("email")
    args = parser.parse_args(argv)

    db.init_db(args.database)
    if args.command == "list-users":
        return list_users(args.database)
    return reset_password(args.database, args.email)


if __name__ == "__main__":
    sys.exit(main())
