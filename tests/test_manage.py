"""Tests for manage.py (admin password reset with a recovery PIN) and the PIN on the Account page."""

import pytest

import manage
from dashboard.security import hash_password, password_matches, pin_problem
from database import db
from tests.conftest import csrf_from, login, register


def answers(monkeypatch, *typed):
    """Pretend the person types these answers at the hidden prompts, in order."""
    queue = list(typed)
    monkeypatch.setattr(manage, "ask", lambda prompt: queue.pop(0))
    return queue


@pytest.fixture
def admin(db_path):
    user_id = db.create_user(db_path, "admin@example.com", hash_password("old-password-123"), is_admin=True)
    return db.get_user(db_path, user_id)


def temporary_password(output):
    lines = output.splitlines()
    return lines[lines.index(next(l for l in lines if l.startswith("Temporary password"))) + 1].strip()


@pytest.mark.parametrize("pin, ok", [("4827", True), ("1111", False), ("1234", False), ("12a4", False),
                                     ("123", False), ("12345", False), ("١٢٣٤", False), ("", False)])
def test_pin_rules(pin, ok):
    assert (pin_problem(pin) is None) == ok


def test_first_reset_asks_to_choose_a_pin(db_path, admin, monkeypatch, capsys):
    answers(monkeypatch, "4827", "4827")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 0
    out = capsys.readouterr().out
    user = db.get_user(db_path, admin["id"])
    assert password_matches(user["recovery_pin_hash"], "4827")
    assert "4827" not in user["recovery_pin_hash"]                 # only the hash is stored
    assert password_matches(user["password_hash"], temporary_password(out))
    assert user["must_change_password"] == 1
    assert not password_matches(user["password_hash"], "old-password-123")


def test_reset_with_correct_pin(db_path, admin, monkeypatch, capsys):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    answers(monkeypatch, "0000", "4827")                           # one wrong try, then right
    assert manage.main(["--database", db_path, "reset-password", "ADMIN@example.com"]) == 0
    out = capsys.readouterr().out
    assert "Wrong PIN. 2 tries left." in out
    assert password_matches(db.get_user(db_path, admin["id"])["password_hash"], temporary_password(out))


def test_three_wrong_pins_change_nothing(db_path, admin, monkeypatch, capsys):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    answers(monkeypatch, "1111", "2222", "3333")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    assert "Too many wrong tries" in capsys.readouterr().out
    user = db.get_user(db_path, admin["id"])
    assert password_matches(user["password_hash"], "old-password-123")
    assert "password_reset_cli_failed" in [e["action"] for e in db.list_audit_log(db_path)]


def test_weak_or_mismatched_first_pin_is_refused(db_path, admin, monkeypatch, capsys):
    answers(monkeypatch, "1234")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    answers(monkeypatch, "4827", "4828")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    user = db.get_user(db_path, admin["id"])
    assert user["recovery_pin_hash"] == ""
    assert password_matches(user["password_hash"], "old-password-123")


def test_only_for_admin_accounts(db_path, admin, capsys):
    db.create_user(db_path, "bob@example.com", hash_password("x" * 12))
    assert manage.main(["--database", db_path, "reset-password", "bob@example.com"]) == 1
    assert "only for admin accounts" in capsys.readouterr().out
    assert manage.main(["--database", db_path, "reset-password", "nobody@example.com"]) == 1


def test_list_users(db_path, admin, capsys):
    manage.main(["--database", db_path, "list-users"])
    assert "admin@example.com" in capsys.readouterr().out


def test_full_flow_reset_then_forced_new_password(client, app, monkeypatch, capsys):
    """Forgot password -> manage.py -> log in with the temporary one -> must pick a new one."""
    register(client, "admin@example.com", "old-password-123")
    client.post("/logout", data={"csrf_token": csrf_from(client)})
    path = app.config["DATABASE_PATH"]

    answers(monkeypatch, "4827", "4827")
    manage.main(["--database", path, "reset-password", "admin@example.com"])
    temporary = temporary_password(capsys.readouterr().out)

    login(client, "admin@example.com", temporary)
    response = client.get("/scan")
    assert response.status_code == 302 and response.headers["Location"].endswith("/account")
    client.post("/account", data={"action": "password", "current_password": temporary,
                                  "new_password": "brand-new-password-1", "csrf_token": csrf_from(client)})
    assert client.get("/scan").status_code == 200


def test_set_pin_on_account_page(client, app):
    register(client, "admin@example.com", "old-password-123")
    path = app.config["DATABASE_PATH"]
    page = client.get("/account").data.decode()
    assert "Recovery PIN" in page and "No PIN set yet" in page

    form = {"action": "recovery_pin", "csrf_token": csrf_from(client)}
    wrong_password = client.post("/account", data={**form, "pin_password": "nope", "new_pin": "4827",
                                                   "new_pin_again": "4827"})
    assert b"password is wrong" in wrong_password.data
    weak = client.post("/account", data={**form, "pin_password": "old-password-123", "new_pin": "1111",
                                         "new_pin_again": "1111"})
    assert b"too easy" in weak.data
    ok = client.post("/account", data={**form, "pin_password": "old-password-123", "new_pin": "4827",
                                       "new_pin_again": "4827"})
    assert b"Recovery PIN saved" in ok.data
    assert password_matches(db.get_user_by_email(path, "admin@example.com")["recovery_pin_hash"], "4827")


def test_normal_users_do_not_see_the_pin_section(client):
    register(client, "admin@example.com")
    client.post("/logout", data={"csrf_token": csrf_from(client)})
    register(client, "bob@example.com")
    assert b"Recovery PIN" not in client.get("/account").data


# ------------------------------------------------------------------ PIN + email code (two-step)
@pytest.fixture
def email_on(monkeypatch):
    """Pretend email is set up and catch the code instead of really sending it."""
    monkeypatch.setattr("config.settings.SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr("config.settings.SMTP_FROM", "scanner@example.com")
    sent = []
    monkeypatch.setattr(manage.notify, "send_reset_code",
                        lambda to, code, minutes: sent.append((to, code)))
    return sent


def test_pin_plus_email_code_resets(db_path, admin, monkeypatch, capsys, email_on):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    typed = answers(monkeypatch)                       # filled in after the code is "sent"
    original_send = manage.notify.send_reset_code

    def send_and_type(to, code, minutes):
        original_send(to, code, minutes)
        typed.append("4827" + code)                    # PIN first, then the email code
    monkeypatch.setattr(manage.notify, "send_reset_code", send_and_type)

    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 0
    out = capsys.readouterr().out
    assert email_on[0][0] == "admin@example.com" and len(email_on[0][1]) == 6
    assert "a****@example.com" in out                  # destination shown, but masked
    assert password_matches(db.get_user(db_path, admin["id"])["password_hash"], temporary_password(out))
    assert "password_reset_code_sent" in [e["action"] for e in db.list_audit_log(db_path)]


def test_right_pin_but_wrong_email_code_fails(db_path, admin, monkeypatch, capsys, email_on):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    answers(monkeypatch, "4827000000", "4827111111", "4827222222")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    assert password_matches(db.get_user(db_path, admin["id"])["password_hash"], "old-password-123")


def test_right_email_code_but_wrong_pin_fails(db_path, admin, monkeypatch, capsys, email_on):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    typed = answers(monkeypatch)
    monkeypatch.setattr(manage.notify, "send_reset_code",
                        lambda to, code, minutes: typed.extend(["1111" + code] * 3))
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    assert "Too many wrong tries" in capsys.readouterr().out


def test_expired_email_code_is_refused(db_path, admin, monkeypatch, capsys, email_on):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    clock = [1000.0]
    monkeypatch.setattr(manage.time, "monotonic", lambda: clock[0])
    sent_code = []
    monkeypatch.setattr(manage.notify, "send_reset_code",
                        lambda to, code, minutes: sent_code.append(code))

    def type_after_11_minutes(prompt):
        clock[0] += 11 * 60                            # the person waits too long
        return "4827" + sent_code[0]
    monkeypatch.setattr(manage, "ask", type_after_11_minutes)
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    assert "expired" in capsys.readouterr().out


def test_email_failure_changes_nothing(db_path, admin, monkeypatch, capsys, email_on):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))

    def broken(to, code, minutes):
        raise OSError("connection refused")
    monkeypatch.setattr(manage.notify, "send_reset_code", broken)
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 1
    assert "Could not send the email code" in capsys.readouterr().out
    assert password_matches(db.get_user(db_path, admin["id"])["password_hash"], "old-password-123")


def test_without_email_only_pin_is_used_and_it_says_so(db_path, admin, monkeypatch, capsys):
    db.set_recovery_pin(db_path, admin["id"], hash_password("4827"))
    answers(monkeypatch, "4827")
    assert manage.main(["--database", db_path, "reset-password", "admin@example.com"]) == 0
    assert "email is not set up" in capsys.readouterr().out


def test_env_file_is_read(tmp_path, monkeypatch):
    from config.settings import load_env_file
    env = tmp_path / ".env"
    env.write_text("# a comment\nWEBVULN_TEST_VALUE='from file'\nWEBVULN_ALREADY=file\n", encoding="utf-8")
    monkeypatch.delenv("WEBVULN_TEST_VALUE", raising=False)
    monkeypatch.setenv("WEBVULN_ALREADY", "environment")
    load_env_file(str(env))
    import os
    assert os.environ["WEBVULN_TEST_VALUE"] == "from file"
    assert os.environ["WEBVULN_ALREADY"] == "environment"      # real environment wins
    monkeypatch.delenv("WEBVULN_TEST_VALUE")
