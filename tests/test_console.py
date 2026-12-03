"""End-to-end tests for the console's auth and data endpoints (no Docker needed).

Run:  python -m unittest discover -s tests -v
"""

from email.message import Message
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import io
import http.client
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.parse

TMP = tempfile.mkdtemp()
RD = os.path.join(TMP, "rustdesk")
CD = os.path.join(TMP, "console")
os.makedirs(RD)
os.environ.update(
    PUBLIC_URL="http://127.0.0.1:21199", SESSION_SECRET="test-secret", SETUP_TOKEN="setup-123",
    LISTEN="127.0.0.1:21199", RUSTDESK_DATA=RD, CONSOLE_DATA=CD, RUSTDESK_LAN_HOST="192.0.2.10",
)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "console"))
import app  # noqa: E402

REAL_TOTP_REQUIRED = app.totp_required

ORIGIN = "http://127.0.0.1:21199"


def start_server():
    srv = app.Server(("127.0.0.1", 21199), app.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Client:
    def __init__(self):
        self.cookie = ""

    def req(self, method, path, body=None, form=None, headers=None, origin=True):
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        if origin and method == "POST":
            h["Origin"] = ORIGIN
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c = http.client.HTTPConnection("127.0.0.1", 21199, timeout=10)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        sc = r.getheader("Set-Cookie")
        if sc and sc.startswith("rdc_session="):
            val = sc.split(";", 1)[0]
            self.cookie = "" if val == "rdc_session=" else val
        return r.status, r.getheader("Location"), text


def code_now(secret):
    return app.totp_at(secret, int(time.time() // 30))


class ConsoleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start_server()
        con = sqlite3.connect(os.path.join(RD, "db_v2.sqlite3"))
        con.execute("create table peer (guid blob primary key not null, id varchar(100) not null, uuid blob not null, "
                    "pk blob not null, created_at datetime not null default(current_timestamp), user blob, "
                    "status tinyint, note varchar(300), info text not null)")
        con.execute("insert into peer(guid,id,uuid,pk,info) values (x'01','123456789',x'02',x'03','{\"ip\":\"::ffff:10.0.0.5\"}')")
        con.commit()
        con.close()
        with open(os.path.join(RD, "id_ed25519.pub"), "w") as fh:
            fh.write("TESTKEY=")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        # Most tests cover the email-enabled policy where 2FA is optional for standard users.
        # test_two_factor_required_without_email checks the real policy for this mail-less test env.
        patcher = patch.object(app, "totp_required", lambda role: role == "admin")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_two_factor_required_without_email(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "mail_attempts", {}
        ), patch.object(app, "totp_required", REAL_TOTP_REQUIRED):
            self.assertFalse(app.mail_configured())
            self.assertTrue(app.totp_required("user"))
            app.create_user("tfaadmin", "test-password", "setup", "admin")
            app.create_user("old-user", "test-password", "tfaadmin", "user")
            app.SETTINGS.update(lambda s: s.update(registration={"manual": True, "codes": False, "require_approval": False}))
            # Signup page warns about 2FA, and a signup with instant access goes straight to enrollment.
            visitor = Client()
            self.assertIn("Authenticator", visitor.req("GET", "/signup")[2])
            st, location, _ = visitor.req("POST", "/signup", form={
                "username": "newbie", "password": "test-password", "password2": "test-password"})
            self.assertEqual((st, location), (303, "/enroll"))
            self.assertIn(app.USERS.get("newbie")["totp"], visitor.req("GET", "/enroll")[2])
            self.assertEqual(visitor.req("GET", "/api/session")[0], 401)
            st, location, _ = visitor.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("newbie")["totp"])})
            self.assertEqual((st, location), (303, "/"))
            self.assertEqual(visitor.req("GET", "/api/session")[0], 200)
            # An existing standard user without 2FA must enroll before getting a session.
            old = Client()
            st, location, _ = old.req("POST", "/login", form={"username": "old-user", "password": "test-password"})
            self.assertEqual((st, location), (303, "/enroll"))
            self.assertEqual(old.req("GET", "/api/session")[0], 401)
            # Enrolled standard users sign in with password OR code; admins need both.
            secret = app.USERS.get("newbie")["totp"]
            step = int(time.time() // 30)
            st, location, _ = Client().req("POST", "/login", form={"username": "newbie", "otp": app.totp_at(secret, step + 1)})
            self.assertEqual((st, location), (303, "/"))
            self.assertEqual(Client().req("POST", "/login", form={"username": "newbie", "otp": "000000"})[0], 401)
            admin_secret = app.USERS.get("tfaadmin")["totp"]
            app.USERS.update(lambda d: d["tfaadmin"].update(totp_confirmed=True))
            self.assertEqual(Client().req("POST", "/login", form={
                "username": "tfaadmin", "otp": app.totp_at(admin_secret, step)})[0], 401)
            self.assertEqual(Client().req("POST", "/login", form={
                "username": "tfaadmin", "password": "test-password"})[0], 401)
            # Self-service reset with the authenticator: standard users only, signs out old sessions.
            reset = {"username": "newbie", "password": "brand-new-pass", "password2": "brand-new-pass"}
            self.assertEqual(Client().req("POST", "/reset", form=dict(reset, otp="000000"))[0], 401)
            self.assertEqual(Client().req("POST", "/reset", form=dict(reset, otp=app.totp_at(secret, step + 1)))[0], 401)  # reused code
            # Every test request comes from 127.0.0.1; drop the failures above so the IP lock stays off.
            # Enrollment and sign-in used up the codes in the current window; allow step+1 once more.
            app.USERS.update(lambda d: d["newbie"].update(last_otp=step))
            app.clear_failures("ip:127.0.0.1", "user:newbie", "user:tfaadmin")
            self.assertEqual(Client().req("POST", "/reset", form=dict(reset, otp=app.totp_at(secret, step + 1)))[0], 200)
            self.assertTrue(app.check_password("brand-new-pass", app.USERS.get("newbie")["password"]))
            self.assertEqual(visitor.req("GET", "/api/session")[0], 401)
            self.assertEqual(Client().req("POST", "/reset", form=dict(reset, username="tfaadmin",
                             otp=app.totp_at(admin_secret, step + 1)))[0], 401)
            self.assertFalse(app.check_password("brand-new-pass", app.USERS.get("tfaadmin")["password"]))
            # Daily cap on code-only failures blocks even a correct code.
            app.clear_failures("ip:127.0.0.1", "user:newbie", "user:tfaadmin")
            for _ in range(app.OTP_ONLY_DAILY):
                app.record_otp_only_failure("newbie")
            self.assertEqual(Client().req("POST", "/login", form={
                "username": "newbie", "otp": app.totp_at(secret, step + 3)})[0], 401)
            app.clear_otp_only_failures("newbie")
            app.clear_failures("ip:127.0.0.1", "user:newbie", "user:tfaadmin")
            # With email recovery configured, 2FA stays optional for standard users.
            with patch.object(app, "mail_configured", lambda: True):
                self.assertFalse(app.totp_required("user"))
                self.assertTrue(app.totp_required("admin"))

    def test_remember_login_policy(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))):
            for role in ("user", "admin"):
                app.create_user(role, "member-password", "setup", role)
            admin, member, normal = Client(), Client(), Client()
            def login(client, role, **form):
                return client.req("POST", "/login", form=dict(username=role, password="member-password", **form))
            def token(client):
                return app.unsign(client.cookie.split("=", 1)[1])
            def headers(client):
                return {"X-CSRF-Token": token(client)["csrf"]}

            login(admin, "admin", remember="yes")
            admin.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("admin")["totp"])})
            self.assertNotIn("remember", token(admin))
            login(normal, "user")
            self.assertNotIn("remember", token(normal))
            login(member, "user", remember="yes")
            self.assertEqual(token(member)["remember"]["days"], 7)
            policy = "/api/login-policy"
            def save(days, admin_days):
                return admin.req("POST", policy, body={"user": days, "admin": admin_days}, headers=headers(admin))[0]
            self.assertEqual(member.req("POST", policy, body={"user": 0, "admin": 0}, headers=headers(member))[0], 403)
            self.assertEqual(admin.req("POST", policy, body={"user": 2, "admin": 1})[0], 403)
            self.assertEqual(save(31, 0), 400)
            self.assertEqual(save(2, 8), 400)
            self.assertEqual(save(2, 1), 200)
            self.assertEqual(member.req("GET", "/api/session")[0], 200)
            self.assertEqual(save(7, 1), 200)
            with patch.object(app.time, "time", return_value=token(member)["remember"]["since"] + 2 * 86400 + 1):
                self.assertEqual(member.req("GET", "/api/session")[0], 401)
            self.assertEqual(save(0, 0), 200)
            self.assertEqual(member.req("GET", "/api/session")[0], 401)
            self.assertEqual(normal.req("GET", "/api/session")[0], 200)
            self.assertEqual(save(7, 2), 200)
            self.assertEqual(member.req("GET", "/api/session")[0], 401)
            app.create_user("second", "member-password", "setup", "admin")
            second = Client()
            login(second, "second", remember="yes")
            self.assertEqual(second.req("GET", "/api/session")[0], 401)
            second.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("second")["totp"])})
            self.assertEqual(token(second)["remember"]["days"], 2)
            self.assertEqual(second.req("GET", "/api/session")[0], 200)
            self.assertEqual(save(7, 0), 200)
            self.assertEqual(second.req("GET", "/api/session")[0], 401)

    def test_logout_revokes_only_current_session(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            app.create_user("member", "member-password", "setup", "user")
            first, second = Client(), Client()
            for client in (first, second):
                client.req("POST", "/login", form={"username": "member", "password": "member-password"})
                self.assertEqual(client.req("GET", "/api/session")[0], 200)
            signed_out = first.cookie
            self.assertEqual(first.req("GET", "/logout")[0], 303)
            first.cookie = signed_out
            with patch.object(app, "USERS", app.JsonStore(app.USERS.path)):
                self.assertEqual(first.req("GET", "/api/session")[0], 401)
                self.assertEqual(second.req("GET", "/api/session")[0], 200)
            app.create_user("owner", "owner-password", "setup", "admin")
            first.req("POST", "/login", form={"username": "owner", "password": "owner-password"})
            enrollment = first.cookie
            self.assertEqual(first.req("GET", "/enroll")[0], 200)
            first.req("GET", "/logout")
            first.cookie = enrollment
            self.assertEqual(first.req("GET", "/enroll")[0], 303)

    def test_audit_field_boundaries_and_legacy_records(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "CONSOLE_DATA", directory):
            with open(os.path.join(directory, "audit.log"), "w", encoding="utf-8") as fh:
                fh.write("old-time\tmember\tlogin\tlocalhost\n")
            app.audit("ทีม\tบัญชี", "line one\nline two", "local\rhost")
            new, old = app.read_audit()
            self.assertEqual(new["user"], r"ทีม\tบัญชี")
            self.assertEqual(new["action"], r"line one\nline two")
            self.assertEqual(new["ip"], r"local\rhost")
            self.assertEqual(old["action"], "login")

    def test_request_body_limits(self):
        headers = Message()
        self.assertEqual(app.body_length(headers, 8192), 0)
        for value, expected in (("8192", 8192), ("0008", 8), ("8193", 413), ("invalid", 400), ("-1", 400)):
            headers = Message()
            headers["Content-Length"] = value
            if expected in (400, 413):
                with self.assertRaises(app.RequestBodyError) as error:
                    app.body_length(headers, 8192)
                self.assertEqual(error.exception.status, expected)
            else:
                self.assertEqual(app.body_length(headers, 8192), expected)
        headers = Message()
        headers["Content-Length"] = str(app.BACKUP_LIMIT)
        self.assertEqual(app.body_length(headers, app.BACKUP_LIMIT), app.BACKUP_LIMIT)
        headers["Content-Length"] = "0"
        with self.assertRaises(app.RequestBodyError):
            app.body_length(headers, app.BACKUP_LIMIT)

    def test_login_uses_one_password_derivation_per_attempt(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            app.create_user("member", "member-password", "setup", "user")
            try:
                for name in ("member", "absent"):
                    with patch.object(app.hashlib, "pbkdf2_hmac", wraps=app.hashlib.pbkdf2_hmac) as derive:
                        status = Client().req("POST", "/login", form={"username": name, "password": "incorrect"})[0]
                        self.assertEqual(status, 401)
                        self.assertEqual(derive.call_count, 1)
                        self.assertEqual(derive.call_args.args[3], app.PBKDF2_ROUNDS)
            finally:
                app.clear_failures("ip:127.0.0.1", "user:member", "user:absent")

    def test_full_flow(self):
        c = Client()
        # No users yet: everything leads to /setup.
        self.assertEqual(c.req("GET", "/")[0:2], (303, "/login"))
        self.assertEqual(c.req("GET", "/login")[0:2], (303, "/setup"))
        self.assertEqual(c.req("GET", "/api/status")[0], 401)

        # Wrong setup token, then cross-site POST, then the real setup.
        self.assertEqual(c.req("POST", "/setup", form={"token": "nope", "username": "admin",
                                                      "password": "longpassword1", "password2": "longpassword1"})[0], 403)
        self.assertEqual(c.req("POST", "/setup", form={"token": "setup-123"}, origin=False,
                               headers={"Origin": "https://evil.example"})[0], 403)
        st, loc, _ = c.req("POST", "/setup", form={"token": "setup-123", "username": "admin",
                                                   "password": "longpassword1", "password2": "longpassword1"})
        self.assertEqual((st, loc), (303, "/enroll"))
        # Setup is closed once a user exists.
        self.assertEqual(c.req("GET", "/setup")[0:2], (303, "/login"))

        # Enrollment page shows the secret; the enroll session cannot reach the dashboard.
        st, _, page = c.req("GET", "/enroll")
        self.assertEqual(st, 200)
        secret = app.USERS.get("admin")["totp"]
        self.assertIn(secret, page)
        self.assertEqual(c.req("GET", "/api/status")[0], 401)
        self.assertEqual(c.req("POST", "/enroll", form={"otp": "000000"})[0], 400)
        enrollment_code = code_now(secret)
        st, loc, _ = c.req("POST", "/enroll", form={"otp": enrollment_code})
        self.assertEqual((st, loc), (303, "/"))

        # Dashboard and data endpoints work with the full session.
        st, _, page = c.req("GET", "/")
        self.assertEqual(st, 200)
        csrf = re.search(r'const CSRF = "([^"]+)"', page).group(1)
        self.assertEqual(json.loads(c.req("GET", "/api/config")[2])["key"], "TESTKEY=")
        devices = json.loads(c.req("GET", "/api/devices")[2])["devices"]
        self.assertEqual((devices[0]["id"], devices[0]["ip"]), ("123456789", "10.0.0.5"))

        # POST API needs the CSRF header; container names are allow-listed.
        self.assertEqual(c.req("POST", "/api/action", body={"name": "hbbs", "action": "restart"})[0], 403)
        self.assertEqual(c.req("POST", "/api/action", body={"name": "evil", "action": "restart"},
                               headers={"X-CSRF-Token": csrf})[0], 400)

        # Create a second user, then log out and log back in with password + TOTP.
        self.assertEqual(c.req("POST", "/api/users", body={"username": "bob", "password": "short"},
                               headers={"X-CSRF-Token": csrf})[0], 400)
        self.assertEqual(c.req("POST", "/api/users", body={"username": "bob", "password": "bobpassword1", "role": "admin"},
                               headers={"X-CSRF-Token": csrf})[0], 200)
        c.req("GET", "/logout")
        self.assertEqual(c.req("GET", "/api/status")[0], 401)

        # The same TOTP code cannot be reused (replay protection).
        st, _, _ = c.req("POST", "/login", form={"username": "admin", "password": "longpassword1", "otp": enrollment_code})
        self.assertEqual(st, 401)
        # Next time-step code works.
        nxt = app.totp_at(secret, int(time.time() // 30) + 1)
        st, loc, _ = c.req("POST", "/login", form={"username": "admin", "password": "longpassword1", "otp": nxt})
        self.assertEqual((st, loc), (303, "/"))

        # A new administrator with the right password is sent to 2FA enrollment, not the dashboard.
        b = Client()
        st, loc, _ = b.req("POST", "/login", form={"username": "bob", "password": "bobpassword1"})
        self.assertEqual((st, loc), (303, "/enroll"))
        self.assertEqual(b.req("GET", "/api/status")[0], 401)

    def test_roles_and_optional_enrollment(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            admin, member = Client(), Client()
            app.create_user("owner", "admin-password", "setup", "admin")
            # Existing account records do not have a role.
            app.USERS.update(lambda data: data["owner"].pop("role"))
            login = {"username": "owner", "password": "admin-password"}
            self.assertEqual(admin.req("POST", "/login", form=login)[:2], (303, "/enroll"))
            self.assertEqual(admin.req("GET", "/api/config")[0], 401)
            admin.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("owner")["totp"])})
            def headers(client):
                page = client.req("GET", "/")[2]
                return {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"', page).group(1)}

            credentials = {"username": "member", "password": "member-password"}
            self.assertEqual(admin.req("POST", "/api/users", body=credentials, headers=headers(admin))[0], 200)
            self.assertEqual(app.USERS.get("member")["role"], "user")
            self.assertEqual(member.req("POST", "/login", form=credentials)[:2], (303, "/"))
            self.assertEqual(member.req("GET", "/api/config")[0], 200)
            token = headers(member)
            for endpoint in ("users", "logs", "status", "audit"):
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(member.req("GET", "/api/" + endpoint)[0], 403)
            for endpoint in ("users", "users/delete", "users/reset-2fa", "action"):
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(member.req("POST", "/api/" + endpoint, body={}, headers=token)[0], 403)
            self.assertEqual(member.req("POST", "/api/password", body={})[0], 403)
            self.assertEqual(member.req("POST", "/api/password",
                                        body={"current": credentials["password"], "new": "changed-password"},
                                        headers=token)[0], 200)
            self.assertEqual(member.req("GET", "/api/config")[0], 401)
            credentials["password"] = "changed-password"
            self.assertEqual(member.req("POST", "/login", form=credentials)[:2], (303, "/"))
            old_session = Client()
            old_session.cookie = member.cookie
            secret = app.USERS.get("member")["totp"]
            self.assertIn(secret, member.req("GET", "/enroll")[2])
            self.assertEqual(member.req("POST", "/enroll", form={"otp": code_now(secret)})[:2], (303, "/"))
            self.assertEqual(old_session.req("GET", "/api/config")[0], 401)
            self.assertEqual(member.req("GET", "/enroll")[0], 303)
            member.req("GET", "/logout")
            # Standard users may sign in with the password alone, even after enrolling 2FA.
            self.assertEqual(member.req("POST", "/login", form=credentials)[:2], (303, "/"))
            member.req("GET", "/logout")
            otp = app.totp_at(secret, int(time.time() // 30) + 1)
            self.assertEqual(member.req("POST", "/login", form=dict(credentials, otp=otp))[:2], (303, "/"))
            self.assertEqual(member.req("GET", "/api/users")[0], 403)

    def test_verified_email_recovery_for_both_roles(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "mail_configured", return_value=True), patch.object(app, "send_account_mail") as mail:
            for role in ("admin", "user"):
                with self.subTest(role=role):
                    name = "mail-" + role
                    password = "initial-password"
                    address = name + "@example.test"
                    app.create_user(name, password, "setup", role)
                    secret = app.USERS.get(name)["totp"]
                    app.USERS.update(lambda d: d[name].update(totp_confirmed=True))
                    owner, public = Client(), Client()
                    form = {"username": name, "password": password, "otp": code_now(secret)}
                    self.assertEqual(owner.req("POST", "/login", form=form)[:2], (303, "/"))
                    csrf = re.search(r'const CSRF = "([^"]+)"', owner.req("GET", "/")[2]).group(1)
                    headers = {"X-CSRF-Token": csrf}
                    bind = {"email": address, "current": password,
                            "otp": app.totp_at(secret, int(time.time() // 30) + 1)}
                    self.assertEqual(owner.req("POST", "/api/recovery-email", body=bind)[0], 403)
                    self.assertEqual(owner.req("POST", "/api/recovery-email", body=bind, headers=headers)[0], 200)
                    verify = mail.call_args.args[2].split("/verify-email#")[1].split()[0]
                    self.assertFalse(app.USERS.get(name).get("email"))
                    request = {"username": name, "email": address}
                    generic = public.req("POST", "/forgot", form=request)[2]
                    self.assertEqual(generic, public.req("POST", "/forgot", form=dict(request, username="absent"))[2])
                    self.assertEqual(mail.call_count, 1)
                    self.assertEqual(public.req("POST", "/recover", form={"token": verify})[0], 400)
                    self.assertEqual(public.req("POST", "/verify-email", form={"token": verify})[0], 200)
                    self.assertEqual(public.req("POST", "/verify-email", form={"token": verify})[0], 400)
                    self.assertEqual(app.USERS.get(name)["email"], address)
                    self.assertEqual(owner.req("GET", "/api/config")[0], 401)

                    def reset_link():
                        self.assertEqual(public.req("POST", "/forgot", form=request)[2], generic)
                        app.mail_queue.join()
                        return mail.call_args.args[2].split("/recover#")[1].split()[0]

                    reset = {"token": reset_link(), "password": "reset-password", "password2": "reset-password"}
                    expired = app.sign(dict(app.unsign(reset["token"]), exp=time.time()-1))
                    self.assertEqual(public.req("POST", "/recover", form=dict(reset, token=expired))[0], 400)
                    self.assertEqual(public.req("POST", "/recover", form=reset)[0], 200)
                    self.assertTrue(app.USERS.get(name)["totp_confirmed"])
                    self.assertEqual(public.req("POST", "/recover", form=reset)[0], 400)
                    reset.update(token=reset_link(), replace_2fa="yes")
                    self.assertEqual(public.req("POST", "/recover", form=reset)[0], 200)
                    user = app.USERS.get(name)
                    self.assertEqual(user["role"], role)
                    self.assertFalse(user["totp_confirmed"])
                    self.assertNotEqual(user["totp"], secret)
                    self.assertEqual(owner.req("POST", "/login", form={"username": name, "password": password})[0], 401)
                    self.assertEqual(owner.req("POST", "/login", form={"username": name, "password": reset["password"]})[:2],
                                     (303, "/enroll" if role == "admin" else "/"))
                    if role == "admin":
                        self.assertEqual(owner.req("GET", "/api/config")[0], 401)
                    mail.reset_mock()


    def test_promote_standard_user(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            def login(client, name, otp=""):
                return client.req("POST", "/login", form={"username": name, "password": "test-password", "otp": otp})[:2]

            def csrf(client):
                return {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"', client.req("GET", "/")[2]).group(1)}

            owner = Client()
            app.create_user("owner", "test-password", "setup", "admin")
            login(owner, "owner")
            owner.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("owner")["totp"])})
            headers = csrf(owner)
            for confirmed, name in ((False, "member"), (True, "enrolled")):
                with self.subTest(name=name):
                    app.create_user(name, "test-password", "owner", "user")
                    secret = app.USERS.get(name)["totp"]
                    if confirmed:
                        app.USERS.update(lambda d: d[name].update(totp_confirmed=True))
                    member = Client()
                    self.assertEqual(login(member, name, code_now(secret) if confirmed else ""), (303, "/"))
                    path = "/api/users/promote"
                    body = {"username": name}
                    self.assertEqual(member.req("POST", path, body=body, headers=csrf(member))[0], 403)
                    self.assertEqual(owner.req("POST", path, body=body)[0], 403)
                    self.assertEqual(owner.req("POST", path, body=body, headers=headers)[0], 200)
                    self.assertEqual(member.req("GET", "/api/config")[0], 401)
                    version = app.USERS.get(name)["sv"]
                    self.assertEqual(owner.req("POST", path, body=body, headers=headers)[0], 200)
                    self.assertEqual(app.USERS.get(name)["sv"], version)
                    if confirmed:
                        self.assertEqual(login(member, name)[0], 401)
                        next_code = app.totp_at(secret, int(time.time() // 30) + 1)
                        self.assertEqual(login(member, name, next_code), (303, "/"))
                    else:
                        self.assertEqual(login(member, name), (303, "/enroll"))
                        self.assertEqual(member.req("GET", "/api/users")[0], 401)
                        self.assertEqual(member.req("POST", "/enroll", form={"otp": code_now(secret)})[0], 303)
                    self.assertEqual(member.req("GET", "/api/users")[0], 200)
                    self.assertTrue(any(e["action"] == f"promote user {name} to admin" and e["user"] == "owner"
                                        for e in app.read_audit()))

    def test_demotion_and_self_role_protection(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            def setup_admin(name):
                app.create_user(name, "test-password", "setup", "admin")
                client = Client()
                client.req("POST", "/login", form={"username": name, "password": "test-password"})
                client.req("POST", "/enroll", form={"otp": code_now(app.USERS.get(name)["totp"])})
                page = client.req("GET", "/")[2]
                return client, {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"', page).group(1)}

            owner, headers = setup_admin("owner")
            other, _ = setup_admin("other")
            for action in ("promote", "demote"):
                self.assertEqual(owner.req("POST", "/api/users/" + action, body={"username": "owner"},
                                           headers=headers)[0], 403)
            path, body = "/api/users/demote", {"username": "other"}
            self.assertEqual(owner.req("POST", path, body=body)[0], 403)
            self.assertEqual(owner.req("POST", path, body=body, headers=headers)[0], 200)
            self.assertEqual(other.req("GET", "/api/users")[0], 401)
            user = app.USERS.get("other")
            self.assertEqual(user["role"], "user")
            self.assertTrue(user["totp_confirmed"])
            self.assertEqual(owner.req("POST", path, body=body, headers=headers)[0], 200)
            self.assertEqual(app.USERS.get("other")["sv"], user["sv"])
            login = {"username": "other", "password": "test-password"}
            # Demoted to a standard user: the password alone is accepted again.
            self.assertEqual(other.req("POST", "/login", form=login)[:2], (303, "/"))
            other.req("GET", "/logout")
            login["otp"] = app.totp_at(user["totp"], int(time.time() // 30) + 1)
            self.assertEqual(other.req("POST", "/login", form=login)[:2], (303, "/"))
            self.assertEqual(other.req("GET", "/api/config")[0], 200)
            self.assertEqual(other.req("GET", "/api/users")[0], 403)
            self.assertEqual(owner.req("GET", "/api/users")[0], 200)
            self.assertTrue(any(e["user"] == "owner" and e["action"] == "demote user other to user"
                                for e in app.read_audit()))

    def test_device_names_and_ownership(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))):
            def sign_in(name, role):
                app.create_user(name, "test-password", "setup", role)
                client = Client()
                client.req("POST", "/login", form={"username": name, "password": "test-password"})
                if role == "admin":
                    client.req("POST", "/enroll", form={"otp": code_now(app.USERS.get(name)["totp"])})
                page = client.req("GET", "/")[2]
                return client, {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"', page).group(1)}

            def devices(client):
                return json.loads(client.req("GET", "/api/devices")[2])["devices"]

            admin, admin_headers = sign_in("owner", "admin")
            alice, alice_headers = sign_in("alice", "user")
            bob, bob_headers = sign_in("bob", "user")
            device, = devices(admin)
            self.assertEqual(device["owner"], "")
            self.assertEqual(devices(alice), [])
            body = {"device_key": device["device_key"], "revision": 0, "owner": "alice"}
            self.assertEqual(admin.req("POST", "/api/devices", body=body, headers=admin_headers)[0], 200)
            self.assertEqual(devices(bob), [])
            body = {"device_key": device["device_key"], "revision": 1, "name": "เครื่องบัญชี", "note": "Floor 2"}
            self.assertEqual(bob.req("POST", "/api/devices", body=body, headers=bob_headers)[0], 404)
            self.assertEqual(alice.req("POST", "/api/devices", body=body)[0], 403)
            self.assertEqual(alice.req("POST", "/api/devices", body=dict(body, owner="bob"), headers=alice_headers)[0], 403)
            self.assertEqual(alice.req("POST", "/api/devices", body=body, headers=alice_headers)[0], 200)
            self.assertEqual(devices(admin)[0]["name"], "เครื่องบัญชี")
            self.assertEqual(devices(alice)[0]["note"], "Floor 2")
            self.assertEqual(admin.req("POST", "/api/devices", body=body, headers=admin_headers)[0], 409)
            body.update(revision=2, owner="bob")
            self.assertEqual(admin.req("POST", "/api/devices", body=body, headers=admin_headers)[0], 200)
            self.assertEqual(devices(alice), [])
            self.assertEqual(alice.req("POST", "/api/devices", body=body, headers=alice_headers)[0], 404)
            self.assertEqual(devices(bob)[0]["name"], "เครื่องบัญชี")
            admin.req("POST", "/api/users/delete", body={"username":"bob"}, headers=admin_headers)
            new_bob, _ = sign_in("bob", "user")
            self.assertEqual(devices(new_bob), [])
            self.assertEqual(devices(admin)[0]["owner"], "")
            self.assertEqual(app.read_devices()["devices"][0]["note"], None)

    def test_session_api_discovery_and_direct_calls(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))):
            self.assertEqual(Client().req("GET", "/api/session")[0], 401)
            self.assertEqual(Client().req("GET", "/api/docs")[0], 401)
            for role in ("user", "admin"):
                app.create_user(role, "test-password", "setup", role)
                client = Client()
                client.req("POST", "/login", form={"username": role, "password": "test-password"})
                if role == "admin":
                    self.assertEqual(client.req("GET", "/api/session")[0], 401)
                    client.req("POST", "/enroll", form={"otp": code_now(app.USERS.get(role)["totp"])})
                status, _, response = client.req("GET", "/api/session")
                self.assertEqual(status, 200)
                session = json.loads(response)
                self.assertEqual((session["username"], session["role"]), (role, role))
                catalog = session["operations"]
                self.assertEqual("GET /api/approvals" in catalog, role == "admin")
                self.assertEqual(client.req("GET", "/api/approvals")[0], 200 if role == "admin" else 403)
                self.assertIn("GET /api/devices", catalog)
                self.assertIn("POST /api/devices/request", catalog)
                self.assertEqual("owner?" in catalog["POST /api/devices"], role == "admin")
                self.assertEqual("POST /api/device-policy" in catalog, role == "admin")
                guide_url = session["documentation"]["href"]
                self.assertIn("GET " + guide_url, catalog)
                guide = json.loads(client.req("GET", guide_url)[2])
                self.assertEqual((guide["role"], guide["lang"]), (role, "th"))
                self.assertEqual(guide["operations"], catalog)
                english = json.loads(client.req("GET", guide_url + "?role=user&lang=en")[2])
                self.assertEqual(english["operations"], app.SHARED_API)
                self.assertTrue(english["topics"][0]["steps"])
                self.assertEqual(english["topics"][0]["title"], "Register and sign in")
                self.assertEqual(client.req("GET", guide_url + "?role=admin")[0], 200 if role == "admin" else 403)
                self.assertEqual(client.req("GET", guide_url + "?lang=xx")[0], 400)
                headers = {"X-CSRF-Token": session["csrf"]}
                for value in (0, 31, True, "1"):
                    self.assertEqual(client.req("POST", "/api/profile/avatar", body={"avatar": value}, headers=headers)[0], 400)
                self.assertEqual(client.req("POST", "/api/profile/avatar", body={"avatar": 30})[0], 403)
                self.assertEqual(client.req("POST", "/api/profile/avatar", body={"avatar": 30}, headers=headers)[0], 200)
                self.assertIn('data-avatar="30"', client.req("GET", "/")[2])
                policy = {"require_approval": False}
                self.assertEqual(client.req("POST", "/api/device-policy", body=policy)[0], 403)
                self.assertEqual(client.req("POST", "/api/device-policy", body=policy, headers=headers)[0],
                                 200 if role == "admin" else 403)
                if role == "admin":
                    self.assertFalse(json.loads(client.req("GET", "/api/device-policy")[2])["require_approval"])
                client.req("GET", "/logout")
                self.assertEqual(client.req("GET", "/api/session")[0], 401)

    def test_groups_shared_and_personal_address_books(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))):
            def login(name, role):
                app.create_user(name, "test-password", "setup", role)
                client = Client()
                client.req("POST", "/login", form={"username": name, "password": "test-password"})
                if role == "admin":
                    client.req("POST", "/enroll", form={"otp": code_now(app.USERS.get(name)["totp"])})
                return client, {"X-CSRF-Token": json.loads(client.req("GET", "/api/session")[2])["csrf"]}
            admin, ah = login("manager", "admin")
            member, mh = login("colleague", "user")
            def get(client, path):
                return json.loads(client.req("GET", "/api/" + path)[2])
            def post(client, headers, path, body, status=200):
                actual, _, raw = client.req("POST", "/api/" + path, headers=headers, body=body)
                self.assertEqual(actual, status, raw)
                return json.loads(raw)
            def personal(client):
                return get(client, "address-book")["books"][0]["entries"]
            self.assertEqual(member.req("GET", "/api/groups")[0], 403)
            account_id = app.USERS.get("colleague")["account_id"]
            group = post(admin, ah, "groups", {"name":"Office", "members":[account_id]})["id"]
            entry = {"name":"Desk", "device_id":"123456789", "book":group}
            shared = post(admin, ah, "address-book", entry)["id"]
            post(member, mh, "address-book", entry, 403)
            self.assertEqual(get(member,"address-book")["books"][1]["entries"][shared]["name"], "Desk")
            key = post(member, mh, "address-book", dict(entry, book="personal"))["id"]
            self.assertNotIn(key, personal(admin))
            edit = dict(entry, book="personal", id=key, revision=1, name="Updated")
            post(member, mh, "address-book", edit)
            post(member, mh, "address-book", edit, 409)
            self.assertEqual(get(member, "devices")["devices"], [])
            secret = app.USERS.get("manager")["totp"]
            snapshot = post(admin, ah, "backup", {"current":"test-password","otp":app.totp_at(secret, int(time.time()//30)+1)})
            restored = app.validated_backup(snapshot)
            self.assertIn(shared, restored["settings"]["groups"][group]["entries"])
            self.assertIn(key, restored["users"]["colleague"]["contacts"])
            post(member, mh, "address-book/delete", {"book":"personal","id":key,"revision":2})
            guest, _ = login("guest", "user")
            guest_id = app.USERS.get("guest")["account_id"]
            other = post(admin, ah, "groups", {"name":"Other", "members":[]})["id"]
            revision = get(admin, "groups")["groups"][group]["revision"]
            post(admin, ah, "groups", {"id":group, "revision":revision, "name":"Office",
                                       "members":[account_id], "moderators":[account_id]})
            self.assertIn("POST /api/groups/members", get(member,"session")["operations"])
            self.assertNotIn("POST /api/groups/delete", get(member,"session")["operations"])
            managed = get(member,"groups")["groups"]
            self.assertEqual(list(managed), [group])
            rev = managed[group]["revision"]
            update = {"id":group, "revision":rev, "members":[account_id]}
            # Account IDs of non-members cannot be used; new members are added by typed username.
            post(member, mh, "groups/members", dict(update, members=[account_id, guest_id]), 403)
            post(member, mh, "groups/members", dict(update, members=[guest_id]), 403)
            post(member, mh, "groups/members", dict(update, moderators=[guest_id]), 403)
            post(member, mh, "groups/members", dict(update, id=other), 403)
            post(member, mh, "groups/delete", update, 403)
            post(member, mh, "groups/members", dict(update, add=["guest"]))
            self.assertEqual(get(guest,"address-book")["books"][1]["id"], group)
            post(member, mh, "groups/members", dict(update, revision=rev+1, members=[account_id]))
            self.assertEqual(len(get(guest,"address-book")["books"]), 1)
            post(member, mh, "address-book", entry)
            post(member, mh, "address-book", dict(entry,book=other), 403)
            post(admin, ah, "groups/delete", {"id":other,"revision":1})
            group_revision = get(admin, "groups")["groups"][group]["revision"]
            post(admin, ah, "groups", {"id":group,"revision":group_revision,"name":"New name","members":[]})
            self.assertEqual(len(get(member,"address-book")["books"]), 1)
            post(member, mh, "groups/members", dict(update,revision=group_revision+1), 403)
            post(member, mh, "address-book", entry, 403)
            self.assertEqual(member.req("GET","/api/groups")[0], 403)
            post(admin, ah, "groups/delete", {"id":group,"revision":group_revision+1})
            self.assertEqual(len(get(admin,"address-book")["books"]), 1)

    def test_claim_window_receipts_rate_limit_and_audit(self):
        now = datetime.now(timezone.utc)
        devices = [dict(id=str(i), device_key=str(i).zfill(64), created_at=stamp) for i, stamp in enumerate((
            (now - timedelta(minutes=3)).replace(tzinfo=None).isoformat(" "), (now - timedelta(minutes=20)).isoformat(),
            "invalid", None, (now + timedelta(minutes=2)).isoformat(), now.isoformat()
        ))]
        with tempfile.TemporaryDirectory() as directory, patch.object(app, "CONSOLE_DATA", directory), patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))), patch.object(
            app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))
        ), patch.object(app, "read_devices", return_value={"devices": devices}), patch.object(
            app, "CLAIM_WINDOW_MINUTES", 10
        ), patch.object(app, "mail_attempts", {}):
            def login(name, role):
                app.create_user(name, "test-password", "setup", role)
                c = Client()
                c.req("POST", "/login", form={"username": name, "password": "test-password"})
                if role == "admin":
                    c.req("POST", "/enroll", form={"otp": code_now(app.USERS.get(name)["totp"])})
                return c, {"X-CSRF-Token": json.loads(c.req("GET", "/api/session")[2])["csrf"]}

            admin, ah = login("claim-manager", "admin")
            member, mh = login("claim-member", "user")
            def claim(device_id, client=member, headers=mh):
                status, _, body = client.req("POST", "/api/devices/request", body={"id": device_id}, headers=headers)
                return status, json.loads(body)
            pending = (200, {"ok": True, "state": "pending"})
            added = (200, {"ok": True, "state": "added"})
            self.assertEqual(claim("5"), pending)  # Default approval even for a new peer.
            self.assertEqual(claim("5", admin, ah), added)
            self.assertEqual(json.loads(admin.req("GET", "/api/device-policy")[2])["claim_window_minutes"], 10)
            admin.req("POST", "/api/device-policy", body={"require_approval": False}, headers=ah)
            self.assertEqual(claim("0"), added)
            for device_id in ("1", "2", "3", "4", "5", "unknown"):
                self.assertEqual(claim(device_id), pending)
            mine = json.loads(member.req("GET", "/api/devices")[2])
            self.assertEqual([d["id"] for d in mine["devices"]], ["0"])
            self.assertEqual({r["id"] for r in mine["requests"]}, {"1","2","3","4","5","unknown"})
            self.assertTrue(all("unresolved" not in r and r["revision"] == 0 for r in mine["requests"]))
            tickets = json.loads(admin.req("GET", "/api/devices")[2])["requests"]
            ticket = next(r for r in tickets if r["id"] == "unknown")
            self.assertEqual(admin.req("POST", "/api/devices/review", body=dict(ticket, decision="approve"), headers=ah)[0], 409)
            self.assertEqual(admin.req("POST", "/api/devices/review", body=dict(ticket, decision="reject"), headers=ah)[0], 200)
            self.assertEqual(claim("1"), pending)
            self.assertEqual(claim("1"), pending)
            self.assertEqual(claim("1")[0], 429)
            self.assertEqual(claim("unknown", admin, ah)[0], 404)
            events = [e for e in app.read_audit() if e["user"] == "claim-member" and e["action"].startswith("device ")]
            self.assertEqual(len(events), 11)
            self.assertTrue(all(e["ip"] == "127.0.0.1" for e in events))
            self.assertTrue({"device 0 added for claim-member", "device 1 pending for claim-member",
                             "device claim rate-limited"} <= {e["action"] for e in events})

    def test_smtp_startup_configuration(self):
        blank = dict.fromkeys(("SMTP_HOST", "SMTP_FROM", "SMTP_SECURITY", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"), "")
        valid = {"SMTP_HOST": "relay.example", "SMTP_FROM": "console@example.org"}
        for config, enabled, warning in (
            ({}, False, ""), (valid, True, ""), (dict(valid, SMTP_SECURITY="tls"), True, ""),
            ({"SMTP_HOST":"relay"}, False, "SMTP_FROM"), ({"SMTP_FROM":"a@b.example"}, False, "SMTP_HOST"),
            (dict(valid, SMTP_SECURITY="loopback"), False, "SMTP_SECURITY"),
            (dict(valid, SMTP_PORT="0"), False, "SMTP_PORT"),
        ):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(config=config), patch.dict(os.environ, {**blank, **config}), patch.object(
                app, "Server"
            ) as server, redirect_stdout(out), redirect_stderr(err):
                app.main()
                server.return_value.serve_forever.assert_called_once()
                self.assertEqual(app.mail_configured(), enabled)
                self.assertIn("Email recovery " + ("enabled" if enabled else "disabled"), out.getvalue())
                self.assertEqual(bool(err.getvalue()), bool(warning))
                self.assertIn(warning, err.getvalue())
        for security, port, constructor in (("", 587, "SMTP"), ("tls", 465, "SMTP_SSL"), ("starttls", 2525, "SMTP")):
            override = "2525" if port == 2525 else ""
            with patch.dict(os.environ, {**blank, **valid, "SMTP_SECURITY":security, "SMTP_PORT":override}), patch.object(
                app.smtplib, constructor
            ) as connect:
                app.send_account_mail("recipient@example.org", "Test", "Test")
                self.assertEqual(connect.call_args.args, ("relay.example", port))
                self.assertEqual(connect.return_value.starttls.called, security != "tls")
                connect.return_value.send_message.assert_called_once()

    def test_device_enrollment_policy_and_review(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))), patch.object(
            app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))
        ):
            sessions = {}
            for name, role in (("manager", "admin"), ("alice", "user"), ("bob", "user")):
                app.create_user(name, "test-password", "setup", role)
                sessions[name] = {"u": name, "sv": app.USERS.get(name)["sv"]}
            manager, alice, bob = (sessions[n] for n in ("manager", "alice", "bob"))
            device = app.list_devices(manager)["devices"][0]
            body = {"id": str(device["id"])}
            self.assertTrue(app.list_devices(alice)["require_approval"])
            self.assertEqual(app.request_device(alice, body, False), "pending")
            self.assertEqual(app.request_device(alice, body, False), "pending")
            self.assertEqual(app.list_devices(bob)["requests"], [])
            self.assertEqual(app.list_devices(alice)["devices"], [])
            request, = app.list_devices(manager)["requests"]
            with self.assertRaises(PermissionError):
                app.request_device(bob, dict(request, decision="approve"), True)
            self.assertEqual(app.request_device(manager, dict(request, decision="reject"), True), "rejected")
            app.request_device(bob, body, False)
            with self.assertRaises(app.DeviceRevisionConflict):
                app.request_device(manager, dict(request, decision="approve"), True)
            self.assertEqual(app.list_devices(manager, mine=True)["requests"], [])
            request, = app.list_devices(manager)["requests"]
            self.assertEqual(app.request_device(manager, dict(request, decision="approve"), True), "approved")
            app.SETTINGS.update(lambda settings: settings.update(device_approval=False))
            self.assertEqual(app.request_device(alice, body, False), "pending")
            owned, = app.list_devices(bob)["devices"]
            app.edit_device(manager, dict(device_key=owned["device_key"], revision=owned["revision"], owner=""))
            self.assertEqual(app.request_device(alice, body, False), "added")
            self.assertEqual(app.list_devices(alice)["devices"][0]["owner"], "alice")
            self.assertEqual(app.list_devices(manager, mine=True)["devices"], [])
            with self.assertRaises(LookupError):
                app.request_device(manager, body, False)
            owned, = app.list_devices(alice)["devices"]
            app.edit_device(manager, dict(device_key=owned["device_key"], revision=owned["revision"], owner=""))
            self.assertEqual(app.request_device(manager, body, False), "added")
            self.assertEqual(app.list_devices(manager, mine=True)["devices"][0]["owner"], "manager")


    def test_settings_backup_and_first_run_restore(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))), patch.object(
            app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))
        ):
            admin, member = Client(), Client()
            admin.req("POST", "/setup", form={"username":"owner", "password":"test-password",
                                              "password2":"test-password", "token":"setup-123"})
            secret = app.USERS.get("owner")["totp"]
            admin.req("POST", "/enroll", form={"otp": code_now(secret)})
            def csrf(client):
                return {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"',client.req("GET","/")[2]).group(1)}
            headers = csrf(admin)
            app.create_user("member", "member-password", "owner", "user")
            member.req("POST", "/login", form={"username":"member","password":"member-password"})
            member_headers = csrf(member)
            self.assertEqual(member.req("POST", "/api/profile/avatar", body={"avatar": 27}, headers=member_headers)[0], 200)
            for endpoint, policy in (("login-policy", {"user": 4, "admin": 2}),
                                     ("device-policy", {"require_approval": False}),
                                     ("registration", {"manual": True, "codes": True, "require_approval": True})):
                self.assertEqual(admin.req("POST", "/api/" + endpoint, body=policy, headers=headers)[0], 200)
            name = {"name": "สำนักงาน <A>"}
            for path in ("/api/server-name","/api/backup"):
                self.assertEqual(member.req("POST",path,body=name,headers=member_headers)[0],403)
                self.assertEqual(admin.req("POST",path,body=name)[0],403)
            self.assertEqual(admin.req("POST","/api/server-name",body=name,headers=headers)[0],200)
            self.assertIn("สำนักงาน &lt;A&gt;",member.req("GET","/")[2])
            device = json.loads(admin.req("GET","/api/devices")[2])["devices"][0]
            device_edit = dict(device_key=device["device_key"],revision=0,owner="member",name="Desk")
            self.assertEqual(admin.req("POST","/api/devices",body=device_edit,headers=headers)[0],200)
            self.assertEqual(admin.req("POST","/api/backup",body={},headers=headers)[0],403)
            otp = app.totp_at(secret, int(time.time() // 30) + 1)
            status, _, body = admin.req("POST","/api/backup",body={"current":"test-password","otp":otp},headers=headers)
            self.assertEqual(status,200)
            backup = json.loads(body)
            self.assertNotIn("sv",backup["users"]["owner"])
            setup_header = {"X-Setup-Token":"setup-123"}
            self.assertEqual(admin.req("POST","/setup/restore",body=backup,headers=setup_header)[0],409)
            target = os.path.join(directory,"fresh")
            with patch.object(app,"USERS",app.JsonStore(os.path.join(target,"users.json"))), patch.object(
                app,"DEVICE_METADATA",app.JsonStore(os.path.join(target,"devices.json"))
            ), patch.object(app,"SETTINGS",app.JsonStore(os.path.join(target,"settings.json"))):
                fresh = Client()
                self.assertEqual(fresh.req("POST","/setup/restore",body=backup)[0],403)
                self.assertEqual(fresh.req("POST","/setup/restore",body=backup,headers=setup_header,origin=False)[0],403)
                self.assertEqual(fresh.req("POST","/setup/restore",body=dict(backup,users={}),headers=setup_header)[0],400)
                bad_policy = dict(backup, settings=dict(backup["settings"], registration=None))
                self.assertEqual(fresh.req("POST","/setup/restore",body=bad_policy,headers=setup_header)[0],400)
                duplicate = dict(backup["users"]["member"], account_id=backup["users"]["owner"]["account_id"])
                bad_accounts = dict(backup, users=dict(backup["users"], member=duplicate))
                self.assertEqual(fresh.req("POST","/setup/restore",body=bad_accounts,headers=setup_header)[0],400)
                self.assertFalse(app.USERS.all())
                self.assertFalse(app.SETTINGS.all())
                self.assertFalse(app.DEVICE_METADATA.all())
                # A write interrupted before the account commit resumes at startup.
                with patch.object(app.DEVICE_METADATA, "_save", side_effect=OSError("disk unavailable")):
                    self.assertEqual(fresh.req("POST","/setup/restore",body=backup,headers=setup_header)[0],500)
                self.assertFalse(app.USERS.all())
                app.resume_restore()
                self.assertFalse(os.path.exists(app.restore_journal().path))
                self.assertEqual(app.server_name(),name["name"])
                restored_settings = app.SETTINGS.all()
                self.assertEqual(restored_settings["remember_days"], {"user": 4, "admin": 2})
                self.assertFalse(restored_settings["device_approval"])
                self.assertEqual(restored_settings["registration"], {"manual": True, "codes": True, "require_approval": True})
                self.assertEqual(app.USERS.get("member")["avatar"], 27)
                self.assertEqual(app.USERS.get("owner")["totp"],secret)
                self.assertEqual(admin.req("GET","/api/users")[0],401)
                self.assertEqual(fresh.req("POST","/login",form={"username":"owner","password":"test-password"})[0],401)
                fresh.req("POST","/login",form={"username":"member","password":"member-password"})
                row = json.loads(fresh.req("GET","/api/devices")[2])["devices"][0]
                self.assertEqual((row["owner"],row["name"]),("member","Desk"))
                self.assertEqual(fresh.req("GET","/api/users")[0],403)
                self.assertEqual(fresh.req("GET","/setup")[:2],(303,"/login"))


    def test_signup_code_expiry_modes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))):
            app.create_user("owner", "test-password", "setup", "admin")
            app.SETTINGS.update(lambda s: s.update(registration={"manual": False, "codes": True, "require_approval": True}))
            now = int(time.time())
            deadline = now + 600
            finite, _ = app.new_signup_code({"label": "Event", "expires": deadline}, "owner")
            forever, identifier = app.new_signup_code({"label": "Staff", "expires": None}, "owner")
            with patch.object(app.time, "time", return_value=deadline - 1):
                self.assertFalse(app.register_user("before", "test-password", finite))
            with patch.object(app.time, "time", return_value=deadline):
                with self.assertRaisesRegex(ValueError, app.SIGNUP_CODE_INVALID):
                    app.register_user("after", "test-password", finite)
            with patch.object(app.time, "time", return_value=deadline + 86400 * 1000):
                self.assertFalse(app.register_user("staff", "test-password", forever))
                app.SETTINGS.update(lambda d: d["signup_codes"][identifier].update(revoked=True))
                with self.assertRaisesRegex(ValueError, app.SIGNUP_CODE_INVALID):
                    app.register_user("later", "test-password", forever)
            for invalid in ({}, {"expires": now-1}, {"expires": False}, {"expires": "never"},
                            {"expires": None, "days": 1}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    app.signup_code_expiry(invalid)

    def test_public_signup_policy_and_codes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "mail_attempts", {}
        ):
            owner, visitor = Client(), Client()
            def signup(name, code="", **extra):
                fields = dict(username=name, password="test-password", password2="test-password", code=code, **extra)
                return visitor.req("POST", "/signup", form=fields)
            def login(client, name):
                return client.req("POST", "/login", form={"username":name,"password":"test-password"})
            def token(client):
                return {"X-CSRF-Token": re.search(r'const CSRF = "([^"]+)"',client.req("GET","/")[2]).group(1)}
            self.assertEqual(signup("first")[:2], (303,"/setup"))
            app.create_user("owner","test-password","setup","admin")
            login(owner,"owner")
            owner.req("POST","/enroll",form={"otp":code_now(app.USERS.get("owner")["totp"])})
            headers = token(owner)
            # Fresh installs keep public registration closed until an admin opens it.
            self.assertEqual(app.registration_policy(app.SETTINGS.all()), app.DEFAULT_REGISTRATION)
            self.assertEqual(signup("too-early")[0],400)
            self.assertIsNone(app.USERS.get("too-early"))
            self.assertNotIn('href="/signup"',Client().req("GET","/login")[2])
            app.mail_attempts.clear()  # keep the per-IP signup budget for the flow below
            open_policy={"manual":True,"codes":True,"require_approval":True}
            self.assertEqual(owner.req("POST","/api/registration",body=open_policy,headers=headers)[0],200)
            self.assertEqual(signup("member", role="admin")[0],201)
            self.assertEqual(app.USERS.get("member")["role"],"user")
            self.assertEqual(login(visitor,"member")[0],403)
            request = {"username":"member","account_id":app.USERS.get("member")["account_id"]}
            self.assertEqual(owner.req("POST","/api/users/approve",body=request)[0],403)
            self.assertEqual(owner.req("POST","/api/users/approve",body=request,headers=headers)[0],200)
            self.assertEqual(login(visitor,"member")[:2], (303,"/"))
            basic_headers = token(visitor)
            for endpoint in ("signup-codes","registration","signup-codes/revoke","signup-codes/delete","signup-codes/rename","users/approve"):
                self.assertEqual(visitor.req("POST","/api/"+endpoint,body={},headers=basic_headers)[0],403)
            self.assertEqual(visitor.req("GET","/api/signup-codes")[0],403)
            def issue(label):
                response=owner.req("POST","/api/signup-codes",body={"label":label,"days":2},headers=headers)
                self.assertEqual(response[0],200)
                return json.loads(response[2])["code"]
            code=issue("Team")
            code_id = {"id": code.split(".")[0]}
            rename = "/api/signup-codes/rename"
            delete = "/api/signup-codes/delete"
            before = app.SETTINGS.all()["signup_codes"][code_id["id"]]
            for path, body in ((rename, dict(code_id, label="ฝ่ายบัญชี")), (delete, code_id)):
                self.assertEqual(owner.req("POST",path,body=body)[0],403)
            self.assertEqual(owner.req("POST",rename,body=dict(code_id,label=" "),headers=headers)[0],400)
            self.assertEqual(owner.req("POST",rename,body=dict(code_id,label="ฝ่ายบัญชี"),headers=headers)[0],200)
            self.assertEqual(app.SETTINGS.all()["signup_codes"][code_id["id"]],dict(before,label="ฝ่ายบัญชี"))
            listing=owner.req("GET","/api/signup-codes")[2]
            self.assertNotIn(code,listing)
            self.assertNotIn("digest",listing)
            self.assertNotIn(code,json.dumps(app.SETTINGS.all()))
            self.assertEqual(signup("bad-code","wrong")[0],400)
            self.assertIsNone(app.USERS.get("bad-code"))
            self.assertEqual(signup("invited",code)[0],201)
            self.assertEqual(login(Client(),"invited")[:2],(303,"/"))
            def configure(manual, codes, approval=True):
                data={"manual":manual,"codes":codes,"require_approval":approval}
                self.assertEqual(owner.req("POST","/api/registration",body=data,headers=headers)[0],200)
            configure(False,True)
            self.assertEqual(signup("no-code")[0],400)
            self.assertEqual(signup("team-two",code)[0],201)
            owner.req("POST","/api/signup-codes/revoke",body={"id":code.split(".")[0]},headers=headers)
            self.assertEqual(signup("revoked",code)[0],400)
            expired=issue("Expired")
            app.SETTINGS.update(lambda d:d["signup_codes"][expired.split(".")[0]].update(expires=int(time.time())-1))
            self.assertEqual(signup("expired",expired)[0],400)
            for old in (code, expired):
                self.assertEqual(owner.req("POST",delete,body={"id":old.split(".")[0]},headers=headers)[0],200)
            disposable=issue("Disposable")
            disposable_id = disposable.split(".")[0]
            self.assertEqual(owner.req("POST",delete,body={"id":disposable_id},headers=headers)[0],200)
            self.assertEqual(signup("deleted",disposable)[0],400)
            self.assertEqual(json.loads(owner.req("GET","/api/signup-codes")[2])["codes"],[])
            self.assertEqual(login(Client(),"invited")[:2],(303,"/"))
            active=issue("Active")
            configure(True,False)
            self.assertEqual(signup("code-off",active)[0],400)
            self.assertEqual(signup("pending")[0],201)
            configure(True,False,False)
            response=signup("open-user")
            self.assertEqual(response[0],201)
            self.assertIn("Your account is approved",response[2])
            self.assertEqual(login(Client(),"open-user")[0],303)
            self.assertEqual(login(Client(),"pending")[0],403)
            configure(False,False)
            self.assertEqual(signup("closed")[0],400)
            self.assertNotIn('href="/signup"',Client().req("GET","/login")[2])
            self.assertFalse(any(active in entry["action"] for entry in app.read_audit()))


    def test_pending_signup_cap(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "MAX_PENDING_SIGNUPS", 2
        ), patch.object(app, "PBKDF2_ROUNDS", 1000):
            app.create_user("owner", "test-password", "setup", "admin")
            app.SETTINGS.update(lambda s: s.update(registration={"manual": True, "codes": False, "require_approval": True}))
            self.assertTrue(app.register_user("wait-one", "test-password", ""))
            self.assertTrue(app.register_user("wait-two", "test-password", ""))
            with self.assertRaises(ValueError):
                app.register_user("wait-three", "test-password", "")
            self.assertIsNone(app.USERS.get("wait-three"))

    def test_non_object_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            app.create_user("jsonadmin", "test-password", "setup", "admin")
            c = Client()
            c.req("POST", "/login", form={"username": "jsonadmin", "password": "test-password"})
            c.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("jsonadmin")["totp"])})
            csrf = re.search(r'const CSRF = "([^"]+)"', c.req("GET", "/")[2]).group(1)
            headers = {"X-CSRF-Token": csrf}
            for path in ("/api/action", "/api/users", "/api/password", "/api/users/reset-2fa", "/api/devices"):
                self.assertEqual(c.req("POST", path, body=[], headers=headers)[0], 400, path)
            for path, body in (("/api/users/reset-2fa", {"username": []}),
                               ("/api/users", {"username": 5, "password": "x" * 12}),
                               ("/api/password", {"current": [], "new": "x" * 12})):
                self.assertEqual(c.req("POST", path, body=body, headers=headers)[0], 400, path)

    def test_account_lock_does_not_block_owner_with_2fa(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            app.create_user("lockadmin", "test-password", "setup", "admin")
            app.create_user("lockuser", "test-password", "lockadmin", "user")
            secret = app.USERS.get("lockadmin")["totp"]
            app.USERS.update(lambda d: d["lockadmin"].update(totp_confirmed=True))
            try:
                for i in range(app.LOCK_FAILS):
                    for name in ("lockadmin", "lockuser"):
                        Client().req("POST", "/login", form={"username": name, "password": "wrong-password"},
                                     headers={"Cf-Connecting-Ip": f"203.0.113.{i}"})
                owner = {"Cf-Connecting-Ip": "198.51.100.7"}
                # Correct password without 2FA, or a wrong code, is refused with the same lock reply.
                for form in ({"username": "lockadmin", "password": "test-password"},
                             {"username": "lockadmin", "password": "test-password", "otp": "000000"},
                             {"username": "lockadmin", "password": "wrong-password", "otp": code_now(secret)},
                             {"username": "lockuser", "password": "test-password"}):
                    self.assertEqual(Client().req("POST", "/login", form=form, headers=owner)[0], 429)
                app.clear_failures("ip:198.51.100.7")
                st, location, _ = Client().req("POST", "/login", headers=owner, form={
                    "username": "lockadmin", "password": "test-password",
                    "otp": app.totp_at(secret, int(time.time() // 30) + 1)})
                self.assertEqual((st, location), (303, "/"))
            finally:
                app.clear_failures("user:lockadmin", "user:lockuser", "ip:198.51.100.7",
                                   *(f"ip:203.0.113.{i}" for i in range(app.LOCK_FAILS)))

    def test_pending_claim_cap_and_cleanup_on_delete(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))
        ), patch.object(app, "MAX_PENDING_CLAIMS", 3), patch.object(app, "PBKDF2_ROUNDS", 1000):
            app.create_user("capadmin", "test-password", "setup", "admin")
            app.create_user("flooder", "test-password", "capadmin", "user")
            app.create_user("keeper", "test-password", "capadmin", "user")
            def session(name):
                return {"u": name, "sv": app.USERS.get(name)["sv"]}
            for i in range(3):
                self.assertEqual(app.request_device(session("flooder"), {"id": f"junk{i}"}, False), "pending")
            # A repeat of an existing request is still fine; a new one beyond the cap is refused.
            self.assertEqual(app.request_device(session("flooder"), {"id": "junk0"}, False), "pending")
            with self.assertRaises(app.TooManyClaims):
                app.request_device(session("flooder"), {"id": "junk3"}, False)
            with self.assertRaises(app.TooManyClaims):
                app.request_device(session("flooder"), {"id": "123456789"}, False)
            self.assertEqual(app.request_device(session("keeper"), {"id": "123456789"}, False), "pending")
            for i in range(4):  # administrators are not capped
                with self.assertRaises(LookupError):
                    app.request_device(session("capadmin"), {"id": f"none{i}"}, False)

            app.drop_device_requests("flooder", app.USERS.get("flooder")["account_id"])
            records = app.DEVICE_METADATA.all()
            self.assertFalse(any("flooder" in r.get("requests", {}) for r in records.values()))
            self.assertFalse(any("unresolved_id" in r for r in records.values()))
            self.assertTrue(any("keeper" in r.get("requests", {}) for r in records.values()))

    def test_delete_user_removes_device_requests(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "DEVICE_METADATA", app.JsonStore(os.path.join(directory, "devices.json"))):
            app.create_user("deladmin", "test-password", "setup", "admin")
            app.create_user("leaver", "test-password", "deladmin", "user")
            leaver = {"u": "leaver", "sv": app.USERS.get("leaver")["sv"]}
            app.request_device(leaver, {"id": "ghost-id"}, False)
            app.request_device(leaver, {"id": "123456789"}, False)
            c = Client()
            c.req("POST", "/login", form={"username": "deladmin", "password": "test-password"})
            c.req("POST", "/enroll", form={"otp": code_now(app.USERS.get("deladmin")["totp"])})
            csrf = re.search(r'const CSRF = "([^"]+)"', c.req("GET", "/")[2]).group(1)
            st = c.req("POST", "/api/users/delete", body={"username": "leaver"}, headers={"X-CSRF-Token": csrf})[0]
            self.assertEqual(st, 200)
            records = app.DEVICE_METADATA.all()
            self.assertFalse(any("leaver" in r.get("requests", {}) for r in records.values()))
            self.assertFalse(any("unresolved_id" in r for r in records.values()))

    def test_claim_window_setting(self):
        self.assertEqual(app.claim_window_setting(""), (30, ""))
        self.assertEqual(app.claim_window_setting(" 45 "), (45, ""))
        self.assertEqual(app.claim_window_setting("0"), (0, ""))
        minutes, warning = app.claim_window_setting("30m")
        self.assertEqual(minutes, 30)
        self.assertIn("CLAIM_WINDOW_MINUTES", warning)

    def test_moderator_cannot_see_or_add_administrators(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "PBKDF2_ROUNDS", 1000
        ):
            for name, role in (("hiddenadmin", "admin"), ("otheradmin", "admin"), ("mod", "user"),
                               ("teammate", "user"), ("stranger", "user")):
                app.create_user(name, "test-password", "setup", role)
            ids = {n: app.USERS.get(n)["account_id"] for n in app.USERS.all()}
            def session(name):
                return {"u": name, "sv": app.USERS.get(name)["sv"]}
            group = {"name": "Team", "members": [ids["mod"], ids["hiddenadmin"]], "moderators": [ids["mod"]]}
            gid = app.directory_change(session("hiddenadmin"), "/api/groups", group)[0]
            view = app.directory_get(session("mod"), True)
            self.assertEqual(sorted(view["accounts"].values()), ["mod"])
            self.assertEqual(view["groups"][gid]["members"], [ids["mod"]])
            rev = lambda: app.SETTINGS.all()["groups"][gid]["revision"]
            change = lambda **extra: app.directory_change(
                session("mod"), "/api/groups/members", dict({"id": gid, "revision": rev(), "members": [ids["mod"]]}, **extra))
            # Unknown, pending and administrator names get the identical error.
            app.USERS.update(lambda d: d["stranger"].update(pending=True))
            messages = set()
            for typed in ("nobody", "otheradmin", "stranger"):
                with self.assertRaises(app.DirectoryInputError) as caught:
                    change(add=[typed])
                messages.add(str(caught.exception).replace(typed, "NAME"))
            self.assertEqual(len(messages), 1)
            change(add=["Teammate"])
            members = set(app.SETTINGS.all()["groups"][gid]["members"])
            # The administrator the moderator cannot see is kept, and the typed user is added.
            self.assertEqual(members, {ids["mod"], ids["hiddenadmin"], ids["teammate"]})
            with self.assertRaises(ValueError):
                change(add=["x"] * (app.MAX_GROUP_ADDS + 1))

    def test_admin_sets_password_for_user(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ):
            app.create_user("pwadmin", "test-password", "setup", "admin")
            app.create_user("forgetful", "test-password", "pwadmin", "user")
            admin_secret = app.USERS.get("pwadmin")["totp"]
            admin = Client()
            admin.req("POST", "/login", form={"username": "pwadmin", "password": "test-password"})
            admin.req("POST", "/enroll", form={"otp": code_now(admin_secret)})
            headers = {"X-CSRF-Token": json.loads(admin.req("GET", "/api/session")[2])["csrf"]}
            user = Client()
            self.assertEqual(user.req("POST", "/login", form={"username": "forgetful", "password": "test-password"})[0], 303)
            step = int(time.time() // 30)
            body = {"username": "forgetful", "password": "reset-by-admin", "otp": "000000"}
            def set_password(**changes):
                return admin.req("POST", "/api/users/set-password", body=dict(body, **changes), headers=headers)[0]
            self.assertEqual(set_password(), 403)                                   # wrong admin 2FA code
            self.assertEqual(set_password(password="short", otp=app.totp_at(admin_secret, step + 1)), 400)
            self.assertEqual(set_password(username="pwadmin", otp=app.totp_at(admin_secret, step + 1)), 400)  # own account
            self.assertEqual(set_password(otp=[]), 400)
            self.assertEqual(set_password(otp=app.totp_at(admin_secret, step + 1)), 200)
            self.assertEqual(set_password(otp=app.totp_at(admin_secret, step + 1)), 403)  # code reuse
            self.assertTrue(app.check_password("reset-by-admin", app.USERS.get("forgetful")["password"]))
            self.assertEqual(user.req("GET", "/api/session")[0], 401)                # old session ended
            self.assertEqual(Client().req("POST", "/login", form={"username": "forgetful", "password": "reset-by-admin"})[0], 303)
            # Standard users cannot call it.
            member = Client()
            member.req("POST", "/login", form={"username": "forgetful", "password": "reset-by-admin"})
            mh = {"X-CSRF-Token": json.loads(member.req("GET", "/api/session")[2])["csrf"]}
            self.assertEqual(member.req("POST", "/api/users/set-password", body=dict(body, username="pwadmin"), headers=mh)[0], 403)
            self.assertTrue(any("set password for forgetful" in e["action"] for e in app.read_audit()))
            app.clear_failures("ip:127.0.0.1", "set-password:pwadmin", "user:forgetful")

    def test_directory_size_limits(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            app, "USERS", app.JsonStore(os.path.join(directory, "users.json"))
        ), patch.object(app, "SETTINGS", app.JsonStore(os.path.join(directory, "settings.json"))), patch.object(
            app, "MAX_BOOK_ENTRIES", 3
        ), patch.object(app, "MAX_GROUPS", 2), patch.object(app, "PBKDF2_ROUNDS", 1000):
            app.create_user("diradmin", "test-password", "setup", "admin")
            app.create_user("dirmod", "test-password", "diradmin", "user")
            def session(name):
                return {"u": name, "sv": app.USERS.get(name)["sv"]}
            mod = app.USERS.get("dirmod")["account_id"]
            contact = {"book": "personal", "name": "PC", "device_id": "123"}
            keys = [app.directory_change(session("dirmod"), "/api/address-book", contact)[0] for _ in range(3)]
            with self.assertRaises(app.DirectoryLimit):
                app.directory_change(session("dirmod"), "/api/address-book", contact)
            # Editing an existing entry is still allowed at the limit.
            entry = app.USERS.get("dirmod")["contacts"][keys[0]]
            app.directory_change(session("dirmod"), "/api/address-book",
                                 dict(contact, id=keys[0], revision=entry["revision"], name="Renamed"))
            group = {"name": "Team", "members": [mod], "moderators": [mod]}
            gid = app.directory_change(session("diradmin"), "/api/groups", group)[0]
            app.directory_change(session("diradmin"), "/api/groups", dict(group, name="Two"))
            with self.assertRaises(app.DirectoryLimit):
                app.directory_change(session("diradmin"), "/api/groups", dict(group, name="Three"))
            shared = {"book": gid, "name": "PC", "device_id": "123"}
            for _ in range(3):
                app.directory_change(session("dirmod"), "/api/address-book", shared)
            with self.assertRaises(app.DirectoryLimit):
                app.directory_change(session("dirmod"), "/api/address-book", shared)

    def test_lockout(self):
        c = Client()
        for _ in range(app.LOCK_FAILS):
            st, _, _ = c.req("POST", "/login", form={"username": "ghost", "password": "wrongwrongwrong"})
        st, _, page = c.req("POST", "/login", form={"username": "ghost", "password": "wrongwrongwrong"})
        self.assertEqual(st, 429)
        app.clear_failures("ip:127.0.0.1", "user:ghost")

    def test_totp_vector(self):
        # RFC 6238 SHA-1 test vector: secret "12345678901234567890", T=59 -> 94287082 (8 digits) -> 287082 (6 digits)
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
        self.assertEqual(app.totp_at(secret, 59 // 30), "287082")

    def test_demux(self):
        frames = b"\x01\x00\x00\x00\x00\x00\x00\x06hello\n" + b"\x02\x00\x00\x00\x00\x00\x00\x04err\n"
        self.assertEqual(app.demux_docker_stream(frames), "hello\nerr\n")


if __name__ == "__main__":
    unittest.main()
