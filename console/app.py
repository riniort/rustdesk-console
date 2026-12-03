"""RustDesk OSS web console.

A small admin console for a self-hosted RustDesk Server OSS (hbbs/hbbr) running
in Docker. Local accounts with password + TOTP two-factor sign-in. Signed-in
users can see and control the hbbs/hbbr containers, read their logs, list
registered devices, copy the client settings and manage console accounts.

Standard library only, apart from `segno` for drawing the TOTP QR code.
Configuration comes from environment variables (see .env.example).
"""

import base64
import hashlib
import hmac
import html
import http.client
import http.server
import json
import os
import queue
import re
import smtplib
import ssl
from email.message import EmailMessage
import secrets
import shutil
import socket
import socketserver
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone

try:
    import segno
except ImportError:  # QR code is a convenience; the secret is also shown as text
    segno = None

# ---------------------------------------------------------------- settings

def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit(f"missing required environment variable {name}")
    return value

LISTEN = env("LISTEN", "127.0.0.1:21180")
PUBLIC_URL = env("PUBLIC_URL", required=True).rstrip("/")
SESSION_SECRET = env("SESSION_SECRET", required=True).encode()
SETUP_TOKEN = env("SETUP_TOKEN", required=True)
def claim_window_setting(value):
    """Minutes for immediate enrollment; a bad value falls back to 30 instead of stopping the console."""
    value = (value or "").strip()
    if not value:
        return 30, ""
    if re.fullmatch(r"[0-9]{1,6}", value):
        return int(value), ""
    return 30, f"CLAIM_WINDOW_MINUTES={value!r} is not a whole number of minutes; using 30"

CLAIM_WINDOW_MINUTES, CLAIM_WINDOW_WARNING = claim_window_setting(env("CLAIM_WINDOW_MINUTES", ""))
SESSION_HOURS = int(env("SESSION_HOURS", "12"))
DOCKER_SOCK = env("DOCKER_SOCK", "/var/run/docker.sock")
RUSTDESK_DATA = env("RUSTDESK_DATA", "/rustdesk-data")
CONSOLE_DATA = env("CONSOLE_DATA", "/data")
CONTAINERS = [c.strip() for c in env("CONTAINERS", "hbbs,hbbr").split(",") if c.strip()]
PUBLIC_HOST = env("RUSTDESK_PUBLIC_HOST", "")
TAILSCALE_HOST = env("RUSTDESK_TAILSCALE_HOST", "")
LAN_HOST = env("RUSTDESK_LAN_HOST", "")
ISSUER = env("TOTP_ISSUER", "RustDesk Console")

SECURE_COOKIES = PUBLIC_URL.startswith("https://")
PUBLIC_ORIGIN = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(PUBLIC_URL))
ACTIONS = {"start", "stop", "restart"}
PBKDF2_ROUNDS = 310_000
MIN_PASSWORD = 10
LOCK_FAILS, LOCK_WINDOW = 5, 15 * 60
USERNAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")

# ---------------------------------------------------------------- small helpers

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def sign(payload: dict) -> str:
    body = b64url(json.dumps(payload, separators=(",", ":")).encode())
    mac = b64url(hmac.new(SESSION_SECRET, body.encode(), hashlib.sha256).digest())
    return f"{body}.{mac}"

def unsign(token: str):
    try:
        body, mac = token.split(".", 1)
        good = b64url(hmac.new(SESSION_SECRET, body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(mac, good):
            return None
        data = json.loads(b64url_decode(body))
        return data if data.get("exp", 0) >= time.time() else None
    except Exception:
        return None

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

audit_lock = threading.Lock()

def log_field(value):
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))

def audit(who, what, ip=""):
    os.makedirs(CONSOLE_DATA, exist_ok=True)
    with audit_lock, open(os.path.join(CONSOLE_DATA, "audit.log"), "a", encoding="utf-8") as fh:
        fh.write(f"{now_iso()}\t{log_field(who)}\t{log_field(what)}\t{log_field(ip)}\n")

def read_audit(limit=100):
    path = os.path.join(CONSOLE_DATA, "audit.log")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()[-limit:]
    out = []
    for line in reversed(lines):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 3:
            out.append({"time": p[0], "user": p[1], "action": p[2], "ip": p[3] if len(p) > 3 else ""})
    return out

# ---------------------------------------------------------------- passwords & totp

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${b64url(salt)}${b64url(digest)}"

DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))

def check_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        test = hashlib.pbkdf2_hmac("sha256", password.encode(), b64url_decode(salt), int(rounds))
        return hmac.compare_digest(test, b64url_decode(digest))
    except Exception:
        return False

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"

def totp_match(secret: str, code: str, last_counter: int):
    """Return the matching time-step counter, or None. Accepts +-1 step and rejects reuse."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    now = int(time.time() // 30)
    for c in (now - 1, now, now + 1):
        if c > last_counter and hmac.compare_digest(totp_at(secret, c), code):
            return c
    return None

def otpauth_uri(username: str, secret: str) -> str:
    label = urllib.parse.quote(f"{ISSUER}:{username}")
    q = urllib.parse.urlencode({"secret": secret, "issuer": ISSUER, "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{q}"

def qr_svg(text: str) -> str:
    if not segno:
        return ""
    return segno.make(text, error="m").svg_inline(scale=5, dark="#111", light="#fff")

# ---------------------------------------------------------------- user store

class JsonStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return {}

    def _save(self, data):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, self.path)

    def all(self):
        with self.lock:
            return self._load()

    def get(self, name):
        return self.all().get(name)

    def update(self, fn):
        """Run fn(data) under the lock and save. fn may raise ValueError to abort."""
        with self.lock:
            data = self._load()
            result = fn(data)
            self._save(data)
            return result

USERS = JsonStore(os.path.join(CONSOLE_DATA, "users.json"))

DEVICE_METADATA = JsonStore(os.path.join(CONSOLE_DATA, "devices.json"))

SETTINGS = JsonStore(os.path.join(CONSOLE_DATA, "settings.json"))
DEFAULT_SERVER_NAME = "RustDesk"
BACKUP_FORMAT = "rustdesk-console-settings-v1"
BACKUP_LIMIT = 8 * 1024 * 1024
setup_lock = threading.Lock()

DEFAULT_REMEMBER_DAYS = {"user": 7, "admin": 0}
MAX_REMEMBER_DAYS = {"user": 30, "admin": 7}

def remember_policy(settings):
    return settings.get("remember_days", DEFAULT_REMEMBER_DAYS)

def valid_remember_days(days):
    return (isinstance(days, dict) and days.keys() == MAX_REMEMBER_DAYS.keys()
            and all(type(days[r]) is int and 0 <= days[r] <= limit for r, limit in MAX_REMEMBER_DAYS.items()))

def save_remember_policy(settings, days):
    previous = remember_policy(settings)
    revision = settings.get("remember_revision", 0) + 1
    # Retain the latest reduction to each allowed duration. A later increase
    # must never resurrect a session that expired under an earlier policy.
    limits = settings.setdefault("remember_limits", {})
    for role in days:
        if days[role] < previous[role]:
            limits.setdefault(role, {})[str(days[role])] = revision
    settings.update(remember_days=days, remember_revision=revision)

def remember_choice(role):
    settings = SETTINGS.all()
    days = remember_policy(settings)[role]
    if days:
        return {"since": time.time(), "days": days, "revision": settings.get("remember_revision", 0)}

def remembered_until(choice, role, settings):
    limits = settings.get("remember_limits", {}).get(role, {})
    days = min([choice["days"], remember_policy(settings)[role]] +
               [int(days) for days, revision in limits.items() if revision > choice["revision"]])
    return choice["since"] + days * 86400 if days else 0

def server_name():
    return SETTINGS.all().get("server_name", DEFAULT_SERVER_NAME)

def clean_server_name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 80 or not value.strip().isprintable():
        raise ValueError("ชื่อเซิร์ฟเวอร์ไม่ถูกต้อง")
    return value.strip()

def backup_snapshot(session, password, otp):
    if not isinstance(password, str) or not isinstance(otp, str):
        raise PermissionError
    # Device edits lock metadata before reading users. Keep this order for snapshots.
    with DEVICE_METADATA.lock, USERS.lock, SETTINGS.lock:
        users = USERS._load()
        admin = users.get(session["u"])
        if (not admin or account_role(admin) != "admin" or admin["sv"] != session["sv"]
                or not admin.get("totp_confirmed") or not check_password(password, admin["password"])):
            raise PermissionError
        counter = totp_match(admin["totp"], otp, admin.get("last_otp", 0))
        if counter is None:
            raise PermissionError
        admin["last_otp"] = counter
        USERS._save(users)
        for user in users.values():
            for field in ("sv", "pending_email_nonce", "revoked_sessions"):
                user.pop(field, None)
        settings = SETTINGS._load()
        return {"format": BACKUP_FORMAT, "settings": {"server_name": settings.get("server_name", DEFAULT_SERVER_NAME),
                                                     "registration": registration_policy(settings),
                                                     "remember_days": remember_policy(settings),
                                                     "groups": settings.get("groups", {}),
                                                     "device_approval": settings.get("device_approval", True)},
                "users": users, "devices": DEVICE_METADATA._load()}

def validated_backup(doc):
    def require(condition):
        if not condition:
            raise ValueError("ไฟล์สำรองไม่ถูกต้องหรือไม่รองรับ")
    require(isinstance(doc, dict) and doc.get("format") == BACKUP_FORMAT)
    require(isinstance(doc.get("settings"), dict))
    name = clean_server_name(doc["settings"].get("server_name"))
    users, devices = doc.get("users"), doc.get("devices")
    require(isinstance(users, dict) and isinstance(devices, dict))
    require(isinstance(doc["settings"].get("registration", {}), dict))
    policy = registration_policy(doc["settings"])
    require(isinstance(policy, dict) and set(policy) == {"manual", "codes", "require_approval"} and all(type(v) is bool for v in policy.values()))
    days = remember_policy(doc["settings"])
    require(valid_remember_days(days))
    device_approval = doc["settings"].get("device_approval", True)
    require(type(device_approval) is bool)
    accounts = {}
    for username, record in users.items():
        require(valid_username(username) and isinstance(record, dict))
        role = account_role(record)
        require(role in ("admin", "user") and type(record.get("totp_confirmed")) is bool)
        require(isinstance(record.get("password"), str) and re.fullmatch(
            r"pbkdf2_sha256\$" + str(PBKDF2_ROUNDS) + r"\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}", record["password"]))
        require(isinstance(record.get("totp"), str) and re.fullmatch(r"[A-Z2-7]{32}", record["totp"]))
        require(type(record.get("last_otp")) is int and record["last_otp"] >= 0)
        require(all(isinstance(record.get(key), str) for key in ("created", "created_by")))
        require("email" not in record or valid_mailbox(record["email"]))
        require("account_id" not in record or isinstance(record["account_id"], str) and re.fullmatch(r"[a-f0-9]{32}", record["account_id"]))
        accounts[username] = {key: record[key] for key in ("password", "totp", "last_otp", "totp_confirmed",
                               "created", "created_by", "account_id", "email") if key in record}
        if "avatar" in record:
            require(valid_avatar(record["avatar"]))
            accounts[username]["avatar"] = record["avatar"]
        if "contacts" in record:
            require(valid_contacts(record["contacts"]))
            accounts[username]["contacts"] = record["contacts"]
        pending = record.get("pending", False)
        require(type(pending) is bool and (not pending or role == "user"))
        accounts[username].update(role=role, sv=secrets.randbits(128), pending=pending)
    require(any(user["role"] == "admin" for user in accounts.values()))
    require(len({request_account_id(n, u) for n, u in accounts.items()}) == len(accounts))
    for key, record in devices.items():
        require(re.fullmatch(r"[a-f0-9]{64}", key) and isinstance(record, dict))
        require(set(record) <= {"owner", "owner_id", "name", "note", "revision", "requests", "unresolved_id"})
        requests = record.get("requests", {})
        require(isinstance(requests, dict) and all(valid_username(n) and isinstance(v, str)
                and re.fullmatch(r"[a-f0-9]{32}", v) for n, v in requests.items()))
        if "unresolved_id" in record:
            device_id = record["unresolved_id"]
            require(isinstance(device_id, str) and 0 < len(device_id) <= 100 and len(requests) == 1
                    and key == unresolved_claim_key(next(iter(requests)), device_id))
        require(type(record.get("revision")) is int and record["revision"] >= 0)
        for field, limit in (("name", 100), ("note", 300), ("owner", 32)):
            require(isinstance(record.get(field, ""), str) and len(record.get(field, "")) <= limit)
        require(record.get("owner_id") is None or isinstance(record["owner_id"], str)
                and re.fullmatch(r"[a-f0-9]{32}", record["owner_id"]))
    groups = doc["settings"].get("groups", {})
    require(valid_groups(groups))
    return {"settings": {"groups": groups, "server_name": name, "registration": policy, "device_approval": device_approval, "remember_days": days}, "devices": devices, "users": accounts}

def restore_journal():
    return JsonStore(os.path.join(os.path.dirname(USERS.path), "restore-pending.json"))

def commit_restore(journal, data):
    SETTINGS._save(data["settings"])
    DEVICE_METADATA._save(data["devices"])
    USERS._save(data["users"])
    os.remove(journal.path)

def restore_backup(doc):
    with DEVICE_METADATA.lock, USERS.lock, SETTINGS.lock:
        if USERS._load():
            raise PermissionError
        data = validated_backup(doc)
        journal = restore_journal()
        journal._save(data)
        commit_restore(journal, data)

def resume_restore():
    # A process stop between file replacements is completed before HTTP starts.
    journal = restore_journal()
    if os.path.exists(journal.path):
        with DEVICE_METADATA.lock, USERS.lock, SETTINGS.lock:
            if USERS._load():
                # Accounts are committed last. Only journal cleanup was interrupted.
                os.remove(journal.path)
            else:
                commit_restore(journal, journal._load())


def valid_avatar(value):
    return type(value) is int and 1 <= value <= 30

def valid_username(name: str) -> bool:
    return 3 <= len(name) <= 32 and set(name) <= USERNAME_CHARS

def account_role(user):
    # Records written before roles existed belong to administrators.
    return user.get("role", "admin")

def insert_account(data, name, password, by, role):
    if role not in ("admin", "user"):
        raise ValueError("บทบาทไม่ถูกต้อง")
    if not valid_username(name):
        raise ValueError("ชื่อผู้ใช้ต้องยาว 3–32 ตัว ใช้ได้เฉพาะ a-z 0-9 . _ -")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD} ตัวอักษร")

    if name in data:
        raise ValueError("มีชื่อผู้ใช้นี้แล้ว")
    data[name] = {"password": hash_password(password), "totp": new_totp_secret(),
                  "totp_confirmed": False, "last_otp": 0, "sv": secrets.randbits(128), "role": role,
                  "created": now_iso(), "created_by": by, "account_id": secrets.token_hex(16)}
    return data[name]["sv"]

def create_user(name: str, password: str, by: str, role: str):
    return USERS.update(lambda users: insert_account(users, name, password, by, role))

SIGNUP_CLOSED = "ขณะนี้ปิดรับสมัครบัญชี"
SIGNUP_CODE_INVALID = "รหัสสมัครไม่ถูกต้อง หมดอายุ หรือถูกยกเลิกแล้ว"
SIGNUP_PENDING = "บัญชีนี้อยู่ระหว่างรอผู้ดูแลอนุมัติ"
SIGNUP_LIMIT = "สมัครบ่อยเกินไป กรุณาลองใหม่ภายหลัง"

# The console is internet-facing and holds docker.sock, so public signup stays
# closed until an administrator opens it in Registration settings.
DEFAULT_REGISTRATION = {"manual": False, "codes": False, "require_approval": True}
# Upper bound on unapproved signups waiting in users.json.
MAX_PENDING_SIGNUPS = 50

def registration_policy(settings):
    return {**DEFAULT_REGISTRATION, **settings.get("registration", {})}

def register_user(name, password, code):
    def register(users):
        if not users:
            raise ValueError(SIGNUP_CLOSED)
        settings = SETTINGS.all()
        policy = registration_policy(settings)
        if code:
            record = settings.get("signup_codes", {}).get(code.split(".", 1)[0])
            digest = hashlib.sha256(code.encode()).hexdigest()
            if (not policy["codes"] or not record or record["revoked"]
                    or (record["expires"] is not None and record["expires"] <= time.time())
                    or not hmac.compare_digest(record["digest"], digest)):
                raise ValueError(SIGNUP_CODE_INVALID)
        elif not policy["manual"]:
            raise ValueError(SIGNUP_CLOSED)
        elif policy["require_approval"] and sum(bool(u.get("pending")) for u in users.values()) >= MAX_PENDING_SIGNUPS:
            raise ValueError(SIGNUP_LIMIT)
        insert_account(users, name, password, "signup-code" if code else "signup", "user")
        users[name]["pending"] = not code and policy["require_approval"]
        return users[name]["pending"]
    return USERS.update(register)

def signup_code_expiry(data):
    if "expires" in data:
        expires = data["expires"]
        if "days" in data or (expires is not None and
                (type(expires) is not int or not time.time() < expires <= 253402300799)):
            raise ValueError("วันหมดอายุไม่ถูกต้อง")
        return expires
    # Existing callers pass a duration in days.
    days = data.get("days")
    if type(days) is not int or not 1 <= days <= 365:
        raise ValueError("จำนวนวันไม่ถูกต้อง")
    return int(time.time()) + days * 86400

def signup_code_label(label):
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 80 or not label.strip().isprintable():
        raise ValueError("ชื่อรหัสไม่ถูกต้อง")
    return label.strip()

def new_signup_code(data, actor):
    label = signup_code_label(data.get("label"))
    expires = signup_code_expiry(data)
    identifier = secrets.token_hex(8)
    code = identifier + "." + secrets.token_urlsafe(24)
    record = {"id": identifier, "label": label, "by": actor, "created": now_iso(),
              "expires": expires, "revoked": False,
              "digest": hashlib.sha256(code.encode()).hexdigest()}
    SETTINGS.update(lambda settings: settings.setdefault("signup_codes", {}).update({identifier: record}))
    return code, identifier

def signup_code_list(settings):
    return [{k: v for k, v in record.items() if k != "digest"}
            for record in reversed(list(settings.get("signup_codes", {}).values()))]


# ---------------------------------------------------------------- brute-force lock

fail_lock = threading.Lock()
failures = {}  # key -> [timestamps]

def _recent(key):
    cutoff = time.time() - LOCK_WINDOW
    failures[key] = [t for t in failures.get(key, []) if t > cutoff]
    return failures[key]

def locked(*keys):
    with fail_lock:
        return any(len(_recent(k)) >= LOCK_FAILS for k in keys)

def record_failure(*keys):
    with fail_lock:
        for k in keys:
            _recent(k).append(time.time())

def clear_failures(*keys):
    with fail_lock:
        for k in keys:
            failures.pop(k, None)

# Standard users may sign in or reset their password with the authenticator code alone.
# A six-digit code is far easier to guess than a password, so besides the 15-minute
# lock, cap code-only failures per account per day.
OTP_ONLY_DAILY = 10
otp_only_failures = {}  # username -> [timestamps]

def otp_only_blocked(name):
    cutoff = time.time() - 86400
    with fail_lock:
        otp_only_failures[name] = [t for t in otp_only_failures.get(name, []) if t > cutoff]
        if not otp_only_failures[name]:
            del otp_only_failures[name]
            return False
        return len(otp_only_failures[name]) >= OTP_ONLY_DAILY

def record_otp_only_failure(name):
    with fail_lock:
        otp_only_failures.setdefault(name, []).append(time.time())

def clear_otp_only_failures(name):
    with fail_lock:
        otp_only_failures.pop(name, None)

def otp_only_allowed(user):
    return bool(user and not user.get("pending") and account_role(user) == "user" and user.get("totp_confirmed"))

OTP_LOGIN_ERROR = "ชื่อผู้ใช้หรือรหัสไม่ถูกต้อง"

# ---------------------------------------------------------------- email recovery

MAIL_TTL = 15 * 60
LINK_ERROR = "ลิงก์ไม่ถูกต้อง หมดอายุ หรือใช้ไปแล้ว"
MAIL_UNAVAILABLE = "ระบบส่งอีเมลยังไม่พร้อม กรุณาติดต่อผู้ดูแล"
MAIL_LIMIT = "ส่งคำขอบ่อยเกินไป กรุณาลองใหม่ภายหลัง"
MAIL_AUTH_ERROR = "รหัสผ่านหรือรหัส 2FA ไม่ถูกต้อง"
MAIL_SENT = "หากข้อมูลตรงกับบัญชีที่ยืนยันอีเมลแล้ว ระบบจะส่งลิงก์ให้ทางอีเมล"
BACK_TO_LOGIN = '<p><a href="/login" data-en="Back to sign in">กลับไปหน้าเข้าสู่ระบบ</a></p>'

def smtp_warning():
    host, sender = env("SMTP_HOST", ""), env("SMTP_FROM", "")
    if (env("SMTP_SECURITY") or "starttls") not in ("starttls", "tls"):
        return "SMTP_SECURITY must be starttls or tls"
    if bool(host) != bool(sender):
        return "SMTP_HOST and SMTP_FROM must both be set"
    port = env("SMTP_PORT")
    if port and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        return "SMTP_PORT must be a port number from 1 to 65535"
    return ""

def mail_configured():
    return bool(env("SMTP_HOST") and env("SMTP_FROM") and not smtp_warning())

def totp_required(role):
    """Administrators always need 2FA. Without email recovery, standard users need it too."""
    return role == "admin" or not mail_configured()

def report_mail_status():
    warning = smtp_warning()
    if warning:
        print(f"Warning: {warning}", file=sys.stderr, flush=True)
    print("Email recovery " + ("enabled" if mail_configured() else "disabled"), flush=True)

def valid_mailbox(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 254:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value))

def send_account_mail(address, subject, text):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = env("SMTP_FROM"), address, subject
    msg.set_content(text)
    host = env("SMTP_HOST")
    mode = env("SMTP_SECURITY") or "starttls"
    port = int(env("SMTP_PORT") or ("465" if mode == "tls" else "587"))
    if mode == "tls":
        smtp = smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context())
    elif mode == "starttls":
        smtp = smtplib.SMTP(host, port, timeout=10)
    else:
        raise ValueError("Invalid SMTP_SECURITY")
    with smtp:
        if mode == "starttls":
            smtp.starttls(context=ssl.create_default_context())
        username = env("SMTP_USERNAME", "")
        if username:
            smtp.login(username, env("SMTP_PASSWORD", ""))
        smtp.send_message(msg)

def account_link(name, user, purpose, address, nonce=""):
    token = sign({"purpose": purpose, "account": name, "version": user["sv"], "address": address,
                  "nonce": nonce, "exp": time.time() + MAIL_TTL})
    return PUBLIC_URL + "/" + purpose + "#" + token

def mail_link(name, address, purpose, url):
    title = "ยืนยันอีเมล / Verify email" if purpose == "verify-email" else "กู้คืนบัญชี / Recover account"
    send_account_mail(address, "RustDesk · " + title,
                      f"{title}\nบัญชี / Account: {name}\n\n{url}\n\n"
                      "ลิงก์มีอายุ 15 นาที หากไม่ได้ส่งคำขอ ให้ละเว้นอีเมลนี้\n"
                      "This link expires in 15 minutes. If you did not request it, ignore this email.")

# Public requests receive the same response without waiting for SMTP.
mail_queue = queue.Queue(maxsize=64)
mail_worker_lock = threading.Lock()
mail_worker = None

def deliver_requests():
    while True:
        name, address, version = mail_queue.get()
        try:
            user = USERS.get(name)
            if user and user["sv"] == version and user.get("email") == address:
                mail_link(name, address, "recover", account_link(name, user, "recover", address))
        except (OSError, ValueError, smtplib.SMTPException):
            audit(name, "recovery email delivery failed")
        finally:
            mail_queue.task_done()

def queue_recovery(name, address, version):
    global mail_worker
    with mail_worker_lock:
        if not mail_worker or not mail_worker.is_alive():
            mail_worker = threading.Thread(target=deliver_requests, daemon=True)
            mail_worker.start()
        try:
            mail_queue.put_nowait((name, address, version))
        except queue.Full:
            audit(name, "recovery mail queue full")

mail_attempts = {}
mail_attempts_lock = threading.Lock()

def allow_mail_request(key, maximum):
    now = time.monotonic()
    with mail_attempts_lock:
        for old in list(mail_attempts):
            if mail_attempts[old][-1] <= now - MAIL_TTL:
                del mail_attempts[old]
        recent = [stamp for stamp in mail_attempts.get(key, ()) if stamp > now - MAIL_TTL]
        if len(recent) >= maximum:
            return False
        mail_attempts[key] = recent + [now]
        return True


# ---------------------------------------------------------------- docker

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock

def docker(method, path, timeout=60):
    conn = UnixHTTPConnection(DOCKER_SOCK, timeout=timeout)
    try:
        conn.request(method, path, headers={"Host": "docker"})
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Type", ""), resp.read()
    finally:
        conn.close()

def container_status(name):
    status, _, body = docker("GET", f"/containers/{urllib.parse.quote(name)}/json")
    if status == 404:
        return {"name": name, "exists": False}
    if status != 200:
        return {"name": name, "exists": False, "error": f"docker {status}"}
    info = json.loads(body)
    state = info.get("State", {})
    return {
        "name": name, "exists": True,
        "state": state.get("Status"), "running": state.get("Running", False),
        "started_at": state.get("StartedAt"), "finished_at": state.get("FinishedAt"),
        "restart_count": info.get("RestartCount", 0), "exit_code": state.get("ExitCode"),
        "image": info.get("Config", {}).get("Image"),
    }

def demux_docker_stream(body: bytes) -> str:
    """Docker multiplexed stream: 8-byte header [stream,0,0,0,size(4, big-endian)] + payload."""
    out, i = [], 0
    while i + 8 <= len(body):
        size = int.from_bytes(body[i + 4:i + 8], "big")
        out.append(body[i + 8:i + 8 + size].decode("utf-8", "replace"))
        i += 8 + size
    return "".join(out)

def container_logs(name, tail):
    query = urllib.parse.urlencode({"stdout": 1, "stderr": 1, "tail": tail, "timestamps": 1})
    status, ctype, body = docker("GET", f"/containers/{urllib.parse.quote(name)}/logs?{query}")
    if status != 200:
        return f"(docker returned {status})"
    if "multiplexed" in ctype or "raw-stream" in ctype:
        return demux_docker_stream(body)
    return body.decode("utf-8", "replace")

# ---------------------------------------------------------------- rustdesk data

def read_key():
    try:
        with open(os.path.join(RUSTDESK_DATA, "id_ed25519.pub"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""

def read_devices():
    src = os.path.join(RUSTDESK_DATA, "db_v2.sqlite3")
    if not os.path.exists(src):
        return {"devices": [], "note": "ยังไม่มีฐานข้อมูล (ยังไม่เคยมีเครื่องลงทะเบียน)"}
    tmp = tempfile.mkdtemp()
    try:
        # Work on a copy so the live database is never locked or written.
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(src + suffix):
                shutil.copy2(src + suffix, os.path.join(tmp, "db.sqlite3" + suffix))
        con = sqlite3.connect(os.path.join(tmp, "db.sqlite3"))
        con.row_factory = sqlite3.Row
        cols = {r["name"] for r in con.execute("pragma table_info(peer)")}
        if not cols:
            con.close()
            return {"devices": [], "note": "ไม่พบตาราง peer"}
        wanted = [c for c in ("id", "created_at", "status", "note", "info", "guid") if c in cols]
        rows = con.execute(f"select {', '.join(wanted)} from peer order by created_at desc").fetchall()
        con.close()
        devices = []
        for r in rows:
            d = {k: r[k] for k in wanted}
            guid = d.pop("guid", None)
            identity = guid.hex() if isinstance(guid, bytes) else str(guid or "")
            if not identity:
                identity = json.dumps([d["id"], d.get("created_at")])
            d["device_key"] = hashlib.sha256(identity.encode()).hexdigest()
            try:
                info = json.loads(d.pop("info", None) or "{}")
            except ValueError:
                info = {}
            d["ip"] = (info.get("ip") or "").replace("::ffff:", "")
            devices.append(d)
        return {"devices": devices}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def device_admin(session, users):
    actor = users.get(session["u"])
    if not actor or actor["sv"] != session["sv"]:
        raise PermissionError
    return account_role(actor) == "admin"

def device_owner(meta, users):
    name = meta.get("owner", "")
    # Recreating a deleted username must not grant its former devices.
    if name in users and users[name].get("account_id") == meta.get("owner_id"):
        return name
    return ""

def request_account_id(name, user):
    # Older backups can contain accounts created before account IDs were introduced.
    if user.get("account_id"):
        return user["account_id"]
    return hashlib.sha256(json.dumps([name, user["created"]]).encode()).hexdigest()[:32]

def recently_registered(created_at):
    # SQLite CURRENT_TIMESTAMP is UTC even though it has no offset.
    try:
        registered = datetime.fromisoformat(created_at)
        if registered.tzinfo is None:
            registered = registered.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - registered).total_seconds()
        return CLAIM_WINDOW_MINUTES > 0 and 0 <= age <= CLAIM_WINDOW_MINUTES * 60
    except (TypeError, ValueError, OverflowError):
        return False

def unresolved_claim_key(name, device_id):
    return hashlib.sha256(json.dumps(["unresolved-claim", name, device_id]).encode()).hexdigest()

def book_text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() and bool(value.strip())

def book_key(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{32}", value))

def valid_contacts(entries):
    return isinstance(entries, dict) and all(
        book_key(key) and isinstance(entry, dict) and set(entry) == {"name", "device_id", "revision"}
        and book_text(entry["name"], 100) and book_text(entry["device_id"], 100)
        and type(entry["revision"]) is int and entry["revision"] > 0 for key, entry in entries.items())

def valid_groups(groups):
    return isinstance(groups, dict) and all(
        book_key(key) and isinstance(g, dict) and set(g) - {"moderators"} == {"name", "members", "revision", "entries"}
        and book_text(g["name"], 80) and isinstance(g["members"], list) and all(book_key(m) for m in g["members"])
        and isinstance(g.get("moderators", []), list) and all(book_key(m) and m in g["members"] for m in g.get("moderators", []))
        and type(g["revision"]) is int and g["revision"] > 0 and valid_contacts(g["entries"])
        for key, g in groups.items())

# users.json and settings.json are read on most requests, so keep them bounded.
MAX_BOOK_ENTRIES = 500
MAX_GROUPS = 100

class DirectoryLimit(Exception):
    pass

class DirectoryInputError(ValueError):
    """A ValueError whose message is safe to show to the caller."""

MAX_GROUP_ADDS = 20  # usernames per moderator request
MEMBER_NOT_FOUND = "ไม่พบผู้ใช้ทั่วไปชื่อ {}"

def current_revision(data, record):
    if type(data.get("revision")) is not int or data["revision"] != record["revision"]:
        raise DeviceRevisionConflict

def active_accounts(users):
    return {request_account_id(n, u): n for n, u in users.items() if not u.get("pending")}

def moderator_visible(users):
    # Moderators only ever see active standard users: administrator names stay hidden.
    return {request_account_id(n, u): n for n, u in users.items()
            if not u.get("pending") and account_role(u) == "user"}

def directory_get(session, groups_only):
    with USERS.lock, SETTINGS.lock:
        users = USERS._load()
        admin = device_admin(session, users)
        groups = SETTINGS._load().get("groups", {})
        user = users[session["u"]]
        member = request_account_id(session["u"], user)
        if groups_only:
            if not admin:
                groups = {k:g for k,g in groups.items() if member in g.get("moderators", [])}
            if not admin and not groups:
                raise PermissionError
            known = active_accounts(users) if admin else moderator_visible(users)
            view = {k: {"name": g["name"], "revision": g["revision"],
                        "moderators": [m for m in g.get("moderators", []) if m in known],
                        "members": [m for m in g["members"] if m in known]} for k, g in groups.items()}
            if admin:
                accounts = known
            else:
                # Only the members of the groups this moderator manages, never the full user list.
                listed = {m for g in view.values() for m in g["members"]}
                accounts = {m: known[m] for m in listed}
            return {"accounts": accounts, "groups": view}
        books = [{"id": "personal", "editable": True, "entries": user.get("contacts", {})}]
        books.extend({"id": k, "name": g["name"], "editable": admin or member in g.get("moderators", []), "entries": g["entries"]}
                     for k, g in groups.items() if admin or member in g["members"])
        return {"books": books}

def directory_change(session, path, data):
    with USERS.lock, SETTINGS.lock:
        users = USERS._load()
        admin = device_admin(session, users)
        settings = SETTINGS._load()
        groups = settings.setdefault("groups", {})
        deleting = path.endswith("/delete")
        key = data.get("id")
        if key is not None and not book_key(key):
            raise ValueError
        if deleting and not key:
            raise ValueError
        member = request_account_id(session["u"], users[session["u"]])
        event = ""
        if path.startswith("/api/groups"):
            membership_only = path == "/api/groups/members"
            if membership_only and not key:
                raise ValueError
            if not admin and not (membership_only and member in groups.get(key, {}).get("moderators", [])):
                raise PermissionError
            if key and key not in groups:
                raise LookupError
            if key:
                current_revision(data, groups[key])
            if deleting:
                del groups[key]
            else:
                members = data.get("members")
                if not isinstance(members, list) or not all(book_key(m) for m in members):
                    raise ValueError
                names = active_accounts(users)
                active = set(names)
                if not set(members) <= active:
                    raise ValueError
                if not key and len(groups) >= MAX_GROUPS:
                    raise DirectoryLimit(f"สร้างกลุ่มได้สูงสุด {MAX_GROUPS} กลุ่ม")
                key = key or secrets.token_hex(16)
                group = groups.setdefault(key, {"entries": {}, "revision": 0})
                old = set(group.get("members", []))
                old_mods = set(group.get("moderators", []))
                if membership_only:
                    # Moderators keep or drop members they can see, and add standard users by
                    # typed username. Members they cannot see (administrators) are preserved.
                    if not {"id", "revision", "members"} <= set(data) <= {"id", "revision", "members", "add"}:
                        raise PermissionError
                    visible = set(moderator_visible(users))
                    shown = old & visible
                    if not set(members) <= shown or not (old_mods & shown) <= set(members):
                        raise PermissionError
                    add = data.get("add", [])
                    if not isinstance(add, list) or len(add) > MAX_GROUP_ADDS or not all(isinstance(n, str) for n in add):
                        raise ValueError
                    added = set()
                    for typed in add:
                        name = typed.strip().lower()
                        target = users.get(name) if valid_username(name) else None
                        # Same reply for unknown, pending and administrator accounts.
                        if not target or target.get("pending") or account_role(target) != "user":
                            raise DirectoryInputError(MEMBER_NOT_FOUND.format(typed.strip()[:32]))
                        added.add(request_account_id(name, target))
                    members = sorted(set(members) | added | ((old & active) - visible))
                    mods = old_mods & active
                else:
                    if not book_text(data.get("name"), 80):
                        raise ValueError
                    moderators = data.get("moderators", sorted(old_mods.intersection(members)))
                    if not isinstance(moderators, list) or not all(book_key(m) and m in members for m in moderators):
                        raise ValueError
                    mods = set(moderators)
                    group["name"] = data["name"].strip()
                new = set(members)
                label = lambda ids: sorted(names.get(i, i) for i in ids)
                event = (f" members added={label(new-old)} removed={label(old-new)}"
                         f" moderators added={label(mods-old_mods)} removed={label(old_mods-mods)}")
                group.update(members=sorted(new), moderators=sorted(mods), revision=group["revision"] + 1)
            SETTINGS._save(settings)
        else:
            book = data.get("book")
            personal = book == "personal"
            if personal:
                entries = users[session["u"]].setdefault("contacts", {})
            else:
                if not book_key(book):
                    raise ValueError
                if not admin and member not in groups.get(book, {}).get("moderators", []):
                    raise PermissionError
                if book not in groups:
                    raise LookupError
                entries = groups[book]["entries"]
                event = f" group={book}"
            if key and key not in entries:
                raise LookupError
            if key:
                current_revision(data, entries[key])
            if deleting:
                del entries[key]
            else:
                if not book_text(data.get("name"), 100) or not book_text(data.get("device_id"), 100):
                    raise ValueError
                if not key and len(entries) >= MAX_BOOK_ENTRIES:
                    raise DirectoryLimit(f"สมุดรายชื่อนี้มีครบ {MAX_BOOK_ENTRIES} รายชื่อแล้ว")
                key = key or secrets.token_hex(16)
                entries[key] ={"name": data["name"].strip(), "device_id": data["device_id"].strip(),
                                "revision": entries.get(key, {}).get("revision", 0) + 1}
            if personal:
                USERS._save(users)
            else:
                groups[book]["revision"] += 1
                SETTINGS._save(settings)
        return key, event

def list_devices(session, *, mine=False):
    inventory = read_devices()
    records = DEVICE_METADATA.all()
    users = USERS.all()
    admin = device_admin(session, users) and not mine
    visible = []
    requests = []
    def append_requests(meta, device_id, unresolved=False):
        for name, account_id in meta.get("requests", {}).items():
            if (admin or name == session["u"]) and name in users and request_account_id(name, users[name]) == account_id:
                ticket = {"id": device_id, "username": name, "revision": meta["revision"] if admin else 0}
                if admin and unresolved:
                    ticket["unresolved"] = True
                requests.append(ticket)

    for device in inventory["devices"]:
        meta = records.get(device["device_key"], {})
        owner = device_owner(meta, users)
        if not owner:
            append_requests(meta, device["id"])
        if admin or owner == session["u"]:
            visible.append(dict(device, owner=owner, name=meta.get("name", ""),
                                note=meta.get("note", device.get("note") or ""), revision=meta.get("revision", 0)))
    for meta in records.values():
        if "unresolved_id" in meta:
            append_requests(meta, meta["unresolved_id"], unresolved=True)
    requests.sort(key=lambda ticket: (str(ticket["id"]), ticket["username"]))
    result = {"devices": visible, "requests": requests, "require_approval": SETTINGS.all().get("device_approval", True)}
    if admin:
        result["owners"] = sorted(users)
        if inventory.get("note"):
            result["note"] = inventory["note"]
    return result

class DeviceRevisionConflict(Exception):
    pass

class TooManyClaims(Exception):
    pass

MAX_PENDING_CLAIMS = 10

def drop_device_requests(name, account_id):
    """Remove a deleted account's device requests, including unresolved claim records."""
    def drop(records):
        for key in list(records):
            meta = records[key]
            requests = meta.get("requests", {})
            if requests.get(name) != account_id:
                continue
            del requests[name]
            if "unresolved_id" in meta and not requests:
                del records[key]
            else:
                if not requests:
                    meta.pop("requests", None)
                meta["revision"] = meta.get("revision", 0) + 1
    DEVICE_METADATA.update(drop)

def request_device(session, data, review):
    if not isinstance(data, dict) or not isinstance(data.get("id"), str) or not 0 < len(data["id"]) <= 100:
        raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
    device_id = data["id"].strip()
    if not device_id:
        raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
    matches = [d for d in read_devices()["devices"] if str(d["id"]) == device_id]
    device = matches[0] if len(matches) == 1 else None
    with DEVICE_METADATA.lock, USERS.lock, SETTINGS.lock:
        records = DEVICE_METADATA._load()
        users = USERS._load()
        admin = device_admin(session, users)
        if review and not admin:
            raise PermissionError
        key = device["device_key"] if device else None
        unavailable = not device or bool(device_owner(records.get(key, {}), users))
        if review and data.get("unresolved") is True:
            key = unresolved_claim_key(data.get("username"), device_id)
            if key not in records or data.get("decision") != "reject":
                raise DeviceRevisionConflict
        elif unavailable:
            if admin:
                raise LookupError
            # Show the same pending receipt in My devices even for unavailable IDs.
            # This queue entry can be dismissed, but never grants ownership.
            key = unresolved_claim_key(session["u"], device_id)
        elif not review:
            records.pop(unresolved_claim_key(session["u"], device_id), None)
        meta = records.setdefault(key, {"revision": 0})
        requests = meta.setdefault("requests", {})
        if unavailable and not review:
            meta["unresolved_id"] = device_id
        if review:
            if not admin:
                raise PermissionError
            name = data.get("username")
            if (not isinstance(name, str) or name not in users or name not in requests
                    or requests[name] != request_account_id(name, users[name]) or data.get("revision") != meta["revision"]):
                raise DeviceRevisionConflict
            if data.get("decision") not in ("approve", "reject"):
                raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
            approved = data["decision"] == "approve"
            del requests[name]
            state = "approved" if approved else "rejected"
        else:
            name = session["u"]
            approved = admin or (not unavailable and not SETTINGS._load().get("device_approval", True)
                                 and recently_registered(device.get("created_at")))
            account_id = request_account_id(name, users[name])
            if not approved and requests.get(name) == account_id:
                return "pending"
            if not approved and not admin and sum(
                    record.get("requests", {}).get(name) == account_id for record in records.values()
            ) >= MAX_PENDING_CLAIMS:
                # Keeps one account from flooding the admin approval queue.
                raise TooManyClaims
            requests[name] = account_id
            state = "added" if approved else "pending"
        if approved:
            meta.update(owner=name, owner_id=users[name].get("account_id"))
            meta.pop("requests", None)
        meta["revision"] += 1
        if review and "unresolved_id" in meta and not requests:
            del records[key]
        DEVICE_METADATA._save(records)
        return state

def edit_device(session, data):
    if not isinstance(data, dict) or not isinstance(data.get("device_key"), str):
        raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
    if type(data.get("revision")) is not int or not any(k in data for k in ("name", "note", "owner")):
        raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
    for field, limit in (("name", 100), ("note", 300), ("owner", 32)):
        if field in data and (not isinstance(data[field], str) or len(data[field]) > limit):
            raise ValueError("ข้อมูลอุปกรณ์ไม่ถูกต้อง")
    key = data["device_key"]
    if not any(d["device_key"] == key for d in read_devices()["devices"]):
        raise LookupError

    def save(records):
        users = USERS.all()
        admin = device_admin(session, users)
        meta = records.get(key, {})
        old_owner = device_owner(meta, users)
        if not admin and old_owner != session["u"]:
            raise LookupError
        if "owner" in data and not admin:
            raise PermissionError
        if meta.get("revision", 0) != data["revision"]:
            raise DeviceRevisionConflict
        if "owner" in data:
            owner = data["owner"]
            if owner and owner not in users:
                raise ValueError("ไม่พบผู้ใช้")
            if owner:
                meta.pop("requests", None)
            meta.update(owner=owner, owner_id=users[owner].get("account_id") if owner else None)
        for field in ("name", "note"):
            if field in data:
                meta[field] = data[field].strip()
        meta["revision"] = data["revision"] + 1
        records[key] = meta
        return old_owner, device_owner(meta, users)

    return DEVICE_METADATA.update(save)

# ---------------------------------------------------------------- pages

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "index.html"), encoding="utf-8") as _fh:
    INDEX_PAGE = _fh.read()

AUTH_CSS = """
:root{color-scheme:light;--bg:#f7f8fa;--card:#fff;--ink:#22262c;--muted:#58616c;--line:#dfe2e6;--soft:#f1f3f5;--orange:#F6821F;--onorange:#231609;--focus:#0051C3;--bad:#ab3030;--badbg:#fcecec;--qr:#fff}
:root[data-theme="dark"]{color-scheme:dark;--bg:#17191c;--card:#202326;--ink:#f3f4f5;--muted:#b2b8bf;--line:#3b4046;--soft:#2a2d32;--focus:#89baff;--bad:#ffaaaa;--badbg:#492c30}
*{box-sizing:border-box}body{margin:0;min-height:100dvh;padding:24px 16px;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:14px/1.6 system-ui,"Segoe UI","Noto Sans Thai","Leelawadee UI",sans-serif}
.lang{gap:8px;display:flex;justify-content:flex-end;margin-bottom:10px}.lang select{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:5px 9px}main{width:min(100%,425px)}.brand{display:flex;align-items:center;gap:10px;justify-content:center;margin-bottom:20px;font-size:23px;letter-spacing:-.6px}.brand svg{width:34px;height:34px;color:var(--orange)}.brand small{font-size:13px;color:var(--muted);border-left:1px solid var(--line);padding-left:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:clamp(20px,5vw,32px)}h1{font-size:24px;margin:0}p.sub,.hint,small{color:var(--muted)}p.sub{margin:3px 0 18px}.err{padding:9px 12px;margin:10px 0;color:var(--bad);background:var(--badbg);border-radius:6px}
label{display:block;font-weight:600;margin:14px 0 5px}input,button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:9px 11px}input{width:100%;min-width:0}button{cursor:pointer;font-weight:600}.submit{width:100%;margin-top:22px;background:var(--orange);color:var(--onorange);border-color:var(--orange)}:focus-visible{outline:2px solid var(--focus);outline-offset:2px}.password,.secret{display:flex;gap:6px}.password button,.secret button{font-size:13px;flex:none}
.remember{display:flex;align-items:center;gap:8px}.remember input{width:18px;height:18px;min-height:0}
.restore{border-top:1px solid var(--line);margin-top:20px;padding-top:14px}.restore summary{cursor:pointer;font-weight:600}.restore .hint{margin:10px 0}.hint{display:block;font-size:13px;margin:4px 0}.qr{padding:12px;width:fit-content;max-width:100%;background:var(--qr);border:1px solid var(--line);border-radius:8px;margin:12px auto}.qr svg{display:block;max-width:100%;height:auto}.secret{align-items:center;padding:8px;background:var(--soft);border-radius:6px}.secret code{flex:1;overflow-wrap:anywhere;min-width:0}.otp{letter-spacing:.18em}ol{padding-left:22px}li{margin:5px 0}
@media(max-width:650px){input,.lang select{font-size:16px}input,button,.lang select{min-height:44px}}
"""

def auth_page(title, sub, inner, error="", *, english_title, english_sub):
    errors = {
        SIGNUP_PENDING: "This account is waiting for administrator approval.",
        SIGNUP_CLOSED: "Registration is closed for this signup method.",
        SIGNUP_CODE_INVALID: "The organization code is invalid, expired or revoked.",
        SIGNUP_LIMIT: "Too many registration attempts. Try again later.",
        LINK_ERROR: "This link is invalid, expired or already used.",
        MAIL_UNAVAILABLE: "Email delivery is unavailable. Contact your administrator.",
        'มีชื่อผู้ใช้นี้แล้ว': 'This username is already taken.',
        'รหัสผ่านต้องยาวอย่างน้อย 10 ตัวอักษร': 'The password must have at least 10 characters.',
        'ชื่อผู้ใช้ต้องยาว 3–32 ตัว ใช้ได้เฉพาะ a-z 0-9 . _ -': 'Use 3–32 lowercase letters, digits, periods, underscores or hyphens.',
        'ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาที': 'Too many attempts. Please wait 15 minutes.',
        'ลองผิดหลายครั้งเกินไป บัญชีหรือ IP นี้ถูกล็อก 15 นาที': 'Too many attempts. This account or IP address is locked for 15 minutes.',
        'Setup token ไม่ถูกต้อง': 'Incorrect setup token.',
        'รหัสผ่านทั้งสองช่องไม่ตรงกัน': 'The passwords do not match.',
        'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง': 'Incorrect username or password.',
        OTP_LOGIN_ERROR: 'Incorrect username or code.',
        'รหัส 2FA ไม่ถูกต้องหรือหมดอายุ': 'The 2FA code is incorrect or has expired.',
        'รหัสไม่ถูกต้อง ตรวจว่าเวลาบนมือถือตรง แล้วลองใหม่': 'Incorrect code. Check the time on your phone and try again.',
    }
    err = f'<div class="err" role="alert" data-en="{html.escape(errors.get(error, error), quote=True)}">{html.escape(error)}</div>' if error else ""
    script = """<script>
const selector = document.getElementById('language');
const key = 'rustdesk.console.language';
let lang = 'th';
try { if (localStorage.getItem(key) === 'en') lang = 'en'; } catch {}
const labels = Array.from(document.querySelectorAll('[data-en]'), el => ({
  el, thai: el.textContent, english: el.dataset.en
}));
const passwords = [];
function updatePassword(input, button) {
  const hidden = input.type === 'password';
  button.textContent = lang === 'en' ? (hidden ? 'Show' : 'Hide') : (hidden ? 'แสดง' : 'ซ่อน');
  button.setAttribute('aria-label', lang === 'en' ? (hidden ? 'Show password' : 'Hide password') : (hidden ? 'แสดงรหัสผ่าน' : 'ซ่อนรหัสผ่าน'));
}
document.querySelectorAll('input[type=password]').forEach(input => {
  const wrap = document.createElement('div'), button = document.createElement('button');
  wrap.className = 'password'; input.before(wrap); wrap.append(input, button);
  button.type = 'button';
  button.onclick = () => {
    input.type = input.type === 'password' ? 'text' : 'password';
    updatePassword(input, button);
  };
  passwords.push([input, button]);
});
function applyLanguage() {
  document.documentElement.lang = selector.value = lang;
  for (const {el, thai, english} of labels) el.textContent = lang === 'en' ? english : thai;
  passwords.forEach(([input,button]) => updatePassword(input,button));
  document.title = document.querySelector('h1').textContent + ' · RustDesk';
}
selector.onchange = () => {
  lang = selector.value;
  try { localStorage.setItem(key,lang); } catch {}
  applyLanguage();
};
applyLanguage();
const copy = document.querySelector('[data-copy]');
if(copy) copy.onclick = async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector('code').textContent);
    copy.textContent = lang === 'en' ? 'Copied ✓' : 'คัดลอกแล้ว ✓';
  } catch { copy.textContent = lang === 'en' ? 'Copy failed' : 'คัดลอกไม่สำเร็จ'; }
};
const otp=document.querySelector('form[action="/enroll"] input[name=otp]');
if(otp)otp.oninput=()=>{if(/^[0-9]{6}$/.test(otp.value))otp.form.requestSubmit()};
</script>"""
    mark = """<svg aria-hidden="true" viewBox="0 0 24 24"><path fill="currentColor" d="M2 6a3 3 0 0 1 3-3h16v11H8l-6 5z"/><path fill="currentColor" opacity=".65" d="M10 16h12v3a2 2 0 0 1-2 2h-6l-4-3z"/><path fill="none" stroke="var(--onorange)" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M6 8h10m-4-3 4 3-4 3"/></svg>"""
    theme_script = """<script>
(() => {
  const key = "rustdesk.console.theme";
  const system = matchMedia("(prefers-color-scheme: dark)");
  let preference = "system";
  try { preference = localStorage.getItem(key) || "system"; } catch {}
  if (!["system", "light", "dark"].includes(preference)) preference = "system";
  function apply() {
    document.documentElement.dataset.theme = preference === "system"
      ? (system.matches ? "dark" : "light") : preference;
  }
  apply();
  system.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", () => {
    const control = document.getElementById("theme");
    control.value = preference;
    control.addEventListener("change", () => {
      preference = control.value;
      try { localStorage.setItem(key, preference); } catch {}
      apply();
    });
  });
})();
</script>"""
    return (f'<!doctype html><html lang="th"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{html.escape(title)} · RustDesk</title>{theme_script}<style>{AUTH_CSS}</style></head>'
            f'<body><main><div class="lang"><select id="theme" aria-label="ธีม / Theme"><option value="system" data-en="System theme">ตามระบบ</option><option value="light" data-en="Light">สว่าง</option><option value="dark" data-en="Dark">มืด</option></select><select id="language" aria-label="ภาษา / Language"><option value="th" lang="th">ไทย</option><option value="en" lang="en">English</option></select></div><div class="brand">{mark}<b>RustDesk</b><small data-en="Console">คอนโซล</small></div>'
            f'<section class="card"><h1 data-en="{html.escape(english_title, quote=True)}">{html.escape(title)}</h1><p class="sub" data-en="{html.escape(english_sub, quote=True)}">{sub}</p>'
            f'{err}{inner}</section></main>{script}</body></html>')

def mail_page(path, *, token="", error="", done=False):
    titles = {"forgot": ("ลืมรหัสผ่านหรือเข้าแอป 2FA ไม่ได้", "Forgot password or lost your authenticator?"),
              "verify-email": ("ยืนยันอีเมลกู้คืน", "Verify recovery email"),
              "recover": ("กู้คืนบัญชี", "Recover account")}
    title, english_title = titles[path]
    if done:
        th, en = {"forgot": (MAIL_SENT, "If these details match a verified account, we will email a recovery link."),
                  "verify-email": ("ยืนยันอีเมลแล้ว กรุณาเข้าสู่ระบบ", "Email verified. Please sign in."),
                  "recover": ("ตั้งรหัสผ่านใหม่แล้ว กรุณาเข้าสู่ระบบ", "Password reset. Please sign in.")}[path]
        return auth_page(title, th, BACK_TO_LOGIN, english_title=english_title, english_sub=en)
    if path == "forgot":
        th, en = "กรอกชื่อผู้ใช้และอีเมลกู้คืนที่ยืนยันไว้", "Enter your username and verified recovery email."
        fields = """<label for="u" data-en="Username">ชื่อผู้ใช้</label><input id="u" name="username" autocomplete="username" maxlength="32" required>
<label for="e" data-en="Verified email">อีเมลที่ยืนยันแล้ว</label><input id="e" type="email" name="email" maxlength="254" autocomplete="email" required>"""
        button, english_button = "ส่งลิงก์กู้คืน", "Send recovery link"
    else:
        fields = f'<input type="hidden" id="mailtoken" name="token" value="{html.escape(token, quote=True)}">'
        if path == "verify-email":
            th, en = "กดยืนยันเพื่อใช้อีเมลนี้กู้คืนบัญชี", "Confirm to use this mailbox for account recovery."
            button, english_button = "ยืนยันอีเมล", "Verify email"
        else:
            th, en = "ตั้งรหัสผ่านใหม่เพื่อออกจากระบบบนอุปกรณ์เดิมทั้งหมด", "Set a new password and sign out all existing sessions."
            fields += f"""<label for="p" data-en="New password (at least {MIN_PASSWORD} characters)">รหัสผ่านใหม่ (อย่างน้อย {MIN_PASSWORD} ตัว)</label><input id="p" name="password" type="password" minlength="{MIN_PASSWORD}" autocomplete="new-password" required>
<label for="p2" data-en="Confirm password">ยืนยันรหัสผ่าน</label><input id="p2" name="password2" type="password" autocomplete="new-password" required>
<label><input type="checkbox" name="replace_2fa" value="yes" style="width:auto;min-height:0"> <span data-en="I lost my authenticator. Remove its current 2FA setup.">ฉันเข้าแอปยืนยันตัวตนเดิมไม่ได้ ต้องการรีเซ็ต 2FA</span></label>
<small data-en="Leave unchecked to keep your authenticator. Administrators who reset 2FA must enroll again at sign-in.">เว้นว่างเพื่อใช้แอปเดิม หากผู้ดูแลรีเซ็ต 2FA ต้องผูกแอปใหม่เมื่อเข้าสู่ระบบ</small>"""
            button, english_button = "บันทึกรหัสผ่านใหม่", "Reset password"
    inner = (f'<form action="/{path}" method="post">{fields}<button class="submit" data-en="{english_button}">'
             f'{button}</button></form>' + BACK_TO_LOGIN)
    if path != "forgot":
        inner += """<script>
const mailToken = document.getElementById('mailtoken');
if(location.hash.length > 1){
  mailToken.value = location.hash.slice(1);
  history.replaceState(null, '', location.pathname);
}
</script>"""
    return auth_page(title, th, inner, error, english_title=english_title, english_sub=en)


def signup_form(error="", result=None):
    title, en_title = "สมัครบัญชีผู้ใช้", "Create a standard account"
    policy = registration_policy(SETTINGS.all())
    if result is not None:
        sub, en_sub = ((SIGNUP_PENDING, "Your request is waiting for administrator approval.") if result
                       else ("บัญชีได้รับอนุมัติแล้ว เข้าสู่ระบบได้ทันที", "Your account is approved. You can sign in now."))
        inner = BACK_TO_LOGIN
        if totp_required("user"):
            inner = ('<p class="hint" data-en="Install an authenticator app (such as Google Authenticator or Microsoft Authenticator). '
                     'You will link it when you first sign in.">ติดตั้งแอป Authenticator (เช่น Google Authenticator หรือ Microsoft Authenticator) '
                     'ไว้ก่อน ระบบจะให้ผูกแอปเมื่อเข้าสู่ระบบครั้งแรก</p>' + inner)
        return auth_page(title, sub, inner, english_title=en_title, english_sub=en_sub)
    if not (policy["manual"] or policy["codes"]):
        return auth_page(title, SIGNUP_CLOSED, BACK_TO_LOGIN, english_title=en_title, english_sub="Registration is closed.")
    if totp_required("user"):
        # Shown above the form so applicants have an authenticator ready.
        notice = ('<p class="hint" data-en="This server requires an authenticator app (2FA) for every account. '
                  'You will scan a QR code before you first use the console.">เซิร์ฟเวอร์นี้บังคับใช้แอป Authenticator (2FA) ทุกบัญชี '
                  'ระบบจะให้สแกน QR ก่อนใช้งานครั้งแรก</p>')
    else:
        notice = ""
    if policy["manual"] and not policy["require_approval"]:
        sub, en_sub = "สมัครบัญชีทั่วไปแล้วเข้าสู่ระบบได้ทันที", "Create a standard account and sign in immediately."
    elif policy["manual"] and policy["codes"]:
        sub, en_sub = "เว้นรหัสองค์กรว่างเพื่อขออนุมัติ หรือใช้รหัสเพื่อสมัครได้ทันที", "Request approval or enter an organization code for immediate access."
    elif policy["codes"]:
        sub, en_sub = "ต้องใช้รหัสสมัครจากองค์กร", "An organization code is required."
    else:
        sub, en_sub = "ผู้ดูแลจะตรวจสอบคำขอก่อนใช้งาน", "An administrator must approve your request before you can sign in."
    fields = notice + f"""<form method="post" action="/signup">
<label for="u" data-en="Username">ชื่อผู้ใช้</label><input id="u" name="username" pattern="[a-z0-9._\\-]{{3,32}}" minlength="3" maxlength="32" required autocomplete="username"><small data-en="Use 3–32 lowercase letters, digits, dots, underscores or hyphens.">ใช้ a–z, 0–9, จุด, ขีดล่าง หรือขีดกลาง 3–32 ตัว</small>
<label for="p" data-en="Password (at least {MIN_PASSWORD} characters)">รหัสผ่าน (อย่างน้อย {MIN_PASSWORD} ตัว)</label><input id="p" type="password" name="password" minlength="{MIN_PASSWORD}" required autocomplete="new-password">
<label for="p2" data-en="Confirm password">ยืนยันรหัสผ่าน</label><input id="p2" type="password" name="password2" required autocomplete="new-password">"""
    if policy["codes"]:
        required = "" if policy["manual"] else "required"
        fields += f'<label for="c" data-en="Organization security code">รหัสสมัครขององค์กร</label><input id="c" name="code" type="password" autocomplete="off" maxlength="128" {required}>'
    fields += '<button class="submit" data-en="Create account">สมัครบัญชี</button></form>' + BACK_TO_LOGIN
    return auth_page(title, sub, fields, error, english_title=en_title, english_sub=en_sub)


def reset_form(error="", done=False):
    title, en_title = "ตั้งรหัสผ่านใหม่ด้วยแอป Authenticator", "Reset password with your authenticator"
    if done:
        return auth_page(title, "ตั้งรหัสผ่านใหม่แล้ว กรุณาเข้าสู่ระบบ", BACK_TO_LOGIN,
                         english_title=en_title, english_sub="Password reset. Please sign in.")
    inner = f"""<form method="post" action="/reset">
<label for="u" data-en="Username">ชื่อผู้ใช้</label><input id="u" name="username" autocomplete="username" maxlength="32" required autofocus>
<label for="o" data-en="Authenticator code">รหัส 6 หลักจากแอป Authenticator</label>
<input id="o" class="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{{6,7}}" required>
<label for="p" data-en="New password (at least {MIN_PASSWORD} characters)">รหัสผ่านใหม่ (อย่างน้อย {MIN_PASSWORD} ตัว)</label><input id="p" name="password" type="password" minlength="{MIN_PASSWORD}" autocomplete="new-password" required>
<label for="p2" data-en="Confirm password">ยืนยันรหัสผ่าน</label><input id="p2" name="password2" type="password" autocomplete="new-password" required>
<small class="hint" data-en="For standard users who linked an authenticator. Administrators: ask another administrator.">สำหรับผู้ใช้ทั่วไปที่ผูกแอป Authenticator แล้ว ผู้ดูแลระบบให้ติดต่อผู้ดูแลคนอื่น</small>
<button class="submit" data-en="Set new password">ตั้งรหัสผ่านใหม่</button></form>""" + BACK_TO_LOGIN
    return auth_page(title, "ใช้รหัสจากแอปยืนยันตัวตนแทนรหัสผ่านเดิม", inner, error,
                     english_title=en_title, english_sub="Use the code from your authenticator instead of your old password.")

def login_form(error=""):
    forgot = ('<p><a href="/reset" data-en="Forgot password? Use your authenticator">ลืมรหัสผ่าน? ใช้แอป Authenticator</a></p>')
    if mail_configured():
        forgot += '<p><a href="/forgot" data-en="Lost your authenticator? Recover by email">เข้าแอป 2FA ไม่ได้? กู้คืนทางอีเมล</a></p>'
    inner = """<form method="post" action="/login">
<label for="u" data-en="Username">ชื่อผู้ใช้</label><input id="u" name="username" autocomplete="username" required autofocus>
<label for="p" data-en="Password">รหัสผ่าน</label><input id="p" name="password" type="password" autocomplete="current-password">
<label for="o" data-en="Authenticator code">รหัส 6 หลักจากแอป Authenticator</label>
<input id="o" class="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" aria-describedby="otphelp">
<small class="hint" id="otphelp" data-en="Standard users: enter either your password or the authenticator code. Administrators: enter both.">ผู้ใช้ทั่วไป: กรอกรหัสผ่าน หรือรหัส 6 หลักจากแอป อย่างใดอย่างหนึ่ง · ผู้ดูแลระบบ: กรอกทั้งสองช่อง</small>
<button class="submit" data-en="Sign in">เข้าสู่ระบบ</button></form>""" + forgot
    settings = SETTINGS.all()
    days = remember_policy(settings)
    if any(days.values()):
        def duration(n, english):
            if not n:
                return "off" if english else "ปิด"
            return f"{n} day" + ("s" if n != 1 else "") if english else f"{n} วัน"
        th = f'ผู้ใช้ทั่วไป {duration(days["user"], False)} · ผู้ดูแล {duration(days["admin"], False)}'
        en = f'Standard users: {duration(days["user"], True)} · Administrators: {duration(days["admin"], True)}'
        option = ('<label class="remember"><input type="checkbox" name="remember" value="yes" aria-describedby="remember-days">'
                  '<span data-en="Keep me signed in on this device">ให้ฉันอยู่ในระบบบนเครื่องนี้</span></label>'
                  f'<small class="hint" id="remember-days" data-en="{en}">{th}</small>')
        inner = inner.replace('<button class="submit"', option + '<button class="submit"', 1)
    policy = registration_policy(settings)
    if policy["manual"] or policy["codes"]:
        inner += '<p><a href="/signup" data-en="Create an account">สมัครบัญชีผู้ใช้</a></p>'
    name = server_name()
    return auth_page("เข้าสู่ระบบ", f"เข้าสู่คอนโซล RustDesk ของ {html.escape(name)}", inner, error,
                     english_title="Sign in", english_sub=f"Sign in to the {name} RustDesk console.")

BACKUP_JS = r"""
const BackupFile = (() => {
  const utf8 = new TextEncoder();
  const magic = utf8.encode("RDCB01\n");
  const limit = 8 * 1024 * 1024;
  async function key(passphrase, salt, usage) {
    const material = await crypto.subtle.importKey("raw", utf8.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({name:"PBKDF2", hash:"SHA-256", salt, iterations:600000},
      material, {name:"AES-GCM",length:256}, false, [usage]);
  }
  async function download(snapshot, passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = utf8.encode(JSON.stringify(snapshot));
    if (plaintext.length > limit) throw Error("BACKUP_SIZE");
    const cipher = await crypto.subtle.encrypt({name:"AES-GCM",iv}, await key(passphrase,salt,"encrypt"),plaintext);
    const file = new Blob([magic,salt,iv,cipher],{type:"application/octet-stream"});
    const url = URL.createObjectURL(file), link = document.createElement("a");
    link.href=url; link.download="rustdesk-console-"+new Date().toISOString().slice(0,10)+".rdbackup";
    link.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  async function open(file, passphrase) {
    const start = magic.length;
    if (!file || file.size > limit + start + 44 || file.size < start + 44) throw Error("BACKUP_FILE");
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (!magic.every((value,i)=>bytes[i]===value)) throw Error("BACKUP_FILE");
    const salt=bytes.subarray(start,start+16),iv=bytes.subarray(start+16,start+28);
    const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv}, await key(passphrase,salt,"decrypt"),bytes.subarray(start+28));
    return new TextDecoder("utf-8",{fatal:true}).decode(plain);
  }
  return {download,open};
})();
"""

RESTORE_UI = r"""
<details class="restore"><summary data-en="Recover from backup">กู้คืนจากไฟล์สำรอง</summary>
<p class="hint" data-en="Restore accounts, policies, groups, address books and device assignments. Then sign in with a restored administrator account and its authenticator. Restore RustDesk data and deployment settings separately and issue new signup codes.">กู้คืนบัญชี นโยบาย กลุ่ม สมุดรายชื่อ และเจ้าของอุปกรณ์ แล้วเข้าสู่ระบบด้วยบัญชีผู้ดูแลและแอปยืนยันตัวตนจากชุดสำรอง กู้ข้อมูล RustDesk และการตั้งค่าติดตั้งแยกต่างหาก และออกรหัสสมัครองค์กรใหม่</p>
<form id="restoreForm">
<label for="rt" data-en="Setup token">โทเคนตั้งค่าระบบ</label><input id="rt" type="password" autocomplete="off" required>
<label for="rf" data-en="Encrypted backup file">ไฟล์สำรองที่เข้ารหัส</label><input id="rf" type="file" accept=".rdbackup" required>
<label for="rp" data-en="Backup passphrase">รหัสผ่านไฟล์สำรอง</label><input id="rp" type="password" autocomplete="off" required>
<p id="restoreError" class="err" role="alert" hidden></p>
<button class="submit" data-en="Restore console">กู้คืนคอนโซล</button></form></details>
<script>
document.getElementById("restoreForm").onsubmit=async event=>{
  event.preventDefault();
  const form=event.currentTarget, btn=form.querySelector(".submit"), error=document.getElementById("restoreError");
  if(btn.disabled)return;
  btn.disabled=true;error.hidden=true;
  const t=(th,en)=>document.documentElement.lang==="en"?en:th;
  try{
    if(!window.crypto?.subtle)throw Error(t("ต้องใช้ HTTPS หรือ localhost","Use HTTPS or localhost."));
    let snapshot;
    try{snapshot=await BackupFile.open(document.getElementById("rf").files[0],document.getElementById("rp").value)}
    catch{throw Error(t("เปิดไฟล์ไม่ได้ กรุณาตรวจไฟล์และรหัสผ่านไฟล์สำรอง","Cannot open backup. Check the file and its passphrase."))}
    const response=await fetch("/setup/restore",{method:"POST",headers:{"Content-Type":"application/json","X-Setup-Token":encodeURIComponent(document.getElementById("rt").value)},
      body:snapshot});
    if(!response.ok){
      if(response.status===403)throw Error(t("โทเคนตั้งค่าไม่ถูกต้อง","Incorrect setup token."));
      if(response.status===429)throw Error(t("ลองบ่อยเกินไป กรุณารอ 15 นาที","Too many attempts. Wait 15 minutes."));
      if(response.status===409)throw Error(t("ระบบนี้มีบัญชีแล้ว กู้คืนได้เฉพาะการตั้งค่าครั้งแรก","Recovery is only available before the first account is created."));
      throw Error(t("กู้คืนไม่สำเร็จ กรุณาตรวจสอบไฟล์สำรอง","Restore failed. Check the backup file."));
    }
    location.replace("/login");
  }catch(err){error.textContent=err.message;error.hidden=false}
  finally{btn.disabled=false}
};
</script>
"""

def setup_form(error=""):
    inner = f"""<form method="post" action="/setup">
<label for="t" data-en="Setup token">โทเคนตั้งค่าระบบ</label><input id="t" name="token" required autocomplete="off" aria-describedby="tokenhelp">
<small id="tokenhelp" data-en="Enter the SETUP_TOKEN from your .env file.">ใช้ค่า SETUP_TOKEN ในไฟล์ .env</small>
<label for="u" data-en="Administrator username">ชื่อผู้ใช้ผู้ดูแล</label><input id="u" name="username" required pattern="[a-z0-9._\\-]{{3,32}}" autocomplete="username" aria-describedby="userhelp">
<small id="userhelp" data-en="Use 3–32 lowercase letters, digits, periods, underscores or hyphens.">ใช้ a–z, 0–9, จุด, ขีดล่าง หรือขีดกลาง 3–32 ตัว</small>
<label for="p" data-en="Password (at least {MIN_PASSWORD} characters)">รหัสผ่าน (อย่างน้อย {MIN_PASSWORD} ตัว)</label><input id="p" name="password" type="password" minlength="{MIN_PASSWORD}" required autocomplete="new-password">
<label for="p2" data-en="Confirm password">ยืนยันรหัสผ่าน</label><input id="p2" name="password2" type="password" minlength="{MIN_PASSWORD}" required autocomplete="new-password">
<button class="submit" data-en="Create administrator">สร้างบัญชีผู้ดูแล</button></form>"""
    inner += "<script>" + BACKUP_JS + "</script>" + RESTORE_UI
    return auth_page("ตั้งค่าครั้งแรก", "สร้างบัญชีผู้ดูแลคนแรกสำหรับเซิร์ฟเวอร์นี้", inner, error,
                     english_title="Initial setup", english_sub="Create the first administrator account for this server.")

def enroll_form(username, secret, error=""):
    uri = otpauth_uri(username, secret)
    svg = qr_svg(uri)
    qr = f'<div class="qr">{svg}</div>' if svg else ""
    inner = f"""<ol><li data-en="Open your authenticator and choose Add account.">เปิดแอป Authenticator แล้วเลือกเพิ่มบัญชี</li>
<li data-en="Scan the QR code or enter the secret below in the app.">สแกน QR หรือคัดลอกรหัสด้านล่างไปกรอกในแอป</li><li data-en="Enter the six-digit code from the app to confirm.">กรอกรหัส 6 หลักจากแอปเพื่อยืนยัน</li></ol>
{qr}<div class="secret"><code>{html.escape(secret)}</code><button type="button" data-copy data-en="Copy">คัดลอก</button></div>
<form method="post" action="/enroll"><label for="o" data-en="Six-digit verification code">รหัสยืนยัน 6 หลัก</label>
<input id="o" class="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required pattern="[0-9 ]{{6,7}}" aria-describedby="otphint">
<small id="otphint" data-en="The form submits when you enter all six digits.">ระบบจะยืนยันอัตโนมัติเมื่อกรอกครบ 6 หลัก</small>
<button class="submit" data-en="Verify and enable 2FA">ยืนยันและเปิดใช้ 2FA</button></form>"""
    return auth_page("ตั้งค่า 2FA", f"ผูกแอป Authenticator กับบัญชี <b>{html.escape(username)}</b>", inner, error,
                     english_title="Set up 2FA", english_sub=f"Link an authenticator to the account {username}.")


# ---------------------------------------------------------------- http handler

# Direct integrations use the same handlers and session checks as the dashboard.
# Keys ending in ? are optional. GET arguments are query parameters.
SHARED_API = {
    "POST /api/profile/avatar": {"avatar": "integer 1–30, signed-in account only"},
    "GET /api/address-book": {},
    "POST /api/address-book": {"book": "personal or editable group ID", "name": "display name", "device_id": "RustDesk ID", "id?": "entry ID for edit", "revision?": "required for edit"},
    "POST /api/address-book/delete": {"book": "personal or editable group ID", "id": "entry ID", "revision": "integer"},
    "GET /api/docs": {"lang?": "th | en (default th)", "role?": "guide edition; defaults to signed-in role"},
    "GET /api/config": {},
    "GET /api/devices": {"scope?": "mine to list only your own devices and requests"},
    "POST /api/devices/request": {"id": "RustDesk ID string"},
    "GET /api/recovery-email": {},
    "POST /api/password": {"current": "string", "new": "string"},
    "POST /api/recovery-email": {"email": "string", "current": "string", "otp?": "string, required when 2FA is enabled"},
    "POST /api/devices": {"device_key": "string", "revision": "integer", "name?": "string", "note?": "string"},
}
GROUP_MOD_API = {
    "GET /api/groups": {},
    "POST /api/groups/members": {"id": "managed group ID", "revision": "integer",
                                 "members": "account IDs from GET /api/groups to keep, including every moderator",
                                 "add?": "array of up to 20 standard-user usernames to add"},
}
ADMIN_API = {
    "POST /api/groups": {"name": "group name", "members": "array of account IDs from GET /api/groups", "moderators?": "subset of members", "id?": "group ID for edit", "revision?": "required for edit"},
    "POST /api/groups/delete": {"id": "group ID", "revision": "integer"},
    "GET /api/status": {},
    "GET /api/logs": {"name?": "hbbs | hbbr", "tail?": "integer, 10–2000"},
    "GET /api/audit": {},
    "GET /api/approvals": {},
    "GET /api/users": {},
    "GET /api/login-policy": {},
    "POST /api/login-policy": {"user": "integer days 0–30", "admin": "integer days 0–7"},
    "GET /api/device-policy": {},
    "GET /api/registration": {},
    "GET /api/signup-codes": {},
    "POST /api/devices/review": {"id": "RustDesk ID string", "username": "string", "revision": "integer", "decision": "approve | reject", "unresolved?": "copy from request; dismissal only"},
    "POST /api/action": {"name": "hbbs | hbbr", "action": "start | stop | restart"},
    "POST /api/device-policy": {"require_approval": "boolean"},
    "POST /api/server-name": {"name": "string"},
    "POST /api/backup": {"current": "string", "otp": "fresh 2FA code; response contains unencrypted backup data"},
    "POST /api/registration": {"manual": "boolean", "codes": "boolean", "require_approval": "boolean"},
    "POST /api/signup-codes": {"label": "string", "expires": "future Unix timestamp in seconds or null"},
    "POST /api/signup-codes/rename": {"id": "string", "label": "string"},
    "POST /api/signup-codes/revoke": {"id": "string"},
    "POST /api/signup-codes/delete": {"id": "string"},
    "POST /api/users": {"username": "string", "password": "string", "role?": "user | admin"},
    "POST /api/users/approve": {"username": "string", "account_id": "string from GET /api/users"},
    "POST /api/users/delete": {"username": "string"},
    "POST /api/users/promote": {"username": "string"},
    "POST /api/users/demote": {"username": "string"},
    "POST /api/users/reset-2fa": {"username": "string"},
    "POST /api/users/set-password": {"username": "another account", "password": "new password, at least 10 characters",
                                     "otp": "fresh 2FA code of the signed-in administrator"},
}


GUIDES = {
    "user": [
        {
            "title": ["สมัครบัญชีและเข้าสู่ระบบ", "Register and sign in"],
            "steps": [
                ["จากหน้าเข้าสู่ระบบ เลือก “สมัครบัญชี” ตั้งชื่อผู้ใช้และรหัสผ่าน หากไม่มีลิงก์สมัคร ให้ติดต่อผู้ดูแลเพื่อขอบัญชี", "On the sign-in page, choose Create an account and choose a username and password. If the link is missing, ask an administrator for an account."],
                ["ถ้าองค์กรให้รหัสสมัคร ให้กรอกรหัสตอนสมัครเพื่อเปิดใช้บัญชีทั่วไปทันที หากสมัครโดยไม่มีรหัสและเห็นข้อความรออนุมัติ ให้รอผู้ดูแลอนุมัติแล้วกลับมาเข้าสู่ระบบ", "Enter your organization’s signup code during registration for immediate standard access. If you see a pending message after registering without a code, return to sign in after approval."],
                ["บนเครื่องส่วนตัว เลือก “ให้ฉันอยู่ในระบบบนเครื่องนี้” หากต้องการใช้ระยะเวลาที่แสดงสำหรับบทบาทของคุณ เมื่อออกจากระบบ เครื่องนั้นต้องเข้าสู่ระบบใหม่", "On a private device, select Keep me signed in on this device to use the duration shown for your role. Signing out ends access on that device."],
                ["ถ้าเซิร์ฟเวอร์ยังไม่เปิดระบบอีเมลกู้คืน ทุกบัญชีต้องผูกแอป Authenticator ก่อนใช้งานครั้งแรก ผู้ใช้ทั่วไปเข้าสู่ระบบด้วยรหัสผ่าน หรือรหัส 6 หลักจากแอป อย่างใดอย่างหนึ่งก็ได้", "If email recovery is not enabled on this server, every account must link an authenticator before first use. Standard users then sign in with either their password or the six-digit code from the app."],
                ["ลืมรหัสผ่าน: กด “ลืมรหัสผ่าน? ใช้แอป Authenticator” ที่หน้าเข้าสู่ระบบ กรอกชื่อผู้ใช้ รหัสจากแอป และรหัสผ่านใหม่ อุปกรณ์อื่นที่เข้าระบบอยู่จะถูกออกจากระบบ", "Forgot your password? On the sign-in page choose “Forgot password? Use your authenticator”, enter your username, the app code and a new password. Other signed-in devices are signed out."],
            ],
        },
        {
            "title": ["เชื่อมต่อ RustDesk กับเซิร์ฟเวอร์", "Connect a RustDesk client"],
            "steps": [
                ["เปิด “ตั้งค่า client” เลือก LAN เมื่ออยู่เครือข่ายเดียวกับเซิร์ฟเวอร์ หรืออินเทอร์เน็ตเมื่ออยู่นอกสำนักงานและผู้ดูแลเปิดให้เชื่อมต่อจากภายนอก เลือก Tailscale เฉพาะเมื่อเครื่องเชื่อมกับเครือข่าย Tailscale ขององค์กร", "In Client setup, choose LAN on the server’s local network or Internet when connecting from outside and the administrator has enabled public access. Choose Tailscale only when the device is on the organization’s Tailscale network."],
                ["กด “คัดลอก Server Config” หรือดาวน์โหลดไฟล์ .txt แล้วเปิดไฟล์และคัดลอกข้อความทั้งหมด ใน RustDesk ไปที่ Settings → Network → Unlock → Import Server Config วางข้อความแล้วกด Apply", "Choose Copy server config, or download the .txt file and copy its entire contents. In RustDesk, open Settings → Network → Unlock → Import Server Config, paste the text and select Apply."],
                ["ถ้าแอปไม่มีเมนูนำเข้า ให้กรอก ID server, Relay server และ Public Key ในหน้า Network เว้นช่อง API server สำหรับ OSS ตั้งค่าทั้งเครื่องควบคุมและเครื่องปลายทางโดยเลือกที่อยู่ซึ่งแต่ละเครื่องเข้าถึงได้", "For manual setup, enter the ID server, relay and public key in Network settings and leave the OSS API server field empty. Configure both devices with addresses each can reach."],
                ["หากยังเชื่อมไม่ได้ เปิดส่วนตรวจ DNS, พอร์ต และ Relay รันคำสั่งบนแต่ละเครื่อง วางผลและ Log ของช่วงที่เกิดปัญหา เทียบ Relay ที่ปรากฏกับค่าที่ตั้งไว้ แล้วตรวจรายงานก่อนคัดลอกให้ผู้ดูแล", "If the session fails, open Diagnose DNS, ports and relay. Run the check on each device, paste the results and the client log from that attempt, compare the relay addresses and review the report before sharing it."],
                ["เมื่อเครื่องลงทะเบียนกับเซิร์ฟเวอร์แล้ว ใช้ RustDesk ID ของเครื่องนั้นในหน้าอุปกรณ์ หากไม่มีแท็บเครือข่ายที่ต้องการ ให้ขอที่อยู่จากผู้ดูแล", "Once the device registers, use its RustDesk ID on the Devices page. If the required network tab is missing, ask the administrator for its address."],
            ],
            "route": "setup",
        },
        {
            "title": ["เพิ่มอุปกรณ์และติดตามคำขอ", "Add a device and track approval"],
            "steps": [
                ["เปิด “อุปกรณ์ของฉัน” → “เพิ่มอุปกรณ์” กรอก RustDesk ID ของเครื่องที่เชื่อมกับเซิร์ฟเวอร์นี้แล้ว", "Open My devices → Add device and enter the RustDesk ID of a device registered on this server."],
                ["เมื่อองค์กรกำหนดให้อนุมัติ คำขอจะอยู่ในรายการรออนุมัติ กลับมาเปิดหน้านี้หลังผู้ดูแลพิจารณา เมื่ออนุมัติแล้วเครื่องจะปรากฏในรายการของคุณ", "If approval is required, the request appears under Pending device requests. Reopen the page after review. Approved devices appear in your device list."],
                ["ในโหมดเพิ่มทันที ให้ส่ง ID หลังเชื่อมต่อครั้งแรกภายใน {minutes} นาที เครื่องที่ลงทะเบียนนานกว่านั้นจะรอผู้ดูแลตรวจสอบ", "In immediate mode, submit the ID within {minutes} minutes of first registration. Older devices require administrator review."],
            ],
            "route": "devices",
        },
        {
            "title": ["ค้นหา เปลี่ยนชื่อ และคัดลอก ID", "Find, rename and copy a device ID"],
            "steps": [
                ["ค้นหาเครื่องด้วยชื่อ ID หรือ IP แล้วกดชื่อเครื่องหรือ “แก้ไข” เพื่อแก้ชื่อที่แสดงและหมายเหตุ กดบันทึก", "Search by name, ID or IP. Select the device name or Edit, update the display name and note, then save."],
                ["กด “คัดลอก ID” ที่เครื่องที่ต้องการ แล้วนำไปวางในแอป RustDesk เพื่อเริ่มเชื่อมต่อ การเปลี่ยนชื่อในคอนโซลมีผลเฉพาะชื่อในรายการนี้", "Select Copy ID beside the intended device and paste it into RustDesk to start a connection. A console rename updates the display name in this list."],
                ["IP เป็นค่าล่าสุดที่เซิร์ฟเวอร์พบ หากต้องการทราบว่าเชื่อมต่อได้หรือไม่ ให้ลองจากแอป RustDesk", "The IP is the last one observed by the server. Use the RustDesk client to check whether the device is reachable."],
            ],
            "route": "devices",
        },
        {
            "title": ["ดูแลรหัสผ่านและกู้คืนบัญชี", "Protect and recover your account"],
            "steps": [
                ["ในเมนูชื่อผู้ใช้ เลือก “เปลี่ยนรหัสผ่าน” เพื่อกำหนดรหัสใหม่ หรือ “เปิดใช้ 2FA” แล้วสแกน QR ด้วยแอปยืนยันตัวตนและกรอกรหัสหกหลัก", "In the account menu, use Change password to set a new password. To enable 2FA, select Enable 2FA, scan the QR code with your authenticator and enter its six-digit code."],
                ["เลือก “อีเมลกู้คืนบัญชี” กรอกอีเมล รหัสผ่านปัจจุบัน และรหัส 2FA หากเปิดใช้ จากนั้นเปิดอีเมลและยืนยันที่อยู่ หากส่งไม่ได้ ให้ผู้ดูแลตรวจการตั้งค่าอีเมล", "Select Recovery email. Enter the address, current password and a fresh 2FA code if enabled, then confirm the address through the email. If sending is unavailable, ask the administrator to check mail delivery."],
                ["หากลืมรหัสผ่านหรือทำมือถือหาย เปิดหน้ากู้คืนจากหน้าเข้าสู่ระบบ กรอกชื่อผู้ใช้และอีเมลที่ยืนยันแล้ว เปิดลิงก์ภายใน 15 นาที ตั้งรหัสผ่านใหม่ และเลือกรีเซ็ต 2FA หากเข้าแอปเดิมไม่ได้", "If you forget your password or lose your phone, open recovery from the sign-in page. Supply your username and verified email. Open the link within 15 minutes, set a new password and choose to reset 2FA if you lost your authenticator."],
            ],
        },
        {
            "title": ["บันทึกเครื่องที่ติดต่อบ่อย", "Save frequently used devices"],
            "steps": [
                ["เปิดสมุดรายชื่อ เลือกสมุดส่วนตัว กดเพิ่มรายชื่อ แล้วกรอกชื่อที่จำได้และ RustDesk ID", "Open Address book, select your personal book and choose Add contact. Enter a recognizable name and the RustDesk ID."],
                ["เลือกสมุดกลุ่มเพื่อดูรายชื่อที่ผู้ดูแลแชร์ ค้นหาชื่อหรือ ID แล้วกดคัดลอก ID เพื่อนำไปวางใน RustDesk การเชื่อมต่อยังต้องผ่านการอนุญาตของเครื่องปลายทาง", "Select a group book to see contacts shared by an administrator. Search by name or ID and copy the ID into RustDesk. Remote access still requires the target device’s authorization."],
            ], "route": "addressbook",
        },
        {
            "title": ["จัดการสมาชิกในฐานะผู้ดูแลกลุ่ม", "Manage members as a group moderator"],
            "steps": [
                ["เมื่อแอดมินแต่งตั้งคุณแล้ว เปิด กลุ่มผู้ใช้ → จัดการสมาชิก เลือกกลุ่มที่ต้องการ นำสมาชิกทั่วไปออกจากรายการ หรือพิมพ์ชื่อผู้ใช้ที่ต้องการเพิ่ม แล้วบันทึก สมาชิกที่เพิ่มจะเปิดสมุดกลุ่มได้ทันที", "After an administrator appoints you, open User groups, find the group and choose Manage members. Remove regular members from the list or type the usernames to add, then save. New members can then open the shared book."],
                ["ขอชื่อผู้ใช้จากเพื่อนร่วมทีมโดยตรง ระบบไม่แสดงรายชื่อผู้ใช้ทั้งหมด และเพิ่มได้เฉพาะผู้ใช้ทั่วไป", "Ask teammates for their usernames. The console does not list every account, and only standard users can be added."],
                ["เปิด สมุดรายชื่อ แล้วเลือกกลุ่มนั้นเพื่อเพิ่มหรือแก้รายชื่อ หากต้องการเปลี่ยนผู้ดูแลกลุ่ม เปลี่ยนชื่อกลุ่ม หรือลบกลุ่ม ให้ติดต่อแอดมิน", "In Address book, select that group to add or edit contacts. Ask an administrator to change moderators, rename the group or delete it."],
            ],
        },
    ],
    "admin": [
        {
            "title": ["ตรวจสุขภาพบริการและอ่าน Log", "Check service health and logs"],
            "steps": [
                ["เริ่มที่ “ภาพรวม” ตรวจสถานะ hbbs และ hbbr รวมถึงเวลาที่เริ่มทำงานและจำนวนครั้งที่รีสตาร์ต", "Open Overview and check the status, uptime and restart count for hbbs and hbbr."],
                ["เปิด Log เลือกบริการและจำนวนบรรทัด กรองด้วยคำค้นหรือระดับ INFO, WARN, ERROR เปิดรีเฟรชอัตโนมัติเพื่อติดตามข้อความใหม่ หรือดาวน์โหลดข้อความเพื่อตรวจต่อ", "Open Logs, choose a service and line count, then filter by text or INFO, WARN or ERROR. Enable auto-refresh to follow new entries or download the output for further review."],
                ["เมื่อต้องจัดการบริการ กลับไปที่การ์ดของบริการในภาพรวม เลือก Start, Restart หรือ Stop ตรวจชื่อบริการก่อนยืนยัน แล้วตรวจสถานะอีกครั้ง", "To operate a service, return to its Overview card and choose Start, Restart or Stop. Check the service name before confirming, then verify its status."],
            ],
            "route": "logs",
        },
        {
            "title": ["สร้างบัญชี อนุมัติ และเปลี่ยนบทบาท", "Create, approve and change accounts"],
            "steps": [
                ["เปิด “บัญชีผู้ใช้” เลือก “เพิ่มบัญชี” เพื่อสร้างบัญชี หรือกดอนุมัติในแถวของผู้สมัครที่รออยู่ ตรวจชื่อผู้ใช้ก่อนยืนยัน", "Open Users and choose Add account to create an account, or approve a pending signup in its row. Verify the username before confirming."],
                ["ใช้เมนูของบัญชีเป้าหมายเพื่อเลื่อนเป็นผู้ดูแลหรือลดเป็นผู้ใช้ทั่วไป ระบบป้องกันการเปลี่ยนบทบาทของบัญชีที่คุณกำลังใช้ ผู้ที่ได้สิทธิ์ผู้ดูแลต้องผ่าน 2FA ก่อนเข้าคอนโซล", "Use the target account’s menu to promote or demote it. Your own role is protected while signed in. An administrator must complete 2FA before entering the console."],
                ["ไปที่ ตั้งค่าเซิร์ฟเวอร์ → การเข้าสู่ระบบ เพื่อกำหนดจำนวนวันที่จดจำเครื่องแยกตามบทบาท การลดวันใช้กับเซสชันที่จดจำไว้แล้ว", "In Server settings → Sign-in settings, set remembered sign-in durations separately for each role. A shorter duration applies to existing remembered sessions."],
                ["ผู้ใช้ลืมรหัสผ่าน: เปิดเมนูของบัญชีนั้น → “ตั้งรหัสผ่านใหม่” กรอกหรือสุ่มรหัสผ่าน ยืนยันด้วยรหัส 2FA ของคุณ แล้วส่งรหัสให้ผู้ใช้ทางช่องทางที่ปลอดภัย ผู้ใช้จะถูกออกจากระบบทุกอุปกรณ์ แต่แอป 2FA เดิมยังใช้ได้", "If a user forgets their password, open that account’s menu → Set new password, type or generate one, confirm with your own 2FA code and share it over a safe channel. The user is signed out everywhere but keeps their 2FA app."],
                ["หากต้องรีเซ็ต 2FA หรือลบบัญชี ให้ตรวจชื่อเป้าหมายและอ่านข้อความยืนยันก่อนดำเนินการ ตรวจย้อนหลังได้ที่ “ประวัติการใช้งาน”", "For a 2FA reset or deletion, verify the target username and read the confirmation. Use Audit log to review the recorded action."],
            ],
            "route": "users",
        },
        {
            "title": ["ตั้งค่านโยบายสมัครและรหัสองค์กร", "Configure registration and signup codes"],
            "steps": [
                ["จากเมนูบัญชี เปิด “ตั้งค่าเซิร์ฟเวอร์” → “ตั้งค่าการสมัครบัญชี” เลือกว่าจะรับสมัครด้วยตนเอง ต้องรออนุมัติ หรือรับรหัสองค์กร ปิดทั้งสองช่องทางเมื่อต้องการปิดรับสมัคร", "Open Server settings → Registration settings from the account menu. Choose whether to allow manual signup, require approval or accept organization codes. Turn off both signup methods to close registration."],
                ["ในหน้า “รหัสสมัครองค์กร” สร้างรหัส ตั้งชื่อเล่นที่บอกทีม เลือกวันและเวลาหมดอายุหรือ “ไม่หมดอายุ” แล้วคัดลอกรหัสที่แสดงครั้งเดียวให้ผู้สมัคร", "In Signup codes, create a code, give it a team nickname, then choose an expiry date and time or Never expires. Copy the code while it is displayed and give it to the intended applicants."],
                ["รหัสเดียวใช้ได้หลายคน แก้ชื่อเล่นได้ภายหลัง ยกเลิกเพื่อหยุดรับสมัครด้วยรหัสนั้น หรือลบถาวรเพื่อนำออกจากรายการ บัญชีเดิมยังเข้าใช้งานได้", "A code can be reused. Rename it later, revoke it to stop new registrations or delete it permanently to remove the record. Existing accounts retain access."],
            ],
            "route": "codes",
        },
        {
            "title": ["กำหนดเจ้าของและอนุมัติอุปกรณ์", "Assign devices and review requests"],
            "steps": [
                ["เปิดเมนูบัญชี → ตั้งค่าเซิร์ฟเวอร์ → การเพิ่มอุปกรณ์ ค่าเริ่มต้นให้รออนุมัติ โหมดเพิ่มทันทีใช้กับเครื่องที่ยังไม่มีเจ้าของและเพิ่งลงทะเบียนภายใน {minutes} นาที คำขออื่นรอการตรวจสอบ", "Open the account menu → Server settings → Device enrollment. Approval is the default. Immediate enrollment applies to unassigned devices registered within the last {minutes} minutes. Other requests need review."],
                ["เปิด “อุปกรณ์ของฉัน” เพื่อเพิ่มเครื่องที่ยังไม่มีเจ้าของด้วย RustDesk ID และแก้ชื่อเครื่องของคุณเอง", "Open My devices to add an unassigned device by RustDesk ID and rename devices you own."],
                ["ในหน้า “จัดการอุปกรณ์ทั้งหมด” ตรวจ RustDesk ID และชื่อผู้ขอในรายการรออนุมัติ เลือกอนุมัติหรือปฏิเสธแล้วกดยืนยัน การอนุมัติทำให้ผู้ขอจัดการเครื่องนั้นได้", "In Manage all devices, check the RustDesk ID and requester under Pending device requests. Approve or reject, then confirm. Approval gives the requester management access to that device in the console."],
                ["หากต้องโอนหรือถอนการมอบหมาย กด “แก้ไข” ที่เครื่อง เลือกเจ้าของใหม่หรือ “ยังไม่มีเจ้าของ” แล้วบันทึก", "To transfer or unassign a device, select Edit on its row, choose the new owner or Unassigned, then save."],
            ],
            "route": "devices",
        },
        {
            "title": ["สำรองและกู้คืนการตั้งค่า", "Back up and restore settings"],
            "steps": [
                ["เปิดเมนูบัญชี → ตั้งค่าเซิร์ฟเวอร์ เพื่อเปลี่ยนชื่อที่แสดง หรือเลือกสำรองการตั้งค่า ยืนยันด้วยรหัสผ่านผู้ดูแลและรหัส 2FA ใหม่ ตั้งรหัสผ่านไฟล์อย่างน้อย 12 ตัวอักษร แล้วดาวน์โหลดไฟล์ .rdbackup", "Open Server settings to change the display name or choose Back up settings. Confirm your admin password and a fresh 2FA code, set a file passphrase of at least 12 characters and download the .rdbackup file."],
                ["ไฟล์เก็บรูปโปรไฟล์ บัญชีที่รออนุมัติ กลุ่ม สิทธิ์ผู้ดูแลกลุ่ม สมุดส่วนตัวและสมุดกลุ่ม คำขออุปกรณ์ และนโยบายสมัครบัญชี เพิ่มอุปกรณ์ และจดจำการเข้าสู่ระบบ", "The file includes profile pictures, pending accounts, groups and moderators, personal and shared address books, device requests, and the registration, enrollment and remembered sign-in policies."],
                ["เก็บรหัสผ่านแยกจากไฟล์ สำรองฐานข้อมูลอุปกรณ์และกุญแจเซิร์ฟเวอร์ RustDesk การตั้งค่า SMTP และ Log แยกต่างหาก", "Store the passphrase separately. Back up the RustDesk peer database, server keys, SMTP configuration and logs separately."],
                ["บนระบบใหม่ เปิด /setup ก่อนสร้างบัญชีแรก เลือกกู้คืนจากไฟล์สำรอง ใส่ setup token ของเครื่องปลายทาง เลือกไฟล์และกรอกรหัสผ่านไฟล์ จากนั้นเข้าสู่ระบบด้วยบัญชีที่กู้คืนและออกรหัสสมัครองค์กรใหม่", "On a fresh installation, visit /setup before creating the first account. Choose Recover from backup, supply the destination setup token, file and passphrase, then sign in with a restored account and issue new signup codes."],
            ],
        },
        {
            "title": ["ตรวจสอบกิจกรรมและกู้บัญชีผู้ดูแล", "Audit activity and recover admin access"],
            "steps": [
                ["เปิด “ประวัติการใช้งาน” แล้วกรองด้วยชื่อผู้ใช้หรือข้อความกิจกรรม เพื่อตรวจว่าใครดำเนินการและเมื่อใด", "Open Audit log and filter by username or action text to see who performed an operation and when."],
                ["ผูกอีเมลกู้คืนที่เข้าถึงได้ในเมนูบัญชี หากเสียทั้งรหัสผ่านและแอป 2FA ให้ใช้ลิงก์กู้คืนทางอีเมลที่ยืนยันแล้ว หลังรีเซ็ต 2FA ต้องผูกแอปอีกครั้งก่อนเข้าหน้าที่ผู้ดูแล", "Bind an accessible recovery mailbox in the account menu. If you lose both the password and authenticator, recover through your verified mailbox. After a 2FA reset, enroll an authenticator again before accessing admin pages."],
            ],
            "route": "audit",
        },
        {
            "title": ["สร้างกลุ่มและแชร์รายชื่อ", "Create a group and share contacts"],
            "steps": [
                ["เปิดกลุ่มผู้ใช้ กดสร้างกลุ่ม ตั้งชื่อและเลือกสมาชิกที่ต้องการ แล้วบันทึก", "Open User groups, choose Create group, name it and select the members."],
                ["เปิดสมุดรายชื่อ เลือกสมุดของกลุ่ม เพิ่มชื่อและ RustDesk ID สมาชิกค้นหาและคัดลอก ID ได้ แอดมินแต่งตั้งผู้ดูแลกลุ่มเพื่อแก้ไขสมุดและเพิ่มหรือนำสมาชิกทั่วไปออกได้", "In Address book, select the group and add display names and RustDesk IDs. Members can search and copy IDs. Administrators can appoint group moderators to edit shared contacts and add or remove regular members."],
                ["การลบกลุ่มจะลบสมุดของกลุ่มด้วย เครื่องและเจ้าของเดิมยังคงอยู่", "Deleting a group deletes its shared book. Devices retain their owners."],
            ], "route": "groups",
        },
    ],
}
TAILSCALE_GUIDE = {
    "id": "tailscale",
    "title": ["ติดตั้ง Tailscale และเชื่อมต่อ RustDesk", "Install Tailscale and connect RustDesk"],
    "steps": [
        ["เลือกวิธีนี้สำหรับเครื่องที่ต้องเข้าถึงเซิร์ฟเวอร์ผ่านเครือข่าย Tailscale ขององค์กร (tailnet) เครื่องที่เข้าถึงเซิร์ฟเวอร์ผ่าน LAN อยู่แล้วใช้แท็บ LAN ต่อได้", "Use this method on a device that needs the organization’s Tailscale network (tailnet) to reach the server. A device with a working LAN route can keep its LAN settings."],
        ["เปิดหน้าดาวน์โหลด Tailscale เลือกระบบของเครื่อง ติดตั้งแอปแล้วเปิด Log in บนมือถือให้อนุญาตการสร้าง VPN เมื่อระบบถาม บน Linux ทำตามขั้นตอนของดิสทริบิวชันในหน้าดาวน์โหลด", "Open the Tailscale download page, select the device’s operating system and install the app. Open it and sign in. On mobile, approve the VPN configuration when prompted. On Linux, follow the installation steps for your distribution."],
        ["ลงชื่อเข้าด้วยบัญชีที่องค์กรเชิญ เลือก tailnet ขององค์กรและเชื่อมต่อ หากเครื่องรออนุมัติ ให้ผู้ดูแล Tailscale อนุมัติเครื่อง ทำขั้นตอนนี้บนเครื่องควบคุมและเครื่องปลายทางแต่ละเครื่องที่ต้องใช้เส้นทางนี้", "Sign in with the identity invited by your organization, select its tailnet and connect. If the device is awaiting approval, contact the Tailscale administrator. Repeat on each controlling or remote device that needs this route."],
        ["ในคอนโซลเปิด ตั้งค่า client → Tailscale คัดลอก Server Config แล้วเปิด RustDesk → Settings → Network → Unlock → Import Server Config และกด Apply หากไม่มีแท็บ Tailscale ให้ขอที่อยู่เซิร์ฟเวอร์จากผู้ดูแล", "In the console, open Client setup → Tailscale and copy the server config. In RustDesk, open Settings → Network → Unlock → Import Server Config and apply. If the Tailscale tab is missing, ask the administrator for the server address."],
        ["ใส่ RustDesk ID ของเครื่องปลายทางในเครื่องควบคุม ให้ปลายทางอนุญาตและตรวจว่าเห็นหน้าจอ หากเชื่อมไม่ได้ ใช้ส่วนตรวจ DNS, พอร์ต และ Relay บนหน้าตั้งค่า client จากทั้งสองเครื่อง เทียบ relay_server ใน Log ของครั้งเดียวกันกับ Relay ใน Settings แล้วส่งรายงานที่ตรวจแล้วให้ผู้ดูแล", "On the controlling device, enter the remote device’s RustDesk ID. Authorize the connection and verify that its screen appears. If it fails, use the DNS, ports and relay checks in Client setup on both devices. Compare relay_server in the same attempt’s logs with the relay in Settings, then share the reviewed report."],
    ],
    "links": [{"url": "https://tailscale.com/download", "label": ["ดาวน์โหลด Tailscale", "Download Tailscale"]}],
    "route": "setup",
}

TAILSCALE_ADMIN_GUIDE = {
    "id": "tailscale-admin",
    "title": ["ตั้งค่า Tailscale บน Synology NAS", "Set up Tailscale on the Synology NAS"],
    "steps": [
        ["ใน DSM เปิด Package Center ค้นหา Tailscale ติดตั้งและเปิดแพ็กเกจ ลงชื่อเข้า tailnet ขององค์กร แล้วตรวจในหน้า Machines ของ Tailscale ว่า NAS เชื่อมต่อและได้รับอนุมัติแล้ว", "In DSM Package Center, find Tailscale, install and open the package, and sign in to the organization’s tailnet. In the Tailscale Machines page, verify the NAS is connected and approved."],
        ["คัดลอกชื่อ DNS เต็มของ NAS จาก Machines เมื่อใช้ MagicDNS หรือใช้ Tailscale IP ของ NAS กำหนดค่านี้ใน RUSTDESK_TAILSCALE_HOST ของคอนโซล เมื่อคอนโซลโหลดค่าใหม่ ตรวจว่าแท็บ Tailscale แสดง ID server และ Relay ของ NAS ถูกต้อง", "Copy the NAS’s full DNS name from Machines when using MagicDNS, or use its Tailscale IP. Set RUSTDESK_TAILSCALE_HOST in the console environment. After the console loads the new setting, verify the ID and relay addresses in the Tailscale tab."],
        ["ตรวจสิทธิ์ใน tailnet และไฟร์วอลล์ของ NAS ให้เครื่องที่ได้รับอนุญาตเข้าถึง TCP 21115–21117 และ UDP 21116 ของ NAS จากนั้นลองเปิดเซสชัน RustDesk จากเครื่องผู้ใช้ผ่าน Tailscale จริง", "Check tailnet access rules and the NAS firewall for authorized clients to reach TCP 21115–21117 and UDP 21116 on the NAS. Test an authorized RustDesk session from a client using the Tailscale route."],
    ],
    "links": [{"url": "https://tailscale.com/docs/integrations/synology", "label": ["คู่มือ Synology ของ Tailscale", "Tailscale’s Synology guide"]}],
}

API_GUIDE_TOPIC = {
    "title": ["เรียก API ด้วย AI หรือสคริปต์", "Use the API with AI or scripts"],
    "steps": [
        ["ในแท็บที่ล็อกอินอยู่ เรียก describe() เพื่อดูบัญชี บทบาท และรายการคำสั่งที่ใช้ได้ จากนั้นใช้ call() พร้อมชื่อคำสั่งและพารามิเตอร์ ตัวอย่างนี้อ่านรายการอุปกรณ์ตามสิทธิ์ของคุณ", "In a signed-in tab, call describe() to see the account, role and available operations. Use call() with an operation name and its arguments. The example reads the devices visible to your account."],
        ["ก่อนส่งคำสั่ง ให้อ่านคู่มือที่ documentation ใน GET /api/session แนะนำ เลือก lang=th หรือ lang=en ได้", "Before issuing a command, read the guide recommended in the documentation field of GET /api/session. Choose lang=th or lang=en."],
        ["ไคลเอนต์ HTTP ที่มีเซสชันแล้วเรียก GET /api/session เพื่อดูรายการคำสั่ง ส่งคำสั่ง POST เป็น JSON พร้อม Origin ของคอนโซล และ X-CSRF-Token จากเซสชัน เก็บโทเคนและคุกกี้ไว้ในโปรแกรมที่เรียก API", "An authenticated HTTP client can discover operations with GET /api/session. For POST, send JSON, the console Origin and the session’s X-CSRF-Token. Keep tokens and cookies inside the calling program."],
        ["เมื่อได้ 401 ให้เข้าสู่ระบบใหม่ เมื่อได้ 403 ให้ตรวจสิทธิ์และการยืนยันคำขอ หากแก้อุปกรณ์แล้วได้ 409 ให้โหลดรายการใหม่และตรวจการเปลี่ยนแปลงก่อนส่งอีกครั้ง", "For HTTP 401, sign in again. For 403, check permissions and request authentication. For a device edit returning 409, reload the list and review the latest changes before resubmitting."],
    ],
    "code": "const api = window.rustDeskConsole;\nconst { role, operations } = await api.describe();\nconst { topics } = await api.call(\"GET /api/docs\", { lang: document.documentElement.lang });\nconst { devices } = await api.call(\"GET /api/devices\", { scope: \"mine\" });",
}

DIRECTORY_API_TOPIC = {
    "title": ["อ่านสมุดรายชื่อและสิทธิ์กลุ่มผ่าน API", "Read address books and group permissions via the API"],
    "steps": [
        ["เรียก GET /api/address-book แล้วเลือกสมุดจาก books ตาม id โดย personal คือสมุดส่วนตัว ค่า editable ของแต่ละสมุดบอกว่าบัญชีนี้แก้รายชื่อได้หรือไม่", "Call GET /api/address-book and choose a book by id from books. The personal book has id personal. Each book’s editable flag tells you whether this account can change its contacts."],
        ["เมื่อเพิ่มรายชื่อ ส่ง book, name และ device_id ไปที่ POST /api/address-book หากแก้รายชื่อเดิม ให้ส่ง id ซึ่งเป็นคีย์ใน entries และ revision ของรายชื่อนั้นด้วย หากได้ 409 ให้อ่านสมุดอีกครั้งก่อนตัดสินใจแก้", "To add a contact, send book, name and device_id to POST /api/address-book. For an edit, also send the entry’s key from entries as id and its current revision. On 409, read the book again and review the change."],
        ["ถ้า describe() แสดง GET /api/groups จึงเรียกดู groups และ accounts ได้ การบันทึกผ่าน POST /api/groups/members ต้องส่ง id, revision และ members เป็นรหัสบัญชีจาก groups ที่ต้องการคงไว้ รวมผู้ดูแลกลุ่มเดิมทุกคน และส่ง add เป็นชื่อผู้ใช้ทั่วไปที่ต้องการเพิ่ม", "If describe() lists GET /api/groups, read groups and accounts from that endpoint; accounts lists only the members you can see. POST /api/groups/members takes the group id, revision, members (the visible account IDs to keep, including all existing moderators) and optionally add (standard-user usernames to add)."],
    ],
    "code": "const { books } = await window.rustDeskConsole.call(\"GET /api/address-book\");\nconsole.table(books.map(({ id, editable, entries }) => ({ id, editable, contacts: Object.keys(entries).length })));",
}


def guide_document(role, language):
    index = 0 if language == "th" else 1
    tailscale_topics = (TAILSCALE_GUIDE, TAILSCALE_ADMIN_GUIDE) if role == "admin" else (TAILSCALE_GUIDE,)
    topics = [{**topic, "title": topic["title"][index], "steps": [step[index].replace("{minutes}", str(CLAIM_WINDOW_MINUTES)) for step in topic["steps"]]}
              for topic in (*GUIDES[role], API_GUIDE_TOPIC, DIRECTORY_API_TOPIC, *tailscale_topics)]
    for topic in topics:
        if "links" in topic:
            topic["links"] = [{"url": link["url"], "label": link["label"][index]} for link in topic["links"]]
    return {"role": role, "lang": language, "topics": topics}


def has_managed_group(session):
    return session["role"] == "admin" or any(session["member_id"] in g.get("moderators", [])
            for g in SETTINGS.all().get("groups", {}).values())

def session_api(session):
    operations = SHARED_API.copy()
    if has_managed_group(session):
        operations.update(GROUP_MOD_API)
    if session["role"] == "admin":
        operations.update(ADMIN_API)
        operations["POST /api/devices"] = {**operations["POST /api/devices"], "owner?": "username or empty string"}
    return {"version": 1, "username": session["u"], "role": session["role"],
            "csrf": session["csrf"], "operations": operations,
            "documentation": {"href": "/api/docs", "web": "/#docs", "languages": ["th", "en"],
                              "roles": ["admin", "user"] if session["role"] == "admin" else ["user"],
                              "recommendation": "Read the relevant guide topic before choosing an operation. "
                                                "The guide defaults to your signed-in role and Thai. "
                                                "Use /api/docs?lang=en for English."}}


def session_fingerprint(session):
    # The signed per-session nonce also identifies cookies issued before revocation support.
    return hashlib.sha256(session["csrf"].encode()).hexdigest()

def revoke_session(session):
    def revoke(users):
        user = users.get(session["u"])
        if not user or user["sv"] != session["sv"]:
            return
        now = time.time()
        revoked = {key: expiry for key, expiry in user.get("revoked_sessions", {}).items() if expiry >= now}
        revoked[session_fingerprint(session)] = session["exp"]
        user["revoked_sessions"] = revoked
    USERS.update(revoke)

class RequestBodyError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status

def body_length(headers, limit):
    values = headers.get_all("Content-Length", [])
    if "Transfer-Encoding" in headers or len(values) > 1:
        raise RequestBodyError(400, "unsupported request framing")
    value = values[0].strip() if values else "0"
    if not re.fullmatch(r"[0-9]+", value):
        raise RequestBodyError(400, "invalid content length")
    digits = value.lstrip("0") or "0"
    if len(digits) > len(str(limit)) or int(digits) > limit:
        raise RequestBodyError(413, "request body too large")
    return int(digits)

class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 30
    server_version = "rustdesk-console"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (log_field(self.client_ip()), log_field(fmt % args)))

    def client_ip(self):
        # Only trust Cloudflare's header when the request came through the local tunnel.
        if self.client_address[0] in ("127.0.0.1", "::1"):
            return self.headers.get("Cf-Connecting-Ip") or self.client_address[0]
        return self.client_address[0]

    # -- cookies & responses
    def cookies(self):
        jar = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                jar[k] = v
        return jar

    def cookie_header(self, name, value, max_age):
        attrs = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Lax", f"Max-Age={max_age}"]
        if SECURE_COOKIES:
            attrs.append("Secure")
        return "; ".join(attrs)

    def security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")

    def send_body(self, status, ctype, body: bytes, cookies=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for c in cookies:
            self.send_header("Set-Cookie", self.cookie_header(*c))
        self.security_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, text, status=200, cookies=()):
        self.send_body(status, "text/html; charset=utf-8", text.encode(), cookies)

    def send_json(self, obj, status=200):
        self.send_body(status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode())

    def redirect(self, location, cookies=()):
        self.send_response(303)
        self.send_header("Location", location)
        for c in cookies:
            self.send_header("Set-Cookie", self.cookie_header(*c))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def read_body(self):
        try:
            body = self.rfile.read(self.body_size)
        except TimeoutError:
            raise RequestBodyError(408, "request body timeout") from None
        if len(body) != self.body_size:
            raise RequestBodyError(400, "incomplete request body")
        return body

    def read_form(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace")).items()}

    def same_origin(self):
        """Reject cross-site POSTs: the Origin (or Referer) must be this console."""
        origin = self.headers.get("Origin")
        if origin:
            return origin == PUBLIC_ORIGIN or origin == f"http://{self.headers.get('Host', '')}"
        ref = self.headers.get("Referer", "")
        return ref.startswith(PUBLIC_ORIGIN + "/") or ref.startswith(f"http://{self.headers.get('Host', '')}/")

    # -- sessions
    def new_session(self, user, kind, version, remember=None):
        now = time.time()
        age = SESSION_HOURS * 3600 if kind == "full" else 900
        payload = {"u": user, "k": kind, "sv": version, "csrf": secrets.token_urlsafe(24), "exp": now + age}
        if remember:
            payload["remember"] = remember
            if kind == "full":
                payload["exp"] = remember["since"] + remember["days"] * 86400
                age = max(0, int(payload["exp"] - now))
        return ("rdc_session", sign(payload), age)

    def session(self, kind="full"):
        s = unsign(self.cookies().get("rdc_session", ""))
        if not s or s.get("k") != kind:
            return None
        u = USERS.get(s["u"])
        if not u or u.get("pending") or u.get("sv") != s.get("sv"):
            return None  # user deleted or password changed since this session was made
        if session_fingerprint(s) in u.get("revoked_sessions", {}):
            return None
        role = account_role(u)
        if role not in ("admin", "user"):
            return None
        if kind == "full" and s.get("remember") and time.time() >= remembered_until(s["remember"], role, SETTINGS.all()):
            return None
        if kind == "full" and totp_required(role) and not u.get("totp_confirmed"):
            return None
        return dict(s, role=role, member_id=request_account_id(s["u"], u), totp_confirmed=u.get("totp_confirmed", False),
                    avatar=u.get("avatar", 0))

    def enrollment_account(self):
        session = self.session("enroll") or self.session()
        if not session:
            return None
        user = USERS.get(session["u"])
        if not user or user["sv"] != session["sv"] or user.get("totp_confirmed"):
            return None
        return session, user

    # -- GET
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        path = url.path
        if path in ("/forgot", "/verify-email", "/recover"):
            return self.send_html(mail_page(path[1:]))
        if path == "/reset":
            return self.send_html(reset_form()) if USERS.all() else self.redirect("/setup")
        if path == "/signup":
            return self.send_html(signup_form()) if USERS.all() else self.redirect("/setup")
        if path == "/healthz":
            return self.send_json({"ok": True})
        if path == "/logout":
            s = self.session() or self.session("enroll")
            if s:
                try:
                    revoke_session(s)
                except OSError:
                    return self.send_json({"error": "unable to complete sign-out"}, 503)
                audit(s["u"], "logout", self.client_ip())
            return self.redirect("/login", cookies=[("rdc_session", "", 0)])
        if path == "/setup":
            if USERS.all():
                return self.redirect("/login")
            return self.send_html(setup_form())
        if path == "/login":
            if not USERS.all():
                return self.redirect("/setup")
            if self.session():
                return self.redirect("/")
            return self.send_html(login_form())
        if path == "/enroll":
            account = self.enrollment_account()
            if not account:
                return self.redirect("/login")
            session, user = account
            return self.send_html(enroll_form(session["u"], user["totp"]))

        s = self.session()
        if path == "/":
            if not s:
                return self.redirect("/login")
            page = INDEX_PAGE.replace("__USER__", html.escape(s["u"])).replace("__CSRF__", s["csrf"])
            cache_id = hashlib.sha256(("approval-counts:" + s["csrf"]).encode()).hexdigest()[:32]
            page = page.replace("__APPROVAL_CACHE_ID__", cache_id)
            page = page.replace("__AVATAR_ID__", str(s["avatar"] if valid_avatar(s["avatar"]) else 0))
            page = page.replace("__CAN_MANAGE_GROUPS__", str(has_managed_group(s)).lower())
            page = page.replace("__ROLE__", s["role"]).replace("__CAN_ENROLL__", str(not s["totp_confirmed"]).lower())
            page = page.replace("__USER_TOTP_REQUIRED__", str(totp_required("user")).lower())
            page = page.replace("__BACKUP_JS__", BACKUP_JS).replace("__SERVER_NAME__", html.escape(server_name()))
            return self.send_html(page)
        if not s:
            return self.send_json({"error": "not signed in"}, 401)
        if path == "/api/session":
            return self.send_json(session_api(s))
        if path == "/api/recovery-email":
            user = USERS.get(s["u"])
            if not user or user["sv"] != s["sv"]:
                return self.send_json({"error": "not signed in"}, 401)
            return self.send_json({"email": user.get("email", ""), "totp": bool(user.get("totp_confirmed")),
                                   "available": mail_configured()})
        if s["role"] != "admin" and f"GET {path}" not in SHARED_API and f"GET {path}" not in GROUP_MOD_API:
            return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
        q = urllib.parse.parse_qs(url.query)
        try:
            if path in ("/api/groups", "/api/address-book"):
                return self.send_json(directory_get(s, path == "/api/groups"))
            if path == "/api/docs":
                role = q.get("role", [s["role"]])[0]
                language = q.get("lang", ["th"])[0]
                if role not in GUIDES or language not in ("th", "en"):
                    return self.send_json({"error": "Unsupported guide role or language"}, 400)
                if role == "admin" and s["role"] != "admin":
                    return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
                guide = guide_document(role, language)
                guide["operations"] = session_api(s)["operations"] if role == s["role"] else SHARED_API
                return self.send_json(guide)
            if path == "/api/approvals":
                accounts = sum(bool(u.get("pending")) for u in USERS.all().values())
                # Only consult the live inventory when stored device requests might be actionable.
                pending = any(record.get("requests") for record in DEVICE_METADATA.all().values())
                devices = len(list_devices(s)["requests"]) if pending else 0
                return self.send_json({"accounts": accounts, "devices": devices})
            if path == "/api/status":
                return self.send_json({"containers": [container_status(c) for c in CONTAINERS]})
            if path == "/api/logs":
                name = (q.get("name") or [""])[0]
                if name not in CONTAINERS:
                    return self.send_json({"error": "unknown container"}, 400)
                tail = max(10, min(int((q.get("tail") or ["300"])[0]), 2000))
                return self.send_json({"name": name, "logs": container_logs(name, tail)})
            if path == "/api/devices":
                scope = q.get("scope")
                if scope is not None and scope != ["mine"]:
                    return self.send_json({"error": "Invalid device scope"}, 400)
                return self.send_json(list_devices(s, mine=scope is not None))
            if path == "/api/config":
                return self.send_json({"key": read_key(), "public_host": PUBLIC_HOST,
                                       "tailscale_host": TAILSCALE_HOST, "lan_host": LAN_HOST})
            if path == "/api/audit":
                return self.send_json({"entries": read_audit()})
            if path == "/api/login-policy":
                return self.send_json(remember_policy(SETTINGS.all()))
            if path == "/api/device-policy":
                return self.send_json({"require_approval": SETTINGS.all().get("device_approval", True),
                                       "claim_window_minutes": CLAIM_WINDOW_MINUTES})
            if path == "/api/registration":
                return self.send_json(registration_policy(SETTINGS.all()))
            if path == "/api/signup-codes":
                settings = SETTINGS.all()
                return self.send_json({"codes": signup_code_list(settings), "enabled": registration_policy(settings)["codes"]})
            if path == "/api/users":
                users = [{"username": n, "role": account_role(u), "created": u.get("created"), "created_by": u.get("created_by"),
                          "totp": u.get("totp_confirmed", False), "me": n == s["u"], "pending": bool(u.get("pending")), "account_id": u.get("account_id"), "avatar": u.get("avatar", 0)}
                         for n, u in sorted(USERS.all().items())]
                return self.send_json({"users": users})
        except PermissionError:
            return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
        except Exception as exc:
            return self.send_json({"error": str(exc)}, 500)
        self.send_json({"error": "not found"}, 404)

    # -- POST
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            self.body_size = body_length(self.headers, BACKUP_LIMIT if path == "/setup/restore" else 8192)
            self.handle_post(path)
        except RequestBodyError as exc:
            self.close_connection = True
            self.send_json({"error": str(exc)}, exc.status)
        except Exception:
            # Last resort: answer instead of dropping the connection, without leaking details.
            self.log_error("unhandled error on POST %s", path)
            import traceback
            traceback.print_exc()
            self.close_connection = True
            try:
                self.send_json({"error": "internal error"}, 500)
            except OSError:
                pass

    def handle_post(self, path):
        if not self.same_origin():
            return self.send_json({"error": "cross-site request blocked"}, 403)
        if path == "/signup":
            if not USERS.all():
                return self.redirect("/setup")
            if not allow_mail_request(("signup", self.client_ip()), 12):
                return self.send_html(signup_form(SIGNUP_LIMIT), 429)
            form = self.read_form()
            if form.get("password") != form.get("password2"):
                return self.send_html(signup_form("รหัสผ่านทั้งสองช่องไม่ตรงกัน"), 400)
            name = form.get("username", "").strip().lower()
            try:
                pending = register_user(name, form.get("password", ""), form.get("code", "").strip())
            except ValueError as exc:
                return self.send_html(signup_form(str(exc)), 400)
            reason = "pending approval" if pending else ("approved by organization code" if form.get("code", "").strip() else "approved by open registration")
            audit(name, f"signup {reason}", self.client_ip())
            if not pending and totp_required("user"):
                # Set up the authenticator right away instead of at first sign-in.
                created = USERS.get(name)
                return self.redirect("/enroll", cookies=[self.new_session(name, "enroll", created["sv"])])
            return self.send_html(signup_form(result=pending), 201)
        if path == "/forgot":
            return self.request_recovery()
        if path == "/reset":
            return self.post_reset()
        if path in ("/verify-email", "/recover"):
            return self.finish_mail_link(path[1:])
        if path == "/setup/restore":
            return self.post_restore()
        if path == "/setup":
            return self.post_setup()
        if path == "/login":
            return self.post_login()
        if path == "/enroll":
            return self.post_enroll()

        s = self.session()
        if not s:
            return self.send_json({"error": "not signed in"}, 401)
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            return self.send_json({"error": "bad csrf token"}, 403)
        operation = f"POST {path}"
        if s["role"] != "admin" and operation not in SHARED_API and operation not in GROUP_MOD_API:
            return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
        try:
            data = json.loads(self.read_body() or b"{}")
        except (ValueError, RecursionError):
            return self.send_json({"error": "bad json"}, 400)
        # Every API operation takes a JSON object; handlers below rely on dict access.
        if not isinstance(data, dict):
            return self.send_json({"error": "bad json"}, 400)
        ip = self.client_ip()

        if path == "/api/profile/avatar":
            if set(data) != {"avatar"} or not valid_avatar(data["avatar"]):
                return self.send_json({"error": "เลือกรูปโปรไฟล์หมายเลข 1–30 / Select an avatar from 1–30"}, 400)
            with USERS.lock:
                users = USERS._load()
                user = users.get(s["u"])
                if not user or user["sv"] != s["sv"]:
                    return self.send_json({"error": "not signed in"}, 401)
                user["avatar"] = data["avatar"]
                USERS._save(users)
            audit(s["u"], "updated profile picture", ip)
            return self.send_json({"ok": True})

        if path in ("/api/groups", "/api/groups/members", "/api/groups/delete", "/api/address-book", "/api/address-book/delete"):
            typed = data.get("add") if path == "/api/groups/members" else None
            if isinstance(typed, list) and typed and s["role"] != "admin":
                # Each typed name is a lookup; limit how fast a moderator can probe usernames.
                if not all(allow_mail_request(("group-add", s["u"]), 30) for _ in typed[:MAX_GROUP_ADDS]):
                    audit(s["u"], "group member lookup rate-limited", ip)
                    return self.send_json({"error": "เพิ่มสมาชิกบ่อยเกินไป กรุณารอ 15 นาที"}, 429)
            try:
                key, detail = directory_change(s, path, data)
            except PermissionError:
                return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
            except LookupError:
                return self.send_json({"error": "ไม่พบรายการ"}, 404)
            except DeviceRevisionConflict:
                return self.send_json({"error": "รายการเปลี่ยนแล้ว กรุณาเปิดใหม่"}, 409)
            except DirectoryLimit as exc:
                return self.send_json({"error": str(exc)}, 409)
            except DirectoryInputError as exc:
                return self.send_json({"error": str(exc)}, 400)
            except ValueError:
                return self.send_json({"error": "ข้อมูลไม่ถูกต้อง"}, 400)
            audit(s["u"], f"{path} {key}{detail}", ip)
            return self.send_json({"ok": True, "id": key})
        if path == "/api/recovery-email":
            if not isinstance(data, dict) or any(not isinstance(data.get(k, ""), str) for k in ("email", "current", "otp")):
                return self.send_json({"error": "bad json"}, 400)
            return self.set_recovery_email(s, data)
        if path in ("/api/registration", "/api/signup-codes", "/api/signup-codes/revoke",
                    "/api/signup-codes/rename", "/api/signup-codes/delete"):
            if not isinstance(data, dict):
                return self.send_json({"error": "bad json"}, 400)
            try:
                with USERS.lock:
                    actor = USERS._load().get(s["u"])
                    if not actor or actor["sv"] != s["sv"] or account_role(actor) != "admin":
                        return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
                    if path == "/api/registration":
                        if set(data) != {"manual", "codes", "require_approval"} or any(type(v) is not bool for v in data.values()):
                            return self.send_json({"error": "bad policy"}, 400)
                        SETTINGS.update(lambda settings: settings.update(registration=data))
                        result, event = {"ok": True}, f"registration policy manual={data['manual']} codes={data['codes']}"
                    elif path == "/api/signup-codes":
                        code, identifier = new_signup_code(data, s["u"])
                        result, event = {"code": code}, f"create signup code {identifier}"
                    else:
                        identifier = data.get("id")
                        action = path.rsplit("/", 1)[1]
                        def update_code(settings):
                            codes = settings.get("signup_codes", {})
                            if not isinstance(identifier, str) or identifier not in codes:
                                raise ValueError("ไม่พบรหัสสมัคร")
                            if action == "delete":
                                del codes[identifier]
                            elif action == "rename":
                                codes[identifier]["label"] = signup_code_label(data.get("label"))
                            else:
                                codes[identifier]["revoked"] = True
                        SETTINGS.update(update_code)
                        result, event = {"ok": True}, f"{action} signup code {identifier}"
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            audit(s["u"], event, ip)
            return self.send_json(result)
        if path == "/api/login-policy":
            if not valid_remember_days(data):
                return self.send_json({"error": "invalid remember duration"}, 400)
            with USERS.lock:
                actor = USERS._load().get(s["u"])
                if not actor or actor["sv"] != s["sv"] or account_role(actor) != "admin":
                    return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
                SETTINGS.update(lambda settings: save_remember_policy(settings, data))
            audit(s["u"], f"remember login days user={data['user']} admin={data['admin']}", ip)
            return self.send_json({"ok": True})
        if path == "/api/device-policy":
            if not isinstance(data, dict) or type(data.get("require_approval")) is not bool:
                return self.send_json({"error": "bad policy"}, 400)
            with USERS.lock:
                actor = USERS._load().get(s["u"])
                if not actor or actor["sv"] != s["sv"] or account_role(actor) != "admin":
                    return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
                SETTINGS.update(lambda settings: settings.update(device_approval=data["require_approval"]))
            audit(s["u"], f"device approval policy {data['require_approval']}", ip)
            return self.send_json({"ok": True})
        if path == "/api/server-name":
            try:
                name = clean_server_name(data.get("name") if isinstance(data, dict) else None)
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            SETTINGS.update(lambda settings: settings.update(server_name=name))
            audit(s["u"], "rename console server", ip)
            return self.send_json({"ok": True})
        if path == "/api/backup":
            key = "backup:" + s["u"]
            if locked(key):
                return self.send_json({"error": "ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาที"}, 429)
            if not isinstance(data, dict):
                return self.send_json({"error": "bad json"}, 400)
            try:
                snapshot = backup_snapshot(s, data.get("current"), data.get("otp"))
            except PermissionError:
                record_failure(key)
                return self.send_json({"error": MAIL_AUTH_ERROR}, 403)
            clear_failures(key)
            audit(s["u"], "export console settings backup", ip)
            return self.send_json(snapshot)
        if path in ("/api/devices", "/api/devices/request", "/api/devices/review"):
            try:
                if path != "/api/devices":
                    review = path.endswith("/review")
                    if not review and not allow_mail_request(("device-claim", s["u"]), 10):
                        audit(s["u"], "device claim rate-limited", ip)
                        return self.send_json({"error": "ขอเพิ่มอุปกรณ์บ่อยเกินไป กรุณารอ 15 นาที"}, 429)
                    state = request_device(s, data, review)
                    name = data["username"] if review else s["u"]
                    audit(s["u"], f"device {data['id'].strip()} {state} for {name}", ip)
                    return self.send_json({"ok": True, "state": state})
                old_owner, new_owner = edit_device(s, data)
            except PermissionError:
                return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
            except TooManyClaims:
                audit(s["u"], "device claim refused (too many pending requests)", ip)
                return self.send_json({"error": f"มีคำขอเพิ่มอุปกรณ์รออนุมัติครบ {MAX_PENDING_CLAIMS} รายการแล้ว กรุณารอผู้ดูแลพิจารณา"}, 429)
            except LookupError:
                if path == "/api/devices/request":
                    audit(s["u"], "device claim unavailable", ip)
                return self.send_json({"error": "ไม่พบอุปกรณ์"}, 404)
            except DeviceRevisionConflict:
                return self.send_json({"error": "ข้อมูลเปลี่ยนแล้ว กรุณาเปิดรายการใหม่"}, 409)
            except ValueError as exc:
                if path == "/api/devices/request":
                    audit(s["u"], "device claim invalid", ip)
                return self.send_json({"error": str(exc)}, 400)
            except OSError:
                return self.send_json({"error": "บันทึกอุปกรณ์ไม่สำเร็จ"}, 500)
            event = f"edit device {data['device_key']}"
            if old_owner != new_owner:
                event += f" owner {old_owner or '-'} -> {new_owner or '-'}"
            audit(s["u"], event, ip)
            return self.send_json({"ok": True})
        if path == "/api/action":
            name, action = data.get("name"), data.get("action")
            if name not in CONTAINERS or action not in ACTIONS:
                return self.send_json({"error": "not allowed"}, 400)
            status, _, body = docker("POST", f"/containers/{name}/{action}", timeout=90)
            ok = status in (204, 304)
            audit(s["u"], f"{action} {name} -> {status}", ip)
            return self.send_json({"ok": ok, "status": status,
                                   "detail": "" if ok else body.decode("utf-8", "replace")[:300]},
                                  200 if ok else 502)

        if path == "/api/users":
            if any(not isinstance(data.get(k, ""), str) for k in ("username", "password", "role")):
                return self.send_json({"error": "bad json"}, 400)
            try:
                create_user((data.get("username") or "").strip().lower(), data.get("password") or "", s["u"], data.get("role", "user"))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            audit(s["u"], f"create user {data.get('username')}", ip)
            return self.send_json({"ok": True})

        if path in ("/api/users/approve", "/api/users/promote", "/api/users/demote", "/api/users/delete"):
            name = data.get("username") if isinstance(data, dict) else None
            if not isinstance(name, str) or not valid_username(name):
                return self.send_json({"error": "ไม่พบผู้ใช้"}, 400)
            action = path.rsplit("/", 1)[1]
            if name == s["u"]:
                if action == "delete":
                    return self.send_json({"error": "ลบบัญชีของตัวเองไม่ได้"}, 400)
                return self.send_json({"error": "เปลี่ยนบทบาทของตัวเองไม่ได้"}, 403)

            deleted = []

            def change_account(users):
                # Recheck under the same lock so two admins cannot remove each other's access.
                actor = users.get(s["u"])
                if not actor or actor["sv"] != s["sv"] or account_role(actor) != "admin":
                    raise PermissionError
                user = users.get(name)
                if user is None:
                    raise ValueError("ไม่พบผู้ใช้")
                if action == "delete":
                    deleted.append(request_account_id(name, user))
                    del users[name]
                    return f"delete user {name}"
                if action == "approve":
                    if not data.get("account_id") or data["account_id"] != user.get("account_id"):
                        raise ValueError("บัญชีเปลี่ยนแล้ว กรุณาโหลดใหม่")
                    if not user.get("pending"):
                        return None
                    user.update(pending=False, sv=user["sv"] + 1)
                    return f"approve signup {name}"
                if user.get("pending"):
                    raise ValueError(SIGNUP_PENDING)
                role = account_role(user)
                if role not in ("admin", "user"):
                    raise ValueError("บทบาทไม่ถูกต้อง")
                new_role = "admin" if action == "promote" else "user"
                if role == new_role:
                    return None
                user.update(role=new_role, sv=user["sv"] + 1)
                return f"{action} user {name} to {new_role}"

            try:
                event = USERS.update(change_account)
            except PermissionError:
                return self.send_json({"error": "ไม่มีสิทธิ์ใช้งาน"}, 403)
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            if event:
                audit(s["u"], event, ip)
            if deleted:
                # The account is already gone; stale requests are hidden anyway, so a failure here is not fatal.
                try:
                    drop_device_requests(name, deleted[0])
                except OSError:
                    audit(s["u"], f"device request cleanup failed for {name}", ip)
            return self.send_json({"ok": True})

        if path == "/api/users/set-password":
            name, password, otp = data.get("username"), data.get("password"), data.get("otp")
            if not all(isinstance(v, str) for v in (name, password, otp)):
                return self.send_json({"error": "bad json"}, 400)
            if name == s["u"]:
                return self.send_json({"error": "เปลี่ยนรหัสผ่านของตัวเองที่เมนูบัญชี"}, 400)
            if len(password) < MIN_PASSWORD:
                return self.send_json({"error": f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD} ตัวอักษร"}, 400)
            key = "set-password:" + s["u"]
            if locked(key):
                return self.send_json({"error": "ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาที"}, 429)
            new_hash = hash_password(password)

            def set_password(users):
                # A fresh code from the acting administrator confirms this sensitive change.
                actor = users.get(s["u"])
                if not actor or actor["sv"] != s["sv"] or account_role(actor) != "admin":
                    raise PermissionError
                counter = totp_match(actor["totp"], otp, actor.get("last_otp", 0))
                if counter is None:
                    raise PermissionError
                actor["last_otp"] = counter
                target = users.get(name)
                if target is None:
                    return False
                # Signs the account out everywhere; its 2FA setup is kept.
                target.update(password=new_hash, sv=target["sv"] + 1)
                target.pop("revoked_sessions", None)
                return True

            try:
                found = USERS.update(set_password)
            except PermissionError:
                record_failure(key)
                return self.send_json({"error": "รหัส 2FA ของคุณไม่ถูกต้อง"}, 403)
            clear_failures(key)
            if not found:
                return self.send_json({"error": "ไม่พบผู้ใช้"}, 400)
            clear_failures("user:" + name)
            clear_otp_only_failures(name)
            audit(s["u"], f"set password for {name}", ip)
            return self.send_json({"ok": True})

        if path == "/api/users/reset-2fa":
            name = data.get("username")
            if not isinstance(name, str):
                return self.send_json({"error": "ไม่พบผู้ใช้"}, 400)

            def fn(d):
                if name not in d:
                    raise ValueError("ไม่พบผู้ใช้")
                d[name].update(totp=new_totp_secret(), totp_confirmed=False, last_otp=0, sv=d[name]["sv"] + 1)
            try:
                USERS.update(fn)
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            audit(s["u"], f"reset 2fa {name}", ip)
            return self.send_json({"ok": True, "self": name == s["u"]})

        if path == "/api/password":
            cur, new = data.get("current") or "", data.get("new") or ""
            if not isinstance(cur, str) or not isinstance(new, str):
                return self.send_json({"error": "bad json"}, 400)
            u = USERS.get(s["u"])
            if not check_password(cur, u["password"]):
                audit(s["u"], "change password failed (wrong current)", ip)
                return self.send_json({"error": "รหัสผ่านปัจจุบันไม่ถูกต้อง"}, 400)
            if len(new) < MIN_PASSWORD:
                return self.send_json({"error": f"รหัสผ่านใหม่ต้องยาวอย่างน้อย {MIN_PASSWORD} ตัว"}, 400)

            def fn(d):
                current = d.get(s["u"])
                if not current or current["sv"] != s["sv"]:
                    return False
                current.update(password=hash_password(new), sv=current["sv"] + 1)
                return True
            if not USERS.update(fn):
                return self.send_json({"error": "not signed in"}, 401)
            audit(s["u"], "change password", ip)
            return self.send_json({"ok": True})

        self.send_json({"error": "not found"}, 404)

    def request_recovery(self):
        if not mail_configured():
            return self.send_html(mail_page("forgot", error=MAIL_UNAVAILABLE), 503)
        form = self.read_form()
        name = form.get("username", "").strip().lower()
        address = form.get("email", "").strip()
        if allow_mail_request(("forgot-ip", self.client_ip()), 12) and valid_username(name):
            user = USERS.get(name)
            if (user and user.get("email") == address and valid_mailbox(address)
                    and allow_mail_request(("forgot-account", name), 3)):
                queue_recovery(name, address, user["sv"])
        return self.send_html(mail_page("forgot", done=True))

    def set_recovery_email(self, session, data):
        if not mail_configured():
            return self.send_json({"error": MAIL_UNAVAILABLE}, 503)
        name = session["u"]
        address = data.get("email", "")
        if not valid_mailbox(address):
            return self.send_json({"error": "อีเมลไม่ถูกต้อง"}, 400)
        if not allow_mail_request(("bind", name), 5):
            return self.send_json({"error": MAIL_LIMIT}, 429)
        snapshot = USERS.get(name)
        if not snapshot or not check_password(data.get("current", ""), snapshot["password"]):
            return self.send_json({"error": MAIL_AUTH_ERROR}, 403)
        nonce = secrets.token_urlsafe(24)

        def stage(users):
            user = users.get(name)
            if not user or user["sv"] != session["sv"]:
                return False
            if user.get("totp_confirmed"):
                counter = totp_match(user["totp"], data.get("otp", ""), user.get("last_otp", 0))
                if counter is None:
                    return False
                user["last_otp"] = counter
            user["pending_email_nonce"] = nonce
            return True
        if not USERS.update(stage):
            return self.send_json({"error": MAIL_AUTH_ERROR}, 403)
        try:
            mail_link(name, address, "verify-email", account_link(name, snapshot, "verify-email", address, nonce))
        except (OSError, ValueError, smtplib.SMTPException):
            audit(name, "verification email delivery failed", self.client_ip())
            return self.send_json({"error": MAIL_UNAVAILABLE}, 503)
        return self.send_json({"ok": True})

    def finish_mail_link(self, purpose):
        form = self.read_form()
        token = form.get("token", "")
        claim = unsign(token)
        if not claim or claim.get("purpose") != purpose:
            return self.send_html(mail_page(purpose, error=LINK_ERROR), 400)
        name = claim["account"]
        if purpose == "recover":
            password = form.get("password", "")
            if password != form.get("password2"):
                return self.send_html(mail_page(purpose, token=token, error="รหัสผ่านทั้งสองช่องไม่ตรงกัน"), 400)
            if len(password) < MIN_PASSWORD:
                return self.send_html(mail_page(purpose, token=token, error=f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD} ตัวอักษร"), 400)
        replace_factor = purpose == "recover" and form.get("replace_2fa") == "yes"

        def consume(users):
            user = users.get(name)
            if not user or user["sv"] != claim["version"] or claim["exp"] < time.time():
                return False
            if purpose == "verify-email":
                if user.get("pending_email_nonce") != claim["nonce"]:
                    return False
                user["email"] = claim["address"]
            else:
                if user.get("email") != claim["address"]:
                    return False
                user["password"] = hash_password(password)
                if replace_factor:
                    user.update(totp=new_totp_secret(), totp_confirmed=False, last_otp=0)
            user.pop("pending_email_nonce", None)
            user["sv"] += 1
            return True

        if not USERS.update(consume):
            return self.send_html(mail_page(purpose, error=LINK_ERROR), 400)
        event = "recovery email verified" if purpose == "verify-email" else "password reset via verified email"
        if replace_factor:
            event += " and 2FA reset"
        audit(name, event, self.client_ip())
        if purpose == "recover":
            clear_failures("user:" + name)
        return self.send_html(mail_page(purpose, done=True))


    def post_restore(self):
        if USERS.all():
            return self.send_json({"error": "already initialized"}, 409)
        ip = self.client_ip()
        if locked(f"ip:{ip}"):
            return self.send_json({"error": "too many attempts"}, 429)
        token = urllib.parse.unquote(self.headers.get("X-Setup-Token", ""))
        if not hmac.compare_digest(token.encode(), SETUP_TOKEN.encode()):
            record_failure(f"ip:{ip}")
            return self.send_json({"error": "invalid setup token"}, 403)
        try:
            if not self.body_size:
                return self.send_json({"error": "invalid backup size"}, 413)
            doc = json.loads(self.read_body())
            with setup_lock:
                resume_restore()
                restore_backup(doc)
        except (ValueError, RecursionError):
            return self.send_json({"error": "invalid backup"}, 400)
        except PermissionError:
            return self.send_json({"error": "already initialized"}, 409)
        except OSError:
            return self.send_json({"error": "restore storage unavailable"}, 500)
        audit("setup", "restore console settings backup", ip)
        return self.send_json({"ok": True})

    def post_setup(self):
        if USERS.all():
            return self.redirect("/login")
        f = self.read_form()
        ip = self.client_ip()
        if locked(f"ip:{ip}"):
            return self.send_html(setup_form("ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาที"), 429)
        if not hmac.compare_digest(f.get("token", ""), SETUP_TOKEN):
            record_failure(f"ip:{ip}")
            audit("-", "setup failed (bad token)", ip)
            return self.send_html(setup_form("Setup token ไม่ถูกต้อง"), 403)
        if f.get("password") != f.get("password2"):
            return self.send_html(setup_form("รหัสผ่านทั้งสองช่องไม่ตรงกัน"), 400)
        name = (f.get("username") or "").strip().lower()
        try:
            with setup_lock:
                resume_restore()
                if USERS.all():
                    return self.redirect("/login")
                version = create_user(name, f.get("password", ""), "setup", "admin")
        except ValueError as exc:
            return self.send_html(setup_form(str(exc)), 400)
        audit(name, "setup: first admin created", ip)
        self.redirect("/enroll", cookies=[self.new_session(name, "enroll", version)])

    def post_login(self):
        f = self.read_form()
        ip = self.client_ip()
        name = (f.get("username") or "").strip().lower()
        keys = (f"ip:{ip}", f"user:{name}")
        lock_message = "ลองผิดหลายครั้งเกินไป บัญชีหรือ IP นี้ถูกล็อก 15 นาที"
        if locked(keys[0]):
            audit(name or "-", "login blocked (locked out)", ip)
            return self.send_html(login_form(lock_message), 429)
        # Failures from other addresses can lock a username. A full password + 2FA
        # proof still gets through, so outsiders cannot lock the owner out.
        account_locked = locked(keys[1])
        u = USERS.get(name)
        # Always run the password hash so a missing user takes as long as a wrong password.
        ok_pw = check_password(f.get("password", ""), u["password"] if u else DUMMY_PASSWORD_HASH)

        def verify(data):
            current = data.get(name)
            if not current or current["sv"] != u["sv"]:
                return False
            counter = totp_match(current["totp"], f.get("otp", ""), current.get("last_otp", 0))
            if counter is None:
                return False
            current["last_otp"] = counter
            return True

        if account_locked:
            # Same reply for every failure while locked: no hint whether the password was right.
            if not (u and ok_pw and not u.get("pending") and account_role(u) in ("admin", "user")
                    and u.get("totp_confirmed") and USERS.update(verify)):
                record_failure(*keys)
                audit(name or "-", "login blocked (locked out)", ip)
                return self.send_html(login_form(lock_message), 429)
            clear_failures(*keys)
            audit(name, "login (2FA while account locked)", ip)
            remember = remember_choice(account_role(u)) if f.get("remember") == "yes" else None
            return self.redirect("/", cookies=[self.new_session(name, "full", u["sv"], remember)])
        if not f.get("password") and f.get("otp"):
            # Authenticator-only sign-in, for standard users with confirmed 2FA.
            if otp_only_blocked(name) or not (otp_only_allowed(u) and USERS.update(verify)):
                record_failure(*keys)
                record_otp_only_failure(name)
                audit(name or "-", "login failed (authenticator only)", ip)
                return self.send_html(login_form(OTP_LOGIN_ERROR), 401)
            clear_failures(*keys)
            clear_otp_only_failures(name)
            audit(name, "login (authenticator only)", ip)
            remember = remember_choice("user") if f.get("remember") == "yes" else None
            return self.redirect("/", cookies=[self.new_session(name, "full", u["sv"], remember)])
        if not u or not ok_pw:
            record_failure(*keys)
            audit(name or "-", "login failed (password)", ip)
            return self.send_html(login_form("ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"), 401)
        if u.get("pending"):
            return self.send_html(login_form(SIGNUP_PENDING), 403)
        version = u["sv"]
        if account_role(u) not in ("admin", "user"):
            return self.send_html(login_form("ไม่มีสิทธิ์ใช้งาน"), 403)
        remember = remember_choice(account_role(u)) if f.get("remember") == "yes" else None
        if not u.get("totp_confirmed"):
            if totp_required(account_role(u)):
                audit(name, "password ok, 2FA enrollment required", ip)
                return self.redirect("/enroll", cookies=[self.new_session(name, "enroll", version, remember)])
        elif account_role(u) == "admin":
            # Administrators always need password + code. Standard users: the password alone is enough.
            if not USERS.update(verify):
                record_failure(*keys)
                audit(name, "login failed (2FA code)", ip)
                return self.send_html(login_form("รหัส 2FA ไม่ถูกต้องหรือหมดอายุ"), 401)
        clear_failures(*keys)
        clear_otp_only_failures(name)
        audit(name, "login", ip)
        self.redirect("/", cookies=[self.new_session(name, "full", version, remember)])

    def post_reset(self):
        """Standard users set a new password with their authenticator code."""
        f = self.read_form()
        ip = self.client_ip()
        name = (f.get("username") or "").strip().lower()
        keys = (f"ip:{ip}", f"user:{name}")
        if locked(*keys):
            audit(name or "-", "password reset blocked (locked out)", ip)
            return self.send_html(reset_form("ลองผิดหลายครั้งเกินไป บัญชีหรือ IP นี้ถูกล็อก 15 นาที"), 429)
        password = f.get("password", "")
        if password != f.get("password2"):
            return self.send_html(reset_form("รหัสผ่านทั้งสองช่องไม่ตรงกัน"), 400)
        if len(password) < MIN_PASSWORD:
            return self.send_html(reset_form(f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD} ตัวอักษร"), 400)
        new_hash = hash_password(password)

        def reset(data):
            current = data.get(name)
            if otp_only_blocked(name) or not otp_only_allowed(current):
                return False
            counter = totp_match(current["totp"], f.get("otp", ""), current.get("last_otp", 0))
            if counter is None:
                return False
            # New password signs out every existing session.
            current.update(password=new_hash, last_otp=counter, sv=current["sv"] + 1)
            current.pop("revoked_sessions", None)
            return True

        if not USERS.update(reset):
            record_failure(*keys)
            record_otp_only_failure(name)
            audit(name or "-", "password reset failed (authenticator)", ip)
            return self.send_html(reset_form(OTP_LOGIN_ERROR), 401)
        clear_failures(*keys)
        clear_otp_only_failures(name)
        audit(name, "password reset with authenticator", ip)
        return self.send_html(reset_form(done=True))

    def post_enroll(self):
        account = self.enrollment_account()
        if not account:
            return self.redirect("/login")
        session, user = account
        name, remember = session["u"], session.get("remember")
        ip = self.client_ip()
        if locked(f"user:{name}"):
            return self.send_html(enroll_form(name, user["totp"], "ลองผิดหลายครั้งเกินไป กรุณารอ 15 นาที"), 429)
        otp = self.read_form().get("otp", "")

        def confirm(data):
            current = data.get(name)
            if not current or current["sv"] != user["sv"] or current.get("totp_confirmed"):
                return None
            counter = totp_match(current["totp"], otp, current.get("last_otp", 0))
            if counter is None:
                raise ValueError
            current.update(totp_confirmed=True, last_otp=counter, sv=current["sv"] + 1)
            return current["sv"]

        try:
            version = USERS.update(confirm)
        except ValueError:
            record_failure(f"user:{name}")
            return self.send_html(enroll_form(name, user["totp"], "รหัสไม่ถูกต้อง ตรวจว่าเวลาบนมือถือตรง แล้วลองใหม่"), 400)
        if version is None:
            return self.redirect("/login")
        audit(name, "2FA enrolled", ip)
        self.redirect("/", cookies=[self.new_session(name, "full", version, remember)])

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def main():
    if CLAIM_WINDOW_WARNING:
        print(f"Warning: {CLAIM_WINDOW_WARNING}", file=sys.stderr, flush=True)
    report_mail_status()
    resume_restore()
    host, port = LISTEN.rsplit(":", 1)
    n = len(USERS.all())
    print(f"rustdesk console on {host}:{port} public={PUBLIC_URL} users={n}"
          + ("" if n else " (no users yet: open /setup)"), flush=True)
    Server((host, int(port)), Handler).serve_forever()

if __name__ == "__main__":
    main()
