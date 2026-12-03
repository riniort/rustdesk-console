# RustDesk Console

A web console for a self-hosted **RustDesk Server OSS** (hbbs/hbbr).

[คู่มือภาษาไทย](https://riniort.github.io/rustdesk-console/) · [English guide](https://riniort.github.io/rustdesk-console/en.html) · [เดโมภาษาไทย](https://riniort.github.io/rustdesk-console/demo.html?lang=th&launch=1) · [English demo](https://riniort.github.io/rustdesk-console/demo.html?lang=en&launch=1)

## What it does

- Shows hbbs/hbbr status, with Start / Stop / Restart.
- Shows the latest container logs.
- Lists registered devices. It reads a copy of `db_v2.sqlite3`, never the live database.
- Shows client settings (ID server for LAN / Tailscale / internet, plus the key) with copy buttons.
- Users can rename their devices and organize contacts in personal and shared address books. Administrators manage ownership, groups and approval requests.
- The audit log records sign-ins and administrative changes in `console-data/audit.log`.

## Sign-in and account recovery

- **Administrators** sign in with a password and a TOTP authenticator code. They can reset another account’s password from **Users → Set new password** with their own fresh code (`POST /api/users/set-password`). This signs the account out everywhere and preserves its authenticator.
- **Standard users** can sign in with their password or, after enrollment, their authenticator code alone. When email recovery is unconfigured, authenticator enrollment is required. Immediately approved signups enroll during signup. Pending accounts enroll at sign-in after approval.
- **Password reset** at `/reset` lets an enrolled standard user set a new password with their username and authenticator code. Administrators use [email recovery](#email-recovery) or another administrator’s help.
- **Sign-in limits** apply after five failed attempts in 15 minutes. An IP lock blocks all sign-ins from that address. During a username lock, the owner can still sign in from an unlocked IP with the correct password and a valid enrolled code. Code-only attempts also have a limit of 10 failures per account in 24 hours.

## Layout

```
compose.yaml        hbbs + hbbr + console (Container Manager project "rustdesk")
.env.example        settings to copy to .env (secrets: do not commit .env)
console/app.py      server (Python stdlib, plus segno for the QR code)
console/index.html  dashboard
console/Dockerfile
tests/              python -m unittest discover -s tests -v
```

- `data/`: hbbs/hbbr data, including the key `id_ed25519.pub` and `db_v2.sqlite3`.
- `console-data/`: console accounts (`users.json`) and `audit.log`.

## Security notes

- The console listens on `127.0.0.1:21180` only. For browser access, this setup uses an HTTPS Cloudflare Tunnel from the host (`rustdesk.example.com` → `http://localhost:21180`).
- The console mounts `/var/run/docker.sock`, which is root-equivalent on the NAS. So:
  - 2FA is mandatory for administrators. Existing accounts retain the administrator role. New accounts default to standard users.
  - Only the containers named in `CONTAINERS` can be controlled, and only with start/stop/restart.
- Form posts are protected by an Origin check, and API calls by a CSRF token. Cookies are HttpOnly, Secure and SameSite=Lax.
- The `/setup` page works only while there are no accounts, and it needs `SETUP_TOKEN` from `.env`.

## First-time setup

On a Linux host with Docker and Compose, or a Synology NAS with Container Manager, start with a fresh project directory. The supplied Compose file uses host networking.

1. Clone the repository and copy the environment template.

   ```sh
   git clone https://github.com/riniort/rustdesk-console.git
   cd rustdesk-console
   cp .env.example .env
   ```

2. Edit `.env`. Set `PUBLIC_URL` to your console’s HTTPS origin. Replace the example RustDesk addresses with hosts your clients can reach and leave unused network options empty. Generate `SESSION_SECRET` and `SETUP_TOKEN` separately, for example by running `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` twice.
3. Run `docker compose up -d --build` from the project directory, or build and start the project in Container Manager.
4. Configure the tunnel on the host to forward your console hostname to `http://127.0.0.1:21180`. Open `/setup` at your HTTPS origin, enter the setup token, create the first administrator and scan the authenticator QR code. For an existing installation’s backup, see [Console settings backup](#console-settings-backup).

## Standard account registration

Public registration is **closed by default**: the sign-in page shows no signup link until an administrator turns on a signup method in **Server settings → Registration settings**. Once it is on, visitors can select **Create an account** from the sign-in page. When signup without a code is enabled, the approval setting determines whether new accounts can sign in immediately or must wait for an administrator in **Users**. Up to 50 signups can wait for approval at once. A valid organization code grants standard access immediately. Administrators configure these routes in **Server settings → Registration settings**. Turning off approval applies to future requests. Turning off both signup methods closes registration.

Under **Signup codes**, administrators can generate a labeled, reusable code with an expiry date and time (default 30 days ahead) or choose **Never expires**, copy it on creation, edit its nickname, revoke it, or permanently delete it. Deletion removes the code from the list and prevents further registrations with it. The stored record contains a digest. Revocation blocks future signups while keeping existing accounts active. Console backups preserve registration policy and pending approval status. Issue new organization codes after restoring a backup.

## Console settings backup

Administrators can change the console display name in the account menu under **Server settings**. From that dialog, **Back up settings** asks for the current administrator password, a fresh authenticator code and a separate backup passphrase of at least 12 characters. Download the encrypted `.rdbackup` file over HTTPS (or localhost) and keep its passphrase separately.

The backup contains the server display name, accounts and roles (including pending signups), profile pictures, password hashes, enrolled authenticators and verified recovery addresses. It preserves groups, moderators, personal and shared address books, device ownership, names, notes and pending device requests. Registration, device approval and remembered sign-in policies are restored with the accounts.

Back up the RustDesk data directory (peer database and server keys), deployment configuration including SMTP, and audit logs separately. Restore the matching RustDesk inventory so assigned devices appear. The destination SMTP configuration determines email recovery availability and the standard-user 2FA requirement. Issue new organization signup codes after restoration.

To recover on a fresh installation, open `/setup` and choose **Recover from backup** before creating the first account. Supply the destination setup token, the file and its passphrase. Sign in with a restored account. Existing sessions and outstanding recovery links are invalidated. A console that already has accounts rejects restoration.

## Email recovery

Both standard users and administrators can bind a recovery mailbox in the account menu. The user confirms their current password and, if enabled, a fresh authenticator code. The previous verified address remains active until the new mailbox is confirmed. Verification signs out existing sessions.

Configure the following environment variables on the console process or container. The SMTP relay must accept the sender address. Use a trusted HTTPS `PUBLIC_URL` in production because it sets the origin of emailed links.

| Variable | Purpose |
| --- | --- |
| `SMTP_HOST`, `SMTP_FROM` | Outgoing mail server and sender address |
| `SMTP_SECURITY` | `starttls` (default, port 587) or `tls` (implicit TLS, port 465) |
| `SMTP_PORT` | Override the default port if required |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Credentials when required by the relay |

Startup reports whether email recovery is configured and warns about incomplete or invalid SMTP settings. The status does not test relay connectivity or message delivery. Keep `SMTP_PASSWORD` secret.

From the sign-in page, enter the username and verified email to request a 15-minute link. A successful reset invalidates outstanding links and sessions. The owner can keep their existing authenticator or explicitly reset it. Administrators must enroll again before accessing the console after a 2FA reset. Control of the verified mailbox therefore grants account recovery, including for administrators. Accounts without a verified address need another administrator for 2FA reset.

## Device ownership

Administrators assign, transfer or unassign registered devices from Devices → Edit. Devices start unassigned and visible only to administrators. The owner and administrators can edit the console display name and note. These fields are stored in `console-data/devices.json`; the RustDesk database, client names and remote-access permissions are unchanged.

Standard users submit an ID in **My devices → Add device**. Approval is required by default. If an administrator enables immediate enrollment, only an unassigned device first registered with hbbs in the last `CLAIM_WINDOW_MINUTES` (default 30) qualifies. Submit the ID right after first connecting the device. Older devices and devices with missing, invalid or future registration timestamps require review. A recent registration is a heuristic, not proof of possession. Organizations requiring verified ownership should retain approval mode.

A standard account receives the same pending receipt for queued, unknown and unavailable IDs. Administrators can dismiss unavailable requests without changing ownership. Each account can submit 10 claims in 15 minutes. The audit log records outcomes, requester and client IP.

## Groups and address books

Every signed-in account has a personal address book for display names and RustDesk IDs. Administrators create groups, select approved members and maintain one shared address book per group. Members can search and copy shared IDs. An administrator can appoint moderators per group. Moderators can edit shared contacts and add or remove regular members in that group. Only administrators can appoint or remove moderators, rename a group or delete it. Removing membership takes effect on the next API request. Saving or sharing an ID does not assign the device or grant remote access. Deleting a group removes its shared book. Console settings backups include groups, membership and contacts, including personal books.

## RustDesk ports

| Port | Proto | Service |
|---|---|---|
| 21115 | TCP | hbbs NAT test |
| 21116 | TCP + UDP | hbbs ID / hole punching |
| 21117 | TCP | hbbr relay |

For direct IPv4 access from outside the office, the server-side router needs a reachable public IPv4 address. Forward the ports above to the NAS LAN address and allow them through the NAS firewall. With ISP carrier-grade NAT (CGNAT), forwarding on the office router alone is insufficient. Use the organization's Tailscale connection or arrange a reachable public address with the ISP. LAN clients use the NAS LAN address directly. The Cloudflare tunnel in this project serves the web console only.

## Client setup

On each device, select a reachable network in **Client setup** and choose **Copy server config**, or copy the contents of the downloaded text file. In RustDesk, open **Settings → Network → Unlock → Import Server Config** and apply. For manual entry use the displayed ID server, relay and public key. The OSS client API field stays empty. Under **Diagnose DNS, ports and relay**, run the PowerShell command on each device and paste its output to compare time-stamped DNS/TCP results with the client log. Review the generated summary before sharing it.

## เรียก API จาก AI หรือสคริปต์

ในแท็บคอนโซลที่ล็อกอินแล้ว ใช้ JavaScript ด้านล่างได้โดยตรง คำสั่งแรกคืนชื่อบัญชี บทบาท และรายการคำสั่งพร้อมพารามิเตอร์ของบัญชีนั้น

```js
const client = window.rustDeskConsole;
const { role, operations } = await client.describe();
const { devices } = await client.call("GET /api/devices");
```

ตัวอย่างการแก้ชื่อเครื่อง ใช้ค่า `device_key` และ `revision` จากรายการเครื่องที่บัญชีนี้จัดการได้

```js
const selectedId = "YOUR_RUSTDESK_ID"; // แทนด้วย ID ของเครื่องที่ต้องการเปลี่ยนชื่อ
const device = devices.find(item => String(item.id) === selectedId);
if (device) {
  await client.call("POST /api/devices", {
    device_key: device.device_key,
    revision: device.revision,
    name: "เครื่องฝ่ายบัญชี"
  });
}
```

**คู่มือสำหรับ AI** อ่านฟิลด์ `documentation` จาก `describe()` หรือ `GET /api/session` ก่อนเลือกคำสั่ง จากนั้นเรียก `GET /api/docs` เพื่ออ่านขั้นตอนตามบทบาทของบัญชี ค่าเริ่มต้นเป็นภาษาไทย ใช้ `?lang=en` สำหรับภาษาอังกฤษ ผู้ดูแลเลือกคู่มือผู้ใช้ทั่วไปได้ด้วย `?role=user`

```js
const guide = await window.rustDeskConsole.call("GET /api/docs", { lang: "th" });
const topics = guide.topics; // title, steps, optional route or code
const parameters = guide.operations["POST /api/address-book"];
```

หน้า **คู่มือ** ในคอนโซลค้นหาด้วยชื่อ endpoint เช่น `address-book` ได้ ทั้งหน้าเว็บและ `GET /api/docs` ใช้รายการคำสั่งชุดเดียวกัน คู่มือฉบับผู้ใช้ทั่วไปที่แอดมินเลือกดูแสดงคำสั่งพื้นฐาน ส่วนคู่มือที่ผู้ดูแลกลุ่มเปิดด้วยบัญชีตนเองแสดงคำสั่งจัดการสมาชิกเพิ่มด้วย

For directory integrations, read `GET /api/address-book` and check each book’s `editable` flag. Group moderators can discover `GET /api/groups` and `POST /api/groups/members` in their own guide. A moderator's groups response lists only the standard-user members of the groups they manage, never the full account list or administrator names. Membership updates take the group revision, `members` (the visible account IDs to keep, including every existing moderator) and optionally `add` (up to 20 standard-user usernames typed by the moderator). Unknown, pending and administrator names all return the same "not found" error, lookups are rate-limited, and administrators who are members stay in the group untouched. After a 409, reload the group and review concurrent changes before saving.

**HTTP clients.** After signing in, retain the console session cookie in the client's cookie jar. Call `GET /api/session` to discover the current account, its operations, and its CSRF token. Operation keys contain the HTTP method and path. Optional parameters end in `?` in the catalog. Send GET parameters in the query string. Send POST parameters as a JSON object with `Content-Type: application/json`, the matching console `Origin`, and `X-CSRF-Token` set to the returned token. Keep cookies and CSRF tokens in the calling program and out of AI prompts and transcripts.

A standard account sees its assigned devices and its own pending requests. Submitting a device ID follows the administrator’s approval policy. A device edit needs at least one changed field. Only administrators can assign an owner. HTTP 401 requires sign-in again, 403 indicates a permission or request-authentication failure, and 409 on a device operation means the client should reload the device list and review the latest revision.
