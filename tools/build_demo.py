"""Regenerate the public demo after editing console/index.html (Python stdlib only)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
page = (ROOT / "console/index.html").read_text(encoding="utf-8")


def replace_once(old, new):
    global page
    if page.count(old) != 1:
        raise ValueError(f"Console template changed near {old!r}")
    page = page.replace(old, new)


replace_once('<link rel="service-desc" href="/api/session" type="application/json" />',
             """<meta http-equiv="Content-Security-Policy" content="connect-src 'none'; form-action 'none'; object-src 'none'">
    <script src="demo.js"></script>""")
for token, value in {"ROLE": "admin", "USER": "demo", "CSRF": "demo", "SERVER_NAME": "Demo Studio",
                     "AVATAR_ID": "13", "BACKUP_JS": "", "CAN_ENROLL": "false",
                     "CAN_MANAGE_GROUPS": "false", "USER_TOTP_REQUIRED": "false",
                     "APPROVAL_CACHE_ID": "demo"}.items():
    placeholder = "__" + token + "__"
    if placeholder not in page:
        raise ValueError(f"Missing {placeholder}")
    page = page.replace(placeholder, value)

start = page.index("      const availablePages =")
end = page.index('      $("enable2fa")', start)
page = page[:start] + """      const availablePages = {overview: pages.overview, setup: pages.setup, mine: pages.mine,
                              devices: pages.devices, logs: pages.logs};
""" + page[end:]
start = page.index("        let res;", page.index("async function api("))
end = page.index("        if (approvalRead &&", start)
page = page[:start] + "        const data = await demoData(path, body);\n" + page[end:]
replace_once('<div id="content">', '''<div id="content"><p class="hint" style="margin:0 0 1rem">
          <b data-en="Interactive demo">เดโมแอปจริง</b> · <span data-en="Sample data resets on reload.">ใช้ข้อมูลตัวอย่าง รีโหลดเพื่อเริ่มใหม่</span>
          · <a class="guide-link" href="./" data-en="Project guide">คู่มือโครงการ</a></p>''')
replace_once('href="/logout" data-en="Sign out">ออกจากระบบ', 'class="guide-link" href="./" data-en="Exit demo">ออกจากเดโม')
replace_once('href="#docs/tailscale"', 'href="${lang === \'en\' ? \'en.html\' : \'./\'}#connect"')
replace_once('      navigate();\n    </script>', '''      for (const id of ["serverSettings", "changepw", "recoveryEmail"]) $(id).hidden = true;
      for (const link of document.querySelectorAll(".guide-link")) link.href = lang === "en" ? "en.html" : "./";
      document.querySelector('#approvals a[href="#users"]').hidden = true;
      navigate();
    </script>''')
replace_once('return localStorage.getItem(languageKey) === "en" ? "en" : "th";', 'return "th";')
replace_once('url.searchParams.delete("lang");', 'url.searchParams.set("lang", selector.value);')
replace_once('const approvalSession = "demo";', 'const approvalSession = String(performance.timeOrigin);')
page = page.replace("rustdesk.console.", "rustdesk.demo.")
(ROOT / "docs/demo.html").write_text(page, encoding="utf-8")
