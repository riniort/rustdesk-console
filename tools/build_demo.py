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
    <link rel="icon" href="data:,">
    <script>""" + (ROOT / "tools/demo-data.js").read_text(encoding="utf-8-sig") + """</script>""")
replace_once("</head>", '<link rel="stylesheet" href="demo-launch.css"><script src="demo-launch.js" defer></script></head>')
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
replace_once('<select id="language"', '<span class="demo-language"><select id="language"')
replace_once('</select>\n        <details class="menu" id="approvals"', '</select></span>\n        <details class="menu" id="approvals"')
replace_once('</style>', """  .demo-language {display:inline-flex; position:relative; width:44px; height:44px;
        border:1px solid var(--line); border-radius:6px; background:var(--surface) url(flag-th.svg) center/27px 18px no-repeat}
      html:lang(en) .demo-language {background-image:url(flag-en.svg)}
      .demo-language:focus-within {outline:2px solid var(--accent); outline-offset:2px}
      .demo-language select {position:absolute; inset:0; width:100%; height:100%; opacity:0; cursor:pointer}
    </style>""")
replace_once('</style>', '''  .demo-navigation {display:flex; flex-wrap:wrap; align-items:center; gap:.5rem 1rem; margin-bottom:1rem}
      .demo-home {display:inline-flex; align-items:center; gap:.55rem; min-height:44px; padding:0 1rem;
        border:1px solid var(--accent); border-radius:8px; background:var(--surface); color:inherit;
        font-weight:650; text-decoration:none}
      .demo-home:hover {background:var(--soft); text-decoration:underline}
    </style>''')
replace_once('<div id="content">', '''<div id="content"><div class="demo-navigation">
          <a class="guide-link demo-home" href="./"><span aria-hidden="true">←</span><span data-en="Back to project home">กลับหน้าแรกโครงการ</span></a>
          <span class="hint"><b data-en="Interactive demo">เดโมแอปจริง</b> · <span data-en="Sample data resets on reload.">ใช้ข้อมูลตัวอย่าง รีโหลดเพื่อเริ่มใหม่</span></span>
        </div>''')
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
start = page.index("        const consoleURL", page.index("function enrollmentPrompt"))
end = page.index("\n      }", start)
page = page[:start] + """        const url = new URL(location.href);
        url.hash = "mine";
        return t("เปิดเดโมที่ ", "Open the demo at ") + url.href + "\\n" +
          t("ใช้ข้อมูลตัวอย่างในแท็บนี้เท่านั้น เลือก เพิ่มอุปกรณ์ แล้วใช้ ID ตัวอย่างที่ฟอร์มแสดง",
            "Use the sample data in this tab. Select Add device and use the sample ID shown in the form.") +
          (id ? t(" ID ที่กรอกไว้ ", " Entered ID: ") + JSON.stringify(id) : "");
""" + page[end:]
start = page.index('            form.querySelector(".alert").before(devicePromptControl')
page = page[:start] + """            const input = form.elements.namedItem("id");
            const sample = demoDevices.find(d => !d.owner && !demoRequests.some(r => r.id === d.id))
              ?? demoDevices.find(d => !d.owner);
            input.value = sample?.id || "";
            form.querySelector(".hint").textContent = sample
              ? t("ลองเพิ่มเครื่องตัวอย่างด้วย ID นี้", "Try adding the sample device with this ID.")
              : t("เพิ่มเครื่องตัวอย่างครบแล้ว รีโหลดหน้าเพื่อเริ่มใหม่", "All sample devices have owners. Reload to start again.");
            if (!sample) form.querySelector("[type=submit]").disabled = true;
""" + page[start:]
page = page.replace("rustdesk.console.", "rustdesk.demo.")
(ROOT / "docs/demo.html").write_text(page, encoding="utf-8")
