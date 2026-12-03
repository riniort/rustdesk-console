
const samples = document.documentElement.lang === "en" ? [
  [["hbbs","ID server"],["hbbr","Relay server"]],
  [["Office desktop","Assigned"],["Support laptop","Pending approval"]],
  [["Personal book","My contacts"],["Support team","Shared with members"]]
] : [
  [["hbbs","ID server"],["hbbr","Relay server"]],
  [["เครื่องสำนักงาน","มอบหมายแล้ว"],["โน้ตบุ๊กฝ่ายบริการ","รออนุมัติ"]],
  [["สมุดส่วนตัว","รายชื่อของฉัน"],["สมุดฝ่ายบริการ","แชร์กับสมาชิกกลุ่ม"]]
];
const buttons = Array.from(document.querySelectorAll(".tabs button"));
buttons.forEach((button,index) => button.addEventListener("click", () => {
  buttons.forEach(item => item.setAttribute("aria-pressed", String(item === button)));
  const rows = samples[index].map(([name, detail]) => {
    const row = document.createElement("div"), title = document.createElement("b"), label = document.createElement("span");
    row.className = "item"; title.textContent = name; label.textContent = detail; row.append(title,label);
    return row;
  });
  document.getElementById("rows").replaceChildren(...rows);
}));

function updateLanguageLinks() {
  document.querySelectorAll("a.language").forEach(link => { link.hash = location.hash; });
}
updateLanguageLinks();
window.addEventListener("hashchange", updateLanguageLinks);

const setupButton = document.getElementById("copy-setup");
const setupPrompt = document.getElementById("setup-prompt");
const copyStatus = document.getElementById("copy-status");
const english = document.documentElement.lang === "en";
setupButton.hidden = false;
setupButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(setupPrompt.value);
    copyStatus.textContent = english ? "Copied. Paste into your AI agent." : "คัดลอกแล้ว นำไปวางในแชต AI ได้เลย";
  } catch {
    document.getElementById("prompt-details").open = true;
    setupPrompt.focus();
    setupPrompt.select();
    copyStatus.textContent = english ? "Use Copy on the selected text." : "เลือกข้อความไว้แล้ว ใช้คำสั่งคัดลอกของเครื่อง";
  }
});
