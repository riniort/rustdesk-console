const en = document.documentElement.lang === "en";
const t = (thai, english) => en ? english : thai;
const devices = [
  {id:"100 200 301", name:t("เครื่องฝ่ายออกแบบ","Design workstation"), owner:"Studio", pending:true},
  {id:"100 200 302", name:t("โน้ตบุ๊กสำนักงาน","Office laptop"), owner:"Office", pending:false},
  {id:"100 200 303", name:t("เครื่องฝ่ายบริการ","Support desktop"), owner:"Support", pending:true}
];
const status = device => device.pending ? t("รออนุมัติ","Pending") : t("มอบหมายแล้ว","Assigned");
let filter = "all", selected = devices[0];
function draw() {
  const shown = devices.filter(d => filter === "all" || (filter === "pending") === d.pending);
  if (!shown.includes(selected)) selected = shown[0];
  const list = document.getElementById("devices");
  list.replaceChildren();
  for (const d of shown) {
    const button = document.createElement("button");
    button.className = "device";
    button.setAttribute("aria-pressed", String(selected === d));
    const name = document.createElement("span"), state = document.createElement("small");
    name.textContent = d.name; state.textContent = status(d); button.append(name,state);
    button.onclick = () => {
      selected = d; draw();
      list.querySelector('[aria-pressed="true"]').focus();
    };
    list.append(button);
  }
  const detail = document.getElementById("detail");
  detail.replaceChildren();
  if (!selected) {
    list.textContent = t("ไม่มีอุปกรณ์ในรายการนี้","No devices in this view");
    return;
  }
  const who = selected.pending ? t("ผู้ขอ","Requested by") : t("เจ้าของ","Owner");
  detail.innerHTML = '<p class="id"></p><p class="owner"></p><form><label></label><button type="submit"></button></form>';
  detail.querySelector(".id").textContent = "RustDesk ID · " + selected.id;
  detail.querySelector(".owner").textContent = who + " · " + selected.owner;
  const field = document.createElement("input");
  field.name = "name"; field.required = true; field.maxLength = 80; field.value = selected.name;
  const label = detail.querySelector("label");
  label.textContent = t("ชื่ออุปกรณ์","Device name"); label.append(field);
  detail.querySelector("form button").textContent = t("บันทึกชื่อ","Save name");
  detail.querySelector("form").onsubmit = event => {
    event.preventDefault();
    const name = field.value.trim();
    if (!name) { field.value = ""; field.reportValidity(); return; }
    selected.name = name;
    document.getElementById("feedback").textContent = t("บันทึกชื่อแล้ว · ","Name saved · ") + name;
    draw(); detail.querySelector("input").focus();
  };
  if (selected.pending) {
    const approve = document.createElement("button");
    approve.className = "primary"; approve.textContent = t("อนุมัติคำขอ","Approve request");
    approve.onclick = () => {
      selected.pending = false;
      document.getElementById("feedback").textContent = t("มอบหมายแล้ว · ","Assigned · ") + selected.name;
      draw(); (list.querySelector('[aria-pressed="true"]') || document.querySelector('.filters [aria-pressed="true"]')).focus();
    };
    detail.append(approve);
  }
}
const filters = document.querySelectorAll(".filters button");
filters.forEach(button => button.onclick = () => {
  filter = button.dataset.filter;
  filters.forEach(item => item.setAttribute("aria-pressed", String(item === button)));
  document.getElementById("feedback").textContent = "";
  draw();
});
draw();
