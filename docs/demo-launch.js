(() => {
  const url = new URL(location.href);
  if (!url.searchParams.has("launch")) return;
  url.searchParams.delete("launch");
  history.replaceState(history.state, "", url);
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  const en = document.documentElement.lang === "en";
  const stages = en
    ? ["Preparing sample containers", "Starting hbbs and hbbr", "Loading the demo workspace"]
    : ["เตรียมคอนเทนเนอร์จำลอง", "เริ่มบริการ hbbs และ hbbr", "เปิดพื้นที่ทดลองใช้งาน"];
  const dialog = document.createElement("dialog");
  dialog.id = "demo-launch";
  dialog.setAttribute("aria-labelledby", "launch-title");
  dialog.innerHTML = `<div class="launch-content">
    <svg class="launch-symbol" aria-hidden="true" viewBox="0 0 84 78" fill="currentColor">
      <path d="m4 52 38 19 38-19v7L42 78 4 59z"/>
      <path d="m4 36 38 19 38-19v9L42 64 4 45z"/>
      <path d="M4 23 42 4l38 19-38 19zm0 6 38 19 38-19v8L42 56 4 37z"/>
    </svg>
    <h2 id="launch-title">${en ? "Starting the demo" : "กำลังเปิดเดโม"}</h2>
    <div class="launch-meter" role="progressbar" aria-labelledby="launch-title" aria-valuenow="0"><i></i></div>
    <div class="launch-readout"><span role="status"></span><span class="launch-percent" aria-hidden="true"></span></div>
    <button type="button">${en ? "Skip intro" : "ข้ามเข้าเดโม"} →</button>
  </div>`;
  document.body.append(dialog);
  const meter = dialog.querySelector(".launch-meter");
  const fill = meter.firstElementChild;
  const status = dialog.querySelector('[role="status"]');
  const percent = dialog.querySelector(".launch-percent");
  let frame;
  dialog.addEventListener("close", () => {
    cancelAnimationFrame(frame);
    dialog.remove();
    document.querySelector("#title")?.focus({preventScroll:true});
  }, {once:true});
  dialog.querySelector("button").onclick = () => dialog.close();
  dialog.showModal();
  const start = performance.now();
  function draw(now) {
    const value = Math.min(100, Math.floor((now - start) / 32));
    const stage = stages[value < 32 ? 0 : value < 72 ? 1 : 2];
    if (stage !== status.textContent) status.textContent = stage;
    fill.style.transform = `scaleX(${value / 100})`;
    meter.setAttribute("aria-valuenow", value);
    percent.textContent = value + "%";
    if (value === 100) dialog.close();
    else frame = requestAnimationFrame(draw);
  }
  draw(start);
})();
