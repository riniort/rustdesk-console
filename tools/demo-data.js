// All records belong to this page instance. No API or credentials are used.
const demoStarted = new Date(Date.now() - 3 * 86400000).toISOString();
const demoServices = ["hbbs", "hbbr"].map(name => ({
  name, exists: true, running: true, started_at: demoStarted,
  image: "rustdesk/rustdesk-server", restart_count: 0
}));
const demoLogs = Object.fromEntries(demoServices.map(s => [s.name, [
  "[" + demoStarted + "] INFO " + s.name + " started",
  "[demo] INFO " + (s.name === "hbbr" ? "Relay listener ready" : "Device registered: 100200301")
]]));
const demoDevices = [
  ["100200301", "Studio desktop", "demo"],
  ["100200302", "Support laptop", "mali"],
  ["100200303", "Design workstation", ""],
  ["100200304", "Training laptop", ""]
].map(([id, name, owner], i) => ({
  id, name, owner, note: "", ip: "192.0.2." + (10 + i), created_at: demoStarted,
  device_key: id, revision: 1
}));
const demoRequests = [{ id: "100200303", username: "mali", revision: 1 }];
async function demoData(path, body) {
  const url = new URL(path, "https://demo.invalid/");
  const endpoint = url.pathname.slice(1);
  const device = body && demoDevices.find(d => d.id === (body.device_key || body.id));
  if (endpoint === "approvals") return {accounts: 0, devices: demoRequests.length};
  if (endpoint === "status") return { containers: demoServices };
  if (endpoint === "config") return {lan_host: "192.0.2.20", public_host: "desk.example.org",
    tailscale_host: "desk.example.ts.net", key: "DEMO-PUBLIC-KEY"};
  if (endpoint === "logs") return {logs: demoLogs[url.searchParams.get("name")].slice(-Number(url.searchParams.get("tail"))).join("\n")};
  if (endpoint === "action") {
    const service = demoServices.find(s => s.name === body.name);
    service.running = body.action !== "stop";
    if (service.running) service.started_at = new Date().toISOString();
    else service.finished_at = new Date().toISOString();
    if (body.action === "restart") service.restart_count++;
    demoLogs[service.name].push("[" + new Date().toISOString() + "] INFO " + service.name + ": " + body.action);
    return {};
  }
  if (endpoint === "devices" && !body) {
    const mine = url.searchParams.get("scope") === "mine";
    return {devices: demoDevices.filter(d => !mine || d.owner === "demo"),
      owners: ["demo", "mali"], requests: demoRequests.filter(r => !mine || r.username === "demo"),
      require_approval: true};
  }
  if (endpoint === "devices" && device) {
    Object.assign(device, {name: body.name, note: body.note, owner: body.owner ?? device.owner});
    return {};
  }
  if (endpoint === "devices/review") {
    const index = demoRequests.findIndex(r => r.id === body.id && r.username === body.username);
    if (index >= 0) {
      if (device && body.decision === "approve") device.owner = body.username;
      demoRequests.splice(index, 1);
    }
    return {};
  }
  if (endpoint === "devices/request") {
    if (!device || device.owner) throw Error(t("ลองใช้ ID ของเครื่องตัวอย่างที่ยังไม่มีเจ้าของ", "Use the ID of an unassigned demo device."));
    device.owner = "demo";
    for (let i = demoRequests.length - 1; i >= 0; i--) if (demoRequests[i].id === device.id) demoRequests.splice(i, 1);
    saveApprovalCounts({devices: demoRequests.length});
    return {state: "assigned"};
  }
  if (endpoint === "profile/avatar") return {};
  throw Error(t("คำสั่งนี้ใช้ได้ในคอนโซลที่ติดตั้งแล้ว", "This operation requires an installed console."));
}
