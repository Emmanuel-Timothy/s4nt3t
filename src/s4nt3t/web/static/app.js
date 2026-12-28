"use strict";

// The address from the terminal carries the token after '#'. Sign in with it once.
const login = document.getElementById("login");
if (login && location.hash.length > 1) {
  document.getElementById("given").value = decodeURIComponent(location.hash.slice(1));
  history.replaceState(null, "", "/login");
  login.submit();
}

const scan = document.getElementById("scan");
if (scan && scan.dataset.live) {
  const gate = document.getElementById("gate");
  let findings = null;
  const refresh = async () => {
    let state;
    try {
      const reply = await fetch(scan.dataset.live);
      if (!reply.ok) throw new Error(reply.status);
      state = await reply.json();
    } catch {
      document.getElementById("scan-status").textContent = "Lost contact with the dashboard";
      return setTimeout(refresh, 5000);
    }
    if (!state.active || (findings !== null && findings !== state.findings)) {
      return location.reload();
    }
    findings = state.findings;
    document.getElementById("scan-status").textContent =
      state.scan.stop ? "Scan stopping" : state.scan.status === "queued" ? "Scan starting" : "Scan running";
    document.getElementById("sent").textContent = state.sent;
    document.getElementById("blocked").textContent = state.blocked;
    gate.replaceChildren(...state.gate.map((ok) => {
      const mark = document.createElement("i");
      if (!ok) mark.className = "stopped";
      return mark;
    }));
    for (const step of document.querySelectorAll("[data-step]")) {
      const key = step.dataset.step;
      step.className = state.scan.done.includes(key) ? "done" : state.scan.step === key ? "now" : "";
    }
    setTimeout(refresh, 1500);
  };
  refresh();
}

for (const button of document.querySelectorAll("button[data-busy]")) {
  const label = button.textContent;
  button.form.addEventListener("submit", () => {
    button.textContent = button.dataset.busy;
    button.disabled = true;
  });
  // Going back in the browser can show the page as it was left.
  addEventListener("pageshow", () => { button.textContent = label; button.disabled = false; });
}

const report = document.getElementById("report");
if (report && report.dataset.reviewed === "1") {
  document.getElementById("body").addEventListener("input", () => {
    document.getElementById("export").hidden = true;
    document.getElementById("review").hidden = false;
    const state = document.getElementById("review-state");
    state.textContent = "Edited, review it again";
    state.className = "state manual";
  }, { once: true });
}

// Lists with a scan in progress catch up on their own, unless you are using a form on the page.
if (document.querySelector("[data-refresh]")) {
  setInterval(() => {
    if (!document.activeElement.closest("form")) location.reload();
  }, 5000);
}

const picker = document.getElementById("picker");
if (picker) {
  const all = document.getElementById("pick-all");
  const boxes = [...picker.querySelectorAll("[name=chosen_ids]")];
  const count = () => {
    const chosen = boxes.filter((box) => box.checked).length;
    all.checked = chosen === boxes.length;
    all.indeterminate = chosen > 0 && chosen < boxes.length;
    document.getElementById("picked").textContent = chosen ? `, ${chosen} selected` : "";
    for (const button of picker.querySelectorAll("[name=action]")) button.disabled = !chosen;
  };
  all.addEventListener("change", () => {
    for (const box of boxes) box.checked = all.checked;
    count();
  });
  picker.addEventListener("change", count);
  count();
}

for (const choice of document.querySelectorAll("form.filters[method=get] select")) {
  choice.addEventListener("change", () => choice.form.submit());
}
