"use strict";

// Names, tags and descriptions in AWS can be set by others, so everything is added as text, never as HTML.
const $ = (id) => document.getElementById(id);
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && typeof value !== "string") el[key] = value;
    else if (key === "class") el.className = value;
    else el.setAttribute(key, value);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const TABS = ["Overview", "Assets", "Exposure", "Visibility", "Gaps"];
const SOURCES = ["CloudTrail", "GuardDuty", "Config", "Security Hub", "Access Analyzer", "VPC flow logs", "Host access"];
const SEVERITIES = ["critical", "high", "medium", "low"];
const PAGE = 200;
const MARKS = { on: ["✓", "On"], partial: ["◐", "Partly on"], off: ["✕", "Off"], unknown: ["?", "Unknown"], "n/a": ["–", "Not needed"] };

let setup, scan, names = {}, tab = "Overview", shown = PAGE, poll;
let filters = { text: "", account: "", region: "", type: "", severity: "", public: false };

async function api(path, body) {
  const options = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `The local server answered ${response.status}. Is aws-enum still running?`);
  return data;
}

const ACRONYMS = /\b(vpc|dns|ip|ips|api|id|arn|url|urls|acl)\b/g;
const title = (text) => {
  const words = text.replaceAll("_", " ").replace(ACRONYMS, (w) => w.toUpperCase().replace(/S$/, "s"));
  return words.charAt(0).toUpperCase() + words.slice(1);
};
const count = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const accountName = (id) => (names[id] ? `${names[id]} (${id})` : id);
const when = (seconds) => new Date(seconds * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const severity = (level) => h("span", { class: "tag" }, h("span", { class: `dot ${level}` }), title(level));
const mark = (status) => h("span", { class: `mark ${status === "n/a" ? "none" : status}` }, MARKS[status][0]);

// --- Loading -------------------------------------------------------------------------------------

async function start() {
  setup = await api("/api/setup");
  api("/api/credentials").then(showCredentials).catch((error) => banner(error.message));
  $("region-list").append(...setup.regions.map((r) => h("option", { value: r })));
  $("version").textContent = setup.version;
  $("folder").textContent = setup.folder;
  $("policy").textContent = JSON.stringify(setup.policy, null, 2);
  if (setup.demo) {
    banner("Demo: this is a simulated organization, not a real AWS account. Some gaps are limits of the simulator.");
    $("scan-form").role.value = "SecurityAudit";
    $("scan-form").regions.value = "us-east-1, eu-west-1";
    $("scan-form").scope.value = "organization";
    $("org-fields").hidden = false;
  }
  await refreshScans();
}

async function refreshScans(select) {
  const scans = await api("/api/scans");
  const label = (s) => {
    const who = s.accounts.length > 1 ? count(s.accounts.length, "account") : s.accounts[0]?.name || s.accounts[0]?.id || "no account";
    return `${when(s.started)}, ${who}${s.status === "done" ? "" : ` (${s.status})`}`;
  };
  $("scan-select").replaceChildren(...scans.map((s) => h("option", { value: s.id }, label(s))));
  document.querySelector(".scan-picker").hidden = !scans.length;
  $("empty").hidden = scans.length > 0;
  const running = scans.find((s) => s.status === "running");
  if (running) {
    $("scan-select").value = running.id;
    watch(running);
  } else if (scans.length) {
    $("scan-select").value = select || scans[0].id;
    await open($("scan-select").value);
  }
}

function banner(text) {
  $("banner").textContent = text;
  $("banner").hidden = !text;
}

async function open(id) {
  scan = await api(`/api/scans/${id}`);
  names = Object.fromEntries(scan.accounts.map((a) => [a.id, a.name]));
  for (const a of scan.assets) a.haystack = [a.id, a.arn, a.name, a.type, a.service, a.account, names[a.account], JSON.stringify(a.tags), JSON.stringify(a.details)].join(" ").toLowerCase();
  for (const f of scan.findings) f.haystack = [f.title, f.detail, f.asset, f.asset_name, f.account, names[f.account]].join(" ").toLowerCase();
  if (scan.status === "failed") banner(`This scan failed. ${scan.message}`);
  else if (scan.status === "cancelled") banner("This scan was stopped early, so the results are incomplete.");
  else if (!setup.demo) banner("");
  filters = { text: "", account: "", region: "", type: "", severity: "", public: false };
  $("results").hidden = false;
  show(tab);
}

function watch(progress) {
  $("results").hidden = true;
  $("empty").hidden = true;
  $("progress").hidden = false;
  clearTimeout(poll);
  const current = progress.accounts.find((a) => a.status === "scanning");
  const finished = progress.accounts.filter((a) => a.status === "done" || a.status === "failed").length;
  $("progress-title").textContent = current ? `Scanning ${current.name || current.id}` : "Starting";
  $("progress-detail").textContent = `Account ${Math.min(finished + 1, progress.accounts.length || 1)} of ${progress.accounts.length || 1}. ${count(progress.counts.assets, "asset")} found so far.`;
  const share = progress.tasks_total ? progress.tasks_done / progress.tasks_total : 0;
  // The task counts cover the current account, so each account is an equal share of the bar.
  const overall = (finished + (current ? share : 0)) / (progress.accounts.length || 1);
  $("progress-bar").style.width = `${Math.max(2, overall * 100)}%`;
  $("stop-scan").onclick = () => api(`/api/scans/${progress.id}/stop`, {});
  poll = setTimeout(async () => {
    try {
      const next = await api(`/api/scans/${progress.id}/progress`);
      if (next.status === "running") return watch(next);
      $("progress").hidden = true;
      await new Promise((done) => setTimeout(done, 300)); // the result is written just after the scan ends
      await refreshScans(progress.id);
    } catch (error) {
      $("progress").hidden = true;
      banner(error.message);
    }
  }, 1000);
}

// --- Filters -------------------------------------------------------------------------------------

function matches(row, search = filters.text) {
  return (!filters.account || row.account === filters.account)
    && (!filters.region || row.region === filters.region)
    && (!search || search.toLowerCase().split(/\s+/).filter(Boolean).every((word) => (row.haystack || JSON.stringify(row).toLowerCase()).includes(word)));
}
const assets = () => scan.assets.filter((a) => matches(a) && (!filters.type || a.type === filters.type) && (!filters.public || a.public));
const findings = (...categories) => scan.findings.filter((f) => categories.includes(f.category) && matches(f) && (!filters.severity || f.severity === filters.severity));

function picker(key, label, values, text = (v) => v) {
  return h("select", { "aria-label": label, onchange: (e) => { filters[key] = e.target.value; render(); } },
    h("option", { value: "" }, label),
    values.map((v) => h("option", { value: v, selected: filters[key] === v }, text(v))));
}

function drawFilters() {
  const unique = (rows, key) => [...new Set(rows.map((r) => r[key]))].filter(Boolean).sort();
  const parts = [];
  if (tab !== "Overview") {
    parts.push(h("input", {
      type: "search", value: filters.text, "aria-label": "Search",
      placeholder: tab === "Assets" ? "Search by name, IP, ARN, access key, tag…" : "Search",
      oninput: (e) => { filters.text = e.target.value; render(); },
    }));
  }
  if (scan.accounts.length > 1) parts.push(picker("account", "All accounts", scan.accounts.map((a) => a.id), accountName));
  if (tab === "Assets") {
    parts.push(picker("region", "All regions", unique(scan.assets, "region")), picker("type", "All types", unique(scan.assets, "type"), title));
    parts.push(h("label", { class: "check" }, h("input", { type: "checkbox", checked: filters.public, onchange: (e) => { filters.public = e.target.checked; render(); } }), "Internet-facing only"));
  }
  if (tab === "Exposure") parts.push(picker("severity", "All severities", SEVERITIES, title));
  const file = { Assets: "assets", Exposure: "findings", Visibility: "checks", Gaps: "gaps" }[tab];
  if (file) parts.push(h("a", { href: `/api/scans/${scan.id}/${file}.csv`, download: "" }, `Export all ${file === "checks" ? "log sources" : file} (CSV)`));
  $("filters").replaceChildren(...parts);
}

// --- Views ---------------------------------------------------------------------------------------

function show(name, changes = {}) {
  if (name !== tab) filters = { ...filters, text: "", region: "", type: "", severity: "", public: false };
  tab = name;
  Object.assign(filters, changes);
  document.querySelector(".tabs").replaceChildren(...TABS.map((t) =>
    h("button", { role: "tab", "aria-selected": String(t === tab), onclick: () => show(t) }, t)));
  drawFilters();
  render();
}

function render(keepPage = false) {
  if (!keepPage) shown = PAGE;
  $("view").replaceChildren(...{ Overview: overview, Assets: assetTable, Exposure: exposure, Visibility: visibility, Gaps: gaps }[tab]());
}

function overview() {
  const list = scan.assets.filter((row) => matches(row));
  const urgent = scan.findings.filter((f) => matches(f) && (f.severity === "critical" || f.severity === "high"));
  const missing = scan.gaps.filter((row) => matches(row));
  const tile = (value, label, go) => h("button", { class: "tile", onclick: go }, h("b", {}, value.toLocaleString()), h("span", {}, label));
  const byType = Object.entries(Object.groupBy(list, (a) => a.type)).map(([type, rows]) => [type, rows.length]).sort((a, b) => b[1] - a[1]);
  const most = byType[0]?.[1] || 1;
  const rest = byType.length - 12;
  const grouped = group(urgent).slice(0, 8);
  const places = scan.checks.filter((row) => matches(row));
  return [
    h("div", { class: "tiles" },
      tile(filters.account ? 1 : scan.accounts.length, scan.accounts.length === 1 || filters.account ? "account" : "accounts", () => show("Gaps")),
      tile(list.length, "assets", () => show("Assets")),
      tile(list.filter((a) => a.public).length, "internet-facing assets", () => show("Assets", { public: true })),
      tile(urgent.length, "critical and high findings", () => show("Exposure")),
      tile(missing.length, "gaps in what we could see", () => show("Gaps"))),
    h("div", { class: "columns" },
      h("section", { class: "panel" }, h("h2", {}, "Look at these first"),
        grouped.length ? h("ul", { class: "list" }, grouped.map(([first, rows]) => h("li", {}, severity(first.severity),
          h("button", { class: "link", onclick: () => show(first.category === "visibility" ? "Visibility" : "Exposure", { text: first.title }) }, first.title),
          h("span", { class: "muted" }, rows.length)))) : h("p", { class: "muted" }, "No critical or high findings in what this scan could see.")),
      h("section", { class: "panel" }, h("h2", {}, "Logs and detection"),
        h("ul", { class: "list" }, SOURCES.map((source) => {
          const needed = places.filter((c) => c.source === source && c.status !== "n/a");
          const on = needed.filter((c) => c.status === "on").length;
          const unknown = needed.filter((c) => c.status === "unknown").length;
          const status = !needed.length ? "n/a" : on === needed.length ? "on" : unknown === needed.length ? "unknown" : on || needed.some((c) => c.status === "partial") ? "partial" : "off";
          return h("li", {}, h("span", { class: "tag" }, mark(status), MARKS[status][1]),
            h("button", { class: "link", onclick: () => show("Visibility") }, source),
            h("span", { class: "muted" }, needed.length ? `on in ${on} of ${needed.length}${unknown ? `, ${unknown} unknown` : ""}` : ""));
        })),
        h("p", { class: "hint" }, "Counted once for each account and region.")),
      h("section", { class: "panel" }, h("h2", {}, "Assets by type"),
        h("div", { class: "bars" }, byType.slice(0, 12).flatMap(([type, n]) => {
          const bar = h("div", { class: "bar", title: `${title(type)}: ${n.toLocaleString()}` });
          bar.style.width = `${(n / most) * 100}%`;
          return [h("button", { class: "link", onclick: () => show("Assets", { type }) }, title(type)), h("div", {}, bar), h("span", { class: "value" }, n.toLocaleString())];
        })),
        rest > 0 && h("p", { class: "hint" }, `${count(rest, "more type")} under Assets.`))),
  ];
}

function table(headings, rows, more = 0) {
  if (!rows.length) return h("p", { class: "muted" }, "Nothing matches.");
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, headings.map((x) => h("th", {}, x)))),
    h("tbody", {}, rows)), more > 0 && h("div", { class: "actions" }, h("button", { onclick: () => { shown += PAGE; render(true); } }, `Show more (${more.toLocaleString()} left)`)));
}

function assetTable() {
  const list = assets();
  const cells = (a) => h("tr", {},
    h("td", {}, h("button", { class: "link", onclick: () => details(a) }, a.name), a.name !== a.id && h("div", { class: "muted" }, a.id)),
    h("td", {}, title(a.type)),
    h("td", {}, names[a.account] || a.account),
    h("td", { class: "fixed" }, a.region),
    h("td", {}, a.state),
    h("td", { class: "fixed" }, a.public ? "Yes" : ""));
  return [h("p", { class: "muted" }, count(list.length, "asset")),
    table(["Name", "Type", "Account", "Region", "State", "Internet-facing"], list.slice(0, shown).map(cells), list.length - shown)];
}

function group(list) {
  const groups = new Map();
  for (const f of list) {
    const key = `${f.severity} ${f.title}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  return [...groups.values()].map((rows) => [rows[0], rows]);
}

function findingList(list) {
  return group(list).map(([first, rows]) => {
    const sameDetail = rows.every((f) => f.detail === first.detail);
    const body = h("div", { class: "body" });
    const fill = () => {
      if (body.childElementCount) return;
      body.append(
        sameDetail ? h("p", {}, first.detail) : "",
        h("p", {}, h("strong", {}, "What to do: "), first.next_step),
        table(["Asset", "Account", "Region", ...(sameDetail ? [] : ["Detail"])], rows.slice(0, 500).map((f) => h("tr", {},
          h("td", {}, f.asset ? h("button", { class: "link", onclick: () => details(scan.assets.find((a) => a.key === f.asset)) }, f.asset_name) : h("span", { class: "muted" }, "Whole account")),
          h("td", {}, names[f.account] || f.account), h("td", { class: "fixed" }, f.region), !sameDetail && h("td", {}, f.detail)))),
        rows.length > 500 ? h("p", { class: "hint" }, "Showing the first 500. The CSV export has all of them.") : "");
    };
    return h("details", { class: "finding", ontoggle: fill },
      h("summary", {}, severity(first.severity), h("strong", {}, first.title), h("span", { class: "muted" }, rows.length)), body);
  });
}

function exposure() {
  const list = findings("exposure", "identity");
  return [h("p", { class: "muted" }, `${count(list.length, "finding")}. Network reach is worked out from public addresses and security groups. Network ACLs and routes are not checked.`),
    ...(list.length ? findingList(list) : [h("p", { class: "muted" }, "Nothing matches. Check Gaps before you treat this as a clean result.")])];
}

function visibility() {
  const checks = scan.checks.filter((c) => matches(c, "")); // stays whole while the findings below are searched
  const reason = h("p", { "aria-live": "polite" }, "Select a cell to see the reason.");
  const places = new Map();
  for (const c of checks) {
    const key = `${c.account} ${c.region}`;
    if (!places.has(key)) places.set(key, {});
    places.get(key)[c.source] = c;
  }
  const rows = [...places.entries()].sort().map(([key, row]) => {
    const [account, region] = key.split(" ");
    return h("tr", {}, h("td", {}, names[account] || account), h("td", { class: "fixed" }, region),
      SOURCES.map((s) => {
        const check = row[s] || { status: "unknown", note: "Not checked" };
        const explain = () => { reason.textContent = `${s} in ${names[account] || account}, ${region}: ${check.note || MARKS[check.status][1]}`; };
        return h("td", { class: "fixed" }, h("button", { class: "cell tag", title: check.note, onclick: explain }, mark(check.status), MARKS[check.status][1]));
      }));
  });
  return [h("p", { class: "muted" }, "What a responder would have to work with in each region."),
    table(["Account", "Region", ...SOURCES], rows), reason, ...findingList(findings("visibility"))];
}

function gaps() {
  const accounts = scan.accounts.filter((a) => !filters.account || a.id === filters.account);
  const list = scan.gaps.filter((row) => matches(row));
  const reasons = { denied: "Access denied", unreachable: "No answer", "not set up": "Not set up", error: "Error" };
  const states = { done: "Scanned", failed: "Not scanned", pending: "Not scanned", scanning: "Not finished" };
  const notices = scan.notices || []; // scans saved by earlier versions have none
  return [
    ...(notices.length ? [h("h2", {}, "How this scan was run"), ...notices.map((text) => h("p", { class: "advice" }, text))] : []),
    h("h2", {}, "Accounts"),
    table(["Account", "Result", "Regions", "Note"], accounts.map((a) => h("tr", {}, h("td", {}, accountName(a.id)), h("td", {}, states[a.status]), h("td", {}, a.regions.length), h("td", {}, a.message)))),
    h("h2", {}, "What the scan could not see"),
    list.length ? table(["What", "Account", "Region", "Why", "Times", "AWS said"], list.map((g) => h("tr", {},
      h("td", {}, g.what), h("td", {}, names[g.account] || g.account), h("td", { class: "fixed" }, g.region), h("td", { class: "fixed" }, reasons[g.reason]), h("td", {}, g.count), h("td", { class: "muted" }, g.message))))
      : h("p", { class: "muted" }, "Every check ran."),
    h("p", { class: "hint" }, "In services this tool does not list one by one, it finds resources that are tagged, and untagged ones where AWS Resource Explorer is set up."),
  ];
}

function details(asset) {
  const value = (v) => (Array.isArray(v) ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : x)).join(", ") : v === true ? "yes" : v === false ? "no" : typeof v === "object" ? JSON.stringify(v) : String(v));
  const facts = (entries) => h("dl", { class: "facts" }, entries.filter(([, v]) => v !== "" && v !== undefined).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, value(v))]));
  const tags = Object.entries(asset.tags);
  const related = scan.findings.filter((f) => f.asset === asset.key);
  $("asset-body").replaceChildren(
    h("div", { class: "drawer-head" }, h("h2", {}, asset.name), h("button", { onclick: () => $("asset-dialog").close() }, "Close")),
    facts([["Type", title(asset.type)], ["ID", asset.id], ["ARN", asset.arn], ["Account", accountName(asset.account)], ["Region", asset.region], ["State", asset.state], ["Created", asset.created], ["Internet-facing", asset.public]]),
    ...(related.length ? [h("h2", {}, "Findings"), h("ul", { class: "list" }, related.map((f) => h("li", {}, severity(f.severity), h("span", {}, f.title, h("div", { class: "muted" }, f.detail)))))] : []),
    h("h2", {}, "Details"), facts(Object.entries(asset.details).map(([k, v]) => [title(k), v])),
    h("h2", {}, "Tags"), tags.length ? facts(tags) : h("p", { class: "muted" }, "No tags."));
  $("asset-dialog").showModal();
}

// --- Gear menu -----------------------------------------------------------------------------------

$("theme-choices").append(...THEMES.map(([id, name]) => h("label", {},
  h("input", { type: "radio", name: "theme", value: id, checked: document.documentElement.dataset.theme === id, onchange: () => {
    setTheme(id);
    try { localStorage.setItem("aws-enum-theme", id); } catch { /* storage is blocked, so the choice lasts until reload */ }
  } }), name, h("span", { class: "swatch", "data-theme": id }))));
$("menu").addEventListener("beforetoggle", (event) => {
  if (event.newState !== "open") return;
  const box = $("gear").getBoundingClientRect();
  $("menu").style.top = `${box.bottom + 6}px`;
  $("menu").style.right = `${document.documentElement.clientWidth - box.right}px`;
});
$("about-open").onclick = () => {
  $("menu").hidePopover();
  $("about-dialog").showModal();
};

// --- New scan ------------------------------------------------------------------------------------

let credentials, loginTimer;

// Shows who the active credentials belong to, in the gear menu and both dialogs.
async function identify() {
  const places = ["identity", "active"].map($);
  places.forEach((el) => { el.textContent = "Checking who you are signed in as…"; });
  $("menu-who").textContent = "";
  try {
    const who = await api("/api/identity");
    const role = who.arn.split(":").pop();
    places.forEach((el) => el.replaceChildren(
      h("strong", {}, "Active: "), `account ${who.account}, ${role}${credentials.pasted ? " (pasted)" : ""}`,
      ...who.warnings.map((text) => h("span", { class: "advice" }, text))));
    $("menu-who").textContent = `${who.account}, ${role}`;
  } catch (error) {
    places.forEach((el) => el.replaceChildren(h("span", { class: "error" }, error.message)));
    $("menu-who").textContent = "Not signed in";
  }
}

function showCredentials(next) {
  credentials = next;
  const options = [{ name: "", sso: next.default_sso }, ...next.profiles];
  $("profile").replaceChildren(
    ...(next.pasted ? [h("option", { value: "", selected: true, disabled: true }, "Using pasted credentials")] : []),
    ...options.map((p) => h("option", { value: p.name, selected: !next.pasted && p.name === next.profile }, p.name || (setup.demo ? "Demo organization" : "Default credentials"))));
  $("sso").hidden = next.pasted || !options.find((p) => p.name === next.profile)?.sso;
  $("forget").hidden = !next.pasted;
  return identify();
}

async function changeCredentials(path, body) {
  $("credentials-error").textContent = "";
  try {
    const next = await api(path, body);
    await showCredentials(next);
    return true;
  } catch (error) {
    $("credentials-error").textContent = error.message;
    return false;
  }
}

function followLogin(login) {
  clearTimeout(loginTimer);
  const texts = { running: "Finish signing in in the browser window that opened.", done: "Signed in.", failed: "Sign-in did not finish.", idle: "" };
  $("sso-status").textContent = [texts[login.status], login.status === "done" ? "" : login.output.trim()].filter(Boolean).join("\n");
  $("sso-login").disabled = login.status === "running";
  if (login.status === "done") identify();
  if (login.status === "running") {
    loginTimer = setTimeout(() => api("/api/login").then(followLogin).catch((error) => {
      $("sso-login").disabled = false;
      $("credentials-error").textContent = error.message;
    }), 1000);
  }
}

function openCredentials() {
  $("credentials-error").textContent = $("sso-status").textContent = "";
  $("credentials-dialog").showModal();
  identify();
}
$("credentials-open").onclick = () => {
  $("menu").hidePopover();
  openCredentials();
};
$("change-credentials").onclick = openCredentials;
$("credentials-close").onclick = () => $("credentials-dialog").close();
$("credentials-dialog").onclose = () => { $("pasted").value = ""; };
$("profile").onchange = (event) => changeCredentials("/api/credentials", { profile: event.target.value });
$("forget").onclick = () => changeCredentials("/api/credentials/forget", {});
$("pasted").oninput = () => { $("credentials-error").textContent = ""; };
$("sso-login").onclick = () => {
  $("credentials-error").textContent = "";
  api("/api/login", {}).then(followLogin).catch((error) => { $("credentials-error").textContent = error.message; });
};
$("paste-form").onsubmit = async (event) => {
  event.preventDefault();
  const pasted = $("pasted").value;
  $("pasted").value = ""; // do not leave them on the page, whether or not AWS accepts them
  if (await changeCredentials("/api/credentials", { pasted })) $("paste-box").open = false;
};

function openDialog() {
  $("scan-error").textContent = "";
  $("scan-dialog").showModal();
  identify();
}

$("new-scan").onclick = $("first-scan").onclick = openDialog;
$("cancel-dialog").onclick = () => $("scan-dialog").close();
$("copy-policy").onclick = async () => {
  await navigator.clipboard.writeText($("policy").textContent);
  $("copy-policy").textContent = "Copied";
};
$("scan-select").onchange = (e) => open(e.target.value).catch((error) => banner(error.message));
$("scan-form").onchange = () => { $("org-fields").hidden = $("scan-form").scope.value !== "organization"; };
$("scan-form").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.target, button = form.querySelector("[type=submit]");
  button.disabled = true;
  $("scan-error").textContent = "";
  try {
    const organization = form.scope.value === "organization";
    const progress = await api("/api/scans", {
      organization,
      role: organization ? form.role.value : "", external_id: organization ? form.external_id.value : "",
      regions: form.regions.value.split(/[\s,]+/).filter(Boolean),
    });
    $("scan-dialog").close();
    watch(progress);
  } catch (error) {
    $("scan-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
};
$("asset-dialog").onclick = (event) => { if (event.target === $("asset-dialog")) $("asset-dialog").close(); };

start().catch((error) => banner(error.message));
