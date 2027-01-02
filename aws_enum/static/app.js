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
const ADMIN_LIMIT = "“Administrator” means that a policy grants full access. Explicit denies, permissions boundaries and organization policies can take some of it away, and are not checked. Other ways to gain full access are not checked either.";
const MARKS = { on: ["✓", "On"], partial: ["◐", "Partly on"], off: ["✕", "Off"], blocked: ["⊘", "Blocked"], unknown: ["?", "Unknown"], "n/a": ["–", "Not needed"] };

let setup, scan, names = {}, tab = "Overview", shown = PAGE, poll;
const TAB_FILTERS = { text: "", region: "", type: "", category: "", severity: "", area: "", public: "", gone: "" }; // cleared on a change of tab
let filters = { ...TAB_FILTERS, account: "" };

async function api(path, body) {
  const options = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("AWS Enum has stopped. In its terminal, run ./start.sh again and leave that terminal open. Then use the new page that opens, and close this one.");
  }
  if (response.status === 403) throw new Error("AWS Enum was started again, so this page is out of date. Use the page that opened then, and close this one.");
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `The local server answered ${response.status}. Is aws-enum still running?`);
  return data;
}

const ACRONYMS = /\b(vpc|dns|ip|ips|api|id|arn|url|urls|acl)\b/g;
const title = (text) => {
  const words = text.replaceAll("_", " ").replace(ACRONYMS, (w) => w.toUpperCase().replace(/(IP|URL)S$/, "$1s"));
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
  api("/api/credentials").then(showCredentials).then(identify).catch((error) => banner(error.message));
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
  filters = { ...TAB_FILTERS, account: "" };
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
// A deleted instance is not counted, but a search still finds it.
const gone = (a) => a.type === "instance" && ["terminated", "deleted"].includes(a.state);
const assets = () => scan.assets.filter((a) => matches(a) && (filters.gone ? gone(a) : filters.text.trim() || !gone(a)) && (!filters.type || a.type === filters.type) && (!filters.category || category(a) === filters.category) && (!filters.public || exposed(a) === filters.public));
// Reachable from the internet, or open to everyone. The scan saves null when it could not tell.
const exposed = (a) => (a.public === null ? "unknown" : a.public ? "yes" : "no");
const FACING = { yes: "Internet-facing", unknown: "Could not tell" };
const URGENT = ["critical", "high"];
const SEVERITY_CHOICES = { urgent: "Critical and high", ...Object.fromEntries(SEVERITIES.map((level) => [level, title(level)])) };
const severityMatches = (f) => !filters.severity || (filters.severity === "urgent" ? URGENT.includes(f.severity) : f.severity === filters.severity);
const findings = (...categories) => scan.findings.filter((f) => categories.includes(f.category) && matches(f) && severityMatches(f));
// The Exposure tab leaves out visibility findings, which have their own tab, unless they are asked for.
const AREA_CHOICES = { all: "All areas", ...AREAS };
const areasShown = () => (filters.area === "all" ? Object.keys(AREAS) : filters.area ? [filters.area] : ["exposure", "identity"]);

function picker(key, label, values, text = (v) => v) {
  return h("select", { "aria-label": label, onchange: (e) => { filters[key] = e.target.value; render(); } },
    h("option", { value: "" }, label),
    values.map((v) => h("option", { value: v, selected: filters[key] === v }, text(v))));
}

function drawFilters() {
  const unique = (rows, key) => [...new Set(rows.map((r) => r[key]))].filter(Boolean).sort();
  const parts = [];
  if (tab === "Overview") {
    parts.push(viewPicker());
  } else {
    parts.push(h("input", {
      type: "search", value: filters.text, "aria-label": "Search",
      placeholder: tab === "Assets" ? "Search by name, IP, ARN, access key, tag…" : "Search",
      oninput: (e) => { filters.text = e.target.value; render(); },
    }));
  }
  if (scan.accounts.length > 1) parts.push(picker("account", "All accounts", scan.accounts.map((a) => a.id), accountName));
  if (tab === "Assets") {
    parts.push(picker("region", "All regions", unique(scan.assets, "region")), picker("category", "All categories", CATEGORIES), picker("type", "All types", unique(scan.assets, "type"), title));
    parts.push(picker("public", "Internet-facing or not", Object.keys(FACING), (v) => FACING[v]));
  }
  if (tab === "Exposure") {
    parts.push(picker("severity", "All severities", Object.keys(SEVERITY_CHOICES), (v) => SEVERITY_CHOICES[v]));
    parts.push(picker("area", "Exposure and identity", Object.keys(AREA_CHOICES), (v) => AREA_CHOICES[v]));
  }
  const file = { Assets: "assets", Exposure: "findings", Visibility: "checks", Gaps: "gaps" }[tab];
  if (file) parts.push(h("a", { href: `/api/scans/${scan.id}/${file}.csv`, download: "" }, `Export all ${file === "checks" ? "log sources" : file} (CSV)`));
  $("filters").replaceChildren(...parts);
}

// --- Views ---------------------------------------------------------------------------------------

function show(name, changes = {}) {
  if (name !== tab) filters = { ...filters, ...TAB_FILTERS };
  tab = name;
  Object.assign(filters, changes);
  document.querySelector(".tabs").replaceChildren(...TABS.map((t) =>
    h("button", { role: "tab", "aria-selected": String(t === tab), onclick: () => show(t) }, t)));
  drawFilters();
  render();
}

function render(keepPage = false) {
  if (!keepPage) shown = PAGE;
  $("view").replaceChildren(...{ Overview: overview, Assets: assetTable, Exposure: exposure, Visibility: visibility, Gaps: gaps }[tab]().filter(Boolean));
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
    h("td", { class: "fixed" }, { yes: "Yes", unknown: "Unknown", no: "" }[exposed(a)]));
  const deleted = list.filter(gone).length;
  const hidden = filters.gone || filters.text.trim() ? 0 : scan.assets.filter((a) => matches(a) && gone(a)).length;
  const toggle = (value, text) => h("button", { class: "link", onclick: () => show("Assets", { text: "", type: "", category: "", public: "", gone: value }) }, text);
  return [h("p", { class: "muted" }, count(list.length - deleted, "asset"),
    deleted > 0 && ` and ${count(deleted, "deleted instance")}`, ". ",
    hidden > 0 && [`${count(hidden, "deleted instance")} not counted. `, toggle("yes", "Show")], filters.gone && toggle("", "Show all assets")),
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
  const list = findings(...areasShown());
  const unsure = scan.assets.filter((a) => matches(a, "") && exposed(a) === "unknown").length;
  return [unsure > 0 && h("p", { class: "advice" }, `The scan could not tell whether ${count(unsure, "asset")} can be reached from outside, because something was not readable. `,
      h("button", { class: "link", onclick: () => show("Assets", { public: "unknown" }) }, "Show them")),
    h("p", { class: "muted" }, `${count(list.length, "finding")}. Network reach is worked out from public addresses, security groups, network ACLs and routes. Firewalls and VPC Block Public Access are not checked.`),
    list.some((f) => f.category === "identity") && h("p", { class: "muted" }, ADMIN_LIMIT),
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

// Why the list of gaps is empty. Only a finished scan with no gaps means that every check ran.
function noGaps(accounts) {
  const hidden = scan.gaps.filter((row) => matches(row, "")).length;
  if (hidden) return `Nothing matches. Clear the search to see ${count(hidden, "gap")}.`;
  if (scan.status !== "done" || accounts.some((a) => a.status !== "done")) return "No gaps were recorded, but not everything was scanned, so there can be others.";
  return filters.account ? "Every check ran in this account." : "Every check ran.";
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
    table(["Account", "Result", "Regions", "Note"], accounts.map((a) => h("tr", {}, h("td", {}, accountName(a.id)), h("td", {}, states[a.status]), h("td", {}, a.regions.length), h("td", {}, a.message || (a.blocked?.length ? `${count(a.blocked.length, "more region")} closed to this account` : ""))))),
    h("h2", {}, "What the scan could not see"),
    list.length ? table(["What", "Account", "Region", "Why", "Times", "AWS said"], list.map((g) => h("tr", {},
      h("td", {}, g.what), h("td", {}, names[g.account] || g.account), h("td", { class: "fixed" }, g.region), h("td", { class: "fixed" }, reasons[g.reason]), h("td", {}, g.count), h("td", { class: "muted" }, g.message))))
      : h("p", { class: "muted" }, noGaps(accounts)),
    h("p", { class: "hint" }, "In services this tool does not list one by one, it finds resources that are tagged, and untagged ones where AWS Resource Explorer is set up."),
  ];
}

function ports(rule) {
  if (rule.protocol === "-1") return "All traffic";
  const name = /^\d+$/.test(rule.protocol) ? `Protocol ${rule.protocol}` : rule.protocol.toUpperCase();
  if (!["tcp", "udp"].includes(rule.protocol)) return name;
  const from = rule.from ?? 0, to = rule.to ?? 65535;
  if (from === 0 && to === 65535) return `${name}, all ports`;
  return `${name} ${from === to ? from : `${from}-${to}`}`;
}

// The inbound rules of a security group, or of every group that an asset uses.
function inboundRules(asset) {
  const find = (id) => scan.assets.find((a) => a.type === "security group" && a.id === id);
  const own = asset.type === "security group";
  // An instance names the groups of its main network interface only, so add those of its other ones.
  const users = [asset, ...scan.assets.filter((a) => a.type === "network interface" && a.details.attached_to === asset.id)];
  const ids = own ? [asset.id] : [...new Set(users.flatMap((a) => a.details.security_groups || []))];
  if (!ids.length) return [];
  const label = (id, short = false) => {
    const found = find(id);
    return found ? h("button", { class: "link", onclick: () => details(found) }, found.name === id || short ? found.name : `${found.name} (${id})`) : id;
  };
  const source = (rule) => {
    if (["0.0.0.0/0", "::/0"].includes(rule.source)) return h("strong", {}, `Anywhere (${rule.source})`);
    if (rule.source.startsWith("pl-")) return `Prefix list ${rule.source}`;
    if (rule.source === asset.id) return "This same group";
    return [label(rule.source), rule.account ? ` in account ${accountName(rule.account)}` : ""];
  };
  const rows = [], problems = [];
  for (const id of ids) {
    const rules = find(id)?.details.inbound_rules;
    if (!find(id)) problems.push(`The rules of ${id} could not be read.`);
    else if (!rules) problems.push("This scan was made by an earlier version, which did not keep these rules. Run a new scan to see them.");
    else if (!rules.length) problems.push(own ? "No inbound rules, so this group lets nothing in." : `${id} has no inbound rules.`);
    for (const rule of rules || []) rows.push(h("tr", {}, h("td", { class: "fixed" }, ports(rule)), h("td", {}, source(rule)), h("td", {}, rule.description), !own && h("td", {}, label(id, true))));
  }
  return [h("h2", {}, own ? "Inbound rules" : "Inbound rules of its security groups"),
    ...[...new Set(problems)].map((text) => h("p", { class: "muted" }, text)),
    rows.length > 0 && table(["Ports", "Source", "Description", ...(own ? [] : ["Group"])], rows)].filter(Boolean);
}

function details(asset) {
  const value = (v) => (Array.isArray(v) ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : x)).join(", ") : v === true ? "yes" : v === false ? "no" : typeof v === "object" ? JSON.stringify(v) : String(v));
  const facts = (entries) => h("dl", { class: "facts" }, entries.filter(([, v]) => v !== "" && v !== undefined).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, value(v))]));
  const tags = Object.entries(asset.tags);
  const related = scan.findings.filter((f) => f.asset === asset.key);
  openDrawer(asset.name,
    facts([["Type", title(asset.type)], ["ID", asset.id], ["ARN", asset.arn], ["Account", accountName(asset.account)], ["Region", asset.region], ["State", asset.state], ["Created", asset.created], ["Internet-facing", asset.type === "security group" ? "" : exposed(asset)]]),
    ...(related.length ? [h("h2", {}, "Findings"), h("ul", { class: "list" }, related.map((f) => h("li", {}, severity(f.severity), h("span", {}, f.title, h("div", { class: "muted" }, f.detail)))))] : []),
    ...inboundRules(asset),
    h("h2", {}, "Details"), facts(Object.entries(asset.details).filter(([k]) => k !== "inbound_rules").map(([k, v]) => [title(k), v])),
    "administrator" in asset.details && h("p", { class: "hint" }, ADMIN_LIMIT),
    h("h2", {}, "Tags"), tags.length ? facts(tags) : h("p", { class: "muted" }, "No tags."));
}

function openDrawer(heading, ...body) {
  $("asset-body").replaceChildren(
    h("div", { class: "drawer-head" }, h("h2", {}, heading), h("button", { onclick: () => $("asset-dialog").close() }, "Close")),
    ...body.filter(Boolean));
  if (!$("asset-dialog").open) $("asset-dialog").showModal(); // a link inside it can lead to another asset
  $("asset-dialog").scrollTop = 0;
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
// --- Branding: the person's own name and logo, as in Cyber Terrain Scout ---------------------------

let branding = { prefix: "", logo: "", logo_size: "medium" }, chosenLogo = "";
const MAX_LOGO_KB = 512;
const brandName = (prefix) => `${prefix.replace(/\s+/g, " ").trim()} AWS Enum`.trim();
function showLogo(img, url, size) {
  img.hidden = !url;
  if (url) img.src = url;
  else img.removeAttribute("src");
  img.classList.toggle("small", size === "small");
}
function showBranding(saved) {
  branding = saved;
  document.title = $("brand-name").textContent = brandName(saved.prefix);
  showLogo($("brand-logo"), saved.logo, saved.logo_size);
  document.querySelector("link[rel=icon]")?.remove();
  if (saved.logo) document.head.append(h("link", { rel: "icon", href: saved.logo }));
}
function previewBranding() {
  const form = $("branding-form");
  $("preview-name").textContent = brandName(form.prefix.value);
  showLogo($("preview-logo"), chosenLogo || (form.remove_logo.checked ? "" : branding.logo), form.logo_size.value);
}
function dropChosenLogo() {
  URL.revokeObjectURL(chosenLogo);
  chosenLogo = "";
}
async function asBase64(file) {
  const url = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("The browser could not read that file. Choose it again."));
    reader.readAsDataURL(file);
  });
  return url.slice(url.indexOf(",") + 1);
}
async function changeBranding(path, makeBody) {
  $("branding-error").textContent = "";
  try {
    showBranding(await api(path, await makeBody()));
    $("branding-dialog").close();
  } catch (error) {
    $("branding-error").textContent = error.message;
  }
}
$("branding-open").onclick = () => {
  const form = $("branding-form");
  $("menu").hidePopover();
  form.reset();
  form.prefix.value = branding.prefix;
  form.logo_size.value = branding.logo_size;
  $("remove-logo").hidden = !branding.logo;
  $("branding-error").textContent = "";
  previewBranding();
  $("branding-dialog").showModal();
};
$("branding-form").oninput = previewBranding;
$("branding-form").logo.onchange = (event) => {
  const file = event.target.files[0];
  const tooBig = file && file.size > MAX_LOGO_KB * 1024;
  dropChosenLogo();
  if (tooBig) event.target.value = "";
  else if (file) chosenLogo = URL.createObjectURL(file);
  $("branding-error").textContent = tooBig ? `The logo must be ${MAX_LOGO_KB} KB or smaller.` : "";
  previewBranding();
};
$("branding-form").onsubmit = (event) => {
  event.preventDefault();
  const form = event.target, file = form.logo.files[0];
  changeBranding("/api/branding", async () => ({
    prefix: form.prefix.value, logo_size: form.logo_size.value, remove_logo: form.remove_logo.checked,
    logo: file ? await asBase64(file) : "",
  }));
};
$("branding-reset").onclick = () => changeBranding("/api/branding/reset", () => ({}));
$("branding-cancel").onclick = () => $("branding-dialog").close();
$("branding-dialog").onclose = dropChosenLogo;
api("/api/branding").then(showBranding).catch(() => { /* start() reports that the server cannot be reached */ });

$("about-open").onclick = () => {
  $("menu").hidePopover();
  $("about-dialog").showModal();
};

// --- Help ----------------------------------------------------------------------------------------

function openHelp(section) {
  $(section).open = true; // the sections share a name, so this closes the others
  if (!$("help-dialog").open) $("help-dialog").showModal();
  $("help-dialog").scrollTop = 0;
}
$("help-open").onclick = () => {
  $("menu").hidePopover();
  openHelp("help-credentials");
};
for (const link of document.querySelectorAll("[data-help]")) link.onclick = () => openHelp(link.dataset.help);
for (const button of document.querySelectorAll(".command button")) {
  button.onclick = async () => {
    await navigator.clipboard.writeText(button.previousElementSibling.textContent);
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  };
}

// --- New scan ------------------------------------------------------------------------------------

const CONSOLE_PROFILE = "aws-enum"; // the name in the `aws login` command on the page
let credentials, loginTimer;
let connection; // who AWS says we are, null when not connected, undefined while checking

const roleOf = (who) => who.arn.split(":").pop();
const advice = (who) => who.warnings.map((text) => h("span", { class: "advice" }, text));

// Asks AWS who the credentials belong to, and shows it in the gear menu and both dialogs.
// Returns what went wrong, or "".
async function identify() {
  connection = undefined;
  let problem = "";
  $("identity").textContent = "Checking your connection…";
  $("menu-who").textContent = "";
  showConnection();
  try {
    const who = await api("/api/identity");
    connection = who.account ? who : null;
  } catch (error) {
    connection = null;
    problem = error.message;
  }
  if (connection) {
    $("identity").replaceChildren(h("strong", {}, "Connected: "), `account ${connection.account}, ${roleOf(connection)}`, ...advice(connection));
  } else {
    $("identity").textContent = "Not connected to AWS yet.";
  }
  $("menu-who").textContent = connection ? `${connection.account}, ${roleOf(connection)}` : "Not connected";
  showConnection();
  return problem;
}

function showConnection(switching = false) {
  $("checking").hidden = connection !== undefined;
  $("connected").hidden = $("connected-scan").hidden = !connection || switching;
  $("connect").hidden = connection === undefined || (Boolean(connection) && !switching);
  if (!connection) return;
  $("connected-account").textContent = connection.account;
  $("connected-as").textContent = roleOf(connection) + (credentials.pasted ? " (pasted keys)" : "");
  $("connected-advice").replaceChildren(...advice(connection));
}

function showCredentials(next) {
  credentials = next;
  const options = [{ name: "", sso: next.default_sso }, ...next.profiles];
  $("profile").replaceChildren(...options.map((p) =>
    h("option", { value: p.name, selected: p.name === next.profile }, p.name || "Default")));
  $("way-profile").hidden = !next.profiles.length;
  $("forget").hidden = !next.pasted;
  showSso();
}

function showSso() {
  const name = $("profile").value;
  $("sso").hidden = !(name ? credentials.profiles.find((p) => p.name === name)?.sso : credentials.default_sso);
  $("sso-status").textContent = "";
}

function chooseWay(way) {
  for (const input of document.querySelectorAll("[name=way]")) input.checked = input.value === way;
  for (const form of document.querySelectorAll(".way")) form.hidden = form.dataset.way !== way;
  $("credentials-error").textContent = "";
}

// Runs one attempt to connect, with its button off and any problem shown under the steps.
async function attempt(form, action) {
  const button = form.querySelector("[type=submit]");
  button.disabled = true;
  $("credentials-error").textContent = "";
  try {
    await action();
    const problem = await identify();
    if (!connection) throw new Error(problem || "This profile has no saved sign-in. Choose another way to connect.");
  } catch (error) {
    $("credentials-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
const choose = async (body) => showCredentials(await api("/api/credentials", body));

function followLogin(login) {
  clearTimeout(loginTimer);
  const texts = { running: "Finish signing in in the browser window that opened.", done: "Signed in. Now click Connect.", failed: "Sign-in did not finish.", idle: "" };
  $("sso-status").textContent = [texts[login.status], login.status === "done" ? "" : login.output.trim()].filter(Boolean).join("\n");
  $("sso-login").disabled = login.status === "running";
  if (login.status === "running") {
    loginTimer = setTimeout(() => api("/api/login").then(followLogin).catch((error) => {
      $("sso-login").disabled = false;
      $("credentials-error").textContent = error.message;
    }), 1000);
  }
}

async function openCredentials() {
  chooseWay("");
  connection = undefined; // show nothing to act on until both answers are in
  showConnection();
  $("credentials-dialog").showModal();
  try {
    showCredentials(await api("/api/credentials")); // read again, so that a profile made since is listed
    $("credentials-error").textContent = await identify();
  } catch (error) {
    $("credentials-error").textContent = error.message;
  }
}
$("credentials-open").onclick = () => {
  $("menu").hidePopover();
  openCredentials();
};
$("change-credentials").onclick = openCredentials;
$("switch").onclick = () => showConnection(true);
$("credentials-close").onclick = () => $("credentials-dialog").close();
$("connected-scan").onclick = () => {
  $("credentials-dialog").close();
  if (!$("scan-dialog").open) openDialog();
};
$("credentials-dialog").onclose = () => { $("pasted").value = ""; };
for (const input of document.querySelectorAll("[name=way]")) input.onchange = () => chooseWay(input.value);
$("profile").onchange = showSso;
$("pasted").oninput = () => { $("credentials-error").textContent = ""; };
$("forget").onclick = async () => {
  chooseWay("");
  await api("/api/credentials/forget", {}).then(showCredentials);
  await identify();
};
$("sso-login").onclick = async () => {
  $("credentials-error").textContent = "";
  try {
    await api("/api/credentials", { profile: $("profile").value });
    followLogin(await api("/api/login", {}));
  } catch (error) {
    $("credentials-error").textContent = error.message;
  }
};
$("paste-form").onsubmit = (event) => {
  event.preventDefault();
  const pasted = $("pasted").value;
  $("pasted").value = ""; // do not leave them on the page, whether or not AWS accepts them
  attempt(event.target, () => choose({ pasted }));
};
$("profile-form").onsubmit = (event) => {
  event.preventDefault();
  attempt(event.target, () => choose({ profile: $("profile").value }));
};
$("console-form").onsubmit = (event) => {
  event.preventDefault();
  attempt(event.target, async () => {
    const { profiles } = await api("/api/credentials");
    if (!profiles.some((p) => p.name === CONSOLE_PROFILE)) {
      throw new Error("The sign-in has not finished yet. Run the command in step 2, answer what the terminal asks until it says the profile is updated, then click Connect.");
    }
    await choose({ profile: CONSOLE_PROFILE });
  });
};

function openDialog() {
  if (connection === null) return openCredentials(); // it leads back here once connected
  $("scan-error").textContent = "";
  $("scan-dialog").showModal();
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
