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

const TABS = ["Overview", "Assets", "Exposure", "Visibility", "Gaps", "Ask"];
const SOURCES = ["CloudTrail", "GuardDuty", "Config", "Security Hub", "Access Analyzer", "VPC flow logs", "Host access"];
const SEVERITIES = ["critical", "high", "medium", "low"];
const PAGE = 200;
const ADMIN_LIMIT = "“Administrator” means that a policy grants full access. Explicit denies, permissions boundaries and organization policies can take some of it away, and are not checked. Other ways to gain full access are not checked either.";
const MARKS = { on: ["✓", "On"], partial: ["◐", "Partly on"], off: ["✕", "Off"], blocked: ["⊘", "Blocked"], unknown: ["?", "Unknown"], "n/a": ["–", "Not needed"] };

let setup, scan, names = {}, tab = "Overview", poll; // scan is the open scan's state, without its rows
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
// The page never holds a whole scan. It asks the local server for the scan's state, a summary, or one page of
// rows, so a scan of a thousand accounts opens as fast as a scan of one.

async function start() {
  setup = await api("/api/setup");
  api("/api/credentials").then(showCredentials).then(identify).catch((error) => banner(error.message));
  $("region-list").append(...setup.regions.map((r) => h("option", { value: r })));
  $("version").textContent = setup.version;
  $("folder").textContent = setup.folder;
  $("policy").textContent = JSON.stringify(setup.policy, null, 2);
  $("scan-form").accounts_at_once.value = setup.accounts_at_once;
  if (setup.demo) {
    banner("Demo: this is a simulated organization, not a real AWS account. Some gaps are limits of the simulator.");
    $("scan-form").role.value = "SecurityAudit";
    $("scan-form").regions.value = "us-east-1, eu-west-1";
    $("scan-form").scope.value = "organization";
    $("org-fields").hidden = false;
  }
  await refreshScans();
}

const STATES = { running: "running in another window", cancelled: "stopped early", failed: "failed", paused: "paused, sign-in ran out", interrupted: "interrupted" };

async function refreshScans(select) {
  const scans = await api("/api/scans");
  const label = (s) => {
    const who = s.accounts.length > 1 ? count(s.accounts.length, "account") : s.accounts[0]?.name || s.accounts[0]?.id || "no account";
    const state = s.live ? "running" : s.status === "done" ? "" : STATES[s.status] || s.status;
    return `${when(s.started)}, ${who}${state && ` (${state})`}`;
  };
  $("scan-select").replaceChildren(...scans.map((s) => h("option", { value: s.id }, label(s))));
  document.querySelector(".scan-picker").hidden = !scans.length;
  $("empty").hidden = scans.length > 0;
  const running = scans.find((s) => s.live); // a scan that another copy of AWS Enum runs is opened like a saved one
  if (running) {
    $("scan-select").value = running.id;
    watch(await api(`/api/scans/${running.id}/progress`));
  } else if (scans.length) {
    $("scan-select").value = select || scans[0].id;
    await open($("scan-select").value);
  }
}

function banner(text) {
  $("banner").textContent = text;
  $("banner").hidden = !text;
}

// One request for part of the open scan. Empty filters are left out.
function get(what, params = {}) {
  const query = new URLSearchParams(Object.entries(params).filter(([, value]) => value !== "" && value !== undefined && value !== null));
  return api(`/api/scans/${scan.id}/${what}?${query}`);
}

async function open(id) {
  scan = await api(`/api/scans/${id}`);
  names = Object.fromEntries(scan.accounts.map((a) => [a.id, a.name]));
  if (!setup.demo) banner("");
  showState();
  filters = { ...TAB_FILTERS, account: "" };
  accountResult = "";
  accountsShown = matrixRows = 50;
  $("results").hidden = false;
  show(tab);
}

// --- How complete the scan is --------------------------------------------------------------------
// A scan that missed accounts must not read as a clean result, so this is shown with every view.

const RESULTS = {
  complete: ["Fully scanned", "Every check gave an answer."],
  partial: ["Partly scanned", "Some checks gave no answer. Gaps lists them."],
  denied: ["Access denied", "The role could not be used in this account."],
  failed: ["Failed", "The scan of this account ended with an error."],
  stopped: ["Stopped part way", "The scan was stopped before this account finished."],
  inactive: ["Suspended or closed", "AWS does not let anyone scan this account."],
  waiting: ["Not scanned yet", "The scan ended before it reached this account."],
};
const resultOf = (account) => (account.status === "scanning" ? "waiting" : account.result || "waiting");
const AGAIN = ["partial", "denied", "failed", "stopped", "waiting"]; // results that another run can improve
const left = () => scan.accounts.filter((a) => a.status !== "done" && a.result !== "inactive").length;

// The external ID of an organization scan is never saved, so carrying on asks for it again. Scans of earlier
// versions do not say whether they used one, so for those it is asked for but not needed.
function externalField() {
  const used = scan.options.external_id;
  if (used === false || (used === undefined && !scan.options.organization)) return null;
  const label = used ? "External ID" : "External ID, if the role needs one";
  return h("input", { class: "external-id", placeholder: label, "aria-label": label, autocomplete: "off" });
}

let runNote = ""; // what to say once about the run that has just ended

function showState() {
  const whole = scan.integrity, parts = [];
  if (runNote) parts.push(h("span", {}, runNote, " "));
  runNote = "";
  const reasons = {
    failed: `This scan failed. ${scan.message}`, cancelled: "This scan was stopped early.", paused: scan.message, interrupted: scan.message,
    running: "Another AWS Enum window or terminal is running this scan. These are the accounts it has finished so far. Choose the scan again to see more.",
  };
  if (reasons[scan.status]) parts.push(h("span", {}, reasons[scan.status], " "));
  if (scan.accounts.length && whole.status !== "complete") {
    parts.push(h("span", {}, h("strong", {}, "Incomplete scan: "),
      `${whole.complete.toLocaleString()} of ${count(whole.active, "account")} fully scanned (${whole.percent}%). Results cover only what was read. `,
      h("button", { class: "link", onclick: () => show("Gaps") }, "See what is missing")));
  }
  if (scan.resumable) {
    const external = externalField();
    const button = h("button", { class: "primary", onclick: () => resume(button, external) }, scan.status === "done" || scan.status === "failed" ? `Scan the ${count(left(), "account")} left` : `Resume (${count(left(), "account")} left)`);
    parts.push(h("span", { class: "state-actions" }, scan.status === "paused" && h("button", { onclick: openCredentials }, "Sign in again"), external, button));
  }
  $("scan-state").replaceChildren(...parts);
  $("scan-state").hidden = !parts.length;
}

// Carries on the open scan. With results, scans the accounts that have one of those results again.
async function resume(button, external, results = []) {
  if (connection === null) return openCredentials();
  button.disabled = true;
  try {
    watch(await api(`/api/scans/${scan.id}/resume`, { external_id: external ? external.value : "", results }));
  } catch (error) {
    banner(error.message);
    button.disabled = false;
  }
}

function integrityPanel() {
  const whole = scan.integrity;
  // A scan that another copy of AWS Enum is still running has not ended, so its waiting accounts read differently.
  const meant = (name, meaning) => (name === "waiting" && scan.status === "running" ? "The scan has not reached this account yet." : meaning);
  const rows = Object.entries(RESULTS).filter(([name]) => whole[name] > 0 || name === "complete").map(([name, [label, meaning]]) => h("tr", {},
    h("td", {}, whole[name] ? h("button", { class: "link", onclick: () => { accountResult = name; show("Gaps"); } }, label) : label), h("td", { class: "number" }, whole[name].toLocaleString()), h("td", { class: "muted" }, meant(name, meaning))));
  return h("section", { class: `integrity ${whole.status}` },
    h("h2", {}, "How complete this scan is", h("span", { class: `verdict ${whole.status}` }, whole.status === "complete" ? "Complete" : "Incomplete")),
    h("p", {}, h("b", {}, `${whole.percent}%`), ` of accounts fully scanned: ${whole.complete.toLocaleString()} of ${whole.active.toLocaleString()}`,
      whole.inactive ? `, leaving out ${count(whole.inactive, "suspended or closed account")}.` : "."),
    scan.accounts.length > 1 && h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Result", "Accounts", "What it means"].map((x) => h("th", {}, x)))), h("tbody", {}, rows))),
    whole.status !== "complete" && h("p", { class: "hint" }, "Findings and counts cover only what was read, so an incomplete scan is not a clean result. Regions and services that an organization policy closes are listed under Gaps and do not count against an account."));
}

// --- Progress ------------------------------------------------------------------------------------

function watch(progress) {
  $("results").hidden = true;
  $("empty").hidden = true;
  $("scan-state").hidden = true;
  $("progress").hidden = false;
  document.querySelector(".scan-picker").hidden = true; // it comes back with the result, and would name another scan until then
  clearTimeout(poll);
  const all = progress.accounts;
  const active = all.filter((a) => a.status === "scanning");
  // The numbers are about the accounts that this run scans. Carrying on, or scanning some accounts again,
  // leaves the other accounts as they are, and a closed account is never scanned.
  const run = progress.run, total = run.accounts || 1;
  const queued = Math.max(0, total - active.length - run.finished);
  const share = (a) => (a.tasks_total ? a.tasks_done / a.tasks_total : 0);
  $("progress-title").textContent = !active.length ? "Starting" : active.length === 1 ? `Scanning ${active[0].name || active[0].id}` : `Scanning ${active.length} accounts at once`;
  $("progress-detail").textContent = all.length <= 1 || !run.accounts
    ? `${count(progress.counts.assets, "asset")} ${all.length <= 1 ? "found" : "saved"} so far.`
    : `${run.finished.toLocaleString()} of ${count(total, "account")} finished${run.failed ? `, ${run.failed.toLocaleString()} without a result` : ""}. ${queued.toLocaleString()} waiting. ${count(progress.counts.assets, "asset")} saved so far.`;
  const overall = (run.finished + active.reduce((sum, a) => sum + share(a), 0)) / total;
  $("progress-bar").style.width = `${Math.max(2, overall * 100)}%`;
  $("progress-accounts").replaceChildren(...(all.length > 1 ? active.map((a) => {
    const bar = h("div", {});
    bar.style.width = `${Math.max(2, share(a) * 100)}%`;
    return h("li", {}, h("span", {}, a.name || a.id), h("div", { class: "track" }, bar), h("span", { class: "muted" }, a.tasks_total ? `${a.tasks_done} of ${a.tasks_total}` : "starting"));
  }) : []));
  $("stop-scan").onclick = () => api(`/api/scans/${progress.id}/stop`, {});
  poll = setTimeout(async () => {
    try {
      const next = await api(`/api/scans/${progress.id}/progress`);
      if (next.status === "running") return watch(next);
      $("progress").hidden = true;
      // A run can end badly and leave the scan as finished as it was. Then the scan's own state does not say so.
      runNote = next.outcome !== next.status ? next.note : "";
      await refreshScans(progress.id);
    } catch (error) {
      $("progress").hidden = true;
      document.querySelector(".scan-picker").hidden = !$("scan-select").options.length;
      banner(error.message);
    }
  }, 1000);
}

// --- Filters -------------------------------------------------------------------------------------

// Reachable from the internet, or open to everyone. The scan saves null when it could not tell.
const exposed = (a) => (a.public === null ? "unknown" : a.public ? "yes" : "no");
// What the Internet-facing column says. The server sends `reach`, which tells "no" from a type the scan does not check.
const REACH = {
  yes: () => h("span", { class: "tag facing" }, h("span", { class: "dot high" }), "Yes"),
  no: () => "No",
  unknown: () => h("span", { title: "Something the scan needed to tell was not readable." }, "Unknown"),
  "not checked": () => h("span", { class: "muted", title: "The scan does not work out internet reach for this type of asset." }, "Not checked"),
};
const reachOf = (a) => REACH[a.reach || exposed(a)]();
const FACING = { yes: "Internet-facing", unknown: "Could not tell" };
const URGENT = ["critical", "high"];
const SEVERITY_CHOICES = { urgent: "Critical and high", ...Object.fromEntries(SEVERITIES.map((level) => [level, title(level)])) };
// The Exposure tab leaves out visibility findings, which have their own tab, unless they are asked for.
const AREA_CHOICES = { all: "All areas", ...AREAS };
const areasShown = () => (filters.area === "all" ? Object.keys(AREAS) : filters.area ? [filters.area] : ["exposure", "identity"]);
// The filters of the open tab, as the server takes them.
const place = () => ({ account: filters.account, region: filters.region });
const findingFilters = (areas) => ({ ...place(), text: filters.text, severity: filters.severity, areas: areas.join(",") });

function picker(key, label, values, text = (v) => v) {
  return h("select", { "aria-label": label, onchange: (e) => { filters[key] = e.target.value; render(); } },
    h("option", { value: "" }, label),
    values.map((v) => h("option", { value: v, selected: filters[key] === v }, text(v))));
}

let typing;
function drawFilters() {
  if (tab === "Ask") return $("filters").replaceChildren(); // a question is about the whole scan
  const parts = [];
  if (tab === "Overview") {
    parts.push(viewPicker());
  } else {
    parts.push(h("input", {
      type: "search", value: filters.text, "aria-label": "Search",
      placeholder: tab === "Assets" ? "Search by name, IP, ARN, access key, tag…" : "Search",
      // Each search is a request, so wait until the typing pauses.
      oninput: (e) => { filters.text = e.target.value; clearTimeout(typing); typing = setTimeout(render, 250); },
    }));
  }
  if (scan.accounts.length > 1) parts.push(picker("account", "All accounts", scan.accounts.map((a) => a.id), accountName));
  if (tab === "Assets") {
    parts.push(picker("region", "All regions", scan.regions), picker("category", "All categories", CATEGORIES), picker("type", "All types", scan.types, title));
    parts.push(picker("public", "Internet-facing or not", Object.keys(FACING), (v) => FACING[v]));
  }
  if (tab === "Exposure") {
    parts.push(picker("severity", "All severities", Object.keys(SEVERITY_CHOICES), (v) => SEVERITY_CHOICES[v]));
    parts.push(picker("area", "Exposure and identity", Object.keys(AREA_CHOICES), (v) => AREA_CHOICES[v]));
  }
  const file = { Assets: "assets", Exposure: "findings", Visibility: "checks", Gaps: "gaps" }[tab];
  if (file) parts.push(h("a", { href: `/api/scans/${scan.id}/${file}.csv`, download: "" }, `Export all ${file === "checks" ? "log sources" : file} (CSV)`));
  if (tab === "Gaps") parts.push(h("a", { href: `/api/scans/${scan.id}/export.json`, download: "" }, "Export the whole scan (JSON)"));
  $("filters").replaceChildren(...parts);
}

// --- Views ---------------------------------------------------------------------------------------

function show(name, changes = {}) {
  if (name !== tab) filters = { ...filters, ...TAB_FILTERS };
  tab = name;
  Object.assign(filters, changes);
  document.querySelector(".tabs").replaceChildren(...TABS.map((t) =>
    h("button", { role: "tab", class: t === "Ask" ? "assistant-only" : "", "aria-selected": String(t === tab), onclick: () => show(t) }, t)));
  drawFilters();
  render();
}

// Rows already fetched for the list on screen, so that "Show more" adds a page and does not start again.
// render() starts the list again, render("more") adds its next page, and render("keep") redraws what is there.
let listed = { rows: [] }, drawing = 0, mode = false;

async function render(more = false) {
  const mine = ++drawing;
  mode = more;
  if (!more) listed = { rows: [] };
  try {
    const parts = await { Overview: overview, Assets: assetTable, Exposure: exposure, Visibility: visibility, Gaps: gaps, Ask: askView }[tab]();
    if (mine === drawing) $("view").replaceChildren(...parts.flat().filter(Boolean)); // a newer request has not overtaken this one
  } catch (error) {
    if (mine === drawing) banner(error.message);
  }
}

// Fetches the next page of a list and keeps what was already shown.
async function nextPage(what, params) {
  if (mode === "keep" && listed.total !== undefined) return listed;
  const found = await get(what, { ...params, offset: listed.rows.length, limit: PAGE });
  listed = { ...found, rows: [...listed.rows, ...found.rows] };
  return listed;
}

function table(headings, rows, more = 0) {
  if (!rows.length) return h("p", { class: "muted" }, "Nothing matches.");
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, headings.map((x) => h("th", {}, x)))),
    h("tbody", {}, rows)), more > 0 && h("div", { class: "actions" }, h("button", { onclick: () => render("more") }, `Show more (${more.toLocaleString()} left)`)));
}

// A small badge beside an asset's name: the worst severity among its findings, and how many there are.
function flag(a) {
  if (!a.flags) return null;
  const { worst, count: n, titles } = a.flags;
  const label = `${count(n, "finding")}, worst ${worst}`;
  return h("button", { class: "flag", title: `${label}:\n${titles.join("\n")}`, "aria-label": label, onclick: () => details(a.key) },
    h("span", { class: `dot ${worst}` }), n);
}
const assetLink = (a) => h("button", { class: "link", onclick: () => details(a.key) }, a.name);

// Addresses of an asset, primary first. Scans before the address columns saved one of each.
const ips = (a, kind) => a.details[`${kind}_ips`] || [a.details[`${kind}_ip`]].filter(Boolean);
const isElastic = (a, ip) => a.type === "elastic ip" || (a.details.elastic_ips || []).includes(ip);
const address = (a, ip) => [ip, isElastic(a, ip) && h("span", { class: "chip", title: "Elastic IP" }, "EIP")];

function addressCell(a, kind) {
  const list = ips(a, kind);
  const all = list.map((ip) => (isElastic(a, ip) ? `${ip} (Elastic IP)` : ip)).join("\n");
  return h("td", { class: "fixed", ...(list.length > 1 && { title: all }) },
    list.length > 0 && address(a, list[0]),
    list.length > 1 && h("span", { class: "muted" }, ` +${list.length - 1}`));
}

async function assetTable() {
  const found = await nextPage("assets", { ...place(), text: filters.text, type: filters.type, category: filters.category, public: filters.public, gone: filters.gone });
  const cells = (a) => h("tr", {},
    h("td", {}, assetLink(a), flag(a), a.name !== a.id && h("div", { class: "muted" }, a.id)),
    h("td", {}, title(a.type)),
    h("td", {}, names[a.account] || a.account),
    h("td", { class: "fixed" }, a.region),
    h("td", {}, a.state),
    addressCell(a, "private"),
    addressCell(a, "public"),
    h("td", { class: "fixed" }, reachOf(a)));
  const toggle = (value, text) => h("button", { class: "link", onclick: () => show("Assets", { text: "", type: "", category: "", public: "", gone: value }) }, text);
  return [h("p", { class: "muted" }, count(found.total - found.deleted, "asset"),
    found.deleted > 0 && ` and ${count(found.deleted, "deleted instance")}`, ". ",
    found.hidden > 0 && [`${count(found.hidden, "deleted instance")} not counted. `, toggle("yes", "Show")], filters.gone && toggle("", "Show all assets")),
    table(["Name", "Type", "Account", "Region", "State", "Private IP", "Public IP", "Internet-facing"], found.rows.map(cells), found.total - found.rows.length)];
}

// Which assets a line of findings is about, without opening it. Findings about a whole account name no asset.
function affected(group) {
  if (!group.assets) return null;
  const more = group.assets > 1 ? ` and ${count(group.assets - 1, "more asset")}` : "";
  return h("div", { class: "muted affected" }, group.asset_name + more);
}

// One line for each severity and title. Its rows are fetched when it is opened.
function findingList(groups, params) {
  return groups.map((first) => {
    const body = h("div", { class: "body" });
    const fill = async () => {
      if (body.childElementCount) return;
      body.append(h("p", { class: "muted" }, "Loading…"));
      try {
        const found = await get("findings", { ...params, title: first.title, severity: first.severity, limit: 500 });
        body.replaceChildren(
          first.same_detail ? h("p", {}, first.detail) : "",
          h("p", {}, h("strong", {}, "What to do: "), first.next_step),
          h("p", { class: "assistant-only" }, h("button", { onclick: () => explain(first) }, "Explain with the assistant")),
          table(["Asset", "Account", "Region", ...(first.same_detail ? [] : ["Detail"])], found.rows.map((f) => h("tr", {},
            h("td", {}, f.asset ? h("button", { class: "link", onclick: () => details(f.asset) }, f.asset_name) : h("span", { class: "muted" }, "Whole account")),
            h("td", {}, names[f.account] || f.account), h("td", { class: "fixed" }, f.region), !first.same_detail && h("td", {}, f.detail)))),
          found.total > found.rows.length ? h("p", { class: "hint" }, `Showing the first ${found.rows.length} of ${found.total.toLocaleString()}. The CSV export has all of them.`) : "");
      } catch (error) {
        body.replaceChildren(h("p", { class: "muted" }, error.message));
      }
    };
    return h("details", { class: "finding", ontoggle: fill },
      h("summary", {}, severity(first.severity),
        h("span", {}, h("strong", {}, first.title), affected(first)),
        h("span", { class: "muted" }, first.count.toLocaleString())), body);
  });
}

async function exposure() {
  const params = findingFilters(areasShown());
  const found = await get("finding-groups", params);
  return [found.unsure > 0 && h("p", { class: "advice" }, `The scan could not tell whether ${count(found.unsure, "asset")} can be reached from outside, because something was not readable. `,
      h("button", { class: "link", onclick: () => show("Assets", { public: "unknown" }) }, "Show them")),
    h("p", { class: "muted" }, `${count(found.total, "finding")}. Network reach is worked out from public addresses, security groups, network ACLs and routes. Firewalls and VPC Block Public Access are not checked.`),
    found.identity && h("p", { class: "muted" }, ADMIN_LIMIT),
    ...(found.groups.length ? findingList(found.groups, params) : [h("p", { class: "muted" }, scan.integrity.status === "complete" ? "Nothing matches. Check Gaps before you treat this as a clean result." : "Nothing matches, but this scan is incomplete, so this is not a clean result. Gaps shows what was not read.")])];
}

async function visibility() {
  const params = findingFilters(["visibility"]);
  const [found, related] = await Promise.all([nextPage("places", place()), get("finding-groups", params)]); // the matrix stays whole while the findings below are searched
  const reason = h("p", { "aria-live": "polite" }, "Select a cell to see the reason.");
  const rows = found.rows.map(({ account, region, checks }) => h("tr", {}, h("td", {}, names[account] || account), h("td", { class: "fixed" }, region),
    SOURCES.map((s) => {
      const check = checks[s] || { status: "unknown", note: "Not checked" };
      const explain = () => { reason.textContent = `${s} in ${names[account] || account}, ${region}: ${check.note || MARKS[check.status][1]}`; };
      return h("td", { class: "fixed" }, h("button", { class: "cell tag", title: check.note, onclick: explain }, mark(check.status), MARKS[check.status][1]));
    })));
  return [h("p", { class: "muted" }, "What a responder would have to work with in each region."),
    table(["Account", "Region", ...SOURCES], rows, found.total - found.rows.length), reason, ...findingList(related.groups, params)];
}

// Why the list of gaps is empty. Only a finished scan with no gaps means that every check ran.
function noGaps(accounts, hidden) {
  if (hidden) return `Nothing matches. Clear the search to see ${count(hidden, "gap")}.`;
  if (scan.status !== "done" || accounts.some((a) => a.status !== "done")) return "No gaps were recorded, but not everything was scanned, so there can be others.";
  return filters.account ? "Every check ran in this account." : "Every check ran.";
}

let accountResult = "", accountsShown = 50;
async function gaps() {
  const found = await nextPage("gaps", { ...place(), text: filters.text });
  const inScope = scan.accounts.filter((a) => !filters.account || a.id === filters.account);
  // Accounts that need attention come first.
  const order = ["denied", "failed", "stopped", "waiting", "partial", "inactive", "complete"];
  const accounts = inScope.filter((a) => !accountResult || resultOf(a) === accountResult)
    .sort((a, b) => order.indexOf(resultOf(a)) - order.indexOf(resultOf(b)));
  const reasons = { denied: "Access denied", unreachable: "No answer", "not set up": "Not set up", error: "Error" };
  const notices = scan.notices || []; // scans saved by earlier versions have none
  // An account that was not fully scanned can be scanned again by itself, for example once its role is fixed.
  const again = AGAIN.includes(accountResult) && accounts.length > 0 && scan.status !== "running" && (() => {
    const external = externalField();
    const button = h("button", { onclick: () => resume(button, external, [accountResult]) }, `Scan ${accounts.length === 1 ? "this account" : `these ${accounts.length.toLocaleString()} accounts`} again`);
    return [external, button];
  })();
  const choose = h("select", { "aria-label": "Result", onchange: (e) => { accountResult = e.target.value; accountsShown = 50; render("keep"); } },
    h("option", { value: "" }, "Every result"), Object.entries(RESULTS).filter(([name]) => scan.integrity[name]).map(([name, [label]]) => h("option", { value: name, selected: name === accountResult }, `${label} (${scan.integrity[name].toLocaleString()})`)));
  return [
    integrityPanel(),
    ...(notices.length ? [h("h2", {}, "How this scan was run"), ...notices.map((text) => h("p", { class: "advice" }, text))] : []),
    h("h2", {}, "Accounts"),
    scan.accounts.length > 1 && !filters.account && h("p", { class: "account-tools" }, choose, again, h("a", { href: `/api/scans/${scan.id}/accounts.csv`, download: "" }, "Export accounts (CSV)")),
    table(["Account", "Result", "Regions", "Note"], accounts.slice(0, accountsShown).map((a) => h("tr", {}, h("td", {}, accountName(a.id)), h("td", {}, RESULTS[resultOf(a)][0]), h("td", {}, a.regions.length), h("td", {}, a.message || (a.blocked?.length ? `${count(a.blocked.length, "more region")} closed to this account` : ""))))),
    accounts.length > accountsShown && h("div", { class: "actions" }, h("button", { onclick: () => { accountsShown += 200; render("keep"); } }, `Show more accounts (${(accounts.length - accountsShown).toLocaleString()} left)`)),
    h("h2", {}, "What the scan could not see"),
    found.rows.length ? table(["What", "Account", "Region", "Why", "Times", "AWS said"], found.rows.map((g) => h("tr", {},
      h("td", {}, g.what), h("td", {}, names[g.account] || g.account), h("td", { class: "fixed" }, g.region), h("td", { class: "fixed" }, reasons[g.reason]), h("td", {}, g.count), h("td", { class: "muted" }, g.message))), found.total - found.rows.length)
      : h("p", { class: "muted" }, noGaps(inScope, found.without_search)),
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

// The inbound rules of a security group, or of every group that an asset uses. The server sends those groups.
function inboundRules({ asset, group_ids: ids, groups, group_names: known }) {
  const own = asset.type === "security group";
  if (!ids.length) return [];
  const label = (id, short = false) => {
    const found = known[id];
    return found ? h("button", { class: "link", onclick: () => details(found.key) }, found.name === id || short ? found.name : `${found.name} (${id})`) : id;
  };
  const source = (rule) => {
    if (["0.0.0.0/0", "::/0"].includes(rule.source)) return h("strong", {}, `Anywhere (${rule.source})`);
    if (rule.source.startsWith("pl-")) return `Prefix list ${rule.source}`;
    if (rule.source === asset.id) return "This same group";
    return [label(rule.source), rule.account ? ` in account ${accountName(rule.account)}` : ""];
  };
  const rows = [], problems = [];
  for (const id of ids) {
    const rules = groups[id]?.details.inbound_rules;
    if (!groups[id]) problems.push(`The rules of ${id} could not be read.`);
    else if (!rules) problems.push("This scan was made by an earlier version, which did not keep these rules. Run a new scan to see them.");
    else if (!rules.length) problems.push(own ? "No inbound rules, so this group lets nothing in." : `${id} has no inbound rules.`);
    for (const rule of rules || []) rows.push(h("tr", {}, h("td", { class: "fixed" }, ports(rule)), h("td", {}, source(rule)), h("td", {}, rule.description), !own && h("td", {}, label(id, true))));
  }
  return [h("h2", {}, own ? "Inbound rules" : "Inbound rules of its security groups"),
    ...[...new Set(problems)].map((text) => h("p", { class: "muted" }, text)),
    rows.length > 0 && table(["Ports", "Source", "Description", ...(own ? [] : ["Group"])], rows)].filter(Boolean);
}

// Every address of an instance, one row per network interface.
function addresses(asset) {
  const list = asset.details.network_interfaces;
  if (!list?.length) return [];
  const lines = (values) => values.map((ip) => h("div", {}, address(asset, ip)));
  return [h("h2", {}, "Addresses"), table(["Network interface", "Private", "Public", "IPv6"], list.map((n) => h("tr", {},
    h("td", { class: "fixed" }, n.id), h("td", { class: "fixed" }, lines(n.private_ips)), h("td", { class: "fixed" }, lines(n.public_ips)), h("td", {}, lines(n.ipv6)))))];
}
const ADDRESS_DETAILS = ["network_interfaces", "private_ips", "public_ips", "elastic_ips", "ipv6"]; // shown under Addresses

async function details(key) {
  let found;
  try {
    found = await get("asset", { key });
  } catch (error) {
    return banner(error.message);
  }
  const asset = found.asset;
  const value = (v) => (v instanceof Node ? v : Array.isArray(v) ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : x)).join(", ") : v === true ? "yes" : v === false ? "no" : typeof v === "object" ? JSON.stringify(v) : String(v));
  const facts = (entries) => h("dl", { class: "facts" }, entries.filter(([, v]) => v !== "" && v !== undefined).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, value(v))]));
  const tags = Object.entries(asset.tags);
  openDrawer(asset.name,
    facts([["Type", title(asset.type)], ["ID", asset.id], ["ARN", asset.arn], ["Account", accountName(asset.account)], ["Region", asset.region], ["State", asset.state], ["Created", asset.created], ["Internet-facing", reachOf(asset)]]),
    ...(found.findings.length ? [h("h2", {}, "Findings"), h("ul", { class: "list" }, found.findings.map((f) => h("li", {}, severity(f.severity), h("span", {}, f.title, h("div", { class: "muted" }, f.detail)),
      h("button", { class: "link assistant-only", onclick: () => { $("asset-dialog").close(); explain(f); } }, "Explain"))))] : []),
    ...addresses(asset),
    ...inboundRules(found),
    h("h2", {}, "Details"), facts(Object.entries(asset.details).filter(([k]) => k !== "inbound_rules" && !(asset.details.network_interfaces && ADDRESS_DETAILS.includes(k))).map(([k, v]) => [title(k), v])),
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
      accounts_at_once: organization ? form.accounts_at_once.value : "",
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
