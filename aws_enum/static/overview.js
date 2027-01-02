"use strict";
// The Overview tab: four views of the same scan, chosen from a list and remembered by the browser.
// Loaded before app.js, whose helpers it uses once a scan is open.

const CATEGORIES = ["Network", "Compute", "Storage", "Databases", "Identity", "Everything else"];
const AREAS = { exposure: "Exposure", identity: "Identity", visibility: "Visibility" };
const STATUS_ORDER = ["on", "partial", "off", "unknown", "blocked"];
// Where the Regions of an account differ, the readiness matrix shows the first of these that applies.
const WORST_FIRST = ["off", "unknown", "blocked", "partial", "on", "n/a"];

const VIEWS = { balanced: ["Balanced", balancedView], exposure: ["Exposure first", exposureView], inventory: ["Inventory first", inventoryView], response: ["Incident response", responseView] };
let view = "balanced";
try {
  const saved = localStorage.getItem("aws-enum-overview");
  if (Object.hasOwn(VIEWS, saved)) view = saved;
} catch { /* storage is blocked, so use the default */ }

function viewPicker() {
  return h("label", { class: "view-picker" }, "View ", h("select", { id: "overview-view", onchange: (e) => {
    view = e.target.value;
    try { localStorage.setItem("aws-enum-overview", view); } catch { /* the choice lasts until reload */ }
    render();
  } }, Object.entries(VIEWS).map(([id, [name]]) => h("option", { value: id, selected: id === view }, name))));
}

async function overview() {
  const found = await get("summary", { account: filters.account });
  const needed = Object.fromEntries(SOURCES.map((source) => [source, { ...found.checks.by_source[source], "n/a": 0 }]));
  const data = {
    ...found,
    accounts: filters.account ? 1 : scan.accounts.length,
    needed, // how many checks of each source gave each result, leaving out places that do not need the source
    neededAll: sumCounts(Object.values(needed)),
    anyChecks: Object.keys(found.checks.by_source).length > 0,
  };
  // The line above the tabs says that a scan is incomplete. An organization also gets the count of each result here.
  return [scan.integrity.status !== "complete" && scan.accounts.length > 1 && integrityPanel(), tiles(data), h("div", { class: `dash ${view}` }, VIEWS[view][1](data))];
}

// --- The four views ------------------------------------------------------------------------------

function balancedView(data) {
  return [
    panel("Assets by category", pieWithKey(categoryParts(data.assets.by_category), { middle: data.assets.total, under: "assets" })),
    panel("Findings by severity", severityColumns(data)),
    panel("Logs and detection", coverageBars(data)),
    panel("Assets by type", typeBars(data, 8)),
    panel("Look at these first", firstFindings(data, ["critical", "high"])),
    panel(placeTitle(data), placeColumns(data)),
  ];
}

function exposureView(data) {
  const parts = severityParts(data.findings.by_severity);
  const open = data.assets.public_by_type;
  return [
    panel("Look at these first", data.findings.total
      ? [h("div", { class: "split" }, pie(parts, { size: 236, hole: 0 }), firstFindings(data, ["critical", "high", "medium"], 7)), key(parts, true)]
      : nothing("No findings in what this scan could see."), "s7 wide"),
    panel("Internet-facing assets by type", open.length
      ? columns(open.map(([type, n]) => ({ name: title(type), n, go: () => show("Assets", { type, public: "yes" }) })), "types")
      : nothing("Nothing faces the internet in what this scan could see."), "s5 wide"),
    panel("Findings by area", data.findings.total ? [
      stackedBars(Object.entries(AREAS).map(([area, name]) => ({
        name, parts: severityParts(data.findings.by_area[area] || {}), go: () => (area === "visibility" ? show("Visibility") : show("Exposure", { area })),
      }))), key(parts)] : nothing("No findings in what this scan could see.")),
    panel("Logs and detection", coverageBars(data)),
    panel("Assets by category", pieWithKey(categoryParts(data.assets.by_category), { size: 170, hole: 0 })),
  ];
}

function inventoryView(data) {
  const places = data.assets.by_place;
  return [
    panel("Assets by category", pieWithKey(categoryParts(data.assets.by_category), { size: 270, middle: data.assets.total, under: "assets" }), "s5 wide"),
    panel("Assets by type", typeBars(data, 20), "s7 wide two-columns"),
    panel(placeTitle(data), [
      stackedBars(places.slice(0, 8).map(([place]) => ({
        name: placeName(data, place), parts: categoryParts(data.assets.place_categories[place] || {}), go: () => show("Assets", { [data.by]: place }),
      }))),
      places.length > 8 && h("p", { class: "hint" }, `${count(places.length - 8, `more ${data.by}`)} under Assets.`),
      key(categoryParts(data.assets.by_category))], "s5"),
    panel("Look at these first", firstFindings(data, ["critical", "high"], 6)),
    panel("Findings by severity", severityColumns(data), "s3 wide"),
  ];
}

function responseView(data) {
  return [
    panel("Incident response readiness", readinessMatrix(data), "s12 wide", "select a cell for the evidence and what is affected"),
    panel("Look at these first", firstFindings(data, ["critical", "high"], 6), "s6"),
    panel("Overall coverage", [...[coveragePie(data, 190)].flat(), h("p", { class: "hint" }, "Each log source counts once for each account and region.")], "s6"),
    panel("Findings by severity", severityColumns(data), "s6"),
    panel("Assets by category", pieWithKey(categoryParts(data.assets.by_category), { middle: data.assets.total, under: "assets" }), "s6"),
  ];
}

// --- What the views show -------------------------------------------------------------------------
// The server counts. These turn its counts, such as { on: 3, off: 1 }, into what the charts draw.

const nothing = (text) => h("p", { class: "muted" }, text);
const total = (parts) => parts.reduce((sum, p) => sum + p.n, 0);
function sumCounts(list) {
  const all = {};
  for (const counts of list) for (const [name, n] of Object.entries(counts)) all[name] = (all[name] || 0) + n;
  return all;
}
function percent(n, of) {
  const share = of ? (n / of) * 100 : 0;
  if (share > 0 && share < 1) return "<1%";
  return share > 99 && share < 100 ? ">99%" : `${Math.round(share)}%`;
}

const categoryParts = (counts) => CATEGORIES.map((name, i) => ({ name, paint: `category-${i + 1}`, n: counts[name] || 0, go: () => show("Assets", { category: name }) }));
const severityParts = (counts) => SEVERITIES.map((level) => ({ name: title(level), paint: level, n: counts[level] || 0, go: () => openSeverity(level) }));
const openSeverity = (level) => show("Exposure", { severity: level, area: "all" });
// Coverage is the share of the checks that gave an answer. A blocked service cannot be turned on, and an
// unknown one may already be on, so counting either as "not on" would mislead.
function coverage(counts) {
  const have = (...statuses) => statuses.reduce((sum, status) => sum + (counts[status] || 0), 0);
  return { on: have("on"), of: have("on", "partial", "off"), blocked: have("blocked"), unknown: have("unknown") };
}
function notCounted({ blocked, unknown }) {
  const left = [blocked && `${blocked.toLocaleString()} blocked`, unknown && `${unknown.toLocaleString()} unknown`].filter(Boolean);
  return left.length > 0 && h("p", { class: "hint" }, `Not counted: ${left.join(" and ")}.`);
}
// "Unknown" and "blocked" are left out where no check has them.
const statusParts = (counts) => STATUS_ORDER.map((status) => ({ name: MARKS[status][1], paint: status, status, n: counts[status] || 0 }))
  .filter((p) => p.n || !["unknown", "blocked"].includes(p.status));
const anyNeeded = (data) => STATUS_ORDER.some((status) => data.neededAll[status]);

const placeTitle = (data) => `Assets by ${data.by}`;
const placeName = (data, place) => (data.by === "account" && names[place]) || place;

function tiles(data) {
  const unsure = data.assets.unsure;
  const tile = (value, label, go, alert = "") => h("button", { class: `tile ${alert}`, onclick: go }, h("b", {}, value.toLocaleString()), h("span", {}, label));
  return h("div", { class: "tiles" },
    tile(data.accounts, data.accounts === 1 ? "account" : "accounts", () => show("Gaps")),
    tile(data.assets.total, "assets", () => show("Assets")),
    tile(data.assets.public, `internet-facing assets${unsure ? `, ${unsure.toLocaleString()} unknown` : ""}`, () => show("Assets", { public: "yes" })),
    // These two have a color only when there is something to act on.
    ...URGENT.map((level) => {
      const n = data.findings.by_severity[level] || 0;
      return tile(n, `${level} ${n === 1 ? "finding" : "findings"}`, () => openSeverity(level), n ? level : "");
    }),
    tile(data.gaps, "gaps in what we could see", () => show("Gaps")));
}

const openFinding = ({ category: area, severity: level, title: text }) => (area === "visibility" ? show("Visibility", { text }) : show("Exposure", { text, severity: level }));
function firstFindings(data, levels, limit = 8) {
  const grouped = data.findings.first.filter((f) => levels.includes(f.severity)).slice(0, limit);
  if (!grouped.length) return nothing(`No ${levels.slice(0, -1).join(", ")} or ${levels.at(-1)} findings in what this scan could see.`);
  return h("ul", { class: "list" }, grouped.map((first) => h("li", {}, severity(first.severity),
    h("button", { class: "link", onclick: () => openFinding(first) }, first.title),
    h("span", { class: "muted" }, first.count.toLocaleString()))));
}

const severityColumns = (data) => (data.findings.total ? columns(severityParts(data.findings.by_severity)) : nothing("No findings in what this scan could see."));
function coveragePie(data, size) {
  if (!anyNeeded(data)) return nothing("This scan has no log checks.");
  const parts = statusParts(data.neededAll).map((p) => ({ ...p, go: () => show("Visibility") }));
  const found = coverage(data.neededAll);
  const label = found.of ? { middle: `${found.on.toLocaleString()} of ${found.of.toLocaleString()}`, under: "on" } : { middle: "None", under: "available" };
  return [pieWithKey(parts, { size, ...label, shares: false }), notCounted(found)];
}

function typeBars(data, limit) {
  const types = data.assets.by_type;
  if (!types.length) return nothing("This scan found no assets.");
  const rest = types.length - limit;
  const rows = types.slice(0, limit).map(([type, n]) => bar(title(type), n, types[0][1], () => show("Assets", { type })));
  return [
    h("div", { class: "bar-sets" }, [rows.slice(0, 10), rows.slice(10)].filter((set) => set.length).map((set) => h("div", { class: "bars" }, set.flat()))),
    rest > 0 && h("p", { class: "hint" }, `${count(rest, "more type")} under Assets.`)];
}

function placeColumns(data) {
  const places = data.assets.by_place;
  if (!places.length) return nothing("This scan found no assets.");
  return columns(places.map(([place, n]) => ({ name: placeName(data, place), n, go: () => show("Assets", { [data.by]: place }) })), `${data.by}s`);
}

function coverageBars(data) {
  if (!anyNeeded(data)) return nothing("This scan has no log checks.");
  return [stackedBars(SOURCES.map((source) => {
    const parts = statusParts(data.needed[source]);
    const { on, of, blocked, unknown } = coverage(data.needed[source]);
    const value = of ? `${on.toLocaleString()} of ${of.toLocaleString()}` : MARKS[unknown ? "unknown" : blocked ? "blocked" : "n/a"][1];
    return { name: source, parts, full: true, value, go: () => show("Visibility") };
  })), notCounted(coverage(data.neededAll)), key(statusParts(data.neededAll))];
}

// One row for each account, or for each region when there is only one account to show. The accounts with the
// most missing come first, and a large organization starts with those.
let matrixRows = 50;
function readinessMatrix(data) {
  if (!data.anyChecks) return nothing("This scan has no log checks.");
  const by = data.by;
  const rows = Object.entries(data.checks.matrix).map(([place, sources]) => {
    const cells = SOURCES.map((source) => summary(sources[source] || {}));
    const having = (...statuses) => cells.filter((cell) => statuses.includes(cell.status)).length;
    return { place, cells, rank: having("off") * 100 + having("partial", "unknown", "blocked") };
  }).sort((a, b) => b.rank - a.rank || placeName(data, a.place).localeCompare(placeName(data, b.place)));
  return [h("div", { class: "scroll matrix" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, title(by)), SOURCES.map((source) => h("th", { scope: "col" }, source)))),
    h("tbody", {}, rows.slice(0, matrixRows).map(({ place, cells }) => h("tr", {},
      h("th", { scope: "row" }, by === "account" ? h("button", { class: "link", onclick: () => show("Visibility", { account: place }) }, placeName(data, place)) : place),
      cells.map(({ status, text }, i) => h("td", { class: "fixed" },
        h("button", { class: "cell tag", "aria-label": `${SOURCES[i]}, ${placeName(data, place)}: ${text}`, onclick: () => evidence(SOURCES[i], place, by) }, mark(status), text)))))))),
  rows.length > matrixRows && h("div", { class: "actions" }, h("span", { class: "muted" }, `Showing the ${matrixRows} ${by}s with the most missing. `),
    h("button", { onclick: () => { matrixRows += 200; render("keep"); } }, `Show more (${(rows.length - matrixRows).toLocaleString()} left)`))];
}

// The worst result of one log source, and in how many regions, leaving out regions that do not need it.
function summary(counts) {
  const all = Object.values(counts).reduce((sum, n) => sum + n, 0);
  if (!all) return { status: "unknown", text: "Not checked" };
  const needed = all - (counts["n/a"] || 0);
  const status = WORST_FIRST.find((s) => counts[s]);
  const n = status === "n/a" ? 0 : counts[status];
  return { status, text: n === needed ? MARKS[status][1] : `${MARKS[status][1]} in ${n} of ${needed}` };
}

async function evidence(source, place, by) {
  const account = by === "account" ? place : filters.account || scan.accounts[0].id;
  let found;
  try {
    found = await get("evidence", { source, account, region: by === "region" ? place : "" });
  } catch (error) {
    return banner(error.message);
  }
  const ordered = [...found.checks].sort((a, b) => WORST_FIRST.indexOf(a.status) - WORST_FIRST.indexOf(b.status) || a.region.localeCompare(b.region));
  openDrawer(`${source}, ${by === "account" ? names[account] || account : place}`,
    h("h2", {}, "Evidence"),
    table(["Region", "Result", "Reason"], ordered.map((c) => h("tr", {}, h("td", { class: "fixed" }, c.region),
      h("td", { class: "fixed" }, h("span", { class: "tag" }, mark(c.status), MARKS[c.status][1])), h("td", {}, c.note || (c.status === "on" ? "Nothing missing." : "The scan saved no reason."))))),
    ...(found.regions.length ? [
      ...found.findings.map((f) => h("p", {}, h("strong", {}, "What to do: "), f.next_step)),
      h("h2", {}, "Affected resources"), ...affected(source, account, found)] : []));
}

// Flow logs and host access name what they miss. The other sources watch a whole region, so all of it is affected.
function affected(source, account, { named, named_total: all, regions }) {
  if (named?.length) {
    return [table(["Name", "Type", "Region"], named.map((a) => h("tr", {},
      h("td", {}, assetLink(a), a.name !== a.id && h("div", { class: "muted" }, a.id)), h("td", {}, title(a.type)), h("td", { class: "fixed" }, a.region)))),
    all > named.length && h("p", { class: "hint" }, `Showing the first ${named.length} of ${all.toLocaleString()}.`)];
  }
  if (named) return [nothing("The scan did not list them one by one. The reasons above name what it found.")];
  const go = (region) => {
    $("asset-dialog").close();
    show("Assets", { account, region });
  };
  return [h("p", {}, `${source} watches a whole region, so everything in these regions is affected.`),
    h("ul", { class: "plain" }, regions.map(({ region, assets: n }) => h("li", {},
      n ? h("button", { class: "link", onclick: () => go(region) }, `${region}: ${count(n, "asset")}`) : `${region}: no assets found`)))];
}

// --- Charts --------------------------------------------------------------------------------------
// The page's security policy blocks style attributes, so sizes are set from here and colors come from classes.

const panel = (heading, body, size = "s4", note = "") => h("section", { class: `panel ${size}` }, h("h2", {}, heading, note && h("small", {}, note)), body);
const nameOf = (item) => (item.go ? h("button", { class: "link", onclick: item.go }, item.name) : h("span", {}, item.name));
const swatch = (part) => (part.status ? mark(part.status) : h("i", { class: `key-color fill-${part.paint}` }));

function svg(tag, props, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(props)) el.setAttribute(name, value);
  el.append(...children);
  return el;
}

function pie(parts, { size = 180, hole = 0.62, middle, under } = {}) {
  const all = total(parts);
  const radius = size / 2;
  const inner = radius * hole;
  const at = (turn, r) => `${(radius + r * Math.sin(turn * 2 * Math.PI)).toFixed(2)} ${(radius - r * Math.cos(turn * 2 * Math.PI)).toFixed(2)}`;
  let end = 0;
  const slices = parts.filter((p) => p.n).map((p) => {
    const start = end;
    end += p.n / all;
    const stop = Math.min(end, start + 0.9999); // an arc that ends where it starts would not be drawn
    const large = stop - start > 0.5 ? 1 : 0;
    const back = inner ? `L${at(stop, inner)}A${inner} ${inner} 0 ${large} 0 ${at(start, inner)}Z` : `L${radius} ${radius}Z`;
    return svg("path", { class: `fill-${p.paint}${p.n === all ? " whole" : ""}`, d: `M${at(start, radius)}A${radius} ${radius} 0 ${large} 1 ${at(stop, radius)}${back}` },
      svg("title", {}, `${p.name}: ${p.n.toLocaleString()} (${percent(p.n, all)})`));
  });
  const label = middle === undefined ? [] : [
    svg("text", { class: "middle", x: radius, y: radius + 4, "font-size": Math.min(size / 5.6, (inner * 3) / String(middle).length) }, middle.toLocaleString()),
    svg("text", { class: "under", x: radius, y: radius + 24 }, under)];
  return svg("svg", { class: "pie", width: size, height: size, viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": parts.map((p) => `${p.name} ${p.n}`).join(", ") }, ...slices, ...label);
}

function pieWithKey(parts, options) {
  const all = total(parts);
  if (!all) return nothing("This scan found no assets.");
  return h("div", { class: "pie-row" }, pie(parts, options), h("ul", { class: "pie-key" }, parts.map((p) => h("li", {},
    swatch(p), nameOf(p.n ? p : { name: p.name }), h("b", {}, p.n.toLocaleString()), options.shares !== false && h("span", { class: "muted" }, percent(p.n, all))))));
}

const key = (parts, numbers = false) => h("div", { class: "key" }, parts.map((p) => h("span", {}, swatch(p), p.name, numbers && h("b", {}, p.n.toLocaleString()))));

function bar(name, n, most, go) {
  const el = h("div", { class: "bar", title: `${name}: ${n.toLocaleString()}` });
  el.style.width = `${(n / most) * 100}%`;
  return [nameOf({ name, go }), h("div", {}, el), h("span", { class: "value" }, n.toLocaleString())];
}

// Each row is as long as its total, or full width where the row is a share of its own total.
function stackedBars(rows) {
  const most = Math.max(1, ...rows.map((row) => total(row.parts)));
  return h("div", { class: "bars" }, rows.flatMap((row) => {
    const all = total(row.parts);
    const stack = h("div", { class: "stack" }, row.parts.filter((p) => p.n).map((p) => {
      const piece = h("div", { class: `fill-${p.paint}`, title: `${row.name}, ${p.name}: ${p.n.toLocaleString()}` });
      piece.style.flexGrow = p.n;
      return piece;
    }));
    stack.style.width = row.full ? "100%" : `${(all / most) * 100}%`;
    return [nameOf(row), stack, h("span", { class: "value" }, row.value ?? all.toLocaleString())];
  }));
}

function columns(items, plural = "") {
  const shownItems = items.length > 6 ? [...items.slice(0, 5), { name: `${items.length - 5} more ${plural}`, n: total(items.slice(5)) }] : items;
  const most = Math.max(1, ...shownItems.map((item) => item.n));
  return h("div", { class: "columns-chart" }, shownItems.map((item) => {
    const el = h("div", { class: `column ${item.paint ? `fill-${item.paint}` : ""}`, title: `${item.name}: ${item.n.toLocaleString()}` });
    el.style.height = `${(item.n / most) * 84}%`;
    return h("div", {}, h("div", { class: "plot" }, h("b", {}, item.n.toLocaleString()), el), nameOf(item.n ? item : { name: item.name }));
  }));
}
