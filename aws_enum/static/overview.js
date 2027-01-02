"use strict";
// The Overview tab: four views of the same scan, chosen from a list and remembered by the browser.
// Loaded before app.js, whose helpers it uses once a scan is open.

const CATEGORIES = ["Network", "Compute", "Storage", "Databases", "Identity", "Everything else"];
const SERVICE_CATEGORY = {
  elasticloadbalancing: "Network", cloudfront: "Network", route53: "Network", apigateway: "Network", globalaccelerator: "Network", "network-firewall": "Network",
  lambda: "Compute", ecs: "Compute", eks: "Compute", ecr: "Compute", autoscaling: "Compute", batch: "Compute", elasticbeanstalk: "Compute", lightsail: "Compute", apprunner: "Compute",
  s3: "Storage", elasticfilesystem: "Storage", fsx: "Storage", backup: "Storage", glacier: "Storage",
  rds: "Databases", dynamodb: "Databases", elasticache: "Databases", memorydb: "Databases", redshift: "Databases", es: "Databases",
  iam: "Identity", sso: "Identity", "cognito-idp": "Identity", "cognito-identity": "Identity",
};
// EC2 covers several categories. Its other types, such as subnets, gateways and security groups, are network parts.
const EC2_CATEGORY = {
  instance: "Compute", image: "Compute", "launch template": "Compute", "key pair": "Compute", "spot instances request": "Compute", "reserved instances": "Compute", "dedicated host": "Compute",
  volume: "Storage", snapshot: "Storage",
};
const category = (asset) => (asset.service === "ec2" ? EC2_CATEGORY[asset.type] || "Network" : SERVICE_CATEGORY[asset.service] || "Everything else");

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

function overview() {
  const data = {
    assets: scan.assets.filter((row) => matches(row) && !gone(row)),
    findings: scan.findings.filter((row) => matches(row)),
    checks: scan.checks.filter((row) => matches(row)),
    gaps: scan.gaps.filter((row) => matches(row)),
    accounts: filters.account ? 1 : scan.accounts.length,
  };
  data.needed = data.checks.filter((c) => c.status !== "n/a");
  return [tiles(data), h("div", { class: `dash ${view}` }, VIEWS[view][1](data))];
}

// --- The four views ------------------------------------------------------------------------------

function balancedView(data) {
  return [
    panel("Assets by category", pieWithKey(categoryParts(data.assets), { middle: data.assets.length, under: "assets" })),
    panel("Findings by severity", severityColumns(data)),
    panel("Logs and detection", coverageBars(data)),
    panel("Assets by type", typeBars(data, 8)),
    panel("Look at these first", firstFindings(data, ["critical", "high"])),
    panel(placeTitle(data), placeColumns(data)),
  ];
}

function exposureView(data) {
  const parts = severityParts(data.findings);
  const open = tally(data.assets.filter((a) => a.public), "type");
  return [
    panel("Look at these first", data.findings.length
      ? [h("div", { class: "split" }, pie(parts, { size: 236, hole: 0 }), firstFindings(data, ["critical", "high", "medium"], 7)), key(parts, true)]
      : nothing("No findings in what this scan could see."), "s7 wide"),
    panel("Internet-facing assets by type", open.length
      ? columns(open.map(([type, n]) => ({ name: title(type), n, go: () => show("Assets", { type, public: "yes" }) })), "types")
      : nothing("Nothing faces the internet in what this scan could see."), "s5 wide"),
    panel("Findings by area", data.findings.length ? [
      stackedBars(Object.entries(AREAS).map(([area, name]) => ({
        name, parts: severityParts(data.findings.filter((f) => f.category === area)), go: () => (area === "visibility" ? show("Visibility") : show("Exposure", { area })),
      }))), key(parts)] : nothing("No findings in what this scan could see.")),
    panel("Logs and detection", coverageBars(data)),
    panel("Assets by category", pieWithKey(categoryParts(data.assets), { size: 170, hole: 0 })),
  ];
}

function inventoryView(data) {
  const places = tally(data.assets, placeKey(data));
  return [
    panel("Assets by category", pieWithKey(categoryParts(data.assets), { size: 270, middle: data.assets.length, under: "assets" }), "s5 wide"),
    panel("Assets by type", typeBars(data, 20), "s7 wide two-columns"),
    panel(placeTitle(data), [
      stackedBars(places.slice(0, 8).map(([place]) => ({
        name: placeName(data, place), parts: categoryParts(data.assets.filter((a) => a[placeKey(data)] === place)), go: () => show("Assets", { [placeKey(data)]: place }),
      }))),
      places.length > 8 && h("p", { class: "hint" }, `${count(places.length - 8, `more ${placeKey(data)}`)} under Assets.`),
      key(categoryParts(data.assets))], "s5"),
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
    panel("Assets by category", pieWithKey(categoryParts(data.assets), { middle: data.assets.length, under: "assets" }), "s6"),
  ];
}

// --- What the views show -------------------------------------------------------------------------

const nothing = (text) => h("p", { class: "muted" }, text);
const total = (parts) => parts.reduce((sum, p) => sum + p.n, 0);
const tally = (rows, field) => {
  const counts = new Map();
  for (const row of rows) counts.set(row[field], (counts.get(row[field]) || 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]);
};
function percent(n, of) {
  const share = of ? (n / of) * 100 : 0;
  if (share > 0 && share < 1) return "<1%";
  return share > 99 && share < 100 ? ">99%" : `${Math.round(share)}%`;
}

const categoryParts = (rows) => CATEGORIES.map((name, i) => ({ name, paint: `category-${i + 1}`, n: rows.filter((a) => category(a) === name).length, go: () => show("Assets", { category: name }) }));
const severityParts = (rows) => SEVERITIES.map((level) => ({ name: title(level), paint: level, n: rows.filter((f) => f.severity === level).length, go: () => openSeverity(level) }));
const openSeverity = (level) => show("Exposure", { severity: level, area: "all" });
// Coverage is the share of the checks that gave an answer. A blocked service cannot be turned on, and an
// unknown one may already be on, so counting either as "not on" would mislead.
function coverage(rows) {
  const have = (...statuses) => rows.filter((c) => statuses.includes(c.status)).length;
  return { on: have("on"), of: have("on", "partial", "off"), blocked: have("blocked"), unknown: have("unknown") };
}
function notCounted({ blocked, unknown }) {
  const left = [blocked && `${blocked.toLocaleString()} blocked`, unknown && `${unknown.toLocaleString()} unknown`].filter(Boolean);
  return left.length > 0 && h("p", { class: "hint" }, `Not counted: ${left.join(" and ")}.`);
}
// "Unknown" and "blocked" are left out where no check has them.
const statusParts = (rows) => STATUS_ORDER.map((status) => ({ name: MARKS[status][1], paint: status, status, n: rows.filter((c) => c.status === status).length }))
  .filter((p) => p.n || !["unknown", "blocked"].includes(p.status));

const placeKey = (data) => (data.accounts > 1 ? "account" : "region");
const placeTitle = (data) => `Assets by ${placeKey(data)}`;
const placeName = (data, place) => (data.accounts > 1 && names[place]) || place;

function tiles(data) {
  const unsure = data.assets.filter((a) => a.public === null).length;
  const tile = (value, label, go, alert = "") => h("button", { class: `tile ${alert}`, onclick: go }, h("b", {}, value.toLocaleString()), h("span", {}, label));
  return h("div", { class: "tiles" },
    tile(data.accounts, data.accounts === 1 ? "account" : "accounts", () => show("Gaps")),
    tile(data.assets.length, "assets", () => show("Assets")),
    tile(data.assets.filter((a) => a.public).length, `internet-facing assets${unsure ? `, ${unsure.toLocaleString()} unknown` : ""}`, () => show("Assets", { public: "yes" })),
    // These two have a color only when there is something to act on.
    ...URGENT.map((level) => {
      const n = data.findings.filter((f) => f.severity === level).length;
      return tile(n, `${level} ${n === 1 ? "finding" : "findings"}`, () => openSeverity(level), n ? level : "");
    }),
    tile(data.gaps.length, "gaps in what we could see", () => show("Gaps")));
}

const openFinding = ({ category: area, severity: level, title: text }) => (area === "visibility" ? show("Visibility", { text }) : show("Exposure", { text, severity: level }));
function firstFindings(data, levels, limit = 8) {
  const grouped = group(data.findings.filter((f) => levels.includes(f.severity))).slice(0, limit);
  if (!grouped.length) return nothing(`No ${levels.slice(0, -1).join(", ")} or ${levels.at(-1)} findings in what this scan could see.`);
  return h("ul", { class: "list" }, grouped.map(([first, rows]) => h("li", {}, severity(first.severity),
    h("button", { class: "link", onclick: () => openFinding(first) }, first.title),
    h("span", { class: "muted" }, rows.length.toLocaleString()))));
}

const severityColumns = (data) => (data.findings.length ? columns(severityParts(data.findings)) : nothing("No findings in what this scan could see."));
function coveragePie(data, size) {
  if (!data.needed.length) return nothing("This scan has no log checks.");
  const parts = statusParts(data.needed).map((p) => ({ ...p, go: () => show("Visibility") }));
  const found = coverage(data.needed);
  const label = found.of ? { middle: `${found.on.toLocaleString()} of ${found.of.toLocaleString()}`, under: "on" } : { middle: "None", under: "available" };
  return [pieWithKey(parts, { size, ...label, shares: false }), notCounted(found)];
}

function typeBars(data, limit) {
  const types = tally(data.assets, "type");
  if (!types.length) return nothing("This scan found no assets.");
  const rest = types.length - limit;
  const rows = types.slice(0, limit).map(([type, n]) => bar(title(type), n, types[0][1], () => show("Assets", { type })));
  return [
    h("div", { class: "bar-sets" }, [rows.slice(0, 10), rows.slice(10)].filter((set) => set.length).map((set) => h("div", { class: "bars" }, set.flat()))),
    rest > 0 && h("p", { class: "hint" }, `${count(rest, "more type")} under Assets.`)];
}

function placeColumns(data) {
  const places = tally(data.assets, placeKey(data));
  if (!places.length) return nothing("This scan found no assets.");
  return columns(places.map(([place, n]) => ({ name: placeName(data, place), n, go: () => show("Assets", { [placeKey(data)]: place }) })), `${placeKey(data)}s`);
}

function coverageBars(data) {
  if (!data.needed.length) return nothing("This scan has no log checks.");
  return [stackedBars(SOURCES.map((source) => {
    const parts = statusParts(data.needed.filter((c) => c.source === source));
    const { on, of, blocked, unknown } = coverage(data.needed.filter((c) => c.source === source));
    const value = of ? `${on.toLocaleString()} of ${of.toLocaleString()}` : MARKS[unknown ? "unknown" : blocked ? "blocked" : "n/a"][1];
    return { name: source, parts, full: true, value, go: () => show("Visibility") };
  })), notCounted(coverage(data.needed)), key(statusParts(data.needed))];
}

// One row for each account, or for each region when there is only one account to show.
function readinessMatrix(data) {
  if (!data.checks.length) return nothing("This scan has no log checks.");
  const by = placeKey(data);
  const rows = tally(data.checks, by).map(([place]) => {
    const checks = data.checks.filter((c) => c[by] === place);
    const cells = SOURCES.map((source) => summary(checks.filter((c) => c.source === source)));
    const having = (...statuses) => cells.filter((cell) => statuses.includes(cell.status)).length;
    return { place, cells, rank: having("off") * 100 + having("partial", "unknown", "blocked") };
  }).sort((a, b) => b.rank - a.rank || placeName(data, a.place).localeCompare(placeName(data, b.place)));
  return h("div", { class: "scroll matrix" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, title(by)), SOURCES.map((source) => h("th", { scope: "col" }, source)))),
    h("tbody", {}, rows.map(({ place, cells }) => h("tr", {},
      h("th", { scope: "row" }, data.accounts > 1 ? h("button", { class: "link", onclick: () => show("Visibility", { account: place }) }, placeName(data, place)) : place),
      cells.map(({ status, text, checks }, i) => h("td", { class: "fixed" },
        h("button", { class: "cell tag", "aria-label": `${SOURCES[i]}, ${placeName(data, place)}: ${text}`, onclick: () => evidence(SOURCES[i], place, by, checks) }, mark(status), text))))))));
}

// The worst result of one log source, and in how many regions, leaving out regions that do not need it.
function summary(checks) {
  if (!checks.length) return { status: "unknown", text: "Not checked", checks };
  const needed = checks.filter((c) => c.status !== "n/a");
  const status = WORST_FIRST.find((s) => checks.some((c) => c.status === s));
  const n = needed.filter((c) => c.status === status).length;
  return { status, text: n === needed.length ? MARKS[status][1] : `${MARKS[status][1]} in ${n} of ${needed.length}`, checks };
}

// What the analysis calls each source in the titles of its findings.
const FINDING_WORDS = { "Host access": "Systems Manager" };

function evidence(source, place, by, checks) {
  const account = checks[0]?.account ?? (by === "account" ? place : filters.account || scan.accounts[0].id);
  const ordered = [...checks].sort((a, b) => WORST_FIRST.indexOf(a.status) - WORST_FIRST.indexOf(b.status) || a.region.localeCompare(b.region));
  const related = scan.findings.filter((f) => f.category === "visibility" && f.account === account && f.title.includes(FINDING_WORDS[source] || source)
    && (by === "account" || f.region === place || f.region === "multiple"));
  const falling = checks.filter((c) => c.status === "off" || c.status === "partial");
  openDrawer(`${source}, ${by === "account" ? names[account] || account : place}`,
    h("h2", {}, "Evidence"),
    table(["Region", "Result", "Reason"], ordered.map((c) => h("tr", {}, h("td", { class: "fixed" }, c.region),
      h("td", { class: "fixed" }, h("span", { class: "tag" }, mark(c.status), MARKS[c.status][1])), h("td", {}, c.note || (c.status === "on" ? "Nothing missing." : "The scan saved no reason."))))),
    ...(falling.length ? [
      ...related.map((f) => h("p", {}, h("strong", {}, "What to do: "), f.next_step)),
      h("h2", {}, "Affected resources"), ...affected(source, account, falling)] : []));
}

// Flow logs and host access name what they miss. The other sources watch a whole region, so all of it is affected.
function affected(source, account, checks) {
  const places = new Map(checks.map((c) => [c.region, c]));
  const here = scan.assets.filter((a) => a.account === account && places.has(a.region) && !gone(a)); // as the Assets tab counts them
  const named = source === "VPC flow logs" ? here.filter((a) => ["vpc", "subnet", "network interface"].includes(a.type) && places.get(a.region).note.includes(a.id))
    : source === "Host access" ? here.filter((a) => a.type === "instance" && a.details.systems_manager_online === false) : null;
  if (named?.length) {
    return [table(["Name", "Type", "Region"], named.slice(0, 500).map((a) => h("tr", {},
      h("td", {}, h("button", { class: "link", onclick: () => details(a) }, a.name), a.name !== a.id && h("div", { class: "muted" }, a.id)), h("td", {}, title(a.type)), h("td", { class: "fixed" }, a.region)))),
    named.length > 500 && h("p", { class: "hint" }, `Showing the first 500 of ${named.length.toLocaleString()}.`)];
  }
  if (named) return [nothing("The scan did not list them one by one. The reasons above name what it found.")];
  const regions = [...places.keys()].sort();
  const go = (region) => {
    $("asset-dialog").close();
    show("Assets", { account, region });
  };
  return [h("p", {}, `${source} watches a whole region, so everything in these regions is affected.`),
    h("ul", { class: "plain" }, regions.map((region) => {
      const n = here.filter((a) => a.region === region).length;
      return h("li", {}, n ? h("button", { class: "link", onclick: () => go(region) }, `${region}: ${count(n, "asset")}`) : `${region}: no assets found`);
    }))];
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
