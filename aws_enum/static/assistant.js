"use strict";

// The Ask tab, the Explain buttons on findings and the Assistant settings. Uses h, $, api, scan, tab, show,
// render, banner and details from app.js. Answers can repeat text from AWS accounts, so they are built as
// text nodes.

const EXPLAIN = "Explain this finding: why it matters, and what to do."; // assistant.py knows the same words
const builtIn = () => assistant?.provider === "builtin"; // no model: findings are explained by fixed rules

let assistant = null; // settings as the server describes them
// The conversation about the open scan. `finding` is the one an Explain click chose, as the server names it.
const newAsk = (scanId) => ({ scanId, finding: null, turns: [], busy: false, draft: "" });
let ask = newAsk("");

async function loadAssistant() {
  assistant = await api("/api/assistant");
  $("cloud-banner").hidden = !assistant.cloud;
  $("cloud-banner").textContent = assistant.cloud
    ? `Cloud model on: questions and the scan records they are about go to ${assistant.destination}${assistant.redact ? ", with account IDs, ARNs, addresses and names replaced first" : ", not redacted"}. Change this in the gear menu, Assistant.`
    : "";
  return assistant;
}

function resetAsk() {
  if (ask.scanId !== scan.id) ask = newAsk(scan.id);
}

// A finding as a list shows it: one title and severity, and its asset when the click came from one asset.
function explain({ title, severity, asset }) {
  resetAsk();
  ask.finding = { title, severity, asset: asset || "" };
  show("Ask");
  submitQuestion(EXPLAIN);
}

// --- Showing answers -----------------------------------------------------------------------------

const citeButton = (id, onCite) => h("button", { class: "cite", title: "Show this source", onclick: () => onCite(id) }, id);

// Bold, code and citation labels inside one line of model text.
function inline(text, onCite) {
  const parts = [];
  // A citation is [S1], several in a row, or several in one pair of brackets: [S1, D2]. assistant.py reads them alike.
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|(?:\[[SD]\d+(?:,\s*[SD]\d+)*\])+)/g;
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    parts.push(text.slice(last, match.index));
    const piece = match[0];
    if (piece.startsWith("**")) parts.push(h("strong", {}, piece.slice(2, -2)));
    else if (piece.startsWith("`")) parts.push(h("code", {}, piece.slice(1, -1)));
    else for (const id of piece.match(/[SD]\d+/g)) parts.push(citeButton(id, onCite));
    last = match.index + piece.length;
  }
  parts.push(text.slice(last));
  return parts;
}

function formatted(text, onCite) {
  const blocks = [];
  let list = null;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const item = line.match(/^(?:[-*•]|\d+[.)])\s+(.*)$/);
    if (item) {
      if (!list) blocks.push((list = h("ul", {})));
      list.append(h("li", {}, inline(item[1], onCite)));
      continue;
    }
    list = null;
    if (!line) continue;
    const heading = line.match(/^#{1,4}\s+(.*)$/);
    blocks.push(heading ? h("h3", {}, inline(heading[1], onCite)) : h("p", {}, inline(line, onCite)));
  }
  return h("div", { class: "answer-text" }, blocks);
}

// An explanation by the built-in assistant: sections of lines, each with its sources. A line can repeat a name
// or a tag from an AWS account, so it is shown as it is and never read as markup.
function explained(sections, onCite) {
  return h("div", { class: "answer-text" }, sections.flatMap((section) => [h("h3", {}, section.title),
    h("ul", {}, section.lines.map((line) => h("li", {}, line.text, " ", line.cites.map((id) => citeButton(id, onCite)))))]));
}

// What a question matched in the scan, when no model reads it: each finding can be explained, each asset opened.
function matchList(sources) {
  return h("ul", { class: "matches" }, sources.map((s) => h("li", {},
    s.asset ? h("button", { class: "link", onclick: () => details(s.asset) }, s.label) : s.label,
    s.finding && h("button", { onclick: () => explain({ ...s.finding, asset: s.asset }) }, "Explain"))));
}

const docsLink = (url) => (/^https:\/\/docs\.aws\.amazon\.com\//.test(url) ? url : "");

function sourceList(turn, key) {
  const items = turn.sources.filter((s) => s.kind === "docs" || turn.cited?.includes(s.id) || !turn.cited);
  return h("ol", { class: "sources" }, items.map((s) => {
    const cited = !turn.cited || turn.cited.includes(s.id);
    if (s.kind === "docs") {
      const url = docsLink(s.url);
      return h("li", { id: `${key}-${s.id}`, class: cited ? "" : "uncited" }, h("span", { class: "source-id" }, s.id),
        h("span", {}, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, s.title) : s.title,
          h("div", { class: "muted" }, `${s.guide}${s.section && s.section !== s.title ? `, ${s.section}` : ""}`)));
    }
    return h("li", { id: `${key}-${s.id}` }, h("span", { class: "source-id" }, s.id),
      h("span", {}, s.asset ? h("button", { class: "link", onclick: () => details(s.asset) }, s.label) : s.label, h("div", { class: "muted" }, "From this scan")));
  }));
}

function passageList(passages) {
  return h("ol", { class: "sources" }, passages.map((p, n) => h("li", {}, h("span", { class: "source-id" }, `D${n + 1}`),
    h("span", {}, docsLink(p.url) ? h("a", { href: p.url, target: "_blank", rel: "noopener noreferrer" }, p.title) : p.title,
      h("div", { class: "muted" }, `${p.guide}, ${p.section}`), h("p", { class: "passage" }, p.text)))));
}

function turnView(turn, n) {
  const key = `turn-${n}`;
  const cite = (id) => {
    const target = document.getElementById(`${key}-${id}`);
    if (!target) return;
    target.scrollIntoView({ block: "nearest", behavior: "smooth" });
    target.classList.add("flash");
    setTimeout(() => target.classList.remove("flash"), 1200);
  };
  const head = h("div", { class: "question" }, h("strong", {}, turn.question), turn.about && h("div", { class: "muted" }, `About the finding: ${turn.about}`));
  if (turn.pending) return h("section", { class: "panel turn" }, head, h("p", { class: "muted", "aria-live": "polite" }, builtIn() ? "Looking it up…" : assistant?.cloud ? "Waiting for the answer…" : "Thinking. A local model can take up to a minute on a laptop."));
  if (turn.error) return h("section", { class: "panel turn" }, head, h("p", { class: "error" }, turn.error));
  const r = turn.result;
  const note = r.note && h("p", { class: "advice" }, inline(r.note, cite));
  if (r.mode === "search") {
    const matches = r.sources.filter((s) => s.finding || s.asset);
    return h("section", { class: "panel turn" }, head, note,
      matches.length > 0 && h("h3", {}, "In this scan"), matches.length > 0 && matchList(matches),
      h("h3", {}, "In the AWS documentation"),
      r.passages.length ? passageList(r.passages) : h("p", { class: "muted" }, "No documentation matched. Try other words."));
  }
  if (r.mode === "built-in") {
    return h("section", { class: "panel turn" }, head, note, explained(r.sections, cite),
      h("details", { class: "source-box", open: true }, h("summary", {}, "Sources"), sourceList(r, key)),
      h("p", { class: "hint" }, "Built-in assistant: put together from this scan by fixed rules. No AI model was used, and nothing left this computer. A search chose the documentation pages, so check that each one fits."));
  }
  return h("section", { class: "panel turn" }, head,
    formatted(r.answer || "The model gave an empty answer.", cite),
    ...r.unknown_names.map((name) => h("p", { class: "advice" }, `AWS defines no action or condition key named ${name}. Treat that part of the answer as wrong.`)),
    !r.cited?.length && h("p", { class: "advice" }, "This answer cites no sources, so check it before relying on it."),
    h("details", { class: "source-box", open: true }, h("summary", {}, "Sources"), sourceList({ ...r }, key)),
    h("p", { class: "hint" }, `Answered by ${r.model}, ${r.sent_to ? `through ${r.sent_to}${r.redacted ? ", with names and IDs replaced" : ", not redacted"}` : "on this computer"}. AI answers can be wrong: check the sources.`));
}

// --- The Ask tab ---------------------------------------------------------------------------------

function askView() {
  resetAsk();
  const docs = assistant?.docs;
  const status = !assistant ? "Loading the assistant…"
    : (builtIn() ? "Built-in assistant: explains findings by fixed rules, with no AI model. " : `${assistant.model}, ${assistant.cloud ? `sent to ${assistant.destination}` : "on this computer"}. `)
      + (docs?.installed ? `AWS documentation: ${docs.pack} pack from ${docs.built}, ${Number(docs.pages).toLocaleString()} pages.` : "The AWS documentation index is not installed, so answers can only use the scan.");
  const input = h("textarea", { id: "question", rows: 3, maxlength: 2000, oninput: (event) => { ask.draft = event.target.value; },
    placeholder: builtIn() ? "Search this scan and the AWS documentation, for example: bastion-01, or: require IMDSv2"
      : ask.finding ? "Ask about this finding…" : "Ask about this scan, for example: Which instances can the internet reach, and why?" });
  input.value = ask.draft; // the page is drawn again when an answer arrives, which must not lose what is being typed
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) form.requestSubmit();
  });
  const form = h("form", { class: "ask-form", onsubmit: (event) => { event.preventDefault(); submitQuestion(input.value); } },
    ask.finding && h("p", { class: "about" }, h("span", {}, "About the finding: ", h("strong", {}, ask.finding.title)),
      h("button", { type: "button", class: "link", onclick: () => { ask.finding = null; render(); } }, "Ask about the whole scan instead")),
    h("label", { for: "question", class: "visually-hidden" }, "Question"), input,
    h("div", { class: "actions" },
      ask.turns.length > 0 && h("button", { type: "button", disabled: ask.busy, onclick: () => { ask = newAsk(scan.id); render(); } }, "Start over"),
      h("button", { type: "submit", class: "primary", disabled: ask.busy }, builtIn() ? "Search" : "Ask")));
  return [
    h("p", { class: "muted" }, status, " ", h("button", { class: "link", onclick: openAssistant }, "Change")),
    form,
    ...ask.turns.map(turnView).reverse(),
    !ask.turns.length && h("p", { class: "hint" }, builtIn()
      ? "Open a finding under Exposure or Visibility and click Explain: the built-in assistant says what the scan found, why it matters there and what to do, with its sources. A question in your own words needs an AI model, which is optional. Until one is set up, this box searches the scan and the AWS documentation."
      : "Each answer uses the scan records and AWS documentation passages it cites. Open a finding under Exposure or Visibility and click Explain to ask about it."),
  ];
}

async function submitQuestion(text) {
  const question = text.trim();
  if (!question || ask.busy) return;
  const finding = ask.finding;
  const turn = { question, about: finding?.title, pending: true };
  const history = ask.turns.filter((t) => t.result?.mode === "answer").slice(-4).flatMap((t) => [{ role: "user", content: t.question }, { role: "assistant", content: t.result.answer }]);
  const asked = ask; // the answer belongs to this conversation, even if another scan is open when it arrives
  asked.turns.push(turn);
  asked.busy = true;
  asked.draft = "";
  redrawAsk();
  try {
    turn.result = await api(`/api/scans/${asked.scanId}/ask`, { question, history, finding });
  } catch (error) {
    turn.error = error.message;
  }
  turn.pending = false;
  asked.busy = false;
  redrawAsk();
}

// Draws the Ask tab again if it is showing, and keeps the cursor in the question box.
async function redrawAsk() {
  if (tab !== "Ask") return;
  const typing = document.activeElement?.id === "question";
  await render();
  if (typing) $("question")?.focus();
}

// --- Settings ------------------------------------------------------------------------------------

function showProviderFields() {
  const provider = $("assistant-form").provider.value;
  for (const block of document.querySelectorAll("[data-for]")) block.hidden = !block.dataset.for.split(" ").includes(provider);
  $("assistant-form").model_cloud.placeholder = { anthropic: "claude-opus-5-6", bedrock: "Model or inference profile ID from the Bedrock console" }[provider] || "As your provider names it";
  $("assistant-test").hidden = provider === "builtin"; // no model to ask
  $("assistant-error").textContent = "";
  $("assistant-test-result").textContent = "";
}

async function openAssistant() {
  $("menu").hidePopover();
  const settings = await loadAssistant().catch((error) => { banner(error.message); return null; });
  if (!settings) return;
  const form = $("assistant-form");
  for (const input of form.querySelectorAll("[name=provider]")) {
    input.checked = input.value === settings.provider;
    input.closest("label").hidden = "cloud" in input.dataset && !settings.cloud_allowed;
  }
  $("cloud-locked").hidden = settings.cloud_allowed;
  form.model_local.value = settings.provider === "local" ? settings.model : "";
  form.model_local.placeholder = settings.local_default;
  form.base_url_local.value = settings.provider === "local" ? settings.base_url : "";
  form.base_url_local.placeholder = "http://localhost:11434/v1";
  form.model_cloud.value = settings.cloud ? settings.model : "";
  form.base_url_openai.value = settings.provider === "openai" ? settings.base_url : "";
  form.region.value = settings.region;
  form.profile.value = settings.profile;
  form.api_key.value = "";
  form.api_key.placeholder = settings.has_key ? "Key entered. Leave empty to keep it." : "Paste the key";
  form.redact.checked = settings.redact;
  form.acknowledged.checked = settings.acknowledged;
  const docs = settings.docs;
  $("assistant-docs").textContent = docs.installed
    ? `AWS documentation index: ${docs.pack} pack built ${docs.built}, ${Number(docs.pages).toLocaleString()} pages. ${docs.license}`
    : `${docs.message} It comes with AWS Enum in the docs-index folder. Start AWS Enum again with ./start.sh to unpack it.`;
  showProviderFields();
  $("assistant-dialog").showModal();
}

function assistantBody() {
  const form = $("assistant-form");
  const provider = form.provider.value;
  return {
    provider,
    model: provider === "local" ? form.model_local.value : provider === "builtin" ? "" : form.model_cloud.value,
    base_url: provider === "local" ? form.base_url_local.value : provider === "openai" ? form.base_url_openai.value : "",
    region: form.region.value,
    profile: form.profile.value,
    api_key: form.api_key.value,
    redact: form.redact.checked,
    acknowledged: form.acknowledged.checked,
  };
}

$("assistant-open").onclick = openAssistant;
$("assistant-cancel").onclick = () => $("assistant-dialog").close();
for (const input of document.querySelectorAll("#assistant-form [name=provider]")) input.onchange = showProviderFields;
$("assistant-form").onsubmit = async (event) => {
  event.preventDefault();
  const button = event.submitter || $("assistant-save");
  button.disabled = true;
  $("assistant-error").textContent = "";
  try {
    await api("/api/assistant", assistantBody());
    $("assistant-form").api_key.value = "";
    await loadAssistant();
    $("assistant-dialog").close();
    redrawAsk();
  } catch (error) {
    $("assistant-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
};
$("assistant-test").onclick = async () => {
  $("assistant-error").textContent = "";
  $("assistant-test-result").textContent = "Saving and asking the model for one word…";
  try {
    await api("/api/assistant", assistantBody());
    $("assistant-form").api_key.value = "";
    await loadAssistant();
    const { reply } = await api("/api/assistant/test", {});
    $("assistant-test-result").textContent = `The model answered: ${reply}`;
  } catch (error) {
    $("assistant-test-result").textContent = "";
    $("assistant-error").textContent = error.message;
  }
};

loadAssistant().catch(() => { /* the Ask tab shows what is missing */ });
