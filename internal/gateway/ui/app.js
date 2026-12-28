"use strict";

const REFRESH_MS = 5000;
const $ = (id) => document.getElementById(id);

const state = {
  token: sessionStorage.getItem("token") || "",
  namespace: localStorage.getItem("namespace") || "default",
  all: localStorage.getItem("all-namespaces") !== "0",
  // False when the token cannot list the agents of the whole cluster: the pages then show one namespace.
  clusterWide: true,
  tab: "agents",
  item: null,
  filter: "all",
  ruleView: "plain",
  hood: false,
  subtab: "logs",
  output: { key: "", text: "" },
  boxes: [],
  policies: [],
  reports: [],
  namespaces: [],
  errors: {},
  loaded: false,
  drawn: "",
  timer: null,
};

const STALE_MS = 15 * 60 * 1000;
const NAMESPACE_LABEL = "kubernetes.io/metadata.name";
const ALL = "*";
// Links from before the redesign, such as the tabs of Strands Fleet, still open the right page.
const OLD_TABS = { boxes: "agents", policies: "rules", reports: "agents" };

const TEMPLATES = {
  boxes: `apiVersion: box.strandsagents.com/v1alpha1
kind: Box
metadata:
  name: my-agent
spec:
  image: amazonlinux:2023
  policyRef:
    name: my-policy
  command:
    - /usr/bin/bash
    - --noprofile
    - --norc
    - -c
    - |
      while true; do
        echo "hello from the sandbox"
        /usr/bin/sleep 30
      done
  filesystem:
    exec:
      - /usr/bin/sleep
      - /usr/bin/coreutils
`,
  policies: `apiVersion: box.strandsagents.com/v1alpha2
kind: BoxPolicy
metadata:
  name: my-policy
spec:
  # Add a namespaceSelector to make this policy a guard: a guard reaches every agent of the
  # namespaces it selects, and it can only forbid.
  # namespaceSelector:
  #   matchExpressions:
  #     - key: kubernetes.io/metadata.name
  #       operator: In
  #       values: [agents]
  policy: |
    permit(principal, action, resource);
`,
};

const KINDS = { boxes: "agent", policies: "policy" };

const UNSAFE = {
  "log-only": "Log-only mode: the agent records a denial but does not stop it.",
  "contain-egress-off": "A setting lets traffic leave past the policy.",
  "backend-reroute": "A setting sends requests to another backend.",
};

// Every value from the cluster is set as text, never as HTML: logs and messages come from the agent.
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(method, path, body, contentType) {
  const headers = { Authorization: "Bearer " + state.token };
  if (body !== undefined) headers["Content-Type"] = contentType || "application/json";
  const response = await fetch("/api/v1" + path, { method, headers, body });
  if (response.status === 401) {
    signOut("The token is not valid or has expired.");
    throw new Error("unauthorized");
  }
  const text = await response.text();
  const isJSON = (response.headers.get("Content-Type") || "").includes("json");
  if (!response.ok) {
    let message = text || response.statusText;
    if (isJSON) {
      try { message = JSON.parse(text).error || message; } catch { /* keep the raw text */ }
    }
    throw new Error(message);
  }
  return isJSON && text ? JSON.parse(text) : text;
}

const scoped = (path) => "/namespaces/" + encodeURIComponent(state.namespace) + path;
const boxKey = (box) => box.metadata.namespace + "/" + box.metadata.name;
const boxPath = (box) => "/namespaces/" + encodeURIComponent(box.metadata.namespace) + "/boxes/" + encodeURIComponent(box.metadata.name);

function pathOf(kind, name) {
  const item = name ? "/" + encodeURIComponent(name) : "";
  return kind === "boxes" ? scoped("/boxes" + item) : "/" + kind + item;
}

// The policies a Box names: policyRef first, then policyRefs, each name once.
const ownPolicies = (box) => [...new Set([
  ...(box.spec.policyRef ? [box.spec.policyRef.name] : []),
  ...(box.spec.policyRefs || []).map((ref) => ref.name),
])];
const usesPolicy = (box, name) => ownPolicies(box).includes(name);
// A guard reaches agents with no choice of theirs: by namespace, or by a list of agents (boxes).
const forBoxes = (policy) => Array.isArray(policy.spec.boxes);
const isGuard = (policy) => Boolean(policy.spec.namespaceSelector) || forBoxes(policy);
const reportOf = (box) => state.reports.find((r) => r.metadata.name === box.metadata.namespace + "." + box.metadata.name);
const isStale = (report) => Date.now() - new Date(report.spec.observedAt).getTime() > STALE_MS;
const policyNamed = (name) => state.policies.find((policy) => policy.metadata.name === name);
const guardsOf = (box) => state.policies.filter((policy) => isGuard(policy) && guardReaches(policy, box) && !isExempt(policy, box));
const usersOf = (policy) => (isGuard(policy)
  ? state.boxes.filter((box) => guardReaches(policy, box) && !isExempt(policy, box))
  : state.boxes.filter((box) => usesPolicy(box, policy.metadata.name)));

// What a guard reaches, in words. The operator matches the selector on the namespace name only.
function reach(policy) {
  const selector = policy.spec.namespaceSelector;
  if (forBoxes(policy)) {
    return policy.spec.boxes.length
      ? "agents: " + policy.spec.boxes.map((box) => box.namespace + "/" + box.name).join(", ")
      : "no agent: the list of agents is empty";
  }
  if (!selector) return "the agents that name it";
  const parts = Object.entries(selector.matchLabels || {}).map(([key, value]) =>
    key === NAMESPACE_LABEL ? "namespace " + value : key + "=" + value);
  for (const e of selector.matchExpressions || []) {
    const subject = e.key === NAMESPACE_LABEL ? "namespace" : e.key;
    if (e.operator === "In") parts.push(subject + " in " + (e.values || []).join(", "));
    else if (e.operator === "NotIn") parts.push(subject + " not in " + (e.values || []).join(", "));
    else parts.push(subject + " " + e.operator);
  }
  return parts.length ? parts.join("; ") : "every namespace";
}

function age(timestamp) {
  if (!timestamp) return "";
  const seconds = Math.max(0, (Date.now() - new Date(timestamp).getTime()) / 1000);
  if (seconds < 90) return Math.round(seconds) + "s";
  if (seconds < 5400) return Math.round(seconds / 60) + "m";
  if (seconds < 129600) return Math.round(seconds / 3600) + "h";
  return Math.round(seconds / 86400) + "d";
}

function badge(text, tone) {
  return el("span", { class: "badge " + tone }, text);
}

function condition(object, type) {
  return ((object.status || {}).conditions || []).find((c) => c.type === type);
}

const shortDigest = (digest) => (digest ? digest.replace("sha256:", "").slice(0, 12) : "");

const LEVELS = ["ok", "idle", "warn", "bad"];
const MARKS = { ok: "\u2713", idle: "\u2013", warn: "\u25d4", bad: "\u2715" };

// checksOf answers "is this agent protected" with four checks in words. Each is [level, title, detail].
function checksOf(box) {
  const status = box.status || {};
  const report = reportOf(box);
  if (box.spec.suspend || status.phase === "Suspended") {
    const idle = "Not checked while the agent is suspended.";
    return [["idle", "Suspended", "The agent does not run until you select Resume."],
      ["idle", "Policy", idle], ["idle", "Settings", idle], ["idle", "Report", idle]];
  }
  const ready = condition(box, "Ready");
  const loaded = condition(box, "PolicyLoaded");
  const kept = condition(box, "SandboxSettingsPreserved");
  const names = ownPolicies(box);
  const missing = names.filter((name) => !policyNamed(name));
  const unsafe = report ? report.spec.unsafe || [] : [];
  const digest = shortDigest(status.loadedDigest);

  const running = status.phase === "Running" ? ["ok", "Running", "The pod of the agent is up."]
    : status.phase === "Degraded" ? ["bad", "Not running", (ready && ready.message) || "The agent does not run as it should."]
      : ["warn", "Starting", (ready && ready.message) || "The agent has not started yet."];

  const policy = missing.length ? ["bad", "Policy missing", `The policy ${missing.join(", ")} does not exist, so the agent runs without it.`]
    : !names.length ? ["warn", "No policy", "The agent names no policy, so it can do nothing."]
      : loaded && loaded.status === "True" ? ["ok", "Policy loaded", "The agent loaded the policy file it should" + (digest ? ` (${digest}).` : ".")]
        : loaded && loaded.reason === "Refused" ? ["bad", "Policy refused", loaded.message || "The agent refused the new policy file and keeps the earlier one."]
          : ["warn", "Policy pending", (loaded && loaded.message) || "The agent has not loaded the new policy file yet."];

  const settings = unsafe.length ? ["bad", "Not enforcing", unsafe.map((name) => UNSAFE[name] || "Unsafe setting: " + name + ".").join(" ")]
    : kept && kept.status === "False" ? ["bad", "Sandbox changed", kept.message || "The cluster changed a setting that the sandbox needs."]
      : report ? ["ok", "Enforcing", "No setting weakens the sandbox."]
        : ["idle", "Settings not checked", "The settings are checked with the first report."];

  const fresh = !report ? ["warn", "No report", "The agent has not reported the policy it loaded."]
    : isStale(report) ? ["bad", "No fresh report", `The last report is ${age(report.spec.observedAt)} old, so nothing proves what the agent runs now.`]
      : ["ok", "Fresh report", `The agent reported ${age(report.spec.observedAt)} ago.`];

  return [running, policy, settings, fresh];
}

// statusOf is the worst check of an agent: the one word and the one sentence of its card.
function statusOf(box) {
  const checks = checksOf(box);
  const worst = checks.reduce((a, b) => (LEVELS.indexOf(b[0]) > LEVELS.indexOf(a[0]) ? b : a));
  if (worst[0] === "ok") {
    return { level: "ok", word: "Protected", line: "Runs the policy it should. Checked " + age(reportOf(box).spec.observedAt) + " ago." };
  }
  if (checks[0][1] === "Suspended") return { level: "idle", word: "Suspended", line: checks[0][2] };
  return { level: worst[0], word: worst[1], line: worst[2] };
}

const needsAttention = (box) => ["warn", "bad"].includes(statusOf(box).level);
const statusWord = (status) => el("span", { class: "status " + status.level }, MARKS[status.level] + " " + status.word);

// The rules that reach an agent: the policies it names, then the guards that cover it.
function rulesOn(box, own) {
  return effectiveRules([
    ...(own || ownPolicies(box)).map(policyNamed).filter(Boolean),
    ...guardsOf(box),
  ].map((policy) => ({ name: policy.metadata.name, guard: isGuard(policy), text: policy.spec.policy })));
}

function canLine(items, guard) {
  const counts = countsOf(items);
  const part = (strong, text) => el("span", {}, strong ? el("b", {}, strong) : null, strong ? " " : null, text);
  const forbidden = counts.forbidden ? part(counts.forbidden, "forbidden") : null;
  if (guard) return el("span", { class: "can" }, forbidden || part("", "no rule the console can read"));
  return el("span", { class: "can" },
    counts.anySite ? part("any", "site") : counts.sites ? part(counts.sites, counts.sites === 1 ? "site" : "sites") : part("", "no site"),
    counts.anyCommand ? part("any", "command") : part("", "no command"),
    forbidden);
}

function signOut(message) {
  // The Fleet pages get the token in a cookie, which a script cannot remove.
  fetch("/api/v1/session", { method: "DELETE" }).catch(() => {});
  state.token = "";
  sessionStorage.removeItem("token");
  clearInterval(state.timer);
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message || "";
  $("token").value = "";
}

async function signIn() {
  const who = await api("GET", "/whoami");
  sessionStorage.setItem("token", state.token);
  $("user").textContent = $("user").title = who.username;
  // Without the cookie the Fleet pages send the person back here, so the tabs show only with it.
  const fleet = who.fleet && await api("PUT", "/session").then(() => true, () => false);
  $("fleet-tabs").hidden = !fleet;
  $("title").textContent = document.title = fleet ? "Strands Fleet" : "Strands Box";
  $("login").hidden = true;
  $("app").hidden = false;
  // A token that cannot list namespaces leaves the list empty: the pages take the names from the agents.
  state.namespaces = await api("GET", "/namespaces").then((answer) => answer.items, () => []);
  readRoute();
  await refresh();
  clearInterval(state.timer);
  state.timer = setInterval(refresh, REFRESH_MS);
}

function readRoute() {
  const [tab, ...rest] = decodeURIComponent(location.hash.slice(1)).split("/");
  state.tab = (OLD_TABS[tab] || tab) === "rules" ? "rules" : "agents";
  state.item = rest.length ? rest.join("/") : null;
}

function go(tab, item) {
  if (!keepsDraft()) return;
  const hash = "#" + tab + (item ? "/" + item : "");
  if (location.hash === hash) draw(true);
  else location.hash = hash;
}

function openSaved(saved) {
  dropDraft();
  const meta = saved.metadata;
  go(meta.namespace ? "agents" : "rules", meta.namespace ? meta.namespace + "/" + meta.name : meta.name);
}

function setNamespace(value) {
  state.all = value === ALL;
  localStorage.setItem("all-namespaces", state.all ? "1" : "0");
  if (!state.all) {
    state.namespace = value.trim() || "default";
    localStorage.setItem("namespace", state.namespace);
  }
  refresh();
}

async function refresh() {
  if (!state.token || $("editor").open || $("form").open || $("gallery").open) return;
  const list = (path) => api("GET", path).then((answer) => answer.items || []);
  let boxes = await (state.clusterWide ? list("/boxes") : list(scoped("/boxes"))).catch((error) => error);
  if (boxes instanceof Error && state.clusterWide) {
    const own = await list(scoped("/boxes")).catch((error) => error);
    if (!(own instanceof Error)) {
      state.clusterWide = false;
      boxes = own;
    }
  }
  const [policies, reports] = await Promise.all(["/policies", "/reports"].map((path) => list(path).catch((error) => error)));
  if (!state.token) return;
  for (const [kind, answer] of Object.entries({ boxes, policies, reports })) {
    state[kind] = answer instanceof Error ? [] : answer;
    state.errors[kind] = answer instanceof Error && answer.message !== "unauthorized" ? answer.message : "";
  }
  state.loaded = true;
  draw();
}

const shownBoxes = () => state.boxes.filter((box) => !state.clusterWide || state.all || box.metadata.namespace === state.namespace);

function namespaceControl() {
  const names = [...new Set([...state.namespaces, ...state.boxes.map((box) => box.metadata.namespace)])].sort();
  if (!state.clusterWide && !names.includes(state.namespace)) names.unshift(state.namespace);
  if (!state.clusterWide && !state.namespaces.length) {
    // The token cannot list namespaces: the person types the one they can use.
    return el("input", { "aria-label": "Namespace", value: state.namespace, onchange: (e) => setNamespace(e.target.value) });
  }
  const current = state.clusterWide && state.all ? ALL : state.namespace;
  return el("select", { "aria-label": "Namespace", onchange: (e) => setNamespace(e.target.value) },
    state.clusterWide ? el("option", { value: ALL, selected: current === ALL ? "" : null }, "All namespaces") : null,
    names.map((name) => el("option", { value: name, selected: name === current ? "" : null }, name)));
}

const errorLine = (...kinds) => kinds.map((kind) => state.errors[kind]).filter(Boolean)
  .map((message) => el("p", { class: "error", role: "alert" }, message));

function stackOf(box) {
  const layers = [
    ...guardsOf(box).map((guard) => el("span", { class: "layer guard" },
      el("span", { class: "tag" }, el("i", { class: "shield" }), "Guard"), el("b", {}, guard.metadata.name))),
    ...ownPolicies(box).map((name) => el("span", { class: "layer policy" }, el("span", { class: "tag" }, "Policy"), el("b", {}, name))),
  ];
  if (!ownPolicies(box).length) layers.push(el("span", { class: "layer none" }, "No policy: the agent can do nothing"));
  return el("span", { class: "stack" }, layers);
}

function agentCard(box) {
  const status = statusOf(box);
  return el("button", { type: "button", class: "card agent " + status.level, onclick: () => go("agents", boxKey(box)) },
    el("span", { class: "head" }, el("span", { class: "name" }, box.metadata.name), el("span", { class: "grow" }), statusWord(status)),
    el("span", { class: "line" }, status.line),
    stackOf(box),
    canLine(rulesOn(box).items));
}

function emptyAgents() {
  return el("div", { class: "empty" },
    el("h2", {}, "No agent runs here yet"),
    el("p", { class: "muted" }, "An agent is one sandbox with a policy. Three steps bring the first one up."),
    el("div", { class: "steps" },
      el("div", {}, el("b", {}, "1 \u00b7 Choose a policy"), el("span", { class: "muted" }, "Start from a template, such as Scoped.")),
      el("div", {}, el("b", {}, "2 \u00b7 Create the agent"), el("span", { class: "muted" }, "Give its image and its command.")),
      el("div", {}, el("b", {}, "3 \u00b7 See the proof"), el("span", { class: "muted" }, "The page shows when the agent loaded the policy."))),
    el("button", { type: "button", class: "primary", onclick: () => openGallery(false) }, "Start from a template"), " ",
    el("button", { type: "button", onclick: newBox }, "New agent"));
}

function agentsPage() {
  const all = shownBoxes();
  const lists = { all, attention: all.filter(needsAttention), guarded: all.filter((box) => guardsOf(box).length) };
  const list = lists[state.filter] || all;
  const pill = (id, tone, label) => el("button", {
    type: "button", class: "pill " + tone, "aria-pressed": state.filter === id ? "true" : "false",
    onclick: () => { state.filter = id; draw(true); },
  }, el("b", {}, lists[id].length), label);
  const namespaces = [...new Set(list.map((box) => box.metadata.namespace))].sort();
  return [
    el("div", { class: "bar" }, el("h2", {}, "Agents"), el("span", { class: "grow" }), namespaceControl(),
      el("button", { type: "button", class: "primary", onclick: newBox }, "New agent")),
    errorLine("boxes", "policies", "reports"),
    !all.length && !state.errors.boxes ? emptyAgents() : [
      el("div", { class: "pills" },
        pill("all", "", all.length === 1 ? "agent" : "agents"),
        pill("attention", lists.attention.length ? "bad" : "ok", lists.attention.length === 1 ? "needs attention" : "need attention"),
        pill("guarded", "", "under a guard")),
      list.length < all.length && el("p", { class: "hint" }, `${list.length} of ${all.length} agents match \u00b7 `,
        el("button", { type: "button", class: "link", onclick: () => { state.filter = "all"; draw(true); } }, "Show all")),
      state.filter === "attention" && !list.length && el("p", { class: "muted" }, "No agent needs attention. Each agent runs the policy it should."),
      namespaces.map((namespace) => {
        const boxes = list.filter((box) => box.metadata.namespace === namespace);
        const guards = state.policies.filter((policy) => isGuard(policy) && !forBoxes(policy) && guardSelects(policy, namespace));
        return el("section", { class: "group" },
          el("div", { class: "group-head" }, el("b", {}, namespace),
            el("span", { class: "muted" }, boxes.length + (boxes.length === 1 ? " agent" : " agents"),
              guards.map((guard) => " \u00b7 guard " + guard.metadata.name))),
          el("div", { class: "cards" }, boxes.map(agentCard)));
      }),
    ],
  ];
}

const prose = (text) => /\s/.test(text);

function ruleColumn(title, group, items, withSource, none) {
  const rows = (effect) => items.filter((item) => item.group === group && item.effect === effect).map((item) =>
    el("div", { class: "item " + effect + (item.stoppedBy ? " stopped" : "") },
      el("span", { class: "mark" }, item.stoppedBy ? "\u2298" : effect === "allow" ? "\u2713" : "\u2715"),
      el("span", { class: "text" },
        el("span", { class: prose(item.what) ? "what" : "what mono" }, item.what),
        item.stoppedBy ? el("span", { class: "about" }, "stopped by " + item.stoppedBy) : item.note ? el("span", { class: "about" }, item.note) : null),
      withSource && el("span", { class: "source" + (item.guard ? " guard" : ""), title: "From " + item.source }, item.source)));
  const allowed = rows("allow");
  const forbidden = rows("forbid");
  return el("div", { class: "panel column" }, el("h4", {}, title),
    allowed.length ? [el("div", { class: "sub allow" }, "Allowed"), allowed] : null,
    forbidden.length ? [el("div", { class: "sub forbid" }, "Forbidden"), forbidden] : null,
    !allowed.length && !forbidden.length && el("p", { class: "muted" }, none));
}

function ruleColumns(read, withSource, none) {
  const other = read.items.some((item) => item.group === "other");
  return [
    el("div", { class: "columns" + (other ? " four" : "") },
      ruleColumn("Network", "net", read.items, withSource, none),
      ruleColumn("Commands", "cmd", read.items, withSource, none),
      ruleColumn("Files", "file", read.items, withSource, none),
      other ? ruleColumn("Other", "other", read.items, withSource, none) : null),
    read.unread > 0 && el("p", { class: "note" },
      read.unread === 1 ? "1 rule is not in these lists" : read.unread + " rules are not in these lists",
      ", because the console cannot put it in words. Read the policy text for the full rules."),
  ];
}

function conditionsTable(object) {
  const rows = ((object.status || {}).conditions || []).map((c) => el("tr", {},
    el("td", {}, c.type),
    el("td", {}, badge(c.status, c.status === "True" ? "ok" : c.status === "False" ? "bad" : "warn")),
    el("td", {}, c.reason),
    el("td", { class: "wrap" }, c.message),
    el("td", {}, age(c.lastTransitionTime))));
  if (!rows.length) return el("p", { class: "muted" }, "The operator has not reported a status yet.");
  return el("table", {},
    el("thead", {}, el("tr", {}, ["Condition", "Status", "Reason", "Message", "Age"].map((h) => el("th", {}, h)))),
    el("tbody", {}, rows));
}

async function act(run) {
  try {
    await run();
  } catch (error) {
    if (error.message !== "unauthorized") alert(error.message);
  }
  await refresh();
}

function actions(kind, object) {
  const name = object.metadata.name;
  const path = kind === "boxes" ? boxPath(object) : pathOf(kind, name);
  const buttons = [];
  if (kind === "boxes") {
    const suspended = Boolean(object.spec.suspend);
    buttons.push(el("button", {
      type: "button",
      onclick: () => act(() => api("PATCH", path, JSON.stringify({ spec: { suspend: !suspended } }))),
    }, suspended ? "Resume" : "Suspend"));
  }
  buttons.push(el("button", { type: "button", onclick: () => openEditor(kind, name, path) }, "Edit YAML"));
  buttons.push(el("button", {
    type: "button",
    class: "danger",
    onclick: async () => {
      if (!confirm("Delete the " + KINDS[kind] + " " + name + "?")) return;
      dropDraft();
      await act(() => api("DELETE", path));
      go(kind === "boxes" ? "agents" : "rules");
    },
  }, "Delete"));
  return buttons;
}

const SUBTABS = { logs: "Logs", events: "Events", policy: "Policy file" };

async function boxOutput(path) {
  if (state.subtab === "logs") {
    return (await api("GET", path + "/logs?tail=200")) || "The agent has written no log line.";
  }
  if (state.subtab === "events") {
    const events = (await api("GET", path + "/events")).items;
    return events.length
      ? events.map((e) => [age(e.time).padStart(4), e.type, e.object, e.reason, e.message].join("  ")).join("\n")
      : "The cluster holds no event for this agent.";
  }
  const file = await api("GET", path + "/policy");
  return "# " + file.digest + "\n" + (file.text || "# The file is empty: the agent has no policy and no guard.");
}

// The logs load only while "Under the hood" is open, and the text stays through a redraw.
async function loadOutput(box) {
  const key = boxKey(box) + " " + state.subtab;
  if (state.output.key !== key) state.output = { key, text: "" };
  const text = await boxOutput(boxPath(box)).catch((error) => error.message);
  if (state.output.key !== key) return;
  state.output.text = text;
  const output = $("output");
  if (output) output.textContent = text;
}

function loadedPolicies(report) {
  if (!report) return el("p", { class: "muted" }, "The agent has not reported the policy it loaded.");
  const rows = (report.spec.policies || []).map((p) => el("tr", {},
    el("td", { class: "wrap" }, p.name), el("td", { class: "mono" }, shortDigest(p.digest))));
  return rows.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Policy", "Digest"].map((h) => el("th", {}, h)))),
    el("tbody", {}, rows))
    : el("p", { class: "muted" }, "The agent runs a policy file that the operator did not compose from the current policies.");
}

function underTheHood(box) {
  const status = box.status || {};
  const report = reportOf(box);
  const key = boxKey(box) + " " + state.subtab;
  const workload = status.workload ? status.workload.kind + "/" + status.workload.name : "none";
  return el("details", {
    class: "hood", open: state.hood ? "" : null,
    ontoggle: (event) => {
      state.hood = event.target.open;
      if (state.hood) loadOutput(box);
    },
  },
  el("summary", {}, "Under the hood: image, digests, conditions, logs"),
  el("div", { class: "panel" },
    el("dl", {},
      el("dt", {}, "Image"), el("dd", { class: "mono" }, box.spec.image),
      el("dt", {}, "Workload"), el("dd", { class: "mono" }, workload),
      el("dt", {}, "Wanted policy file"), el("dd", { class: "mono" }, shortDigest(status.desiredDigest) || "unknown"),
      el("dt", {}, "Loaded policy file"), el("dd", { class: "mono" }, shortDigest(status.loadedDigest) || "unknown"),
      el("dt", {}, "Checked settings"), el("dd", {}, report && (report.spec.checked || []).length ? report.spec.checked.join(", ") : "none"),
      el("dt", {}, "Age"), el("dd", {}, age(box.metadata.creationTimestamp))),
    el("h3", {}, "Conditions"), conditionsTable(box),
    el("h3", {}, "What the agent says it loaded"), loadedPolicies(report),
    el("div", { class: "segment" }, Object.entries(SUBTABS).map(([tab, label]) => el("button", {
      type: "button", "aria-pressed": state.subtab === tab ? "true" : "false",
      onclick: () => { state.subtab = tab; draw(true); },
    }, label))),
    el("pre", { id: "output" }, state.output.key === key ? state.output.text : "")));
}

function agentPage(box) {
  const status = statusOf(box);
  const changes = draftOf("boxes/" + boxKey(box));
  const [rules, bar] = agentRules(box);
  return [
    el("p", { class: "crumb" }, el("button", { type: "button", class: "link", onclick: () => go("agents") }, "Agents"),
      " / " + box.metadata.namespace + " / ", el("b", {}, box.metadata.name)),
    el("div", { class: "hero" },
      el("div", {}, el("h2", {}, box.metadata.name, " ", statusWord(status)), el("p", { class: "verdict" }, status.line)),
      el("span", { class: "grow" }), actions("boxes", box)),
    el("div", { class: "health" }, checksOf(box).map(([level, title, detail]) => el("div", { class: "check " + level },
      el("div", { class: "title" }, el("i", {}, MARKS[level]), title), el("div", { class: "detail" }, detail)))),
    el("h3", {}, "Rules on this agent"), rules,
    el("h3", {}, "What this agent can do"),
    ruleColumns(rulesOn(box, changes.own), true, "No rule permits it, so the box denies it."),
    underTheHood(box),
    bar,
  ];
}

function ruleCard(policy) {
  const guard = isGuard(policy);
  const users = usersOf(policy);
  const accepted = condition(policy, "Accepted");
  const shown = users.slice(0, 8);
  return el("button", { type: "button", class: "card rule" + (guard ? " guard" : ""), onclick: () => go("rules", policy.metadata.name) },
    el("span", { class: "head" }, el("span", { class: "name mono" }, policy.metadata.name), el("span", { class: "grow" }),
      accepted && accepted.status === "True" ? null : badge(accepted ? accepted.reason || "Not accepted" : "Not checked yet", accepted ? "bad" : "idle"),
      fleetOwns(policy) ? el("span", { class: "chip" }, "Managed by Strands Fleet") : null),
    el("span", {}, describe(policy)),
    canLine(readRules(policy.spec.policy).items, guard),
    el("span", { class: "chips" }, el("span", { class: "hint" }, guard ? "Reaches" : "Used by"),
      shown.map((box) => el("span", { class: "chip" }, box.metadata.name, " ", el("small", {}, box.metadata.namespace))),
      users.length > shown.length ? el("span", { class: "hint" }, "and " + (users.length - shown.length) + " more") : null,
      users.length ? null : el("span", { class: "chip none" }, guard ? "Reaches no agent" : "No agent uses it")));
}

function rulesPage() {
  const lane = (title, guard, hint, none) => {
    const list = state.policies.filter((policy) => isGuard(policy) === guard);
    return el("section", { class: "lane" },
      el("div", { class: "lane-head" }, guard ? el("i", { class: "shield" }) : null, el("b", {}, title),
        el("span", { class: "muted" }, list.length), el("span", { class: "grow" }),
        el("button", { type: "button", class: "primary", onclick: () => openGallery(guard) }, guard ? "New guard" : "New policy")),
      el("p", { class: "hint" }, hint),
      list.length ? list.map(ruleCard) : el("p", { class: "muted" }, none));
  };
  return [
    el("div", { class: "bar" }, el("h2", {}, "Rules")),
    errorLine("policies", "boxes"),
    el("div", { class: "lanes" },
      lane("Policies", false, "An agent names the policies it uses. A policy says what the agent can do.", "No policy exists yet."),
      lane("Guards", true, "A guard covers every agent of a namespace, whatever the agent names. It can only forbid.", "No guard exists yet.")),
  ];
}

function rulePage(policy) {
  const name = policy.metadata.name;
  const guard = isGuard(policy);
  const edit = ruleDraft(policy);
  const { changes } = edit;
  const accepted = condition(policy, "Accepted");
  const written = ownDescription(policy);
  const plain = [
    ruleColumns(readRules(edit.text), false, guard ? "The guard has no rule here." : "No rule permits it, so the box denies it."),
    fleetOwns(policy)
      ? el("p", { class: "note" }, "Strands Fleet writes this policy, so a change here does not stay. Block or allow a site in the ",
        el("a", { href: "/fleet/?tab=policy" }, "Policy tab"), ", where you can test the change on real calls first.")
      : siteControls(policy, edit),
  ];
  return [
    el("p", { class: "crumb" }, el("button", { type: "button", class: "link", onclick: () => go("rules") }, "Rules"),
      guard ? " / Guards / " : " / Policies / ", el("b", {}, name)),
    el("div", { class: "hero" },
      el("div", {}, el("h2", {}, el("span", { class: "mono" }, name), " ",
        !accepted ? el("span", { class: "status idle" }, MARKS.idle + " Not checked yet")
          : accepted.status === "True" ? el("span", { class: "status ok" }, MARKS.ok + " Accepted")
            : el("span", { class: "status bad" }, MARKS.bad + " " + (accepted.reason || "Not accepted"))),
      el("p", { class: "verdict" }, ("description" in changes && changes.description) || describe(policy))),
      el("span", { class: "grow" }), actions("policies", policy)),
    accepted && accepted.status !== "True" && el("p", { class: "note bad" }, accepted.message || "The operator does not use this policy."),
    el("div", { class: "split" },
      el("div", {},
        el("div", { class: "bar" }, el("h3", {}, guard ? "What it forbids" : "What it allows"), el("span", { class: "grow" }),
          el("div", { class: "segment" }, [["plain", "Plain words"], ["source", "Source"]].map(([view, label]) => el("button", {
            type: "button", "aria-pressed": state.ruleView === view ? "true" : "false",
            onclick: () => { state.ruleView = view; draw(true); },
          }, label)))),
        state.ruleView === "plain" ? plain : el("pre", {}, edit.text)),
      el("div", {},
        ruleAudience(policy, changes),
        fleetOwns(policy) ? null : [el("h3", {}, "Description"), el("div", { class: "panel" }, field("", el("input", {
          maxlength: "200", "aria-label": "Description",
          value: "description" in changes ? changes.description : written,
          placeholder: summary(policy.spec.policy),
          onchange: (event) => stage(changes, "description", event.target.value.trim(), event.target.value.trim() === written),
        }), "One short sentence on what it does. Empty: the console writes one from the rules."))],
        el("p", { class: "hint" }, guard ? "Covers " + reach(policy) + ". " : "",
          accepted && accepted.status === "True" ? "The operator accepted it " + age(accepted.lastTransitionTime) + " ago." : ""))),
    saveBar(() => saveRule(policy, edit)),
  ];
}

function gone(what, tab) {
  return el("div", { class: "empty" }, el("h2", {}, "This " + what + " does not exist"),
    el("p", { class: "muted" }, "It was deleted, or the link is wrong."),
    el("button", { type: "button", onclick: () => go(tab) }, tab === "agents" ? "All agents" : "All rules"));
}

function page() {
  if (!state.loaded) return el("p", { class: "muted" }, "Loading\u2026");
  if (state.tab === "agents") {
    if (!state.item) return agentsPage();
    const box = state.boxes.find((item) => boxKey(item) === state.item);
    return box ? agentPage(box) : gone("agent", "agents");
  }
  if (!state.item) return rulesPage();
  const policy = policyNamed(state.item);
  return policy ? rulePage(policy) : gone("rule", "rules");
}

// draw shows the page of the route. Without force it leaves the page alone when nothing changed,
// and when a redraw would take away the box that a person types in.
function draw(force) {
  const view = $("view");
  const active = document.activeElement;
  if (!force && active && view.contains(active) && ["INPUT", "SELECT", "TEXTAREA"].includes(active.tagName)) return;
  const drawn = JSON.stringify([state.tab, state.item, state.namespace, state.all, state.boxes, state.policies, state.reports,
    state.errors, Math.floor(Date.now() / 60000)]);
  if (!force && drawn === state.drawn) return;
  state.drawn = drawn;
  for (const button of $("tabs").children) {
    if (button.dataset.tab === state.tab) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  view.replaceChildren(el("div", { class: "wrap" }, page()));
  const box = state.tab === "agents" && state.item && state.hood && state.boxes.find((item) => boxKey(item) === state.item);
  if (box) loadOutput(box);
}

let editing = null;

async function openEditor(kind, name, path) {
  editing = { name, path: path || pathOf(kind) };
  $("editor-error").textContent = "";
  $("editor-title").textContent = (name ? "Edit the " : "New ") + KINDS[kind] + (name ? " " + name : "");
  try {
    $("editor-text").value = name ? await api("GET", editing.path + "?format=yaml") : TEMPLATES[kind];
  } catch (error) {
    if (error.message !== "unauthorized") alert(error.message);
    return;
  }
  $("editor").showModal();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  state.token = $("token").value.trim();
  $("login-error").textContent = "";
  try {
    await signIn();
  } catch (error) {
    if (error.message !== "unauthorized") $("login-error").textContent = error.message;
  }
});

$("logout").addEventListener("click", () => signOut(""));

for (const button of $("tabs").children) {
  button.addEventListener("click", () => go(button.dataset.tab));
}

addEventListener("hashchange", () => {
  dropDraft();
  readRoute();
  state.filter = "all";
  draw(true);
});

$("editor-cancel").addEventListener("click", () => $("editor").close());

$("editor-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const saved = await api(editing.name ? "PUT" : "POST", editing.path, $("editor-text").value, "application/yaml");
    $("editor").close();
    openSaved(saved);
    await refresh();
  } catch (error) {
    if (error.message !== "unauthorized") $("editor-error").textContent = error.message;
  }
});

if (state.token) {
  signIn().catch((error) => signOut(error.message === "unauthorized" ? "" : error.message));
} else {
  $("login").hidden = false;
}
