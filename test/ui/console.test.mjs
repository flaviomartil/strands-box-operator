// The console has no build step and no modules: index.html loads plain scripts. The tests
// load the same files in the same order, with a page that accepts every call.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const ui = new URL("../../internal/gateway/ui/", import.meta.url);

function anything() {
  const target = () => anything();
  return new Proxy(target, {
    get: (_, name) => (name === Symbol.toPrimitive ? () => "" : anything()),
    set: () => true,
  });
}

const SCRIPTS = ["templates.js", "reader.js", "forms.js", "app.js"];

function loadConsole() {
  const storage = { getItem: () => null, setItem() {}, removeItem() {} };
  const context = vm.createContext({
    document: anything(), sessionStorage: storage, localStorage: storage, location: { hash: "" },
    confirm: () => true, fetch: () => Promise.reject(new Error("no network in a test")),
    setInterval() {}, setTimeout() {}, addEventListener() {}, Node: class {}, console, URLSearchParams,
  });
  for (const file of SCRIPTS) {
    vm.runInContext(readFileSync(new URL(file, ui), "utf8"), context, { filename: file });
  }
  return (expression) => vm.runInContext(expression, context);
}

const page = loadConsole();
const plain = (value) => JSON.parse(JSON.stringify(value));
const box = (namespace, name) => ({ metadata: { namespace, name } });

test("the scripts load in the order of index.html", () => {
  const order = [...readFileSync(new URL("index.html", ui), "utf8").matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(order, SCRIPTS);
});

test("the objects use the API group of the operator", () => {
  assert.equal(page("API_VERSION"), "box.strandsagents.com/v1alpha1");
  assert.equal(page("POLICY_API_VERSION"), "box.strandsagents.com/v1alpha2");
});

test("site rules go into the policy text and come back out", () => {
  const text = page("policyText")({ other: page("START_RULES"), allowed: ["pypi.org"], blocked: ["evil.example"] });
  assert.match(text, /@id\("ui_allow_pypi_org"\)/);
  assert.match(text, /@id\("ui_allow_pypi_org_requests"\)/);
  assert.match(text, /@id\("ui_block_evil_example"\)/);
  const sites = plain(page("sitesOf")(text));
  assert.deepEqual(sites.allowed, ["pypi.org"]);
  assert.deepEqual(sites.blocked, ["evil.example"]);
  assert.equal(sites.other, page("START_RULES").trim());
  assert.equal(page("policyText")(sites), text);
});

test("a block also covers the subdomains of the site", () => {
  assert.match(page("blockRule")("evil.example"), /host like "\*\.evil\.example"/);
});

test("a rule of another shape stays as text", () => {
  const own = '@id("mine")\nforbid (principal, action == Box::Action::"net:connect", resource)\nwhen { context.input.host == "x.example" };';
  const sites = plain(page("sitesOf")(own));
  assert.deepEqual([sites.allowed, sites.blocked, sites.other], [[], [], own]);
});

test("only a site name is accepted", () => {
  assert.deepEqual(plain(page("checkedHosts")(["example.com", "a-b.example.co"])), ["example.com", "a-b.example.co"]);
  for (const bad of ["https://example.com", "example", "exa mple.com", 'x.com" || true', "*.example.com"]) {
    assert.throws(() => page("checkedHosts")([bad]), /is not a site name/, bad);
  }
});

test("the summary says what the rules do", () => {
  const summary = page("summary");
  assert.equal(summary(page("START_RULES")), "Lets agents run commands.");
  const text = page("policyText")({ other: page("START_RULES"), allowed: ["pypi.org"], blocked: ["evil.example"] });
  assert.equal(summary(text), "Lets agents run commands. Lets agents reach pypi.org. Blocks evil.example.");
  assert.equal(summary(""), "The policy text has no rule that the console can describe.");
});

test("a guard reaches the namespaces of its selector", () => {
  const guard = { spec: { namespaceSelector: plain(page("selectorFor")(["research", "support"])) } };
  assert.deepEqual(plain(page("guardNamespaces")(guard)), ["research", "support"]);
  assert.equal(page("guardReaches")(guard, box("research", "atlas")), true);
  assert.equal(page("guardReaches")(guard, box("agents", "agent-a")), false);
  assert.equal(page("isGuard")(guard), true);
  assert.equal(page("isGuard")({ spec: {} }), false);
});

test("a guard for named agents reaches only those agents", () => {
  const guard = { spec: { boxes: [{ namespace: "research", name: "atlas" }] } };
  assert.equal(page("isGuard")(guard), true);
  assert.equal(page("guardReaches")(guard, box("research", "atlas")), true);
  assert.equal(page("guardReaches")(guard, box("research", "nova")), false);
  assert.equal(page("guardReaches")({ spec: { boxes: [] } }, box("research", "atlas")), false);
});

test("a selector that the forms did not write is not shown as a namespace list", () => {
  assert.equal(page("guardNamespaces")({ spec: { namespaceSelector: { matchLabels: { team: "a" } } } }), null);
  assert.equal(page("guardSelects")({ spec: { namespaceSelector: { matchExpressions: [{ key: "team", operator: "In", values: ["a"] }] } } }, "research"), false);
});

test("an exemption is added once and removed", () => {
  const exemptWith = page("exemptWith");
  const one = plain(exemptWith([], box("research", "atlas"), true));
  assert.deepEqual(one, [{ namespace: "research", name: "atlas" }]);
  assert.deepEqual(plain(exemptWith(one, box("research", "atlas"), true)), one);
  assert.deepEqual(plain(exemptWith(one, box("research", "atlas"), false)), []);
});

test("a change that goes back to the saved value leaves no draft", () => {
  const changes = page("draftOf")("policies/agent-web");
  page("stage")(changes, "description", "new", false);
  assert.equal(page("hasDraft")(), true);
  page("stage")(changes, "description", "old", true);
  assert.equal(page("hasDraft")(), false);
});

test("an agent can name several policies, each one time", () => {
  const own = page("ownPolicies")({ spec: { policyRef: { name: "a" }, policyRefs: [{ name: "a" }, { name: "b" }] } });
  assert.deepEqual(plain(own), ["a", "b"]);
});

test("each policy template has rules, and a guard template only forbids", () => {
  const templates = plain(page("POLICY_TEMPLATES"));
  assert.ok(templates.length > 0);
  for (const template of templates) {
    assert.ok(template.name && template.label && template.description && template.rules.trim(), template.name);
    if (template.guard) assert.doesNotMatch(template.rules, /^permit\b/m, template.name);
    const ids = [...template.rules.matchAll(/@id\("([^"]+)"\)/g)].map((m) => m[1]);
    assert.equal(new Set(ids).size, ids.length, template.name + " has a rule id two times");
  }
});

const read = (text) => plain(page("readRules")(text));
const whats = (items, group, effect) => items.filter((item) => item.group === group && item.effect === effect).map((item) => item.what);

test("the reader lists each site one time, with what the agent can do there", () => {
  const { items, unread } = read(`@id("connect")
permit (principal, action == Box::Action::"net:connect", resource)
when { (context.input.host == "pypi.org" || context.input.host == "api.github.com") && context.input.port == 443 };
@id("read")
permit (principal, action == Box::Action::"http:request", resource)
when { (context.input.host == "pypi.org" || context.input.host == "api.github.com") && context.input.method == "GET" };`);
  assert.equal(unread, 0);
  assert.deepEqual(whats(items, "net", "allow"), ["pypi.org", "api.github.com"]);
  assert.equal(items[0].note, "read only (GET)");
});

test("a permit to connect to any address does not hide the sites of the requests", () => {
  const anthropic = page("POLICY_TEMPLATES").find((template) => template.name === "agent-anthropic");
  const { items, unread } = read(anthropic.rules);
  assert.equal(unread, 0);
  assert.deepEqual(whats(items, "net", "allow"), ["api.anthropic.com"]);
  assert.deepEqual(whats(items, "cmd", "allow"), ["Any command"]);
  assert.deepEqual(whats(items, "file", "allow"), ["/dev/null"]);
});

test("each template is put in words, or counted as not read", () => {
  for (const template of plain(page("POLICY_TEMPLATES"))) {
    const { items, unread } = read(template.rules);
    const rules = [...template.rules.matchAll(/^(permit|forbid)\b/gm)].length;
    assert.ok(items.length > 0, template.name);
    assert.ok(unread < rules, template.name);
    if (template.guard) assert.ok(items.every((item) => item.effect === "forbid"), template.name);
  }
  assert.deepEqual(plain(page("countsOf")(read(page("POLICY_TEMPLATES").find((t) => t.name === "open").rules).items)),
    { anySite: true, sites: 0, anyCommand: true, forbidden: 2 });
});

test("a rule of an unknown shape is counted and not guessed", () => {
  const { items, unread } = read('permit (principal, action == Box::Action::"shell:exec", resource)\nwhen { context.input.program == "git" };');
  assert.deepEqual([items, unread], [[], 1]);
});

test("a forbid of a guard wins over a permit of a policy", () => {
  const policy = page("policyText")({ other: "", allowed: ["dropbox.com", "files.dropbox.com", "pypi.org"], blocked: [] });
  const guard = page("policyText")({ other: "", allowed: [], blocked: ["dropbox.com"] });
  const { items } = plain(page("effectiveRules")([{ name: "fleet", guard: false, text: policy }, { name: "egress", guard: true, text: guard }]));
  const stopped = items.filter((item) => item.stoppedBy).map((item) => [item.what, item.stoppedBy]);
  assert.deepEqual(stopped, [["dropbox.com", "egress"], ["files.dropbox.com", "egress"]]);
  assert.deepEqual(plain(page("countsOf")(items)), { anySite: false, sites: 1, anyCommand: false, forbidden: 1 });
});

test("a forbid of every site but a list stops the other sites", () => {
  const only = '@id("only")\nforbid (principal, action == Box::Action::"net:connect", resource)\nunless { context.input.host == "pypi.org" };';
  const policy = page("policyText")({ other: "", allowed: ["pypi.org", "example.com"], blocked: [] });
  const { items } = plain(page("effectiveRules")([{ name: "p", guard: false, text: policy }, { name: "g", guard: true, text: only }]));
  assert.deepEqual(items.filter((item) => item.stoppedBy).map((item) => item.what), ["example.com"]);
});

const agent = (status, spec) => ({ metadata: { namespace: "research", name: "atlas" }, spec: { policyRef: { name: "fleet" }, ...spec }, status });
const loaded = { phase: "Running", conditions: [{ type: "PolicyLoaded", status: "True", reason: "Loaded" }] };
const report = (spec) => ({
  metadata: { name: "research.atlas" },
  spec: { box: { namespace: "research", name: "atlas" }, policies: [], checked: ["log-only"], unsafe: [], observedAt: new Date().toISOString(), ...spec },
});

function statusWith(box, reports) {
  page("state").policies = [{ metadata: { name: "fleet" }, spec: { policy: "" } }];
  page("state").reports = reports;
  return plain(page("statusOf")(box));
}

test("an agent is protected only when every check passes", () => {
  assert.deepEqual(statusWith(agent(loaded), [report()]).word, "Protected");
  assert.deepEqual(statusWith(agent(loaded), []).word, "No report");
  assert.deepEqual(statusWith(agent(loaded), [report({ unsafe: ["log-only"] })]).word, "Not enforcing");
  assert.deepEqual(statusWith(agent(loaded), [report({ observedAt: new Date(Date.now() - 20 * 60 * 1000).toISOString() })]).word, "No fresh report");
  const pending = { phase: "Running", conditions: [{ type: "PolicyLoaded", status: "False", reason: "Loading", message: "waits" }] };
  assert.deepEqual(statusWith(agent(pending), [report()]), { level: "warn", word: "Policy pending", line: "waits" });
  assert.deepEqual(statusWith(agent(loaded, { policyRef: { name: "gone" } }), [report()]).word, "Policy missing");
  assert.deepEqual(statusWith(agent(loaded, { suspend: true }), []).level, "idle");
});

test("a link from before the redesign opens the page that took its place", () => {
  const at = (hash) => {
    page("location").hash = hash;
    page("readRoute")();
    return [page("state").tab, page("state").item];
  };
  assert.deepEqual(at("#policies"), ["rules", null]);
  assert.deepEqual(at("#reports"), ["agents", null]);
  assert.deepEqual(at("#agents/research/atlas"), ["agents", "research/atlas"]);
  assert.deepEqual(at(""), ["agents", null]);
});

test("a forbid of one method of a site does not stop the site", () => {
  const policy = page("policyText")({ other: "", allowed: ["registry.npmjs.org"], blocked: [] }) +
    '@id("no_publish")\n@description("Agents do not publish packages.")\nforbid (principal, action == Box::Action::"http:request", resource)\n' +
    'when { context.input.method == "PUT" && context.input.host == "registry.npmjs.org" };';
  const { items } = plain(page("effectiveRules")([{ name: "fleet", guard: false, text: policy }]));
  assert.deepEqual(items.filter((item) => item.stoppedBy), []);
  assert.deepEqual(whats(items, "net", "forbid"), ["Agents do not publish packages."]);
});
