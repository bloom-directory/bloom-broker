const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class Node {
  constructor(name) {
    this.name = name;
    this.children = [];
    this.textContent = "";
    this.attributes = new Map();
    const classes = new Set();
    this.classList = {
      add: value => classes.add(value),
      remove: value => classes.delete(value),
      contains: value => classes.has(value),
      toggle: (value, enabled) => enabled ? classes.add(value) : classes.delete(value)
    };
  }
  setAttribute(key, value) { this.attributes.set(key, value); }
  removeAttribute(key) { this.attributes.delete(key); }
  append(...children) { this.children.push(...children); }
  prepend(...children) { this.children.unshift(...children); }
  replaceChildren(...children) { this.children = children; }
  querySelector() { return this.children.find(child => child?.className === "agent-instructions"); }
}
const nodes = {};
globalThis.document = {
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createTextNode: text => String(text)
};
globalThis.location = {hash: "", search: "", pathname: "/"};
globalThis.history = {replaceState() {}};
let now = 1_000_000;
Date.now = () => now;
let tick;
globalThis.setInterval = callback => { tick = callback; return 1; };
globalThis.clearInterval = () => {};
const source = fs.readFileSync(process.argv[2], "utf8").split("\nload().catch")[0];
vm.runInThisContext(source);
const session = {
  ceremony_kind: "card_checkout", expires_at_ms: now + 120000,
  review_manifest: {host: "example.com", card_effect: {kind: "checkout",
    facts: {origin: "https://example.com", payment_frame_origins: []},
    agent_description: "Synthetic checkout"}}
};
globalThis.fetch = async () => ({ok: false});
renderCardReview(session);
now += 121000;
tick();
assert.equal(nodes.approve.disabled, true);
assert.match(nodes.status.textContent, /expired/i);
// Loading an already expired request must not create a timer or an active action.
tick = null;
renderCardReview({...session, expires_at_ms: now - 1});
assert.equal(tick, null);
assert.equal(nodes.approve.disabled, true);
// Saved record review: save_record and fill_record (with and without document_number).
renderCardReview({ceremony_kind: "card_add", expires_at_ms: now + 120000,
  review_manifest: {card_effect: {kind: "save_record", label: "Primary contact"}}});
assert.equal(nodes["page-title"].textContent, "Save your details");
assert.equal(nodes.approve.textContent, "Save with passkey");
assert.match(nodes["page-lede"].textContent, /privately/);
renderCardReview({ceremony_kind: "card_checkout", expires_at_ms: now + 120000,
  review_manifest: {record: {label: "Primary contact"}, card_effect: {
    kind: "fill_record", record_id: "r1", agent_visible: true,
    scope: {origin: "https://example.com", frame_origins: ["https://example.com"], fields: ["given_name", "email"]}}}});
assert.equal(nodes["page-title"].textContent, "Fill your details");
assert.match(nodes["page-lede"].textContent, /saved non-document contact details/);
assert(!nodes["page-lede"].textContent.includes("document number"));
renderCardReview({ceremony_kind: "card_checkout", expires_at_ms: now + 120000,
  review_manifest: {record: {label: "Primary contact"}, card_effect: {
    kind: "fill_record", record_id: "r1", agent_visible: true,
    scope: {origin: "https://example.com", frame_origins: ["https://example.com"], fields: ["given_name", "document_number"]}}}});
assert(!nodes["page-lede"].textContent.includes("non-document"));
assert.match(nodes["page-lede"].textContent, /except the document number/);
// Checkout without a screenshot shows a missing-screenshot notice.
approvalTerminal = false;
globalThis.fetch = async () => ({ok: false});
renderCardReview({...session, expires_at_ms: now + 120000});
{
  const missing = nodes.review.children.find(child => child?.className === "order-preview-missing");
  assert(missing, "expected missing-screenshot notice element");
  assert.match(missing.children.join(""), /No screenshot/i);
}
(async () => {
  approvalTerminal = false;
  let made = 0;
  const revoked = [];
  URL.createObjectURL = () => `blob:preview-${++made}`;
  URL.revokeObjectURL = url => revoked.push(url);
  globalThis.fetch = async url => url.endsWith("order-preview")
    ? {ok: true, blob: async () => ({type: "image/jpeg"})}
    : {ok: true, json: async () => [{label: "Passenger", value: "Private Name"}]};
  const checkout = {...session, expires_at_ms: now + 120000, review_manifest: {card_effect: {kind: "checkout",
    agent_description: "Fixture", facts: {origin: "https://example.com",
      payment_frame_origins: []}}}};
  renderCardReview(checkout);
  await new Promise(setImmediate);
  const artifacts = nodes.review.children.filter(node => ["section", "figure"].includes(node.name));
  artifacts.forEach(node => node.remove = () => { node.removed = true; node.children = []; });
  nodes.review.querySelectorAll = () => artifacts;
  const secret = {value: "123"};
  nodes["card-fields"].querySelectorAll = () => [secret];
  globalThis.window = {open() {}};
  const timers = [];
  globalThis.setTimeout = (fn, ms) => timers.push([fn, ms]);
  Node.prototype.remove = function () { this.removed = true; };
  await finishBrowserResult(checkout, {challenge_url: "http://127.0.0.1:1234/view#fixture"});
  assert.deepEqual(revoked, ["blob:preview-1"]);
  assert.equal(secret.value, "");
  assert(artifacts.every(node => node.removed));
  const link = nodes.review.children.at(-1).children[0];
  assert(link.attributes.has("href"));
  const timer = timers.find(([, ms]) => ms === 60000);
  assert(timer, "private fallback must expire");
  timer[0]();
  assert(!link.attributes.has("href") && link.removed);

  // Late private responses must not recreate artifacts after completion.
  const pending = [];
  globalThis.fetch = () => new Promise(resolve => pending.push(resolve));
  approvalTerminal = false;
  renderCardReview(checkout);
  approvalTerminal = true;
  clearPrivateReview();
  pending[0]({ok: true, blob: async () => ({type: "image/jpeg"})});
  pending[1]({ok: true, json: async () => [{label: "Late", value: "Private"}]});
  await new Promise(setImmediate);
  assert.equal(made, 1);
  assert(nodes.review.children[1].hidden !== false);

  // Checkout requires no CVC input; CVC is validated when adding a card.
  document.getElementById("card-cvc").focus = () => {};
  assert.deepEqual(cardFieldsInput(checkout), {});
  savedCardBrand = null;
  renderCardReview({...checkout, review_manifest: {...checkout.review_manifest, card: {brand: "Amex", last4: "0005", label: "Test"}}});
  assert(CARD_CHECKS["card-cvc"]("123").error);
  assert.equal(CARD_CHECKS["card-cvc"]("1234").value, "1234");
  console.log("browser-handoff-ok");
})().catch(error => { console.error(error); process.exitCode = 1; });
