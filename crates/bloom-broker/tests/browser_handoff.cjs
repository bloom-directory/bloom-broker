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
    facts: {origin: "https://example.com", payment_frame_origins: [],
      currency: "USD", total_minor: 199, installments: 1, recurring: false},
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
// Review ISO minor units rather than the browser's display precision. CLDR
// omits fractions for HUF/COP/IQD, but those currencies retain minor units.
for (const [currency, total_minor, installments, total, installment] of [
  ["HUF", 2882650, 2, "28,826.50", "14,413.25"],
  ["COP", 12345678, 2, "123,456.78", "61,728.39"],
  ["IQD", 1250125, 1, "1,250.125", "1,250.125"],
  ["VND", 18062176, 2, "18,062,176", "9,031,088"],
  ["USD", 9007199254740991, 1, "90,071,992,547,409.91", "90,071,992,547,409.91"],
  ["KWD", 9007199254740991, 1, "9,007,199,254,740.991", "9,007,199,254,740.991"],
]) {
  renderCardReview({...session, expires_at_ms: now + 120000,
    review_manifest: {host: "example.com", card_effect: {kind: "checkout",
      facts: {origin: "https://example.com", payment_frame_origins: [],
        currency, total_minor, installments, recurring: false},
      agent_description: "Synthetic amount review"}}});
  const fields = nodes.review.children[0].children;
  const value = name => fields[fields.findIndex(field => field.children[0] === name) + 1].children.join("");
  assert(value("Total").includes(total), `${currency}: ${value("Total")}`);
  assert(value("Installments").includes(installment), `${currency}: ${value("Installments")}`);
}
// A trial price is not the price: the review states the ongoing charge, how
// often it recurs and the day it starts. Signer refuses a recurring checkout
// without them, so the review never shows one.
for (const [facts, expected] of [
  [{currency: "USD", total_minor: 100, installments: 1, recurring: true,
    renewal_minor: 1299, renewal_period: "month", renewal_starts_on: "2026-11-25"},
   "$12.99 every month, from 2026-11-25"],
  [{currency: "USD", total_minor: 1799, installments: 1, recurring: true,
    renewal_minor: 1799, renewal_period: "month"}, "$17.99 every month"],
  [{currency: "USD", total_minor: 100, installments: 1, recurring: false}, "No"],
]) {
  renderCardReview({...session, expires_at_ms: now + 120000,
    review_manifest: {host: "example.com", card_effect: {kind: "checkout",
      facts: {origin: "https://example.com", payment_frame_origins: [], ...facts},
      agent_description: "Synthetic subscription review"}}});
  const fields = nodes.review.children[0].children;
  const value = name => fields[fields.findIndex(field => field.children[0] === name) + 1].children.join("");
  assert(value("Recurring charge").includes(expected), `${JSON.stringify(facts)}: ${value("Recurring charge")}`);
}
// A trial charges nothing today. The review says so in place of "$0.00",
// and the lede says what is actually being handed over.
renderCardReview({...session, expires_at_ms: now + 120000,
  review_manifest: {host: "example.com", card_effect: {kind: "checkout",
    facts: {origin: "https://example.com", payment_frame_origins: [], currency: "USD",
      total_minor: 0, installments: 1, recurring: true, renewal_minor: 1299,
      renewal_period: "month", renewal_starts_on: "2026-12-25"},
    agent_description: "Synthetic free trial"}}});
{
  const fields = nodes.review.children[0].children;
  const value = name => fields[fields.findIndex(field => field.children[0] === name) + 1].children.join("");
  assert(value("Total").includes("Nothing today"), value("Total"));
  assert(value("Recurring charge").includes("$12.99 every month, from 2026-12-25"), value("Recurring charge"));
  assert(nodes["page-lede"].textContent.includes("nothing today"), nodes["page-lede"].textContent);
  assert(nodes["page-lede"].textContent.includes("cannot cap"), nodes["page-lede"].textContent);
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
      payment_frame_origins: [], currency: "USD", total_minor: 199, installments: 1}}}};
  renderCardReview(checkout);
  await new Promise(setImmediate);
  const artifacts = nodes.review.children.filter(node => ["section", "figure"].includes(node.name));
  artifacts.forEach(node => node.remove = () => { node.removed = true; node.children = []; });
  nodes.review.querySelectorAll = () => artifacts;
  const secret = {value: "123"};
  nodes["card-cvc-fields"].querySelectorAll = () => [secret];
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

  // CVC length follows the saved card's brand; unknown brands allow 3 or 4.
  document.getElementById("card-cvc").focus = () => {};
  const cvc = (brand, value) => {
    nodes["card-cvc"].value = value;
    const manifest = {...checkout.review_manifest, card: brand && {brand}};
    try { return cardFieldsInput({...checkout, review_manifest: manifest}).cvc; } catch { return null; }
  };
  assert.equal(cvc("Amex", "123"), null);
  assert.equal(cvc("Amex", "1234"), "1234");
  assert.equal(cvc("Visa", "1234"), null);
  assert.equal(cvc("Visa", "123"), "123");
  assert.equal(cvc("Card", "1234"), "1234");
  assert.equal(cvc(null, "123"), "123");
  // Blur checks already know the brand once the review renders.
  savedCardBrand = null;
  renderCardReview({...checkout, review_manifest: {...checkout.review_manifest, card: {brand: "Amex", last4: "0005", label: "Test"}}});
  assert(CARD_CHECKS["card-cvc"]("123").error);
  assert.equal(CARD_CHECKS["card-cvc"]("1234").value, "1234");
  console.log("browser-handoff-ok");
})().catch(error => { console.error(error); process.exitCode = 1; });
