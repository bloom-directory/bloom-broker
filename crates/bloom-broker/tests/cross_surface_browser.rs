//! Browser/native HPKE interoperability and paired-enrollment bindings.
use bloom_signer::hpke::HpkeRecipient;
use bloom_signer_api::{CrossSurfaceHpkeAad, HpkeEnvelope};
use serde_json::json;

fn browser_script(body: &str) -> String {
    let asset = include_str!("../src/ceremony_assets/app.js")
        .split_once("\nload().catch")
        .unwrap()
        .0;
    format!(
        r#"
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.document = {{getElementById: () => ({{}})}};
globalThis.location = {{pathname: "/", protocol: "https:", hostname: "abcdefghijklmnopqrstuvwxyz.relay.bloom.directory", origin: "https://abcdefghijklmnopqrstuvwxyz.relay.bloom.directory", hash: ""}};
globalThis.history = {{replaceState: () => {{}}}};
{asset}
(async () => {{ {body} }})().catch(error => {{ console.error(error); process.exit(1); }});
"#
    )
}

fn run_browser(body: &str) -> serde_json::Value {
    let output = run_node(&browser_script(body));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn prepared() -> serde_json::Value {
    json!({
        "wallet_id": "main",
        "source_surface": {"surface_id": "local", "identity_digest": "11".repeat(32)},
        "pairing": {
            "pairing_id": "22".repeat(32), "operation_id": "33".repeat(32),
            "destination_surface": {"surface_id": "remote", "identity_digest": "44".repeat(32)},
            "exact_terms_digest": "55".repeat(32), "destination_challenge": "66".repeat(32),
            "confirmation_code": "123456", "expires_at_ms": "9999999999999"
        },
        "source_challenge": {"challenge": "YQ"},
        "destination_challenges": [{"challenge": "Yg"}, {"challenge": "Yw"}],
        "source_prf_inputs": [{"credential_id": "ZA", "prf_salt": "ZQ"}],
        "destination_user_handle": "Zg", "destination_prf_salt": "Zw"
    })
}

#[test]
fn late_card_validation_failure_cannot_reopen_terminal_approval() {
    let output = run_browser(
        r#"
approve.disabled = true;
approvalTerminal = true;
statusNode.textContent = "Expired";
reportApprovalFailure(new CardFieldError("Invalid CVC"));
process.stdout.write(JSON.stringify({disabled: approve.disabled, status: statusNode.textContent}));
"#,
    );
    assert_eq!(output["disabled"], true);
    assert_eq!(output["status"], "Expired");
}

#[test]
fn both_browser_prf_legs_decrypt_with_native_signer_hpke_and_canonical_aad() {
    for phase in ["source_prf", "destination_prf"] {
        let recipient = HpkeRecipient::generate();
        let prepared = prepared();
        let info = if phase == "source_prf" {
            "bloom-cross-surface-source-prf/v1"
        } else {
            "bloom-cross-surface-destination-prf/v1"
        };
        let output = run_browser(&format!(
            r#"
const prepared = {prepared};
const aad = crossSurfaceAad(prepared, {phase:?});
const envelope = await hpkeSeal(decodeUrl({key}), te.encode({info:?}),
  te.encode(canonicalJson(aad)), new Uint8Array(32).fill(19));
process.stdout.write(JSON.stringify({{aad, envelope, canonical: canonicalJson(aad)}}));
"#,
            key = serde_json::to_string(recipient.public_key()).unwrap(),
        ));
        let aad: CrossSurfaceHpkeAad = serde_json::from_value(output["aad"].clone()).unwrap();
        let canonical = aad.canonical_bytes().unwrap();
        assert_eq!(canonical, output["canonical"].as_str().unwrap().as_bytes());
        let envelope: HpkeEnvelope = serde_json::from_value(output["envelope"].clone()).unwrap();
        let secret = recipient
            .open(&envelope, info.as_bytes(), &canonical)
            .unwrap();
        assert_eq!(secret.expose_to_backend(), &[19; 32]);
    }
}

#[test]
fn completed_pre_surface_browser_result_keeps_its_legacy_aad() {
    let recipient = HpkeRecipient::generate();
    let output = run_browser(&format!(
        r#"
const session = {session};
const contribution = {contribution};
const aad = browserResultAad(session, contribution);
const envelope = await hpkeSeal(decodeUrl({key}), te.encode("bloom-custody-output/v1"),
  te.encode(canonicalJson(aad)), new Uint8Array([7, 8, 9]));
process.stdout.write(JSON.stringify({{aad, canonical: canonicalJson(aad), envelope}}));
"#,
        key = serde_json::to_string(recipient.public_key()).unwrap(),
        session = json!({"challenges": [{"binding": {
            "exact_terms_digest": "11".repeat(32),
            "signer_contribution_digest": "22".repeat(32)
        }}]}),
        contribution = json!({
            "ceremony_id": "33".repeat(32),
            "ceremony_kind": "wallet_export",
            "custody_operation_id": "44".repeat(32)
        }),
    ));
    assert!(output["aad"].get("surface").is_none());
    let envelope: HpkeEnvelope = serde_json::from_value(output["envelope"].clone()).unwrap();
    let plaintext = recipient
        .open(
            &envelope,
            b"bloom-custody-output/v1",
            output["canonical"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
    assert_eq!(plaintext.expose_to_backend(), &[7, 8, 9]);
}

#[test]
fn browser_pairing_rejects_substitution_and_requires_fresh_destination_assertion() {
    let output = run_browser(&format!(
        r#"
const assert = require("node:assert/strict");
const prepared = {prepared};
const session = {{operation_id: prepared.pairing.operation_id, cross_surface: {{wallet_id: "main"}}}};
validateCrossPrepared(session, prepared, prepared.pairing.pairing_id);
for (const change of [
  p => p.wallet_id = "other", p => p.pairing.operation_id = "77".repeat(32),
  p => p.pairing.confirmation_code = "12345", p => p.pairing.expires_at_ms = "0",
  p => p.pairing.pairing_id = "88".repeat(32),
]) {{
  const changed = structuredClone(prepared); change(changed);
  assert.throws(() => validateCrossPrepared(session, changed, prepared.pairing.pairing_id));
}}
const options = crossSurfaceOptions(prepared, false);
assert.equal(requestOptions(options, 0).rpId, location.hostname);
assert.equal(requestOptions(options, 0).allowCredentials.length, 1);
const creationPrf = new Uint8Array(32).fill(3);
let asserted = 0;
Object.defineProperty(globalThis, "navigator", {{value: {{credentials: {{get: async request => {{
  asserted++;
  assert.equal(request.publicKey.rpId, location.hostname);
  assert.deepEqual(new Uint8Array(request.publicKey.challenge), te.encode(canonicalJson(prepared.destination_challenges[1])));
  return {{rawId: new Uint8Array([1]), response: {{authenticatorData: new Uint8Array([2]),
    clientDataJSON: new Uint8Array([3]), signature: new Uint8Array([4]), userHandle: null}},
    getClientExtensionResults: () => ({{prf: {{results: {{first: new Uint8Array(32).fill(5)}}}}}})}};
}}}}}}}});
const created = {{rawId: new Uint8Array([1]), getClientExtensionResults: () => ({{prf: {{results: {{first: creationPrf}}}}}})}};
const result = await ensureNewCredentialPrf(crossSurfaceOptions(prepared, true), created, 1, true);
assert.equal(asserted, 1); assert.ok(result.assertion); assert.equal(result.prf[0], 5);
const keys = await crypto.subtle.generateKey({{name: "X25519"}}, false, ["deriveBits"]);
const wrong = await crypto.subtle.generateKey({{name: "X25519"}}, false, ["deriveBits"]);
const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));
const wrongPublic = new Uint8Array(await crypto.subtle.exportKey("raw", wrong.publicKey));
const aad = te.encode(canonicalJson(crossSurfaceAad(prepared, "handoff")));
const info = te.encode("bloom-cross-surface-handoff/v1");
const sealed = await hpkeSeal(publicKey, info, aad, new Uint8Array(32).fill(9));
await assert.rejects(hpkeOpen({{privateKey: wrong.privateKey, publicKey: wrongPublic}}, info, aad, sealed));
const opened = await hpkeOpen({{privateKey: keys.privateKey, publicKey}}, info, aad, sealed);
assert.equal(opened[0], 9);
const state = {{capability: opened, recipient: keys, expiresAt: Date.now()+1000}};
crossSurfaceState = state; stopCrossSurface();
assert.equal(opened[0], 0); assert.equal(state.recipient, null); assert.throws(() => requireCrossSurface(state));
process.stdout.write(JSON.stringify({{ok: true}}));
"#,
        prepared = prepared(),
    ));
    assert_eq!(output, json!({"ok": true}));
}

#[test]
fn destination_registration_excludes_the_wallets_existing_passkeys() {
    let output = run_browser(&format!(
        r#"
const assert = require("node:assert/strict");
const prepared = {prepared};
prepared.destination_existing_credentials = ["AQID", "BAUG"];
const session = {{operation_id: prepared.pairing.operation_id, cross_surface: {{wallet_id: "main"}}}};
validateCrossPrepared(session, prepared, prepared.pairing.pairing_id);
for (const bad of [["not base64!"], "AQID", [7]]) {{
  const changed = structuredClone(prepared);
  changed.destination_existing_credentials = bad;
  assert.throws(() => validateCrossPrepared(session, changed, prepared.pairing.pairing_id));
}}
assert.deepEqual(crossSurfaceOptions(prepared, false).webauthn_options.exclude_credentials, []);
let excluded = null;
Object.defineProperty(globalThis, "navigator", {{value: {{credentials: {{create: async request => {{
  excluded = request.publicKey.excludeCredentials.map(item => [item.type, [...new Uint8Array(item.id)]]);
  throw new DOMException("already registered", "InvalidStateError");
}}}}}}}});
await assert.rejects(createCredential(crossSurfaceOptions(prepared, true), 0), {{name: "InvalidStateError"}});
process.stdout.write(JSON.stringify({{excluded}}));
"#,
        prepared = prepared(),
    ));
    assert_eq!(
        output,
        json!({"excluded": [["public-key", [1, 2, 3]], ["public-key", [4, 5, 6]]]})
    );
}

#[test]
fn remote_reload_uses_scoped_cookie_reference_without_reexchanging_capability() {
    let output = run_browser(
        r#"
const assert = require("node:assert/strict");
class Node {
  constructor() { this.classList = {add: () => {}}; }
  setAttribute() {} append() {} replaceChildren() {}
}
globalThis.document = {getElementById: () => new Node(),
  createElement: () => new Node(), createTextNode: text => text};
reviewNode.replaceChildren = () => {};
const session = {ceremony_id: "11".repeat(32), operation_id: "22".repeat(32),
  ceremony_kind: "credential_add", expires_at_ms: Date.now() + 1000};
const reference = {ceremony_id: session.ceremony_id, csrf: "a".repeat(43), expires_at: Date.now()+60000};
const stored = new Map([["bloom.ceremony.remote-session.v1", JSON.stringify(reference)]]);
globalThis.sessionStorage = {getItem: key => stored.get(key),
  setItem: (key, value) => stored.set(key,value), removeItem: key => stored.delete(key)};
const calls = [];
globalThis.fetch = async (url, options) => {
  calls.push(url);
  assert.equal(options.credentials, "same-origin");
  assert.equal(options.headers["x-bloom-csrf"], reference.csrf);
  if (url === `/api/session/${session.ceremony_id}`) return {ok:true, json:async()=>session};
  if (url.endsWith("/result")) return {ok:true, json:async()=>({receipt_digest: "33".repeat(32)})};
  throw new Error("unexpected request " + url);
};
await load();
assert.deepEqual(calls, [`/api/session/${session.ceremony_id}`, `/api/session/${session.ceremony_id}/result`]);
assert.equal(stored.size, 0);
stored.set("bloom.ceremony.remote-session.v1", JSON.stringify({...reference, expires_at: 0}));
await assert.rejects(load(), /expired/);
assert.equal(calls.length, 2);
process.stdout.write(JSON.stringify({ok:true}));
"#,
    );
    assert_eq!(output, json!({"ok": true}));
}

#[test]
fn ceremony_asset_has_no_public_recovery_initiation() {
    let asset = include_str!("../src/ceremony_assets/app.js");
    let html = include_str!("../src/ceremony_assets/index.html");
    assert!(!asset.contains("/api/recovery/bootstrap"));
    assert!(!html.contains("recovery-bootstrap"));
}

#[test]
fn launch_failures_show_one_neutral_page_and_hide_all_stale_controls() {
    let html = include_str!("../src/ceremony_assets/index.html");
    for id in ["ceremony-page", "ceremony-panel", "panel-title", "status"] {
        assert!(html.contains(&format!("id=\"{id}\"")));
    }
    let output = run_browser(
        r#"
const assert = require("node:assert/strict");
const nodes = new Map();
const pageClasses = new Set();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {hidden:false, textContent:"", attributes:{},
    setAttribute(name, value) { this.attributes[name] = value; },
    classList:{add: name => pageClasses.add(name)}});
  return nodes.get(id);
};
globalThis.document = {getElementById: node, querySelector: node, querySelectorAll: () => inputs};
const inputs = [{value:"wallet-secret"}, {value:"recovery-secret"}];
const stored = new Map([["bloom.ceremony.remote-session.v1", "saved-session"]]);
globalThis.sessionStorage = {getItem: key => stored.get(key), removeItem: key => stored.delete(key)};
let reviewClears = 0;
reviewNode.replaceChildren = () => { reviewClears += 1; };
const logged = [];
console.error = (...args) => logged.push(args);
const results = [];
for (const message of ["expired wallet alpha", "already used operation beta", "network failed with secret gamma"]) {
  const retainedOutput = {privateKey:"saved-browser-result-key"};
  outputRecipient = retainedOutput;
  expiryTimer = setInterval(() => {}, 1000);
  const capability = new Uint8Array([7]);
  crossSurfaceState = {poll:null, expiry:null, capability, recipient:{}};
  approve.disabled = false; cancel.disabled = false;
  approve.onclick = () => {}; cancel.onclick = () => {};
  for (const fields of [recoveryFields, exportFields, importFields, genericFields]) fields.hidden = false;
  for (const input of inputs) input.value = "stale-secret";
  statusNode.textContent = "wallet alpha operation beta";
  node("page-title").textContent = "Wallet alpha";
  node("panel-title").attributes["data-action"] = "send";
  reportLoadFailure(new Error(message));
  results.push({
    title: node("panel-title").textContent,
    message: statusNode.textContent,
    context: node("page-lede").textContent,
    staleTitleCleared: node("page-title").textContent === "",
    actionStyleCleared: node("panel-title").attributes["data-action"] === "",
    panelKept: !node("ceremony-panel").hidden,
    actionsHidden: node(".ceremony-actions").hidden && node("action-expiry").hidden &&
      node("review-deadline").hidden && node("preview-banner").hidden,
    kickerHidden: node("panel-kicker").hidden,
    pageClass: pageClasses.has("link-unavailable"),
    actionsDisabled: approve.disabled && cancel.disabled && approve.onclick === null && cancel.onclick === null,
    fieldsHidden: [recoveryFields, exportFields, importFields, genericFields].every(field => field.hidden),
    inputsCleared: inputs.every(input => input.value === ""),
    pairingStopped: crossSurfaceState === null && capability[0] === 0,
    outputRetained: outputRecipient === retainedOutput,
    sessionRetained: stored.get("bloom.ceremony.remote-session.v1") === "saved-session",
    timerStopped: expiryTimer === null
  });
}
assert.deepEqual(results[0], results[1]);
assert.deepEqual(results[1], results[2]);
assert.equal(results[0].title, "This link couldn’t be opened");
assert.equal(results[0].message, "It may have expired or already been used. Generate a new link in Bloom, or ask your agent to generate one.");
assert.equal(results[0].context, "Link unavailable");
for (const [key, value] of Object.entries(results[0])) {
  if (typeof value === "boolean") assert.equal(value, true, key);
}
assert.equal(reviewClears, 3);
assert.deepEqual(logged, []);
process.stdout.write(JSON.stringify({ok:true}));
"#,
    );
    assert_eq!(output, json!({"ok": true}));
}

#[test]
fn unstorable_output_key_stays_in_the_page_without_weakening_it() {
    let output = run_browser(
        r#"
const assert = require("node:assert/strict");
const records = new Map();
let putFailure = null;
const pending = result => {
  const request = {result};
  queueMicrotask(() => request.onsuccess?.());
  return request;
};
const store = {
  get: id => pending(records.get(id)),
  put: record => {
    if (putFailure) throw Object.assign(new Error("cannot store record"), {name: putFailure});
    records.set(record.ceremonyId, record);
    return pending(record.ceremonyId);
  }
};
const database = {
  objectStoreNames: {contains: () => true},
  close: () => {},
  transaction: () => {
    const transaction = {objectStore: () => store};
    setTimeout(() => transaction.oncomplete?.(), 0);
    return transaction;
  }
};
globalThis.indexedDB = {open: () => pending(database)};
const session = {ceremony_id: "ab".repeat(32), expires_at_ms: String(Date.now() + 60_000)};

// iOS Safari 27 throws while cloning an X25519 CryptoKey into IndexedDB.
putFailure = "DataError";
const memory = await outputRecipientFor(session);
assert.equal(records.size, 0);
assert.equal(memory.privateKey.extractable, false);
assert.equal(memory.publicKey.length, 32);
const peer = await crypto.subtle.generateKey({name: "X25519"}, false, ["deriveBits"]);
const shared = await crypto.subtle.deriveBits(
  {name: "X25519", public: await crypto.subtle.importKey("raw", memory.publicKey, {name: "X25519"}, true, [])},
  peer.privateKey, 256
);
assert.equal(shared.byteLength, 32);
await assert.rejects(outputRecipientFor(session, true), /original result recipient is unavailable/);

// Browsers that can store the key keep reusing the one bound key.
putFailure = null;
const bound = await outputRecipientFor(session);
assert.equal(records.size, 1);
assert.equal((await outputRecipientFor(session, true)).privateKey, bound.privateKey);

// Storage failures unrelated to cloning the key still fail the ceremony.
records.clear();
putFailure = "QuotaExceededError";
await assert.rejects(outputRecipientFor(session), {name: "QuotaExceededError"});
process.stdout.write(JSON.stringify({ok:true}));
"#,
    );
    assert_eq!(output, json!({"ok": true}));
}

/// Runs a CommonJS script in Node, fed on stdin: the shipped asset alone is
/// larger than Linux's 128 KiB limit on a single `node -e` argument.
fn run_node(script: &str) -> std::process::Output {
    use std::io::Write as _;
    let mut child = std::process::Command::new("node")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Node.js is required to validate the shipped ceremony asset");
    let mut stdin = child.stdin.take().expect("node stdin");
    let script = script.to_owned();
    // Write from another thread so a chatty script cannot block on a full
    // stdout pipe while its input is still being written.
    let writer = std::thread::spawn(move || stdin.write_all(script.as_bytes()));
    let output = child.wait_with_output().expect("node output");
    writer
        .join()
        .expect("node stdin writer")
        .expect("write node script");
    output
}

#[test]
fn an_empty_passkey_allow_list_shows_its_message_and_keeps_approval_disabled() {
    let output = run_browser(
        r#"
const session = {webauthn_options: {allowed_credentials: []}, challenges: [{challenge: "AA"}]};
console.error = () => {};
approve.disabled = true;
try { requestOptions(session, 0); } catch (error) { reportApprovalFailure(error); }
const empty = {status: statusNode.textContent, disabled: approve.disabled};
reportApprovalFailure(new Error("user dismissed the prompt"));
const other = {status: statusNode.textContent, disabled: approve.disabled};
const listed = requestOptions({webauthn_options: {allowed_credentials:
  [{credential_id: "ZA", prf_salt: "ZQ"}]}, challenges: [{challenge: "AA"}]}, 0);
process.stdout.write(JSON.stringify({empty, other, listed: listed.allowCredentials.length}));
"#,
    );
    assert!(
        output["empty"]["status"]
            .as_str()
            .unwrap()
            .contains("no passkey for abcdefghijklmnopqrstuvwxyz.relay.bloom.directory"),
        "{output}"
    );
    assert_eq!(output["empty"]["disabled"], true, "{output}");
    assert_eq!(
        output["other"],
        json!({"status": "Passkey verification failed. Please try again.", "disabled": false})
    );
    assert_eq!(output["listed"], 1);
}

#[test]
fn wallet_receive_screen_supports_detected_evm_and_bitcoin_browser_funding() {
    let output = run_browser(
        r#"
const assert = require("node:assert/strict");

// 1. Unit checks for decimal parsing and ERC-20 transfer encoding.
assert.equal(parseDecimalUnits("0.01", 18), 10000000000000000n);
assert.equal(parseDecimalUnits("25.5", 6), 25500000n);
assert.equal(parseDecimalUnits("0.001", 8), 100000n);
assert.equal(parseDecimalUnits("0", 18), null);
assert.equal(parseDecimalUnits("-1", 18), null);
assert.equal(parseDecimalUnits("1.0000001", 6), null);
assert.equal(parseDecimalUnits("abc", 18), null);

const bloomEvm = "0x1111111111111111111111111111111111111111";
const calldata = encodeErc20Transfer(bloomEvm, 25_000_000n);
assert.equal(calldata.length, 2 + 8 + 64 + 64);
assert.equal(
  calldata,
  "0xa9059cbb" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "00000000000000000000000000000000000000000000000000000000017d7840"
);
assert.throws(() => encodeErc20Transfer("not-an-address", 1n));
assert.throws(() => encodeErc20Transfer(bloomEvm, 0n));

// 2. Minimal DOM harness to exercise attachEvmFunding and attachBitcoinFunding.
function makeEl(tag) {
  const node = {
    tagName: tag.toUpperCase(),
    className: "",
    hidden: false,
    disabled: false,
    value: "",
    textContent: "",
    attrs: {},
    children: [],
    setAttribute(k, v) { this.attrs[k] = v; if (k === "class") this.className = v; },
    append(...items) {
      for (const item of items) if (item != null && item !== false) this.children.push(item);
    },
    replaceChildren(...items) { this.children = []; this.append(...items); },
  };
  return node;
}
globalThis.document = {
  createElement: makeEl,
  createTextNode: text => String(text),
};
function walk(node, out = []) {
  if (!node || typeof node === "string") return out;
  out.push(node);
  for (const child of node.children || []) walk(child, out);
  return out;
}
const findByClass = (root, cls) => walk(root).find(n => String(n.className).includes(cls));

// 3. EVM: no wallet detected keeps trigger hidden; EIP-6963 announces Rabby without rendering icon.
const listeners = new Map();
globalThis.window = {
  addEventListener(type, fn) {
    if (!listeners.has(type)) listeners.set(type, []);
    listeners.get(type).push(fn);
  },
  dispatchEvent(ev) {
    for (const fn of listeners.get(ev.type) || []) fn(ev);
  },
};
const evmActions = makeEl("div");
const evmCard = makeEl("section");
attachEvmFunding(evmActions, evmCard, bloomEvm);
const evmTrigger = findByClass(evmActions, "wallet-fund-btn");
assert.equal(evmTrigger.hidden, true);

const sentTxs = [];
let rejectNext = false;
const rabbyProvider = {
  async request({method, params}) {
    if (method === "eth_chainId") return "0x2105"; // Base
    if (method === "eth_requestAccounts") return ["0x2222222222222222222222222222222222222222"];
    if (method === "eth_sendTransaction") {
      if (rejectNext) { const e = new Error("User rejected"); e.code = 4001; throw e; }
      sentTxs.push(params[0]);
      return "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    }
    throw new Error("unexpected " + method);
  },
};
window.dispatchEvent({
  type: "eip6963:announceProvider",
  detail: {info: {uuid: "rabby-1", name: "Rabby", icon: "data:image/svg+xml;base64,PHN2Zz4="}, provider: rabbyProvider},
});
assert.equal(evmTrigger.hidden, false);
assert.equal(evmTrigger.textContent, "Fund with Rabby");
// Never render untrusted data: icons under Broker CSP.
assert.equal(walk(evmCard).some(n => n.tagName === "IMG"), false);
assert.equal(walk(evmActions).some(n => n.tagName === "IMG"), false);

// Open panel, send native ETH on Base, then send USDC on Base, then handle user rejection.
evmTrigger.onclick();
await new Promise(r => setTimeout(r, 0));
const panel = findByClass(evmCard, "wallet-fund-panel");
assert.equal(panel.hidden, false);
const networkNote = findByClass(panel, "wallet-fund-network");
assert.equal(networkNote.textContent, "Base");
const amountInput = findByClass(panel, "wallet-fund-amount");
const assetSelect = findByClass(panel, "wallet-fund-asset");
const sendBtn = findByClass(panel, "wallet-fund-send");
const status = findByClass(panel, "wallet-fund-status");

amountInput.value = "0.01";
assetSelect.value = "native";
await sendBtn.onclick();
assert.equal(sentTxs.length, 1);
assert.deepEqual(sentTxs[0], {
  from: "0x2222222222222222222222222222222222222222",
  to: bloomEvm,
  value: "0x2386f26fc10000",
});
assert.match(status.textContent, /^Sent: 0xabcdef12…567890$/);

amountInput.value = "25";
assetSelect.value = "usdc";
await sendBtn.onclick();
assert.equal(sentTxs.length, 2);
assert.deepEqual(sentTxs[1], {
  from: "0x2222222222222222222222222222222222222222",
  to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  data: calldata,
});

rejectNext = true;
await sendBtn.onclick();
assert.equal(status.textContent, "Cancelled in wallet.");
assert.equal(sendBtn.disabled, false);

// 4. Bitcoin: UniSat sends satoshis, rejects dust, and renders bitcoin: desktop link.
const btcSends = [];
globalThis.window = {
  unisat: {
    async requestAccounts() { return ["bc1qsender"]; },
    async sendBitcoin(addr, sats) { btcSends.push({addr, sats}); return "11223344556677889900aabbccddeeff"; },
  },
};
const btcActions = makeEl("div");
const btcCard = makeEl("section");
const bloomBtc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
attachBitcoinFunding(btcActions, btcCard, bloomBtc);
const btcTrigger = findByClass(btcActions, "wallet-fund-btn");
const desktopLink = findByClass(btcActions, "wallet-desktop-link");
assert.equal(btcTrigger.children.join(""), "Fund with UniSat");
assert.equal(desktopLink.attrs.href, "bitcoin:" + bloomBtc);

const btcPanel = findByClass(btcCard, "wallet-fund-panel");
const btcAmount = findByClass(btcPanel, "wallet-fund-amount");
const btcSend = findByClass(btcPanel, "wallet-fund-send");
const btcStatus = findByClass(btcPanel, "wallet-fund-status");

btcAmount.value = "0.00000100";
await btcSend.onclick();
assert.equal(btcSends.length, 0);
assert.match(btcStatus.textContent, /at least 0\.00000546 BTC/);

btcAmount.value = "0.001";
await btcSend.onclick();
assert.deepEqual(btcSends, [{addr: bloomBtc, sats: 100000}]);
assert.match(btcStatus.textContent, /^Sent: 1122334455…ddeeff$/);

process.stdout.write(JSON.stringify({ok: true}));
"#,
    );
    assert_eq!(output, json!({"ok": true}));
}
