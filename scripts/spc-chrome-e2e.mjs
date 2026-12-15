// Simulated SPC drill in a real Chrome over the DevTools protocol: a virtual
// platform authenticator stands in for Touch ID / Windows Hello and
// Page.setSPCTransactionMode answers the native dialog (accept, cancel, opt
// out). It exercises the page's own functions (examples/passkey/index.html)
// against a running demo and exits non-zero on any unexpected outcome.
// It cannot show what the native dialog renders; that needs a real device.
//
//	node scripts/spc-chrome-e2e.mjs <devtools-port> <demo-url>
const [, , debugPort, pageURL] = process.argv;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let targets;
for (let i = 0; i < 50 && !targets; i++) {
  try { targets = await (await fetch(`http://127.0.0.1:${debugPort}/json`)).json(); } catch { await sleep(200); }
}
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let seq = 0;
const waiting = new Map();
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && waiting.has(d.id)) { waiting.get(d.id)(d); waiting.delete(d.id); }
};
const send = (method, params = {}) => new Promise((res, rej) => {
  const i = ++seq;
  waiting.set(i, (d) => (d.error ? rej(new Error(`${method}: ${JSON.stringify(d.error)}`)) : res(d.result)));
  ws.send(JSON.stringify({ id: i, method, params }));
});
await send("Page.enable");
await send("Page.navigate", { url: pageURL });
await sleep(1500);
await send("WebAuthn.enable");
await send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal",
  hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

let failed = 0;
// run evaluates expr in the page with a user gesture; want is "ok", or a
// substring the error must contain.
async function run(name, expr, want) {
  const r = await send("Runtime.evaluate", { awaitPromise: true, userGesture: true, returnByValue: true,
    expression: `(async () => { try { return { ok: await (${expr}) }; } catch (e) { return { err: e.name + ": " + e.message }; } })()` });
  const v = r.result.value || { err: JSON.stringify(r.exceptionDetails) };
  const pass = want === "ok" ? "ok" in v : (v.err || "").includes(want);
  if (!pass) failed++;
  console.log(`${pass ? "PASS" : "FAIL"}  ${name.padEnd(36)} ${JSON.stringify(v).slice(0, 400)}`);
  return v;
}
const mode = (m) => send("Page.setSPCTransactionMode", { mode: m });

const caps = await run("capabilities", "capabilities()", "ok");
console.log("      spcAvailability =", caps.ok?.spcAvailability, "platformAuthenticator =", caps.ok?.platformAuthenticator);
await run("SPC without an SPC credential", "spc('0')", "不会降级");
await run("register SPC credential", "register(true)", "ok");
await mode("autoAccept");
const ok = await run("SPC approve + sign", "spc('0')", "ok");
if (ok.ok && (!ok.ok.spc || !ok.ok.nodeAccepted)) { failed++; console.log("FAIL  approval not SPC or node rejected"); }
await run("clientDataJSON from Chrome", "JSON.parse(new TextDecoder().decode(b64u.dec(JSON.parse(lastSpc.body).response.clientDataJSON)))", "ok")
  .then((v) => console.log("      " + JSON.stringify(v.ok)));
await run("replay SPC assertion", "api(`/api/authorize/finish?ceremony=${encodeURIComponent(lastSpc.ceremony)}`, lastSpc.body, true)", "403");
await run("page changes displayed amount", "spc('0', { pageEdit: r => { r.total.value = '1'; } })", "403 walletkit: not authorized: displayed total");
await run("server changes amount after", "spc('amount')", "403");
await run("server changes payee after", "spc('payee')", "403");
await run("ordinary assertion as SPC", "spc('0', { plain: true })", "secure payment confirmation required");
await run("amount 2^53+1", "($('amount').value = '9007199254740993', spc('0'))", "ok");
await mode("autoReject");
await run("user cancels", "spc('0')", "AbortError");
await mode("autoOptOut");
await run("user opts out", "spc('0')", "OptOutError");
await mode("none");
await run("ordinary WebAuthn (control)", "($('amount').value = '10', authorize(txBody('webauthn'), '0'))", "ok");
ws.close();
console.log(failed ? `${failed} FAILED` : "all passed");
process.exit(failed ? 1 : 0);
