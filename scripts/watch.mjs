// watch.mjs -- the outside watcher: runs on GitHub's machines, not the operator's.
//
// For each chain it compares what the chain says publicly now with the latest
// head the witness already timestamped (evidence/<dir>/head-<height>.json):
//   rollback  the public height is below a witnessed height
//   fork      at a witnessed height still served, the public block hash differs
//   silence   a chain that makes a block every second has no witnessed head for
//             too long (the chain stalled, or the witness stopped)
// Any of these fails the run, so GitHub notifies the repo's owners. Nothing
// here trusts the operator's own telemetry.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CHAINS = [
  { name: "Thumbprint", dir: "evidence/qqx87qw8zef3", maxSilenceMin: 40,
    head: async () => { const m = await (await fetch("https://admin.thumbprint.us/beacons")).json();
      const hs = Object.keys(m).map(Number); const h = Math.max(...hs); return { height: h, hashes: m }; } },
  { name: "Community", dir: "evidence/community-mg3e7r6ooywr", maxSilenceMin: null,
    head: async () => { const b = await (await fetch("https://yard.casa/api/ledger/voting/beacon")).json();
      return { height: Number(b.height), hashes: { [b.height]: b.hash } }; } },
];

function latestWitnessed(dir) {
  if (!fs.existsSync(dir)) return null;
  const heads = fs.readdirSync(dir).map((f) => f.match(/^head-(\d+)\.json$/)).filter(Boolean).map((m) => Number(m[1]));
  if (!heads.length) return null;
  const h = Math.max(...heads);
  return JSON.parse(fs.readFileSync(path.join(dir, `head-${h}.json`), "utf8"));
}

const problems = [];
for (const c of CHAINS) {
  const w = latestWitnessed(c.dir);
  let now;
  try { now = await c.head(); } catch (e) { problems.push(`${c.name}: public head unreachable (${e.message})`); continue; }
  if (!w) { problems.push(`${c.name}: no witnessed head in ${c.dir}`); continue; }
  const ageMin = (Date.now() / 1000 - w.witnessed_at_unix) / 60;
  console.log(`${c.name}: public height ${now.height}; witnessed ${w.height} (${w.block_hash.slice(0, 12)}) ${ageMin.toFixed(0)} min ago`);
  if (now.height < w.height) problems.push(`${c.name}: ROLLBACK -- public height ${now.height} is below witnessed height ${w.height}`);
  const served = now.hashes[String(w.height)];
  if (served && served.toLowerCase() !== w.block_hash.toLowerCase()) problems.push(`${c.name}: FORK -- height ${w.height} is ${served} now, witnessed ${w.block_hash}`);
  if (c.maxSilenceMin && ageMin > c.maxSilenceMin) problems.push(`${c.name}: no witnessed head for ${ageMin.toFixed(0)} min (chain stalled or witness stopped)`);
}

// The RA linkage journal (core services/reconcile/journal.go): the relay's
// signed checkpoint must be at or past the last one the witness timestamped
// (evidence/<dir>/ra-<tenant>-seq<N>.json), the public journal must replay
// through that witnessed head to the checkpoint's, the signature must be the
// RA key first witnessed, and the store must hold what the journal says.
// prefix: the witness's file name for that RA (ra-<tenant>[-<core>]-seq<N>).
const RAS = [
  { name: "Thumbprint RA", dir: "evidence/qqx87qw8zef3", prefix: "ra-thumbprint", url: "https://admin.thumbprint.us/ra" },
  // Community tenants' RAs (SDK reconcilingAuthority, witnessed by community-tsa-witness).
  { name: "Keybox RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-keybox-store", url: "https://keybox.fyi/api/ledger/ra" },
  { name: "Informant RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-informant-stream-store", url: "https://informant.stream/api/ledger/ra" },
  { name: "Theoretical RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-shybrowser-demo-store", url: "https://search.theoretical.click/api/ledger/ra" },
  { name: "Book RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-book-com-voting", url: "https://book.com.co/api/ledger/voting/ra" },
  { name: "Yard RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-shylots-yard-voting", url: "https://yard.casa/api/ledger/voting/ra" },
  { name: "Vau RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-vau-money-voting", url: "https://vau.money/api/ledger/voting/ra" },
  { name: "Big Glom RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-bigglom-voting", url: "https://bigglom.com/api/ledger/voting/ra" },
  { name: "Scytale messenger RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-shychat-chat", url: "https://scytale.fyi/api/messenger/ledger/ra" },
  { name: "Keybox Mail RA", dir: "evidence/community-mg3e7r6ooywr", prefix: "ra-keybox-mail-mail", url: "https://keybox.fyi/api/mail/ledger/ra" },
];
const SPKI_MLDSA65 = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const sha = (parts) => { const h = crypto.createHash("sha256"); parts.forEach((p, i) => { if (i) h.update(Buffer.from([0])); h.update(String(p)); }); return h; };
const journalHead = (prev, e) => sha(["shyware-ra-journal-v1", prev, e.seq, e.kind, e.scope, e.submission_id, e.reason || "", e.at]).digest("hex");
const checkpointMessage = (c) => {
  const lines = Object.keys(c.scopes || {}).sort().map((s) => `${s}:${c.scopes[s].journal}:${c.scopes[s].store}\n`).join("");
  return sha([c.v, c.tenant, c.seq, c.head, c.at, lines, (c.mismatches || []).length, ...(c.v === "shyware-ra-checkpoint-v2" ? [c.archived_seq] : [])]).digest();
};
function latestRA(dir, prefix) {
  if (!fs.existsSync(dir)) return null;
  const seqs = fs.readdirSync(dir).map((f) => f.startsWith(prefix + "-seq") && f.match(/^ra-.+-seq(\d+)\.json$/)).filter(Boolean);
  if (!seqs.length) return null;
  const best = seqs.sort((a, b) => Number(b[1]) - Number(a[1]))[0];
  return JSON.parse(fs.readFileSync(path.join(dir, best[0]), "utf8"));
}
for (const r of RAS) {
  let c;
  try { c = await (await fetch(`${r.url}/checkpoint`)).json(); } catch (e) { problems.push(`${r.name}: checkpoint unreachable (${e.message})`); continue; }
  const w = latestRA(r.dir, r.prefix);
  const key = w?.ra_pub_key || c.ra_pub_key;
  let signed = false;
  try { signed = crypto.verify(null, checkpointMessage(c), crypto.createPublicKey({ key: Buffer.concat([SPKI_MLDSA65, Buffer.from(key, "hex")]), format: "der", type: "spki" }), Buffer.from(c.sig, "hex")); } catch { signed = false; }
  if (!signed) problems.push(`${r.name}: checkpoint isn't signed by the RA key ${String(key).slice(0, 16)}...`);
  if (w && c.seq < w.seq) problems.push(`${r.name}: ROLLBACK -- journal seq ${c.seq} is below witnessed ${w.seq}`);
  let head = "0".repeat(64), seq = 0, ok = true;
  const live = new Map();
  while (ok && seq < c.seq) {
    const { events } = await (await fetch(`${r.url}/journal?after=${seq}&limit=1000`)).json();
    if (!events?.length) { problems.push(`${r.name}: journal ends at ${seq}, checkpoint says ${c.seq}`); ok = false; break; }
    for (const e of events) {
      const set = live.get(e.scope) || new Set();
      const valid = e.seq === seq + 1 && e.head === journalHead(head, e) && (e.kind === "add" ? !set.has(e.submission_id) : e.kind === "erase" && set.has(e.submission_id) && e.reason);
      if (!valid) { problems.push(`${r.name}: journal doesn't replay at seq ${e.seq} (edited or rewritten)`); ok = false; break; }
      e.kind === "add" ? set.add(e.submission_id) : set.delete(e.submission_id);
      live.set(e.scope, set);
      if (w && e.seq === w.seq && e.head !== w.head) { problems.push(`${r.name}: REWRITTEN -- seq ${w.seq} has head ${e.head}, witnessed ${w.head}`); ok = false; break; }
      head = e.head; seq = e.seq;
    }
  }
  if (ok && head !== c.head) problems.push(`${r.name}: checkpoint head isn't the journal's`);
  // Locked archive (S3 Object Lock, COMPLIANCE): what was witnessed must already be locked.
  if (c.v === "shyware-ra-checkpoint-v2" && w && c.archived_seq < w.seq) problems.push(`${r.name}: locked archive holds seq ${c.archived_seq}, witnessed ${w.seq}`);
  if ((c.mismatches || []).length) problems.push(`${r.name}: store and journal differ in ${c.mismatches.map((m) => m.scope).join(", ")} (purge or forged rows)`);
  console.log(`${r.name}: journal seq ${c.seq}, archived ${c.archived_seq ?? "n/a"}${w ? `, witnessed ${w.seq}` : ", none witnessed yet"}; ${Object.keys(c.scopes || {}).length} scope(s), ${(c.mismatches || []).length} mismatch(es)`);
}

// Web bundles (the page code that unwraps a user's passkey-held keys). The deploy
// publishes each build's manifest here (evidence/bundles/<site>/<root>.json) before
// the files reach the host; the community witness timestamps each root it is served
// (bundle-<host>-<root16>.json). From GitHub's machines: the served manifest must
// hash to its own root, every file served must match it, the root must be one the
// deploy built, and it must have been witnessed. A bundle served to one user only
// is not visible here.
const BUNDLE_WITNESS_DIR = "evidence/community-mg3e7r6ooywr";
const SITES = [
  ["keybox", "https://keybox.fyi"], ["informant", "https://informant.stream"],
  ["shybrowser", "https://search.theoretical.click"], ["populist-web", "https://civicledger.tech"],
  ["scytale", "https://scytale.fyi"], ["bigglom", "https://bigglom.com"], ["book", "https://book.com.co"],
  ["mux", "https://pass.contact"], ["oneway", "https://oneway.wiki"], ["sedahaqq", "https://sedahaqq.com"],
  ["vau", "https://vau.money"], ["vaults", "https://vaults.biz"], ["yard", "https://yard.casa"],
  ["commission", "https://co-mission.fyi"], ["auth", "https://auth.keybox.fyi"],
];
const bundleRoot = (files) => crypto.createHash("sha256").update(Object.keys(files).sort().map((p) => `${p} ${files[p]}\n`).join("")).digest("hex");
const hostLabel = (u) => new URL(u).host.toLowerCase().replace(/[^a-z0-9-]/g, "-");
for (const [site, origin] of SITES) {
  let m;
  try { m = await (await fetch(`${origin}/.well-known/shyware-bundle.json`)).json(); } catch (e) { problems.push(`${origin}: bundle manifest unreachable (${e.message})`); continue; }
  if (m.v !== "shyware-bundle-v1" || !m.files || bundleRoot(m.files) !== m.root) { problems.push(`${origin}: the served manifest's root isn't the hash of its file list`); continue; }
  const fresh = Date.now() / 1000 - (m.built_at || 0) < 45 * 60; // a deploy may still be rolling out or awaiting its witness round
  const bad = [];
  for (const [p, h] of Object.entries(m.files)) {
    try {
      const b = Buffer.from(await (await fetch(origin + encodeURI(p))).arrayBuffer());
      if (crypto.createHash("sha256").update(b).digest("hex") !== h) bad.push(p);
    } catch { bad.push(`${p} (unreachable)`); }
  }
  if (bad.length && !fresh) problems.push(`${origin}: served files differ from the bundle manifest: ${bad.join(", ")}`);
  const built = path.join("evidence/bundles", site, `${m.root}.json`);
  if (fs.existsSync(path.join("evidence/bundles", site)) && !fs.existsSync(built)) problems.push(`${origin}: served bundle ${m.root.slice(0, 16)} was never published by the deploy (built elsewhere, or changed on the host)`);
  const witnessed = fs.existsSync(path.join(BUNDLE_WITNESS_DIR, `bundle-${hostLabel(origin)}-${m.root.slice(0, 16)}.json`));
  if (!witnessed && !fresh) problems.push(`${origin}: bundle ${m.root.slice(0, 16)} has been served 45+ min without a witness timestamp`);
  console.log(`${origin}: bundle ${m.root.slice(0, 16)} (${site} @ ${String(m.commit).slice(0, 8)}), ${Object.keys(m.files).length} files, ${bad.length} differ; built ${fs.existsSync(built) ? "yes" : "unpublished"}; witnessed ${witnessed ? "yes" : "not yet"}`);
}
const bundleAlerts = fs.existsSync(BUNDLE_WITNESS_DIR) ? fs.readdirSync(BUNDLE_WITNESS_DIR).filter((f) => f.startsWith("ALERT-bundle-")) : [];
if (bundleAlerts.length) console.log(`(${bundleAlerts.length} web bundle alert file(s), counted below)`);

// An alert stays in the evidence for good. It stops failing the run only when a
// public note beside it, RESOLVED-<alert file>, names that alert and says what
// caused it, what was done and how that was checked. The note is itself in this
// repo's history, so a resolution can't be made quietly, and an empty or
// mismatched note resolves nothing.
function resolution(dir, f) {
  const p = path.join(dir, "RESOLVED-" + f);
  if (!fs.existsSync(p)) return null;
  try {
    const n = JSON.parse(fs.readFileSync(p, "utf8"));
    const ok = n.alert === f && ["cause", "fix", "checked"].every((k) => typeof n[k] === "string" && n[k].trim().length >= 20)
      && typeof n.served_code_differed === "boolean";
    return ok ? n : null;
  } catch { return null; }
}
const alerts = [];
for (const c of CHAINS) {
  if (!fs.existsSync(c.dir)) continue;
  for (const f of fs.readdirSync(c.dir).filter((f) => f.startsWith("ALERT-"))) {
    const n = resolution(c.dir, f);
    if (n) console.log(`${c.name}: ${f} resolved (${n.served_code_differed ? "served code differed; " : ""}${n.fix.slice(0, 80)})`);
    else alerts.push(`${c.name}: witness raised ${f}`);
  }
}
problems.push(...alerts);
if (problems.length) { for (const p of problems) console.error("PROBLEM:", p); process.exit(1); }
console.log("all chains agree with their witnessed heads; every web bundle is the one built and witnessed");
