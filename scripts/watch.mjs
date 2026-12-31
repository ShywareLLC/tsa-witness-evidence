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
const alerts = CHAINS.flatMap((c) => fs.existsSync(c.dir) ? fs.readdirSync(c.dir).filter((f) => f.startsWith("ALERT-")).map((f) => `${c.name}: witness raised ${f}`) : []);
problems.push(...alerts);
if (problems.length) { for (const p of problems) console.error("PROBLEM:", p); process.exit(1); }
console.log("all chains agree with their witnessed heads");
