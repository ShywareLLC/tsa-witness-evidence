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

// Relaunch notices (core cmd/tsa-witness relaunch.go). Before launch a rule change
// relaunches a chain under a new id, which looks like a wipe unless the operator
// announced it: a notice signed with the chain's operator key (ML-DSA-65) naming the
// old chain's final head, which the witness must already have timestamped (so a notice
// can't end a chain below what was witnessed), and the new chain id. The witness files
// it as relaunch-<old>-<new>.json beside that head; this watcher checks it the same
// way and follows the chain to evidence/<prefix><new> (community-<new> for the community
// ledger, <new> for Thumbprint, whose notices its own operator key signs). Anything else
// stays a rollback.
const SPKI_MLDSA65_KEY = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const COMMUNITY_OPERATOR_PQ = "ad332edde8d55e3abd7a89ca01a342c86859aca99eeb324e637cac55662d438b88cb90ce9392398cb2c8a20913f2aea84101799b88451db02edbc0dafc854b116cf2e4d3a0f7a6fa1a929fd9589841bc61df1ad18126ce1a4743f33df483b1f995cd590ff653312a6ffbd70b4ebcd1bcc1a6aabfc90884ed56188abb9a0f0bdf97d3c331c5bdd9b99f2b720007c4a047db5ee4fc01821495c446c52f916a792d851b22a45b8c52834de37d04a6de3a3148d7e339cbc965cf56eef6ea2b4a0dc82d8624c3dc6d822379db7cb982e9f912c1d7146072892524f84146186313abec0866442ef416795ebf0195a7ccf98b6a03b9d1463c9a0d3af28acf1389a0b7576ca2b9c0f3973b442f2c906d64c6502ebff213a664f5bcc8de24d87b62a66c310fdee88ff0aff211e64b53d786c411c66743260aa13beb45949f9fb11b982b2513f8a57093703e4ab0fc88453a3006a4ad6fa351e67559c812a8aeb5b2f112a4c812bd191048e6b659bb59581a322c881055a92af7a47e497fe50528fc6d496f838bb90a41e962eb7a299d1fb0fffa0cf868aa942231ae7a027a4e914bc06d3470ec754aa6a2899c6120f4b3be5c4f9eb9fd5f56ecda94a1ee0875b1d26d45d875715d60b7d448131fe0deade5b3ef82ab77f1a1803032a6e7bf775c2c84e180204900a887b58101f3f629bb19f795dce12c85c4b9e686952e9c94a14dbca843ad1d5dd35aab7249a897d2dcdb9ea6be69c5438eb8bc6f34cf0a3e0cdb5996a3efb0cf410fe1492e9550eddeef483aaced7b15c7c1d33e340ada23d97ba9158ab235c70004aae06563a0c86926fe15c0dcf2c5ffde1948d1eda61d9867156d910f960679926a52564b32fb393189b188f637cf09c87d33d63b8100a206a54b134eb19d4886b377d676e18c1478cc3ed45098415158195b61e6ee44e111ecb2aec18313086eb01c741d026c92ed14028602f5a5f734bc4e49578964c54ea57e55c6750d3a77b30c8d48cb51612a9596ec3c84a14adb232d80be2c1cd98d1f83788b0d79877b904e9c27fa7999eac11a9dc0da92454c7cc130a2f6536b2a98e689c0400f5fcfe679ec55c0cbb8f27e24c4c050d95c9bd5f628f91a37ed2e68448c51cdc37c36ded94bec0ec47b8d90d9ad241e4562b8dd2ae75bd3fd940f315a25db7a2076fdb10810fe5496565898977b52b0ac64f8332da533ac83795593ac9a4a1455d0fa043394a60a754b1904de1aeb9c5afe322d8ec3c405e1a5ca2d142d8e2b61bcf8f9971eeed470b92f7f3161f251f4b17c2586ad919c2786b7ae1a71d93bcf3fdecb323b14b2513e5e5d108b068a659963844c1cd61d3673b05d1df856eba54a5f735cf0c66d6df5480daa0cb86305bad39eb7d7d7042be670a01f5b9b21e9c0b76444eee97c39812e1dadb51a03679a1a7e5d7f1b99bdd8c2a9bae856a16aedc0937ef7a449e25fc4b1295240c460e6b88a8a02e73599f36b5eb3ccadbdaebc08da549343f721d34c6f4e524669080a9035890512e0c484ca605cbcb55914abf9d11a636baff8f9663fd1c90f4d6c8b61c1a8c86ffe3560b9eaf5b7727d62579dca0c94989247f147457688d0169e9d4ecad9116dd5e4cc7bf166482f3778aa294f84d436d2ec3c22dca7892fa937478114ca830b6d3fc7db468f80f02db98cff5fc0bd82503c1adab0f1e48e14d2c78a44a664e31d6767d7e90751f9228f8315cd4d7016b8cc32e1a93254f06619cf7b30df9984672701c28bc468c8efad5844ae45ee806e95a911b0e2f0860c6f309b3131335df27541965e8b0a7e4902657f02f855080bcef0f5dbd674a4cc0302742de43066022ed06c042ffb344f8e083a7ac1957086f1016835b8d1635b22c878be0eba4edcf3ef8b4649a0180d5e442fa7e61c22ae496314a3ea3db0f07ffde81d640e47d6f45924ea1efb9a9f420594fca5aea7b3b8d03fd683fc6ac1d444af267f8846567f78b07ed03d17bd3629a0686339e7fa1ad9c837eabf4209022f4d2bc77cc46541ac31742c177d9359aa5c484ca8809563bd11aa4a1993da140389bf068aa2df4cfd6bd72609b7b9abc6cfc52cfda7e8b560eb5df2d377203780ef91dd16408dd914359aae52e9d0bd89a939a1c6f657f1845d743383b1846551d5c69708c5a8f3bc74614baf2cd15b010865628d8593deb5d80293f53df97e5b7243e34b981c8b9cbbf9c7537f3fd1455bd7c96fe154988965703b7404a9dafbb025d94fa66b87a66e4d9d98a22d06324a2a96fbc7183f5150e56935809cbce18c740b0b8dd14a490eeb35b17528925bd4891a9dde17bf99aff08ab9063f9c55386f243f07276ebd9bcdefa755e3454e3c8c8be24ec7e7a6943380d25ac83e2e80ef563116eef387ffde331ea6b88b9dd7d66564e9685d8071fab50f720762927d8688b6e69c14114d3f18a0d7954ad1445297fb2e7de55401d3c5b3db82a28cbeb5d26bcaccc6d4be5d58a89f95fa6e6b9563ea59545e668ab0b79de5bafe8bfae798c5e71299b631cb6502ef9e742c9a706475b3c1c30f0699ced8090f63a27493e7cdcfcd3134d92094bf1512fd464b946cf710e8b05b2dee657f1bcda3c643dc79814a8466e6d025997de27b3dc7ae986b0160169380be850534678d0ddd9dbdc388f63c42fe342e0f5c9a31539eb56283384b7eed1fc7a3e4cad0043605ad15fdaa87dde648fedbfed175574e3cf6aecab6cb581360fa2d68d8428cda588e68abb5ed0f2a4e0d3c5efe";
const relaunchMessage = (n) => crypto.createHash("sha256").update([
  "shyware-chain-relaunch-v1", n.old_chain_id, String(n.final_height), String(n.final_block_hash).toUpperCase(),
  String(n.final_app_hash).toUpperCase(), n.new_chain_id, String(n.issued_at_unix)].join("\0")).digest();
function relaunchChain(dir, operatorHex, prefix = "community-") {
  const dirs = [dir];
  for (let d = dir; fs.existsSync(d);) {
    const old = path.basename(d).slice(prefix.length);
    const f = fs.readdirSync(d).find((x) => x.startsWith(`relaunch-${old}-`) && x.endsWith(".json") && !x.endsWith(".notice.json"));
    if (!f) break;
    const n = JSON.parse(fs.readFileSync(path.join(d, f), "utf8"));
    const last = latestWitnessed(d);
    let signed = false;
    try { signed = crypto.verify(null, relaunchMessage(n), crypto.createPublicKey({ key: Buffer.concat([SPKI_MLDSA65_KEY, Buffer.from(operatorHex, "hex")]), format: "der", type: "spki" }), Buffer.from(n.sig, "hex")); } catch { signed = false; }
    const endsAtWitnessed = last && n.old_chain_id === old && n.final_height === last.height &&
      String(n.final_block_hash).toUpperCase() === last.block_hash.toUpperCase() && String(n.final_app_hash).toUpperCase() === last.app_hash.toUpperCase();
    if (n.contract !== "shyware-chain-relaunch-v1" || !signed || !endsAtWitnessed || !/^[a-z0-9]{6,32}$/.test(n.new_chain_id || "")) {
      problems.push(`${d}: relaunch notice ${f} refused (${!signed ? "not the operator's signature" : "doesn't end at the last witnessed head"})`);
      break;
    }
    console.log(`${d}: relaunched as ${n.new_chain_id} after witnessed height ${n.final_height}`);
    d = path.join(path.dirname(d), `${prefix}${n.new_chain_id}`);
    dirs.push(d);
  }
  return dirs;
}
const problems = [];
const COMMUNITY_DIRS = relaunchChain("evidence/community-mg3e7r6ooywr", COMMUNITY_OPERATOR_PQ);
const COMMUNITY_DIR = COMMUNITY_DIRS.at(-1);
// Thumbprint's operator key (the key its witness checks with --relaunch-pubkey).
const THUMBPRINT_OPERATOR_PQ = "e28ba5999e124b496fcd5abe9d22aaf54a9f65a06998dda1d96fc84f3436248eba2fffb2c4174ef47d253c6a97762de0e249c136419eb381a0efb879a1bf51e65a3e6c51b0d1555d3993dceec4f9ea7041aaa70639701c10bf04ea35da687a59c67bb67d9796e5790994b6eb73708390f8ff0d19adc12acfda324b14793ebce04e39223d99f700537714a3fff8cafb9763c30ce53cef68fcddb2a93e8826431651d57fed896d163e8c633ad6a921a6162b7bd7a7429b59d79f612a4f56b388df0f8734d9c4905c483063dd748c62956a2f86f397cbe42b50835ff6724a58c82e45c9c3059a8db847a85e4a843f781885408dbfc97a480c32f1e523771ae4b79ed7a916374db6802cf1e3b5d658485348cd8e094a8ec2c4e420a4d7bce9e459e6a0f837d4678555bf4979b1c7749939e140cc52ff68910e706f60ae84182b04f9d94d4b390c0c3f48da69203afbd82ff7ef6c1b3ab3f200406c52b83f8bf7c48f6c31d3ce8c90ca170a334383ac6b89b6233aad086a5ec392807c14d8d57fce32a1b621efd585c25c947e9a28d8073340565093e80382009bf09ccf8c29332a88eb7693e7dd4d7f8dc9a91d6e2278a5a353029b5af621fd74c2530d183dc3a451c951da8cce3024d641ab67768f947513edcafd52d673fdad92a69b4fddf13943b3802ab29753b548650cfc2229e8be8586ba9f58519f27f10165a913c2ee5568dcd898000a173d704066578e1642b3e80cd6760269f9099d6a0236e9f1092d180078a844fd748c122e22217de3b1466b2615fc3eb6cea424c4e9950e7ae0a891e7240ed33701b2ccdd6dc16a7f5dce3f25eee62ec65d51ba5246b901c6e515704c1ae2b1f57665be177e1cdb145c6df641a01afa2440167378cf21733d0e09c6448c547bb6bd9a81d9b12d4a036832d8cc3714ecbf7432f78832482bb69bba7083e9ea6151f2906f2badf04623ed5161e5c343094771539678cc67612eeb06318fa5cff2244c9aaffd8ac0236c2af3f615b287b64b068a4b8f1f849257ec265bd73ac4fb5f9ed58c52702baa42a01b769a493b0744ab001618e5d4c0a0f343eadf514f4122a7f56eed5a8b351c0af36ca31390e283c3ec786a19e36bb5d65c7fba582d1d00e8721b09403a6b90eaac4d8a2d4308c8feffe07d3419663fd8068b6c6f02fa65fa641fbe140b1a2616f9bff3387622ed657f2c94e3360a05610bc1bd27f968b198f8cf552fe1efcb3a29f265e37466f31218e13d706b0c93c031d83ce7a9e3225b64fde09e94c12d359a2d7548cbfaeba20718e63e57299d2f7314a7574780ccd5c747c512feb2c6d7980abc53e2c2c91ded22af6043c21b297064b3d007e9142388d723fd1fcab1d25f2f08e5be16c4f36314cdad13f63ff33904845f834a27ff56bca60ec2b93f1305d42a4da3cd9b0fc44c5454eabe6f8b8083d95597ea9e4f1167caac54a24e29cfa4c145e131e381fa889f92a6261b992229f5c7ca97a1068d868793a501691d0943372c4192da0fb8d722f1dce22b2535f5ef6238f4bef9bad910aca868b57f2f5dc6f5f7538d21123509590219d3b077af3a69ed903f1066b762758c28eaa12d6075a818a9623d6f90a6e213fcba8024df5cd5869df28b407de94cd5f3c4afa9ee08c06d59e0b2e4b2e31f255346bd47c33368d3a5ecf85dad616b43871276f8880581a0b9ad6b9d977ab94b3d1c1fd463b42a7ddf460e38ecf8d1166bb862e0ec3de17ec88205d93140ef80089b1febea78601c695d0d72c560b6e19e9b174e40e87aee8d7d92cf425dba1f1f302a3d4629483249724ff08d0e30d63ee923e9f27951dc23f4dd4df295ee2d46ccfec20fa8f929da739aa604a8c5c0cbe92d0d15097bd6c09e0f74c67970f50cb1c264e93f622864725bc9d407e093b5a305ac4bdd33ade794beb76ded1f01bad1a1d3c9ae0aab682fc268acacbd09ce50f337d8b0ce300e6afa81130ecacd30174d3211f79661638c6e63e0a55ab38ab77b2ed3e5644de7cbbc139e95b35d52ccd729ba40778ee90f7bb10329519b02b209f177ff526e82112dcd3b369cd5b1ff8284f741c0406988e3d19be69cb2a02adc37fd1ef539704442539e406e654ebec074dd96443e65a99b6b36026cce5c23bafb13004fcaf5cd70db86ae93472a648e0c4e20f3e2c7ffa7c67c3f15b9586393b847a7d18178f03858186a1c70c119c2e76452375b040be6baa0ead931e556abd97b77972c2869a3087046747cc9ee7492c3c4953881f57899a4568c0d35f86a3ad0e35502be74cf629dd5409b93cc0fc93f7b2d0fbcc51f54fef52522a428681abdbc3f4ee6c9084a41df8aeccb9289bc8a83fb6397eb5630f74d7107eebbc5f0648a9f0753ae4c3a6957edad1c66ef16441d86304f8cde7fd4474246b06f32041726eb1c8ef0cff9f69ca48a0d42e5801449512a124343450f1aedcee045bc121c17509c6e839f51b330616650b61d20722b5c8ea18ae0477d44c3c42a0cda2978ff698a9c17c1cce014b6478a6ca362088aa9e48193497509ade264b9208aa38359adc0d4b969a566ff1016f305057928b5318a88c3e4415c9aaa75ac1fd1a24b2af412c457157e70e16e660eb5feb3874688224b36c5a691ecfbfd68c9c920e6570ec899da0d51a43e6a3c6b43759ea566481608645fc43dfdd0ea247d5fbfb6d5988062694571a8682a88f01735de902dd450b5acb4b38901631584c28f5cb0be3a73897baa0ece81357c8176a9e90d";
const THUMBPRINT_DIRS = relaunchChain("evidence/qqx87qw8zef3", THUMBPRINT_OPERATOR_PQ, "");
const THUMBPRINT_DIR = THUMBPRINT_DIRS.at(-1);

const CHAINS = [
  { name: "Thumbprint", dir: THUMBPRINT_DIR, dirs: THUMBPRINT_DIRS, maxSilenceMin: 40,
    head: async () => { const m = await (await fetch("https://admin.thumbprint.us/beacons")).json();
      const hs = Object.keys(m).map(Number); const h = Math.max(...hs); return { height: h, hashes: m }; } },
  { name: "Community", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, maxSilenceMin: null,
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
  { name: "Thumbprint RA", dir: THUMBPRINT_DIR, dirs: THUMBPRINT_DIRS, prefix: "ra-thumbprint", url: "https://admin.thumbprint.us/ra" },
  // Community tenants' RAs (SDK reconcilingAuthority, witnessed by community-tsa-witness).
  { name: "Keybox RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-keybox-store", url: "https://keybox.fyi/api/ledger/ra" },
  { name: "Informant RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-informant-stream-store", url: "https://informant.stream/api/ledger/ra" },
  { name: "Theoretical RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-shybrowser-demo-store", url: "https://search.theoretical.click/api/ledger/ra" },
  { name: "Book RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-book-com-voting", url: "https://book.com.co/api/ledger/voting/ra" },
  { name: "Yard RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-shylots-yard-voting", url: "https://yard.casa/api/ledger/voting/ra" },
  { name: "Vau RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-vau-money-voting", url: "https://vau.money/api/ledger/voting/ra" },
  { name: "Big Glom RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-bigglom-voting", url: "https://bigglom.com/api/ledger/voting/ra" },
  { name: "Scytale messenger RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-shychat-chat", url: "https://scytale.fyi/api/messenger/ledger/ra" },
  { name: "Keybox Mail RA", dir: COMMUNITY_DIR, dirs: COMMUNITY_DIRS, prefix: "ra-keybox-mail-mail", url: "https://keybox.fyi/api/mail/ledger/ra" },
];
const SPKI_MLDSA65 = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const sha = (parts) => { const h = crypto.createHash("sha256"); parts.forEach((p, i) => { if (i) h.update(Buffer.from([0])); h.update(String(p)); }); return h; };
const journalHead = (prev, e) => sha(["shyware-ra-journal-v1", prev, e.seq, e.kind, e.scope, e.submission_id, e.reason || "", e.at]).digest("hex");
const checkpointMessage = (c) => {
  const lines = Object.keys(c.scopes || {}).sort().map((s) => `${s}:${c.scopes[s].journal}:${c.scopes[s].store}\n`).join("");
  return sha([c.v, c.tenant, c.seq, c.head, c.at, lines, (c.mismatches || []).length, ...(c.v === "shyware-ra-checkpoint-v2" ? [c.archived_seq] : [])]).digest();
};
// An RA's journal lives off chain and outlasts a relaunch: its latest witnessed checkpoint is the
// highest across every folder of the chain's relaunches.
function latestRA(dirs, prefix) {
  const seqs = [].concat(...[].concat(dirs).filter((d) => fs.existsSync(d)).map((d) =>
    fs.readdirSync(d).map((f) => f.startsWith(prefix + "-seq") && f.match(/^ra-.+-seq(\d+)\.json$/)).filter(Boolean).map((m) => [d, m])));
  if (!seqs.length) return null;
  const [d, best] = seqs.sort((a, b) => Number(b[1][1]) - Number(a[1][1]))[0];
  return JSON.parse(fs.readFileSync(path.join(d, best[0]), "utf8"));
}
for (const r of RAS) {
  let c;
  try { c = await (await fetch(`${r.url}/checkpoint`)).json(); } catch (e) { problems.push(`${r.name}: checkpoint unreachable (${e.message})`); continue; }
  const w = latestRA(r.dirs || r.dir, r.prefix);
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
const BUNDLE_WITNESS_DIR = COMMUNITY_DIR;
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
  const witnessed = COMMUNITY_DIRS.some((d) => fs.existsSync(path.join(d, `bundle-${hostLabel(origin)}-${m.root.slice(0, 16)}.json`)));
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
for (const c of CHAINS) for (const dir of c.dirs || [c.dir]) {
  if (!fs.existsSync(dir)) continue;
  for (const f of fs.readdirSync(dir).filter((f) => f.startsWith("ALERT-"))) {
    const n = resolution(dir, f);
    if (n) console.log(`${c.name}: ${f} resolved (${n.served_code_differed ? "served code differed; " : ""}${n.fix.slice(0, 80)})`);
    else alerts.push(`${c.name}: witness raised ${f}`);
  }
}
problems.push(...alerts);
if (problems.length) { for (const p of problems) console.error("PROBLEM:", p); process.exit(1); }
console.log("all chains agree with their witnessed heads; every web bundle is the one built and witnessed");
