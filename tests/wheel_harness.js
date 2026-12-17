// Exercise wheel() from home.js with a stub page: no browser on this machine.
const fs = require("fs");
const src = fs.readFileSync(process.argv[2], "utf8");
const body = src.slice(src.indexOf("  function wheel(root, still) {"), src.indexOf("  if (document.readyState"));
const REAL = +process.argv[3] || 73, ROW = +process.argv[4] || 43.2;   // fractional rows, as on a real screen
let now = 0, rafQ = [], timers = [], tid = 0;
const kids = [];
const mkItem = (text) => {
  const cls = new Set();
  const it = { text, style: {}, _attrs: {}, classList: { toggle: (c, on) => on ? cls.add(c) : cls.delete(c), remove: (c) => cls.delete(c), add: (c) => cls.add(c), has: (c) => cls.has(c) },
    cloneNode() { const c = mkItem(text); c.clone = true; return c; }, setAttribute(k, v) { this._attrs[k] = v; },
    getBoundingClientRect() { return { height: ROW, top: kids.indexOf(it) * ROW - root.scrollTop }; } };
  return it;
};
for (let i = 0; i < REAL; i++) kids.push(mkItem("use" + i));
const list = { children: kids, appendChild: (n) => kids.push(n),
  insertBefore: (n, ref) => { const at = ref ? kids.indexOf(ref) : kids.length; kids.splice(at, 0, ...(n.frag || [n])); }, get firstChild() { return kids[0]; } };
const handlers = {}, rootCls = new Set();
let top = 0;
const root = { get scrollTop() { return top; }, set scrollTop(v) { top = Math.max(0, Math.min(v, (kids.length - 1) * ROW)); },   // a real box clamps
  querySelector: () => list, addEventListener: (ev, fn) => { handlers[ev] = fn; }, classList: { add: (c) => rootCls.add(c), remove: (c) => rootCls.delete(c) } };
const sandbox = {
  window: { addEventListener() {} },
  document: { fonts: null, createDocumentFragment: () => { const f = { frag: [], appendChild: (n) => f.frag.push(n) }; return f; } },
  requestAnimationFrame: (fn) => { rafQ.push(fn); return rafQ.length; }, cancelAnimationFrame: () => { rafQ = []; },
  setTimeout: (fn, ms) => { timers.push({ id: ++tid, at: now + ms, fn }); return tid; }, clearTimeout: (id) => { timers = timers.filter((t) => t.id !== id); },
  Date: { now: () => now + 10000 }, Math, Array,
};
const wheel = new Function(...Object.keys(sandbox), body + "\nreturn wheel;")(...Object.values(sandbox));
const assert = (ok, msg) => { if (!ok) { console.error("FAIL " + msg); process.exit(1); } };
const index = () => Math.round(root.scrollTop / ROW);
const centred = () => kids[index()];
const lit = () => kids.filter((k) => k.classList.has("on"));
const atRest = () => Math.abs(root.scrollTop / ROW - index()) < 1e-6;
const inMiddle = () => index() >= REAL && index() < 2 * REAL;
function tickTime(ms, each) {                 // virtual time, 16 ms frames
  const end = now + ms;
  while (now < end) {
    now += 16;
    const due = timers.filter((t) => t.at <= now); timers = timers.filter((t) => t.at > now); due.forEach((t) => t.fn());
    const q = rafQ; rafQ = []; q.forEach((fn) => fn(now));
    if (each) each();
  }
}
wheel(root, false);
assert(kids.length === 3 * REAL, "one whole copy before and one after");
assert(kids.filter((k) => !k.clone).length === REAL && kids.filter((k) => k.clone).every((k) => k._attrs["aria-hidden"] === "true"), "copies are hidden from screen readers");
assert(centred().text === "use0" && inMiddle() && lit().length === 1 && lit()[0].text === "use0", "starts on the first use, in the middle copy");
assert(rootCls.has("is-auto"), "runs by itself");

// 1. By itself: three full turns, in order, never near an end.
let seq = ["use0"], lo = 1e9, hi = 0;
tickTime((520 + 1050) * (3 * REAL + 4), () => {
  lo = Math.min(lo, root.scrollTop / ROW); hi = Math.max(hi, root.scrollTop / ROW);
  if (!rafQ.length && atRest()) {
    const c = centred();
    if (seq[seq.length - 1] !== c.text) seq.push(c.text);
    assert(inMiddle(), "rests in the middle copy (" + index() + ")");
    assert(kids[index() - 2] && kids[index() + 2], "two lines above and two below at rest");
    assert(lit().length === 1 && lit()[0].text === c.text, "one highlighted use, the one on the reading line");
  }
});
for (let i = 1; i < seq.length; i++) assert(seq[i] === "use" + ((+seq[i - 1].slice(3) + 1) % REAL), "order kept at " + seq[i - 1] + " -> " + seq[i]);
assert(seq.length > 3 * REAL, "went round three times: " + seq.length);
assert(lo > REAL - 1 && hi < 2 * REAL + 1.2, "never drifts out of the middle copy: " + lo.toFixed(2) + ".." + hi.toFixed(2));

// 2. By hand: the pointer comes in, it holds; turned upwards past the first use, it goes on with the last ones.
handlers.pointerenter();
const held = root.scrollTop; tickTime(4000);
assert(root.scrollTop === held && !rootCls.has("is-auto"), "holds while the pointer is on it");
function drag(rows, stepRows) {               // a hand-made scroll: small moves, a scroll event after each
  const n = Math.abs(Math.round(rows / stepRows));
  let seen = [];
  for (let i = 0; i < n; i++) {
    root.scrollTop = root.scrollTop + Math.sign(rows) * stepRows * ROW;
    handlers.scroll(); tickTime(16);
    assert(root.scrollTop > 0 && root.scrollTop < (kids.length - 1) * ROW, "the hand never reaches an end");
    seen.push(centred().text);
  }
  return seen;
}
root.scrollTop = REAL * ROW; handlers.scroll(); tickTime(400);          // on use0
let up = drag(-(2 * REAL + 10), 1);                                      // more than two full turns upwards, in one go
for (let i = 1; i < up.length; i++) assert(up[i] === "use" + ((+up[i - 1].slice(3) - 1 + REAL) % REAL), "upwards order kept at " + up[i - 1] + " -> " + up[i]);
tickTime(400); assert(inMiddle() && atRest(), "back in the middle copy once the hand stops (" + index() + ")");
const shown = centred().text;
let dn = drag(3 * REAL + 7, 1);                                           // three turns downwards
for (let i = 1; i < dn.length; i++) assert(dn[i] === "use" + ((+dn[i - 1].slice(3) + 1) % REAL), "downwards order kept at " + dn[i - 1] + " -> " + dn[i]);
tickTime(400); assert(inMiddle(), "back in the middle copy again");
assert(centred().text === "use" + ((+shown.slice(3) + 3 * REAL + 7) % REAL), "the hand lands where it should");
drag(-(REAL * 0.9), 6); tickTime(400); assert(inMiddle(), "a fast flick stays inside too");

// 3. A finger: no jump while it is down, recentred after it lifts.
handlers.touchstart(); root.scrollTop = (REAL - 5) * ROW; handlers.scroll(); tickTime(1000);
assert(index() === REAL - 5, "no jump under a resting finger");
const under = centred().text; handlers.touchend(); tickTime(300);
assert(inMiddle() && centred().text === under, "recentred on the same use after the finger lifts");

// 4. The pointer leaves: it starts again from where it is.
handlers.pointerleave(); const n0 = centred().text; tickTime(6000);
assert(rootCls.has("is-auto") && centred().text !== n0 && inMiddle(), "resumes after the pointer leaves");
console.log("ok: " + REAL + " uses, row " + ROW + "px: " + (seq.length - 1) + " automatic steps in order over three turns, by hand " + up.length + " rows up and " + dn.length + " down without an end, finger and resume fine");
