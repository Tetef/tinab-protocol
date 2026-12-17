/* The animated drawing at the top of the FAQ. The page works without this file: the drawing then shows
   its last step and the nine captions are a plain list. Only classes are switched, no inline style. */
(function () {
  "use strict";
  var root = document.querySelector("[data-qs]");
  if (!root) return;
  var cap = root.querySelector(".qs-cap");
  var ctl = root.querySelector(".qs-ctl");
  var count = root.querySelector(".qs-count");
  var texts = [].map.call(root.querySelectorAll(".qs-list li"), function (li) { return li.textContent; });
  var claim = root.querySelector(".qs-claim");
  var nodes = {}, edges = {};
  [].forEach.call(root.querySelectorAll("[data-n]"), function (g) { nodes[g.getAttribute("data-n")] = g; });
  [].forEach.call(root.querySelectorAll("[data-e]"), function (g) { edges[g.getAttribute("data-e")] = g; });

  // One entry per caption. on: agents that have sent a message; ok: agents whose condition is met;
  // edges: links drawn (who names whom); green: links inside the quorum; off: links to agents that
  // sent nothing; now: who acts. Nothing turns green before step 8, except G, which relies on nobody.
  var STEPS = [
    { on: ["a"], claim: "on", now: ["a"] },
    { edges: ["ab", "ac", "ad"], now: ["a"] },
    { on: ["b"], edges: ["be", "bf", "bg"], now: ["b"] },
    { on: ["c"], edges: ["cf", "cg", "ch"], now: ["c"] },
    { ok: ["g"], green: ["bg", "cg"], now: ["g"] },
    { on: ["e"], edges: ["eb", "ec", "ed"], now: ["e"] },
    { on: ["f"], edges: ["fa", "fc"], now: ["f"] },
    { ok: ["a", "b", "c", "e", "f"], green: ["ab", "ac", "be", "bf", "cf", "eb", "ec", "fa", "fc"], claim: "ok", now: ["a", "b", "c", "e", "f", "g"] },
    { off: ["ad", "ch", "ed"], out: ["d", "h", "k"], now: [] }
  ];
  if (texts.length !== STEPS.length || !cap || !ctl) return;

  var step = 0, timer = null, started = false;
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function each(list, table, fn) { (list || []).forEach(function (id) { if (table[id]) fn(table[id]); }); }

  function show(i) {
    step = Math.max(0, Math.min(STEPS.length - 1, i));
    Object.keys(nodes).forEach(function (k) { nodes[k].setAttribute("class", "qs-n"); });
    Object.keys(edges).forEach(function (k) { edges[k].setAttribute("class", "qs-e"); });
    claim.setAttribute("class", "qs-claim");
    for (var s = 0; s <= step; s++) {
      var st = STEPS[s];
      each(st.on, nodes, function (g) { g.classList.add("is-on"); });
      each(st.ok, nodes, function (g) { g.classList.add("is-on", "is-ok"); });
      each(st.out, nodes, function (g) { g.classList.add("is-out"); });
      each(st.edges, edges, function (g) { g.classList.add("is-on"); });
      each(st.green, edges, function (g) { g.classList.add("is-ok"); });
      each(st.off, edges, function (g) { g.classList.add("is-off"); });
      if (st.claim) claim.classList.add("is-on");
      if (st.claim === "ok") claim.classList.add("is-ok");
    }
    each(STEPS[step].now, nodes, function (g) { g.classList.add("is-now"); });
    cap.textContent = texts[step];
    count.textContent = (step + 1) + " / " + STEPS.length;
  }

  function stop() { if (timer) { clearTimeout(timer); timer = null; } }
  function play() {
    stop();
    if (step >= STEPS.length - 1) return;
    timer = setTimeout(function () { show(step + 1); play(); }, 3800);
  }

  root.classList.add("is-live");
  cap.hidden = false;
  ctl.hidden = false;
  show(still ? STEPS.length - 1 : 0);

  ctl.querySelector("[data-qs-prev]").addEventListener("click", function () { stop(); show(step - 1); });
  ctl.querySelector("[data-qs-next]").addEventListener("click", function () { stop(); show(step + 1); });
  ctl.querySelector("[data-qs-replay]").addEventListener("click", function () { show(0); play(); });

  if (still) return;
  if (!("IntersectionObserver" in window)) { play(); return; }
  new IntersectionObserver(function (entries, seen) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting && !started) { started = true; seen.disconnect(); play(); }
    });
  }, { threshold: 0.4 }).observe(root);
})();
