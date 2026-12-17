/* Tinab home: the logo is a mesh that settles vertex by vertex, and a sentence whose end turns. No dependency. */
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var STEP = 170;   // ms between two waves inside a letter
  var STAGGER = 450; // ms between the starts of two letters
  // The real Tinab logo as graphs: for each letter, vertices v, edges e, first vertices to settle s
  // (the letter i has two parts, so two starts). Extracted from static/brand/tinab.svg.
  var LETTERS = [{"v":[[360.1,312.6],[366.1,307.5],[372.9,312.6],[372.9,301.5],[350.0,382.4],[350.0,391.2],[339.9,383.5],[367.5,291.3],[361.9,294.1],[354.2,291.6],[367.5,299.0],[372.9,291.3],[334.1,389.0],[328.3,391.2],[328.4,384.6],[317.2,302.5],[313.3,312.6],[310.2,305.3],[305.9,302.5],[305.9,291.3],[311.6,295.7],[328.4,378.2],[330.0,308.1],[321.1,312.4],[322.1,305.4],[322.2,296.8],[324.9,291.3],[329.7,300.2],[345.9,295.5],[355.6,298.4],[337.6,299.7],[337.7,360.3],[339.3,352.5],[345.1,355.4],[328.4,354.0],[328.3,347.1],[331.9,360.4],[338.8,366.6],[328.5,367.8],[334.2,375.4],[342.4,375.6],[335.1,345.2],[337.6,337.9],[343.9,342.9],[340.1,332.3],[334.2,330.6],[337.6,325.2],[342.6,321.3],[334.9,316.6],[342.6,314.6],[338.2,309.0],[343.8,306.1],[347.7,301.7],[328.3,336.8],[345.5,364.8],[328.4,312.5],[328.4,321.7],[345.1,332.3],[349.9,312.6],[361.1,302.4],[354.2,307.4],[328.4,328.7],[346.9,348.6],[350.0,321.9],[340.5,291.3],[333.4,291.6],[314.5,291.4],[349.8,371.2],[349.9,329.9],[305.6,312.6],[337.7,391.3],[349.9,355.4],[349.9,339.2]],"e":[[0,1],[0,2],[0,58],[0,59],[0,60],[1,2],[1,3],[1,10],[1,59],[2,3],[3,10],[3,11],[4,5],[4,6],[4,40],[4,67],[5,6],[5,70],[6,12],[6,21],[6,39],[6,40],[6,70],[7,8],[7,9],[7,10],[7,11],[8,9],[8,10],[8,29],[8,59],[9,28],[9,29],[9,64],[10,11],[10,59],[12,13],[12,14],[12,21],[12,70],[13,14],[13,70],[14,21],[15,16],[15,17],[15,20],[15,24],[15,25],[16,17],[16,23],[16,24],[16,69],[17,18],[17,20],[17,69],[18,19],[18,20],[18,69],[19,20],[19,66],[20,25],[20,66],[21,38],[21,39],[22,23],[22,24],[22,27],[22,30],[22,48],[22,50],[22,55],[23,24],[23,55],[24,25],[24,27],[25,26],[25,27],[25,66],[26,27],[26,65],[26,66],[27,30],[27,65],[28,29],[28,30],[28,52],[28,64],[29,52],[29,59],[29,60],[30,50],[30,51],[30,52],[30,64],[30,65],[31,32],[31,33],[31,36],[31,37],[31,54],[32,33],[32,34],[32,35],[32,36],[32,41],[32,43],[32,62],[33,54],[33,62],[33,71],[34,35],[34,36],[34,38],[35,41],[35,53],[36,37],[36,38],[37,38],[37,39],[37,40],[37,54],[38,39],[39,40],[40,54],[40,67],[41,42],[41,43],[41,53],[42,43],[42,44],[42,45],[42,53],[43,44],[43,57],[43,62],[43,72],[44,45],[44,46],[44,47],[44,57],[45,46],[45,53],[45,56],[45,61],[46,47],[46,48],[46,56],[47,48],[47,49],[47,57],[47,63],[47,68],[48,49],[48,50],[48,55],[48,56],[49,50],[49,51],[49,58],[49,63],[50,51],[51,52],[51,58],[52,58],[52,60],[53,61],[54,67],[54,71],[55,56],[56,61],[57,68],[57,72],[58,60],[58,63],[59,60],[62,71],[62,72],[63,68],[64,65],[67,71],[68,72],[71,72]],"s":[46]},{"v":[[400.5,336.5],[400.5,325.9],[410.4,325.9],[420.0,347.4],[419.9,358.7],[409.0,351.7],[400.5,347.4],[408.8,339.4],[409.7,382.1],[400.5,375.3],[407.8,367.0],[416.5,369.3],[419.9,334.7],[400.2,359.6],[400.4,391.2],[410.4,391.3],[419.9,381.3],[419.9,325.9],[419.9,391.1],[405.8,313.2],[412.6,305.9],[421.2,306.9],[415.4,313.2],[408.0,299.0],[418.8,293.2],[399.8,308.3],[422.0,299.0],[410.1,289.7],[402.5,292.4],[398.0,298.9]],"e":[[0,1],[0,2],[0,5],[0,6],[0,7],[1,2],[2,7],[2,12],[2,17],[3,4],[3,5],[3,7],[3,12],[4,5],[4,11],[4,16],[5,6],[5,7],[5,10],[5,11],[5,13],[6,13],[7,12],[8,9],[8,10],[8,11],[8,14],[8,15],[8,16],[9,10],[9,13],[9,14],[10,11],[10,13],[11,16],[12,17],[14,15],[15,16],[15,18],[16,18],[19,20],[19,22],[19,25],[20,21],[20,23],[20,24],[20,25],[21,22],[21,26],[23,24],[23,25],[23,27],[23,28],[23,29],[24,26],[24,27],[25,29],[27,28],[28,29]],"s":[5,23]},{"v":[[489.4,391.2],[496.1,386.7],[509.4,391.2],[483.2,333.3],[483.3,342.0],[475.4,342.0],[466.9,373.6],[466.9,391.2],[458.7,383.7],[447.3,391.3],[459.7,326.1],[466.9,325.9],[466.8,333.7],[509.1,368.5],[500.9,373.6],[500.9,358.8],[489.7,378.6],[489.6,357.7],[489.6,368.5],[509.2,354.8],[496.7,343.0],[447.3,325.8],[452.3,333.3],[447.4,341.7],[459.7,339.6],[457.0,352.2],[447.4,365.4],[456.4,368.5],[466.8,357.8],[469.1,348.2],[447.4,352.3],[447.4,378.6],[497.6,327.0],[488.6,349.3],[508.5,343.8],[504.4,333.9],[487.3,324.3],[477.0,326.7]],"e":[[0,1],[0,2],[0,16],[1,2],[1,14],[1,16],[2,13],[2,14],[3,4],[3,5],[3,12],[3,20],[3,32],[3,36],[3,37],[4,5],[4,20],[4,33],[5,12],[5,29],[6,7],[6,8],[6,27],[6,28],[7,8],[7,9],[8,9],[8,27],[8,31],[9,31],[10,11],[10,12],[10,21],[10,22],[10,24],[11,12],[12,24],[12,29],[12,37],[13,14],[13,15],[13,19],[14,15],[14,16],[14,18],[15,17],[15,18],[15,19],[15,20],[15,33],[15,34],[16,18],[17,18],[17,33],[19,34],[20,32],[20,33],[20,34],[20,35],[21,22],[21,23],[22,23],[22,24],[23,24],[23,25],[23,30],[24,25],[24,29],[25,26],[25,27],[25,28],[25,29],[25,30],[26,27],[26,30],[26,31],[27,28],[27,31],[28,29],[32,35],[32,36],[34,35],[36,37]],"s":[29]},{"v":[[596.5,391.4],[584.1,391.3],[584.2,380.0],[537.5,346.6],[543.5,335.4],[543.5,356.3],[603.6,376.4],[593.7,378.1],[593.7,367.2],[538.2,373.2],[535.7,361.4],[550.4,374.8],[557.0,384.1],[544.1,383.0],[551.0,335.4],[551.0,345.9],[553.7,327.1],[560.6,335.0],[572.0,325.8],[567.6,338.3],[581.2,332.0],[581.5,341.7],[584.1,335.0],[595.6,339.6],[578.0,377.4],[578.0,371.7],[569.5,374.8],[561.6,372.1],[571.1,344.2],[579.6,348.5],[561.6,347.3],[556.8,356.3],[557.1,365.2],[583.0,364.2],[583.2,355.0],[597.4,352.1],[549.7,362.9],[568.5,384.6],[595.7,326.1],[555.4,391.2],[603.6,362.9],[603.6,342.4],[563.3,324.6],[565.9,392.4],[576.3,389.1],[603.6,391.2],[584.1,326.2],[603.6,326.0]],"e":[[0,1],[0,2],[0,7],[0,45],[1,2],[2,7],[2,8],[2,24],[2,37],[2,44],[3,4],[3,5],[3,10],[4,5],[4,14],[4,15],[4,16],[5,9],[5,10],[5,15],[5,36],[6,7],[6,8],[6,40],[6,45],[7,8],[7,45],[8,24],[8,25],[8,33],[8,35],[8,40],[9,10],[9,11],[9,13],[9,36],[11,12],[11,13],[11,32],[11,36],[12,13],[12,26],[12,27],[12,32],[12,37],[12,39],[13,39],[14,15],[14,16],[14,17],[15,17],[15,19],[15,30],[15,31],[15,36],[16,17],[16,42],[17,18],[17,19],[17,42],[18,19],[18,20],[18,42],[19,20],[19,21],[19,28],[19,30],[20,21],[20,22],[21,22],[21,23],[21,28],[21,29],[21,35],[22,23],[22,38],[22,46],[23,35],[23,38],[23,41],[24,25],[24,26],[24,37],[25,26],[25,33],[26,27],[26,37],[27,32],[28,29],[28,30],[29,34],[29,35],[30,31],[31,32],[31,36],[32,36],[33,34],[33,35],[34,35],[35,40],[35,41],[37,39],[37,43],[37,44],[38,41],[38,46],[38,47],[39,43],[40,41],[41,47],[43,44]],"s":[34]},{"v":[[629.4,289.8],[637.2,289.7],[629.4,303.9],[687.4,384.2],[678.0,390.7],[678.1,380.6],[669.3,392.4],[665.0,382.0],[648.7,380.6],[648.8,391.2],[639.7,382.4],[648.8,289.7],[648.9,296.8],[636.6,373.0],[629.3,383.3],[629.4,367.0],[629.4,314.1],[638.2,299.3],[635.1,318.9],[677.0,339.6],[691.2,337.8],[683.8,352.3],[636.2,350.5],[637.1,333.2],[648.8,334.4],[654.6,346.1],[664.4,333.3],[664.4,344.2],[672.5,348.7],[683.8,362.1],[675.9,366.9],[676.4,357.1],[647.2,343.2],[649.7,354.8],[650.8,366.9],[641.6,362.1],[668.4,373.8],[658.3,373.8],[641.0,324.7],[640.9,312.9],[648.7,319.9],[648.8,309.4],[694.7,373.0],[696.1,348.6],[681.4,328.2],[654.2,386.1],[697.3,359.8],[670.5,324.7],[659.6,326.4],[629.4,334.9],[629.4,349.8],[638.1,391.3],[661.2,390.7],[629.4,391.3]],"e":[[0,1],[0,2],[1,2],[1,11],[1,12],[1,17],[2,16],[2,17],[3,4],[3,5],[3,42],[4,5],[4,6],[4,7],[5,7],[5,30],[5,36],[5,42],[6,7],[6,52],[7,36],[7,37],[7,45],[8,9],[8,10],[8,13],[8,34],[8,35],[8,37],[8,45],[9,10],[9,51],[10,13],[10,14],[10,51],[11,12],[12,17],[12,41],[13,14],[13,15],[13,35],[14,15],[14,51],[14,53],[15,22],[15,35],[15,50],[16,17],[16,18],[16,49],[17,18],[17,39],[17,41],[18,23],[18,38],[18,39],[18,49],[19,20],[19,21],[19,26],[19,27],[19,28],[19,44],[20,21],[20,43],[20,44],[21,28],[21,29],[21,31],[21,43],[22,23],[22,24],[22,32],[22,33],[22,35],[22,49],[22,50],[23,24],[23,38],[23,49],[24,26],[24,32],[24,38],[24,40],[24,48],[25,26],[25,27],[25,32],[25,33],[26,27],[26,32],[26,44],[26,47],[26,48],[27,28],[28,31],[29,30],[29,31],[29,42],[29,43],[29,46],[30,31],[30,36],[30,42],[32,33],[33,34],[33,35],[34,35],[34,37],[36,37],[37,45],[38,39],[38,40],[39,40],[39,41],[40,41],[42,46],[43,46],[44,47],[45,52],[47,48],[49,50],[51,53]],"s":[25]}];
  var VIEWBOX = "297.6 281.7 407.7 118.7";

  function el(name, attrs) {
    var node = document.createElementNS(NS, name);
    for (var k in attrs) node.setAttribute(k, attrs[k]);
    return node;
  }

  function build(svg) {
    svg.setAttribute("viewBox", VIEWBOX);
    return LETTERS.map(function (L) {
      var g = el("g", {});
      var edges = L.e.map(function (e) {
        var p = L.v[e[0]], q = L.v[e[1]];
        var line = el("line", { x1: p[0], y1: p[1], x2: q[0], y2: q[1], "class": "tn-edge" });
        g.appendChild(line);
        return { a: e[0], b: e[1], node: line };
      });
      var dots = L.v.map(function (p) {
        var c = el("circle", { cx: p[0], cy: p[1], r: 1.35, "class": "tn-dot" });
        g.appendChild(c);
        return c;
      });
      svg.appendChild(g);
      return { starts: L.s, dots: dots, edges: edges, count: L.v.length };
    });
  }

  function setState(node, state) { node.setAttribute("data-s", state); }

  function finish(letter) {
    letter.dots.forEach(function (d) { setState(d, "ok"); });
    letter.edges.forEach(function (e) { setState(e.node, "ok"); });
  }

  // One wave: every pending (orange) node settles (green), then opens its unseen neighbours (orange).
  function run(letter, delay, timers) {
    var state = [], i;
    for (i = 0; i < letter.count; i++) state.push(0); // 0 dark, 1 pending, 2 settled
    letter.dots.forEach(function (d) { setState(d, "off"); });
    letter.edges.forEach(function (e) { setState(e.node, "off"); });
    function wave() {
      var pending = [], k;
      for (k = 0; k < letter.count; k++) if (state[k] === 1) pending.push(k);
      if (!pending.length) return;
      pending.forEach(function (k) { state[k] = 2; setState(letter.dots[k], "ok"); });
      letter.edges.forEach(function (e) {
        var sa = state[e.a], sb = state[e.b];
        if (sa === 2 && sb === 2) { setState(e.node, "ok"); return; }
        if (sa === 2 && sb === 0) { state[e.b] = 1; setState(letter.dots[e.b], "wait"); setState(e.node, "wait"); }
        else if (sb === 2 && sa === 0) { state[e.a] = 1; setState(letter.dots[e.a], "wait"); setState(e.node, "wait"); }
        else if ((sa === 2 && sb === 1) || (sb === 2 && sa === 1)) { setState(e.node, "wait"); }
      });
      timers.push(setTimeout(wave, STEP));
    }
    timers.push(setTimeout(function () {
      letter.starts.forEach(function (k) { state[k] = 1; setState(letter.dots[k], "wait"); });
      timers.push(setTimeout(wave, STEP));
    }, delay));
  }

  function init() {
    var svg = document.getElementById("tn-logo");
    if (!svg) return;
    var letters = build(svg), timers = [];
    document.documentElement.classList.add("tn-js");
    // The small logo in the bar shows once the big one has left the screen.
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        document.body.classList.toggle("tn-past-hero", !entries[entries.length - 1].isIntersecting);
      }).observe(svg);
    } else document.body.classList.add("tn-past-hero");
    var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    function play() {
      timers.forEach(clearTimeout); timers = [];
      if (still) { letters.forEach(finish); return; }
      letters.forEach(function (L, i) { run(L, 400 + i * STAGGER, timers); });
    }
    play();
    svg.addEventListener("click", play);

    wheel(document.getElementById("tn-wheel"), still);
  }

  // The end of the sentence turns like a wheel: one use at a time, quick and with a little bounce.
  // The wheel is a native scroll area. While nobody touches it, we drive its scroll position;
  // as soon as a pointer, a finger or the keyboard is on it, the reader drives and we wait.
  function wheel(root, still) {
    if (!root) return;
    var list = root.querySelector("ul");
    var real = list ? list.children.length : 0;
    if (!real) return;
    var MOVE = 520, REST = 1050, i;
    var first = Array.prototype.slice.call(list.children);
    function ghost(li) { var copy = li.cloneNode(true); copy.setAttribute("aria-hidden", "true"); return copy; }

    // A full circle: one whole copy of the list before it and one after. Whenever the wheel
    // comes to rest outside the middle copy it jumps by exactly one turn, onto the same use:
    // nothing moves on screen, there is always a line above and a line below, and no end is
    // ever reached, whichever way it is turned.
    var before = document.createDocumentFragment();
    for (i = 0; i < real; i++) before.appendChild(ghost(first[i]));
    for (i = 0; i < real; i++) list.appendChild(ghost(first[i]));
    list.insertBefore(before, list.firstChild);

    var items = list.children, row = 1, turn = real;   // turn: the height of one copy, in pixels
    var inside = false, down = false, seen = true, frame = 0, timer = 0, idle = 0, lastTouch = 0;

    function size() {
      var one = items[0].getBoundingClientRect(), next = items[real].getBoundingClientRect();
      turn = (next.top - one.top) || one.height * real || turn;
      row = turn / real;
    }

    // Row height in pixels; keeps the same use on the reading line when the size changes.
    function measure() {
      var at = Math.round(root.scrollTop / row);
      size();
      root.scrollTop = at * row;
    }

    // Back into the middle copy. `slack` is how far out the wheel may drift before the jump:
    // none at rest, most of a turn while a finger or a mouse wheel is still moving it.
    function recentre(slack) {
      var top = root.scrollTop, half = row / 2;   // half a row: the use nearest the reading line decides
      if (top < turn - half - slack) root.scrollTop = top + turn;
      else if (top >= 2 * turn - half + slack) root.scrollTop = top - turn;
    }

    // Each use fades, shrinks and drifts a little as it leaves the reading line.
    function paint() {
      var pos = root.scrollTop / row;
      for (var k = 0; k < items.length; k++) {
        var li = items[k], d = Math.abs(k - pos);
        if (d > 3.5) {
          if (li._lit) { li.style.opacity = ""; li.style.transform = ""; li.classList.remove("on"); li._lit = false; }
          continue;
        }
        li._lit = true;
        li.style.opacity = Math.max(0.08, 1 - d * 0.46).toFixed(3);
        li.style.transform = "translateX(" + (d * d * 0.22).toFixed(3) + "em) scale(" + (1 - Math.min(d, 3) * 0.06).toFixed(3) + ")";
        li.classList.toggle("on", d < 0.5);
      }
    }

    function ease(p) { var c = 1.35, q = p - 1; return 1 + (c + 1) * q * q * q + c * q * q; } // overshoots, then settles

    function stop() { if (frame) cancelAnimationFrame(frame); frame = 0; clearTimeout(timer); timer = 0; }

    function step() {
      recentre(0);
      var from = Math.round(root.scrollTop / row);
      var a = from * row, b = a + row, t0 = 0;
      function tick(t) {
        if (!t0) t0 = t;
        var p = Math.min(1, (t - t0) / MOVE);
        root.scrollTop = a + (b - a) * ease(p);
        paint();
        if (p < 1) { frame = requestAnimationFrame(tick); return; }
        frame = 0;
        recentre(0);
        paint();
        timer = setTimeout(step, REST);
      }
      frame = requestAnimationFrame(tick);
    }

    function auto() {
      stop();
      if (still || inside || !seen) return;
      if (Date.now() - lastTouch < 1400) { timer = setTimeout(auto, 500); return; } // let a flick finish
      root.classList.add("is-auto");
      timer = setTimeout(step, REST);
    }

    // Once the wheel has stopped moving by hand, put it back in the middle copy.
    function settle() {
      clearTimeout(idle);
      idle = setTimeout(function () {
        if (frame || down) return;
        recentre(0);
        paint();
      }, 160);
    }

    function hold() { inside = true; stop(); root.classList.remove("is-auto"); }
    function release() { inside = false; lastTouch = Date.now(); settle(); auto(); }

    root.addEventListener("pointerenter", hold);
    root.addEventListener("pointerleave", release);
    root.addEventListener("focus", hold);
    root.addEventListener("blur", release);
    root.addEventListener("touchstart", function () { down = true; hold(); }, { passive: true });
    root.addEventListener("touchend", function () { down = false; release(); }, { passive: true });
    root.addEventListener("touchcancel", function () { down = false; release(); }, { passive: true });
    root.addEventListener("scroll", function () {
      if (frame) return;              // our own motion paints itself
      lastTouch = Date.now();
      recentre(turn * 0.7);           // one long flick never reaches an end either
      requestAnimationFrame(paint);
      settle();
    }, { passive: true });
    window.addEventListener("resize", function () { measure(); paint(); });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { measure(); paint(); });
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        seen = entries[entries.length - 1].isIntersecting;
        if (seen) auto(); else stop();
      }, { threshold: 0.2 }).observe(root);
    }

    size();
    root.scrollTop = turn;            // the first use of the middle copy on the reading line
    paint();
    auto();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
