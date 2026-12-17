/* Tinab skin: copy button and human/agent toggle. No framework. */
(function () {
  document.querySelectorAll("[data-copy]").forEach(function (b) {
    var label = b.getAttribute("data-label") || "Copier";
    var done = b.getAttribute("data-done") || "Copié ✓";
    b.onclick = function () {
      var pre = b.closest(".code").querySelector("pre");
      var text = pre ? pre.innerText : "";
      var finish = function () {
        b.textContent = done;
        setTimeout(function () { b.textContent = label; }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(finish, finish);
      } else {
        finish();
      }
    };
  });

  document.querySelectorAll(".aud button").forEach(function (b) {
    b.onclick = function () {
      b.parentNode.querySelectorAll("button").forEach(function (x) {
        x.setAttribute("aria-pressed", x === b ? "true" : "false");
      });
      document.querySelectorAll("[data-aud]").forEach(function (p) {
        p.hidden = p.dataset.aud !== b.dataset.a;
      });
    };
  });

  var deck = document.querySelector("[data-demo-deck]");
  var views = document.querySelector("[data-demo-views]");
  var list = views ? views.parentElement.querySelector("[data-demo-list]") : null;
  if (deck && list && views) {
    var cards = Array.prototype.slice.call(deck.querySelectorAll("[data-deck-card]"));
    var hiddenMap = {};
    var hiddenAt = {};
    try { hiddenMap = JSON.parse(sessionStorage.getItem("tinab-demo-hidden") || "{}"); } catch (err) { hiddenMap = {}; }
    try { hiddenAt = JSON.parse(sessionStorage.getItem("tinab-demo-hidden-at") || "{}"); } catch (err) { hiddenAt = {}; }
    var undoId = sessionStorage.getItem("tinab-demo-undo") || "";
    var feedMode = (document.querySelector("[data-feed-tabs]") || {}).getAttribute
      ? document.querySelector("[data-feed-tabs]").getAttribute("data-initial") || "open"
      : "open";
    var pending = "";
    function persist() {
      sessionStorage.setItem("tinab-demo-hidden", JSON.stringify(hiddenMap));
      sessionStorage.setItem("tinab-demo-hidden-at", JSON.stringify(hiddenAt));
      if (undoId) sessionStorage.setItem("tinab-demo-undo", undoId);
      else sessionStorage.removeItem("tinab-demo-undo");
    }
    function applyFeed() {
      var tabs = document.querySelector("[data-feed-tabs]");
      if (tabs) {
        tabs.querySelectorAll("[data-feed]").forEach(function (b) {
          b.setAttribute("aria-pressed", b.getAttribute("data-feed") === feedMode ? "true" : "false");
        });
      }
      document.querySelectorAll("[data-claim]").forEach(function (el) {
        if (el.hasAttribute("data-deck-card")) return;
        var id = el.getAttribute("data-id");
        var topic = el.getAttribute("data-topic") || "";
        var mark = hiddenMap[id] || "";
        var show = false;
        if (feedMode === "ignored") show = mark === "disregard";
        else if (feedMode === "replies") show = mark === "agree";
        else if (feedMode === "all") show = mark !== "agree" && mark !== "disregard";
        else show = mark !== "agree" && mark !== "disregard" && topic !== "political";
        el.hidden = !show;
      });
      var box = tabs && tabs.parentNode ? tabs.parentNode.querySelector(".cards") : null;
      if (box && (feedMode === "ignored" || feedMode === "replies")) {
        var nodes = Array.prototype.slice.call(box.querySelectorAll("[data-claim]"));
        nodes.sort(function (a, b) {
          return (hiddenAt[b.getAttribute("data-id")] || 0) - (hiddenAt[a.getAttribute("data-id")] || 0);
        });
        nodes.forEach(function (node) { box.appendChild(node); });
      }
    }
    function inFeed(card) {
      var id = card.getAttribute("data-id");
      var topic = card.getAttribute("data-topic") || "";
      var mark = hiddenMap[id] || "";
      if (feedMode === "ignored") return mark === "disregard";
      if (feedMode === "replies") return mark === "agree";
      if (mark === "agree" || mark === "disregard") return false;
      if (feedMode !== "all" && topic === "political") return false;
      return true;
    }
    function remaining() {
      var list = cards.filter(inFeed);
      if (feedMode === "ignored" || feedMode === "replies") {
        list.sort(function (a, b) {
          return (hiddenAt[b.getAttribute("data-id")] || 0) - (hiddenAt[a.getAttribute("data-id")] || 0);
        });
      }
      return list.map(function (c) { return c.getAttribute("data-id"); });
    }
    function paint() {
      var left = remaining();
      var count = deck.querySelector("[data-deck-count]");
      var empty = deck.querySelector("[data-deck-empty]");
      var stage = deck.querySelector("[data-deck-stage]");
      var actions = deck.querySelector("[data-deck-actions]");
      var n = left.length;
      if (count) count.textContent = n + " " + (n === 1 ? deck.getAttribute("data-one") : deck.getAttribute("data-many"));
      cards.forEach(function (c) {
        var on = left[0] === c.getAttribute("data-id");
        c.hidden = !on;
        if (on) {
          c.style.transition = "";
          c.style.transform = "";
          var stamp = c.querySelector("[data-stamp]");
          if (stamp) { stamp.hidden = true; stamp.textContent = ""; }
        }
      });
      if (empty) {
        empty.hidden = n !== 0;
        empty.textContent = deck.getAttribute("data-empty") || "";
      }
      if (stage) stage.hidden = n === 0;
      if (actions) actions.hidden = n === 0 && !pending;
      var leftBtn = deck.querySelector("[data-deck-left]");
      var rightBtn = deck.querySelector("[data-deck-right]");
      if (leftBtn) leftBtn.hidden = !!pending;
      if (rightBtn) rightBtn.hidden = !!pending;
      var review = deck.querySelector("[data-deck-review]");
      var ignoredLeft = Object.keys(hiddenMap).filter(function (id) { return hiddenMap[id] === "disregard"; });
      if (review) review.hidden = !(n === 0 && feedMode === "open" && ignoredLeft.length);
      var undoBtn = deck.querySelector("[data-deck-undo]");
      if (undoBtn) undoBtn.hidden = !undoId || hiddenMap[undoId] === "agree";
      var fin = deck.querySelector("[data-deck-final]");
      var ok = deck.querySelector("[data-deck-confirm]");
      var back = deck.querySelector("[data-deck-back]");
      if (fin) {
        fin.hidden = !pending;
        fin.textContent = pending ? (deck.getAttribute("data-final") || "") : "";
      }
      if (ok) ok.hidden = !pending;
      if (back) back.hidden = !pending;
      var open = deck.querySelector("[data-deck-open]");
      if (open) {
        var cur = left[0] ? deck.querySelector('[data-deck-card][data-id="' + left[0] + '"]') : null;
        open.hidden = !cur;
        if (cur) open.setAttribute("href", cur.getAttribute("data-href") || "#");
      }
    }
    function dismiss(id, dir) {
      if (!id || hiddenMap[id]) return;
      var card = deck.querySelector('[data-deck-card][data-id="' + id + '"]');
      if (!card) return;
      var stamp = card.querySelector("[data-stamp]");
      if (stamp) {
        stamp.hidden = false;
        stamp.textContent = dir > 0 ? deck.getAttribute("data-agree") : deck.getAttribute("data-ignore");
        stamp.style.color = dir > 0 ? "#047857" : "#6B6475";
      }
      card.style.transition = "transform .22s ease";
      card.style.transform = "translateX(" + (dir * 120) + "%) rotate(" + (dir * 12) + "deg)";
      window.setTimeout(function () {
        hiddenMap[id] = dir > 0 ? "agree" : "disregard";
        hiddenAt[id] = Date.now();
        undoId = dir > 0 ? "" : id;
        pending = "";
        persist();
        applyFeed();
        paint();
      }, 220);
    }
    function askAgree(id) {
      if (!id || hiddenMap[id]) return;
      pending = id;
      var card = deck.querySelector('[data-deck-card][data-id="' + id + '"]');
      if (card) {
        card.style.transition = "transform .18s ease";
        card.style.transform = "";
      }
      paint();
    }
    function current() { return remaining()[0] || ""; }
    deck.querySelector("[data-deck-left]").onclick = function () { pending = ""; dismiss(current(), -1); };
    deck.querySelector("[data-deck-right]").onclick = function () { askAgree(current()); };
    var confirmBtn = deck.querySelector("[data-deck-confirm]");
    if (confirmBtn) confirmBtn.onclick = function () {
      var id = pending;
      pending = "";
      dismiss(id, 1);
    };
    var backBtn = deck.querySelector("[data-deck-back]");
    if (backBtn) backBtn.onclick = function () {
      pending = "";
      paint();
    };
    var reviewBtn = deck.querySelector("[data-deck-review]");
    if (reviewBtn) reviewBtn.onclick = function () {
      feedMode = "ignored";
      pending = "";
      applyFeed();
      paint();
    };
    document.querySelectorAll("[data-feed]").forEach(function (b) {
      b.onclick = function () {
        feedMode = b.getAttribute("data-feed") || "open";
        pending = "";
        applyFeed();
        paint();
      };
    });
    deck.querySelector("[data-deck-undo]").onclick = function () {
      if (!undoId) return;
      delete hiddenMap[undoId];
      delete hiddenAt[undoId];
      undoId = "";
      persist();
      applyFeed();
      paint();
    };
    cards.forEach(function (card) {
      var startX = 0;
      var dx = 0;
      var tracking = false;
      card.addEventListener("pointerdown", function (e) {
        if (e.target && e.target.closest && e.target.closest("a,button")) return;
        tracking = true;
        startX = e.clientX;
        dx = 0;
        try { card.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      });
      card.addEventListener("pointermove", function (e) {
        if (!tracking) return;
        dx = e.clientX - startX;
        card.style.transition = "none";
        card.style.transform = "translateX(" + dx + "px) rotate(" + (dx / 40) + "deg)";
        var stamp = card.querySelector("[data-stamp]");
        if (!stamp) return;
        if (dx > 24) {
          stamp.hidden = false;
          stamp.textContent = deck.getAttribute("data-agree");
          stamp.style.color = "#047857";
        } else if (dx < -24) {
          stamp.hidden = false;
          stamp.textContent = deck.getAttribute("data-ignore");
          stamp.style.color = "#6B6475";
        } else {
          stamp.hidden = true;
        }
      });
      function endDrag() {
        if (!tracking) return;
        tracking = false;
        var id = card.getAttribute("data-id");
        if (dx > 96) askAgree(id);
        else if (dx < -96) dismiss(id, -1);
        else if (Math.abs(dx) < 12) {
          var href = card.getAttribute("data-href");
          if (href) window.location.href = href;
        } else {
          card.style.transition = "transform .18s ease";
          card.style.transform = "";
          var stamp = card.querySelector("[data-stamp]");
          if (stamp) stamp.hidden = true;
        }
      }
      card.addEventListener("pointerup", endDrag);
      card.addEventListener("pointercancel", endDrag);
    });
    document.addEventListener("keydown", function (e) {
      if (deck.hidden) return;
      var tag = (e.target && e.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "ArrowRight") { e.preventDefault(); askAgree(current()); }
      if (e.key === "ArrowLeft") { e.preventDefault(); dismiss(current(), -1); }
    });
    function setView(mode) {
      sessionStorage.setItem("tinab-demo-view", mode);
      list.hidden = mode !== "list";
      deck.hidden = mode !== "cards";
      views.querySelectorAll("button").forEach(function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-view") === mode ? "true" : "false");
      });
      if (mode === "cards") paint();
    }
    views.querySelectorAll("button").forEach(function (b) {
      b.onclick = function () { setView(b.getAttribute("data-view") || "list"); };
    });
    setView(sessionStorage.getItem("tinab-demo-view") || "list");
    applyFeed();
  }
})();
