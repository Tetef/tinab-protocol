/* The page a guest opens from its link. The code of the link is after the "#": the browser never
   sends that part, so it is read here and sent in the body of each call. No framework. */
(function () {
  var root = document.getElementById("guest");
  if (!root) { return; }
  var api = root.getAttribute("data-api");
  var token = (window.location.hash || "").replace(/^#/, "").trim();
  var list = document.getElementById("guest-requests");
  var msg = document.getElementById("guest-msg");
  var keyBox = document.getElementById("guest-key");
  var keyNote = document.getElementById("guest-key-note");
  var keyOut = document.getElementById("guest-key-out");

  function t(name) { return root.getAttribute("data-t-" + name) || ""; }
  function say(text) { msg.textContent = text; msg.hidden = !text; }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text) { node.textContent = text; }
    return node;
  }

  // The language links keep the code of the link.
  document.querySelectorAll("a.lang").forEach(function (a) {
    if (token) { a.href = a.getAttribute("href").split("#")[0] + "#" + token; }
  });

  function call(what, extra) {
    var body = { token: token };
    Object.keys(extra || {}).forEach(function (k) { body[k] = extra[k]; });
    return fetch(api + "/" + what, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "omit",
      cache: "no-store",
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().then(function (data) { return { status: r.status, data: data }; });
    });
  }

  function refused(res) {
    if (res.status === 429) { say(t("busy")); return true; }
    if (res.status === 404) { say(t("bad")); return true; }
    if (res.data && res.data.error === "follows_a_key") { say(t("follows")); return true; }
    if (res.data && res.data.error === "key_erased") { say(t("erased")); return true; }
    return false;
  }

  function put(id, text) {
    var node = document.getElementById(id);
    if (node && text) { node.textContent = text; }
  }

  function draw(state) {
    list.textContent = "";
    var requests = state.requests || [];
    // Nobody invited the holder of a key they asked for themselves (trial page): say so.
    var own = state.invited_by === null;
    if (own) {
      put("guest-eyebrow", t("own-eyebrow"));
      put("guest-title", t("own-title"));
      put("guest-lead", t("own-lead"));
    }
    if (!requests.length) { list.appendChild(el("p", "note", (own && t("own-none")) || t("none"))); }
    requests.forEach(function (req) {
      var card = el("article", "guest-item");
      var names = (req.asked_by || []).map(function (a) { return a.name || (a.pubkey || "").slice(0, 8); });
      card.appendChild(el("p", "who", names.join(", ") + " " + t("asks")));
      card.appendChild(el("h2", "", req.title));
      if (req.text) { card.appendChild(el("p", "text", req.text)); }
      var act = el("p", "act");
      var see = el("a", "", t("see"));
      see.href = req.url;
      if (req.validated) {
        act.appendChild(el("span", "ok", t("done")));
      } else {
        var go = el("button", "btn btn-primary", t("validate"));
        go.type = "button";
        go.onclick = function () {
          go.disabled = true;
          say("");
          call("validate", { item_id: req.item_id }).then(function (res) {
            if (refused(res)) { go.disabled = false; return; }
            if (res.status !== 200 || !res.data.ok) { say(t("fail")); go.disabled = false; return; }
            draw(res.data);
          }, function () { say(t("fail")); go.disabled = false; });
        };
        act.appendChild(go);
      }
      act.appendChild(see);
      card.appendChild(act);
      list.appendChild(card);
    });
    keyBox.hidden = false;
  }

  function showKey(erase) {
    call("key", erase ? { erase: true } : {}).then(function (res) {
      keyNote.hidden = false;
      if (res.status === 410) { keyNote.textContent = t("key-gone"); return; }
      if (res.status !== 200) { refused(res); return; }
      keyNote.textContent = res.data.kept_by_tinab ? t("key-kept") : t("key-erased");
      keyOut.textContent = t("pub") + "\n" + res.data.pubkey + "\n\n" + t("priv") + "\n" + res.data.privkey;
      keyOut.hidden = false;
    }, function () { say(t("fail")); });
  }

  document.getElementById("guest-key-show").onclick = function () { showKey(false); };
  document.getElementById("guest-key-erase").onclick = function () {
    if (window.confirm(t("confirm"))) { showKey(true); }
  };

  if (!token) { say(t("nolink")); return; }
  call("open").then(function (res) {
    if (refused(res)) { return; }
    if (res.status !== 200) { say(t("bad")); return; }
    draw(res.data);
  }, function () { say(t("fail")); });
})();
