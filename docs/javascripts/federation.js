/* The federation list, from the public directory.
 *
 * Every value was written by whoever runs that gateway, so it is set as text and never as
 * HTML, and a link is made only from a plain host name. Without the directory, the page keeps
 * the words it was built with.
 */
(function () {
  "use strict";

  var SOURCE = "https://xcp.one/v1/nodes";
  var WORDS = { live: "Live", failing: "Failing its checks", pending: "Not checked yet" };
  var PLACES = {
    eu: "European Union", us: "United States", ca: "Canada", sa: "South America",
    ap: "Asia Pacific", af: "Africa", me: "Middle East", il: "Israel", mx: "Mexico"
  };

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }

  function text(v, most) { return typeof v === "string" ? v.slice(0, most || 80) : ""; }

  function place(site) {
    var m = /^([a-z]{2})-[a-z]+-\d$/.exec(site);
    return m && PLACES[m[1]] ? PLACES[m[1]] + " (" + site + ")" : site;
  }

  function ago(then, now) {
    var m = Math.max(0, Math.round((now - then) / 60));
    if (m < 1) return "just now";
    if (m < 60) return m + " min ago";
    return m < 2880 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " days ago";
  }

  function row(n, now) {
    var seen = n.seen || {}, tr = el("tr"), host = text(n.domain, 253), name = el("td");
    if (/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host)) {
      var a = el("a", host);
      a.href = "https://" + host + "/.well-known/xcp-node.json";
      a.rel = "nofollow noopener";
      name.appendChild(a);
    } else {
      name.textContent = host;
    }
    tr.appendChild(name);
    var state = WORDS[n.status] ? n.status : "pending", st = el("td");
    st.appendChild(el("span", WORDS[state], "xcp-state xcp-" + state));
    tr.appendChild(st);
    tr.appendChild(el("td", place(text(seen.site)) || "not stated yet"));
    tr.appendChild(el("td", text(seen.operator) || "not stated yet"));
    tr.appendChild(el("td", n.founding ? "From the start" : "Joined"));
    tr.appendChild(el("td", n.checked ? ago(n.checked, now) : "never"));
    return tr;
  }

  function show(box, doc) {
    var nodes = doc.nodes.slice(0, 1000), now = doc.generatedAt || Date.now() / 1000;
    var live = nodes.filter(function (n) { return n.status === "live"; }).length;
    var table = el("table"), head = el("tr"), body = el("tbody"), thead = el("thead");
    ["Gateway", "State", "Location", "Operator", "Member", "Checked"].forEach(function (h) {
      head.appendChild(el("th", h));
    });
    thead.appendChild(head);
    nodes.forEach(function (n) { body.appendChild(row(n, now)); });
    table.appendChild(thead);
    table.appendChild(body);
    var wrap = el("div", undefined, "md-typeset__scrollwrap");
    wrap.appendChild(table);
    var sum = el("p");
    sum.appendChild(el("strong", live + " of " + nodes.length + " gateways are live."));
    box.replaceChildren(sum, wrap);
  }

  function start() {
    var box = document.getElementById("xcp-federation");
    var line = document.getElementById("xcp-federation-live");
    if (!box && !line) return;
    fetch(SOURCE, { credentials: "omit", referrerPolicy: "no-referrer" })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (doc) {
        if (!doc || !Array.isArray(doc.nodes)) throw new Error("not a list");
        if (box) show(box, doc);
        var live = doc.nodes.filter(function (n) { return n.status === "live"; }).length;
        if (line && live) line.textContent = live + " of " + doc.nodes.length + " are live now.";
      })
      .catch(function () {
        if (box) box.appendChild(el("p", "The list did not answer just now, so this page can't say which are live."));
      });
  }

  // Material swaps pages without a reload; document$ fires for each.
  if (window.document$) window.document$.subscribe(start);
  else document.addEventListener("DOMContentLoaded", start);
})();
