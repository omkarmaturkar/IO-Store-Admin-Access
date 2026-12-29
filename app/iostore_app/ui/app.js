/* IO Store app (the window). Plain script, no libraries.
   Everything is asked through window.pywebview.api (window.py), which asks the agent on this laptop.
   Text from the server is always shown with textContent, never as HTML. */
(function () {
  "use strict";

  var API = null;
  var S = {
    about: null, status: null, statusErr: null, apps: null, appsOffline: false, appsErr: "",
    rows: null, rowsErr: "", adminToday: null, icons: {}, iconAsked: {}, page: "store", q: "", cat: "", key: "", unSeen: null, others: null, otherSeen: null,
    installed: null, installedErr: "", others: false, iq: "", mineBusy: {}, localIcons: {}, localAsked: {}, localRetry: {},
    appId: null, appReqAll: false, from: "store", sort: "az", reqTab: "",
    library: null, libraryErr: "", health: null, healthErr: "", checking: false, pick: null, restartLater: 0, instTab: "here",
    svcDownSince: 0, svcSelfRepair: false, netSince: 0, netAsked: 0, netHiddenDay: ""
  };
  // rc.48: warnings only when they help (people were shown them for every short gap):
  //  - the IO Store service not answering: quiet retries first; after SVC_REPAIR_MS the app starts the repair by
  //    itself (what the Repair button does); the red warning only if it still does not answer after SVC_WARN_MS
  //  - the server out of reach (not on the office network or VPN): one thin line, only after NET_QUIET_MS (not for
  //    a short VPN drop), "Hide for today", gone when connected; at once when the person does something that needs IT
  var SVC_QUIET_MS = 20000, SVC_REPAIR_MS = 60000, SVC_WARN_MS = 300000, NET_QUIET_MS = 180000, NET_ASKED_MS = 120000;
  function today() { var d = new Date(); return d.getFullYear() + "-" + (d.getMonth() + 1) + "-" + d.getDate(); }
  try { S.netHiddenDay = window.localStorage.getItem("iostore.netHiddenDay") || ""; } catch (e) { S.netHiddenDay = ""; }
  var TILE_COLORS = ["var(--tile)"];   // app.css: one blue for every letter tile
  var ICONS = {
    search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    spark: '<path d="M12 3l1.9 5.6L19.5 10l-5.6 1.9L12 17.5l-1.9-5.6L4.5 10l5.6-1.4z"/>',
    x: '<path d="M18 6 6 18M6 6l12 12"/>',
    app: '<path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4Z"/><path d="M3 6h18M16 10a4 4 0 0 1-8 0"/>',
    clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    bulb: '<path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6M10 22h4"/>',
    refresh: '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
    alert: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
    laptop: '<path d="M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v9H4z"/><path d="M2 19h20"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    back: '<path d="m15 18-6-6 6-6"/>',
    chev: '<path d="m9 18 6-6-6-6"/>',
    trend: '<path d="M22 7 13.5 15.5 8.5 10.5 2 17"/><path d="M16 7h6v6"/>',
    shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    inbox: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
    down: '<path d="M12 3v12m0 0 4-4m-4 4-4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>'
  };

  // ------------------------------------------------------------------ small helpers
  function $(id) { return document.getElementById(id); }
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === "class") el.className = v;
        else if (k === "text") el.textContent = v;
        else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? "" : String(v));
      });
    }
    add(el, Array.prototype.slice.call(arguments, 2));
    return el;
  }
  function add(el, kids) {
    (kids || []).forEach(function (c) {
      if (Array.isArray(c)) { add(el, c); return; }
      if (c === null || c === undefined || c === false) return;
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    });
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function icon(name) {
    var t = document.createElement("span");
    t.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + ICONS[name] + "</svg>";
    return t.firstChild;
  }
  function toDate(iso) {
    if (!iso) return null;
    var d = new Date(iso);
    return isNaN(d.getTime()) ? null : d;
  }
  function pad(n) { return n < 10 ? "0" + n : String(n); }
  function hm(d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()); }
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function when(iso) {
    var d = toDate(iso);
    if (!d) return "";
    var now = new Date();
    if (d.toDateString() === now.toDateString()) return "today " + hm(d);
    var y = new Date(now.getTime() - 86400000);
    if (d.toDateString() === y.toDateString()) return "yesterday " + hm(d);
    return d.getDate() + " " + MONTHS[d.getMonth()] + ", " + hm(d);
  }
  function dayText(iso) {
    var d = toDate(iso);
    return d ? d.getDate() + " " + MONTHS[d.getMonth()] + " " + d.getFullYear() : "";
  }
  function sizeText(bytes) {
    if (typeof bytes !== "number" || bytes < 0) return "";
    if (bytes < 1048576) return Math.max(1, Math.round(bytes / 1024)) + " KB";
    var mb = bytes / 1048576;
    if (mb >= 1024) { var gb = mb / 1024; return (gb < 10 ? gb.toFixed(1) : Math.round(gb)) + " GB"; }
    return (mb < 10 ? mb.toFixed(1) : Math.round(mb)) + " MB";
  }
  function minutesText(m) {
    if (m < 60) return m + " min";
    var hrs = Math.floor(m / 60), rest = m % 60;
    return hrs + (hrs === 1 ? " hour" : " hours") + (rest ? " " + rest + " min" : "");
  }

  // ------------------------------------------------------------------ IT's rules for requests (Settings, Requests)
  function reqRules() {
    var r = S.status && S.status.rules && S.status.rules.requests;
    return r || { window: { open: true, text: "" }, ticket: "off", conduct: "", conduct_version: "" };
  }
  function reqRulesKey() {
    var r = reqRules();
    return [r.window.open, r.window.paused, r.window.outside, r.ticket, r.conduct_version].join("|");
  }
  // a banner when requests to IT are paused or closed (office hours); null when they are open
  function closedBanner(forInstall) {
    var w = reqRules().window;
    if (w.open) {
      return w.outside && !forInstall ? h("div", { class: "banner", style: "margin:0" }, icon("clock"), h("span", null, w.text)) : null;
    }
    if (forInstall && !w.paused) return null;     // office hours are only for requests to IT
    return h("div", { class: "banner bad", style: "margin:0" }, icon("alert"), h("span", null, w.text || "Requests are closed right now."));
  }
  function requestsClosed(forInstall) {
    var w = reqRules().window;
    return !w.open && (w.paused || !forInstall);
  }
  // the ticket number and IT's rules in a request form; read() returns what to send, or null (and shows why)
  function itFields(err) {
    var r = reqRules();
    var nodes = [], ticket = null, accept = null;
    if (r.ticket === "optional" || r.ticket === "required") {
      ticket = h("input", { class: "in", id: "ticket", maxlength: "40", placeholder: "For example: INC-4512" });
      nodes.push(h("div", { class: "field" }, h("label", { for: "ticket" }, "Helpdesk ticket number" + (r.ticket === "optional" ? " (optional)" : "")), ticket));
    }
    if (r.conduct) {
      accept = h("input", { type: "checkbox", id: "accept" });
      nodes.push(h("div", { class: "field" }, h("span", { class: "lbl" }, "IT's rules"),
        h("div", { class: "rulesbox sel", tabindex: "0" }, r.conduct),
        h("label", { class: "check", for: "accept" }, accept, h("span", null, "I have read IT's rules and I accept them"))));
    }
    return {
      nodes: nodes,
      read: function () {
        var out = {};
        if (ticket) {
          var t = ticket.value.trim();
          if (!t && r.ticket === "required") { err.textContent = "Write your helpdesk ticket number."; ticket.focus(); return null; }
          if (t) out.ticket = t;
        }
        if (accept) {
          if (!accept.checked) { err.textContent = "Read IT's rules and tick that you accept them."; accept.focus(); return null; }
          out.accepted = true;
          out.conduct_version = r.conduct_version;
        }
        return out;
      }
    };
  }

  function call(name) {
    var args = Array.prototype.slice.call(arguments, 1);
    if (!API || typeof API[name] !== "function") {
      return Promise.resolve({ ok: false, error: "The app is still starting. Try again in a moment.", code: "starting" });
    }
    return Promise.resolve(API[name].apply(API, args)).then(function (r) {
      // something that needs IT could not reach the server: the network line shows at once (not after minutes)
      if (r && r.ok === false && (r.code === "offline" || r.code === "server")) { S.netAsked = Date.now(); paintChrome(); }
      return r && typeof r === "object" ? r : { ok: false, error: "No answer from the IO Store service.", code: "empty" };
    }, function () {
      return { ok: false, error: "The app could not ask the IO Store service.", code: "bridge" };
    });
  }

  // a call that must answer soon: after ms without an answer it ends as "no answer" (the page never waits for ever)
  function callWithin(ms, name) {
    var args = Array.prototype.slice.call(arguments, 1);
    return Promise.race([call.apply(null, args), new Promise(function (done) {
      setTimeout(function () {
        done({ ok: false, error: "The IO Store window did not get an answer. Close it and open it again.", code: "no_answer" });
      }, ms);
    })]);
  }

  function toast(text, kind) {
    var t = h("div", { class: "toast" + (kind ? " " + kind : ""), role: "status" }, text);
    $("toasts").appendChild(t);
    setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, kind === "bad" ? 9000 : 6000);
  }

  function busy(btn, on, text) {
    if (on) {
      btn._kids = Array.prototype.slice.call(btn.childNodes);
      btn.disabled = true;
      btn.textContent = text || "Sending...";
    } else {
      btn.disabled = false;
      if (btn._kids) { clear(btn); add(btn, btn._kids); btn._kids = null; }
    }
  }

  // ------------------------------------------------------------------ app icons
  function tile(name, size) {
    var n = 0;
    name = (name || "?").trim();
    for (var i = 0; i < name.length; i++) n = (n * 31 + name.charCodeAt(i)) % 9973;
    return h("span", { class: "ico letter", "aria-hidden": "true",
      style: "width:" + size + "px;height:" + size + "px;background:" + TILE_COLORS[n % TILE_COLORS.length] +
        ";font-size:" + Math.round(size * 0.42) + "px" }, name.charAt(0).toUpperCase());
  }
  // an app name with its whole old version in it: "OpenSSL Light 4.1.0 (64-bit)" shows as "OpenSSL Light 4.1 (64-bit)"
  // (the line below has the versions; the major one stays, so Python 3.14 and Python 3.15 stay two apps),
  // "...Redistributable (x64) - 14.51.36231" without it
  function plainName(name, version) {
    var n = String(name || ""), v = String(version || "");
    if (!v) return n;
    var out = n.replace(/(\s+[-\u2013]\s+|\s+)(v?)(\d+(?:\.\d+)+)(?=$|[\s)\]])/g, function (all, sep, pre, num) {
      if (!(v === num || v.indexOf(num + ".") === 0)) return all;
      var parts = num.split(".");
      return /[-\u2013]/.test(sep) || parts.length < 3 ? "" : sep + pre + parts[0] + "." + parts[1];
    }).replace(/\s{2,}/g, " ").replace(/\s+[-\u2013]\s*$/, "").trim();
    return out.length >= 2 ? out : n;
  }
  function appIcon(a, size) {
    size = size || 52;
    var sha = a.icon_sha256;
    if (sha && S.icons[sha]) {
      return h("span", { class: "ico", style: "width:" + size + "px;height:" + size + "px" },
        h("img", { src: S.icons[sha], alt: "" }));
    }
    var el = tile(a.name, size);
    if (sha) {
      el.setAttribute("data-sha", sha);
      loadIcon(sha);
    }
    return el;
  }
  function loadIcon(sha) {
    if (S.iconAsked[sha]) return;
    S.iconAsked[sha] = true;
    call("icon", sha).then(function (r) {
      if (!r.ok || !r.mime || !r.b64) return;
      S.icons[sha] = "data:" + r.mime + ";base64," + r.b64;
      var list = document.querySelectorAll('[data-sha="' + sha + '"]');
      Array.prototype.forEach.call(list, function (el) {
        var size = parseInt(el.style.width, 10) || 52;
        el.parentNode.replaceChild(h("span", { class: "ico", style: "width:" + size + "px;height:" + size + "px" },
          h("img", { src: S.icons[sha], alt: "" })), el);
      });
    });
  }

  // the real icon of an app on this laptop (the IO Store app reads it from Windows: appicons.py)
  var iconQueue = [], iconRunning = 0;
  function localIcon(a, size) {
    var key = a.key;
    if (key && S.localIcons[key]) {
      return h("span", { class: "ico", style: "width:" + size + "px;height:" + size + "px" }, h("img", { src: S.localIcons[key], alt: "" }));
    }
    var el = tile(a.name, size);
    if (key && S.localIcons[key] !== null) {
      el.setAttribute("data-lkey", key);
      if (!S.localAsked[key]) { S.localAsked[key] = true; iconQueue.push(key); nextLocalIcon(); }
    }
    return el;
  }
  function nextLocalIcon() {
    while (iconRunning < 3 && iconQueue.length) {
      iconRunning++;
      (function (key) {
        call("app_icon", key).then(function (r) {
          iconRunning--;
          if (!(r.ok && r.data) && r.pending && !S.localRetry[key]) {
            // no icon in Windows: the agent is asking the app's website for its picture now; look again soon
            S.localRetry[key] = true;
            setTimeout(function () { iconQueue.push(key); nextLocalIcon(); }, 20000);
            nextLocalIcon();
            return;
          }
          S.localIcons[key] = r.ok && r.data ? r.data : null;
          if (S.localIcons[key]) {
            Array.prototype.forEach.call(document.querySelectorAll("[data-lkey]"), function (el) {
              if (el.getAttribute("data-lkey") !== key || !el.parentNode) return;
              var size = parseInt(el.style.width, 10) || 40;
              el.parentNode.replaceChild(h("span", { class: "ico", style: "width:" + size + "px;height:" + size + "px" },
                h("img", { src: S.localIcons[key], alt: "" })), el);
            });
          }
          nextLocalIcon();
        });
      })(iconQueue.shift());
    }
  }

  // ------------------------------------------------------------------ dialog
  function dialog(build) {
    var box = clear($("dialog"));
    var close = function () { $("overlay").hidden = true; clear(box); document.removeEventListener("keydown", onKey); };
    var onKey = function (e) { if (e.key === "Escape") close(); };
    build(box, close);
    $("overlay").hidden = false;
    document.addEventListener("keydown", onKey);
    var first = box.querySelector("textarea, input, .btn.primary");
    if (first) first.focus();
    return close;
  }

  // ------------------------------------------------------------------ data
  function rowsFor(appId) {
    return (S.rows || []).filter(function (r) { return r.kind === "app" && r.store_app_id === appId; });
  }
  function myAdmin() {
    var a = S.status && S.status.admin;
    return a && a.running ? a : null;
  }
  function openAdminRequest() {
    var list = (S.rows || []).filter(function (r) {
      return r.kind === "admin_time" && (r.status === "waiting" || r.status === "approved");
    });
    return list.length ? list[0] : null;
  }
  function anyOpen() {
    return (S.rows || []).some(function (r) { return r.status === "waiting" || r.status === "approved"; });
  }

  function refreshStatus() {
    return call("status").then(function (r) {
      if (r.ok) {
        S.status = r; S.statusErr = null; S.svcDownSince = 0; S.svcSelfRepair = false;
        if (r.net && r.net.title) { if (!S.netSince) S.netSince = Date.now(); }
        else { S.netSince = 0; S.netAsked = 0; }
      } else {
        S.statusErr = r;
        if (r.agent === false) {
          if (!S.svcDownSince) S.svcDownSince = Date.now();
          // still no answer after a minute: the app starts the repair itself, once (as the Repair button)
          if (!S.svcSelfRepair && Date.now() - S.svcDownSince >= SVC_REPAIR_MS) {
            S.svcSelfRepair = true;
            call("repair");
          }
        }
      }
      paintChrome();
      updatePage();
    });
  }
  function refreshStore(fresh) {
    return call("store", !!fresh).then(function (r) {
      if (r.ok) {
        S.apps = r.apps || []; S.appsOffline = !!r.offline; S.appsErr = ""; S.updState = r.updates || S.updState || null;
        if (r.others) S.others = r.others;
        if (r.recent) S.recent = r.recent;
        tellUninstalls(); tellRecent();
      }
      else { S.appsErr = r.error || "The IO Store could not be loaded."; }
      updatePage();
    });
  }
  // a toast when an uninstall ends while the window is open (once; the first list only sets what was seen)
  function tellUninstalls() {
    var first = S.unSeen === null;
    if (first) S.unSeen = {};
    S.apps.forEach(function (a) {
      var l = a.last;
      if (!l || l.kind !== "uninstall" || S.unSeen[l.id]) return;
      S.unSeen[l.id] = true;
      if (first) return;
      if (l.ok) toast(a.name + " is uninstalled.", "ok");
      else toast(a.name + " could not be uninstalled. " + forPerson(l.message, a.name), "bad");
    });
  }
  function refreshLibrary(fresh) {
    return call("library", !!fresh).then(function (r) {
      if (r.ok) { S.library = r.rows || []; S.libraryErr = ""; }
      else { S.libraryErr = r.error || "Your apps could not be listed."; }
      updatePage();
    });
  }
  function refreshHealth(recheck) {
    return call("health", !!recheck).then(function (r) {
      if (r.ok) { S.health = r; S.healthErr = ""; }
      else { S.healthErr = r.error || "The laptop's health could not be read."; }
      paintChrome();
      updatePage();
      return r;
    });
  }
  // updates: a newer version the laptop's daily check found (winget), or for an installer file the version IT put in
  // the IO Store. update: the person clicks Update (no approval); update_auto: it comes by itself (IT's test laptops
  // first, then everyone a few days later)
  function updatesList() {
    return (S.apps || []).filter(function (a) { return (a.update || a.update_auto) && a.installed === true; });
  }
  // the apps that are not in the IO Store with a newer version on this laptop (for everyone, and in your own
  // profile): winget finds them; you update them here, without approval or admin rights
  function othersList() { return (S.others && S.others.apps) || []; }
  function othersRule() { return (S.others && S.others.rule) || "person"; }
  function otherCanUpdate(o) { return !o.busy && !o.stopped && !o.wait_close; }
  // a toast when an update of another app ends while the window is open (once; the first list only sets what was seen)
  // the updates that ended on this laptop (the agent keeps 30 days): Recently updated on the Updates page, and a
  // message in the window when one ends while it is open (the first list only sets what was seen)
  function recentList() { return S.recent || []; }
  function tellRecent() {
    var first = S.recentSeen === null || S.recentSeen === undefined;
    if (first) S.recentSeen = {};
    recentList().forEach(function (e) {
      if (S.recentSeen[e.id]) return;
      S.recentSeen[e.id] = true;
      if (first || (e.auto && !e.you_asked)) return;
      if (e.ok) toast(e.name + " is updated" + (e.to ? " to version " + e.to : "") + ".", "ok");
      else toast(e.name + " could not be updated. " + forPerson(e.why, e.name), "bad");
    });
  }
  function recentRow(e) {
    var a = e.app_id ? (S.apps || []).filter(function (x) { return x.id === e.app_id; })[0] : null;
    var pic = a ? appIcon(a, 40) : localIcon({ name: e.name, key: e.key }, 40);
    var tags = [];
    if (e.mine) tags.push(h("span", { class: "tag" }, "Only for you"));
    if (e.moved) tags.push(h("span", { class: "tag" }, "Now for everyone on this laptop"));
    if (e.auto) tags.push(h("span", { class: "tag" }, "Automatic"));
    var right = e.ok ? h("span", { class: "state ok" }, icon("check"), "Updated")
      : h("span", { class: "state bad" }, "Not updated");
    return h("div", { class: "card app updrow recent" },
      h("div", { class: "top" }, pic,
        h("div", { style: "min-width:0;flex:1" }, h("div", { class: "nm" }, e.name),
          h("div", { class: "pub" }, e.from ? h("span", null, "Version ", h("span", { class: "vfrom" }, e.from), " \u2192 ",
            h("b", { class: "vto" }, e.to || "?")) : (e.to ? "Version " + e.to : ""),
            h("span", { style: "margin-left:8px" }, when(e.utc)), tags.length ? h("span", { class: "tags" }, tags) : null)),
        right),
      e.ok ? null : h("div", { class: "note", style: "margin:8px 0 0" }, forPerson(e.why, e.name)));
  }
  // Windows may have IO Store's notifications turned off: the Updates page says so once, with the way to turn them on
  function notifyNote() {
    var n = S.notify;
    if (!n) return null;
    var off = /^off_/.test(n.setting || "");
    var quiet = n.quiet === "busy" || n.quiet === "quiet_time";
    if (!off && !quiet) return null;
    var open = h("button", { type: "button", class: "btn quiet small" }, "Open notification settings");
    open.addEventListener("click", function () { call("notification_settings"); });
    return h("div", { class: "card notify" + (off ? " off" : "") },
      h("div", { class: off ? "note warn" : "note", style: "margin:0" }, off
        ? (n.text || "Notifications from IO Store are turned off in Windows.") + " So you do not see when an update or an install ends. Turn them on for IO Store."
        : "Windows is not showing notifications right now (Do not disturb or Focus). They wait in the notification list: click the clock to see them."),
      off ? open : null);
  }
  function newVersion(a) { return a.available_version || a.version || ""; }
  function autoWhen(a) {
    if (a.update_stopped) return "IT is checking this version first";
    var d = toDate(a.update_when);
    if (!d || d.getTime() <= Date.now()) return "Updates by itself soon";
    var now = new Date();
    return "Updates by itself " + (d.toDateString() === now.toDateString() ? "today" : "by " + d.getDate() + " " + MONTHS[d.getMonth()]);
  }
  function healthBad() {
    var h = S.health && S.health.health;
    return h ? h.items.filter(function (i) { return i.state !== "good"; }) : [];
  }

  function refreshRequests(fresh) {
    return call("requests", !!fresh).then(function (r) {
      if (r.ok) { S.rows = r.rows || []; S.rowsErr = ""; S.adminToday = r.admin_today || null; }
      else { S.rowsErr = r.error || "Your requests could not be loaded."; }
      paintChrome();
      updatePage();
    });
  }

  // ------------------------------------------------------------------ frame (menu, banner, names)
  function paintChrome() {
    var st = S.status;
    if (st && st.user) {
      var name = st.user.display_name || st.user.account || "";
      $("meName").textContent = name;
      var parts = name.replace(/\(.*?\)/g, "").trim().split(/\s+/);
      $("initials").textContent = ((parts[0] || "?").charAt(0) + (parts.length > 1 ? parts[parts.length - 1].charAt(0) : "")).toUpperCase();
      $("meLaptop").textContent = st.laptop || "";
    }
    var a = myAdmin();
    var pill = $("adminPill");
    if (a) {
      var left = Math.max(0, Math.ceil((toDate(a.ends_utc) - new Date()) / 60000));
      pill.textContent = left + " min";
      pill.hidden = false;
    } else { pill.hidden = true; }
    var waiting = (S.rows || []).filter(function (r) { return r.status === "waiting"; }).length;
    $("waitPill").textContent = waiting;
    $("waitPill").hidden = !waiting;
    var ups = updatesList().length + othersList().length;
    $("updPill").textContent = ups;
    $("updPill").hidden = !ups;
    var bad = healthBad().length;
    $("lapPill").textContent = bad;
    $("lapPill").hidden = !bad;
    drawRestartBar();

    var banner = $("banner");
    var text = "";
    var bad = false;
    var title = "";
    var sub = "";
    var net = st && st.net && st.net.title ? st.net : null;
    var repair = false;
    var slim = false;
    var hide = false;
    var down = S.statusErr && S.statusErr.agent === false && S.svcDownSince ? Date.now() - S.svcDownSince : 0;
    var asked = S.netAsked && Date.now() - S.netAsked < NET_ASKED_MS;
    if (down >= SVC_WARN_MS) {
      // the IO Store service has not answered for minutes, after its own repair: now it helps to say so
      title = "IO Store service not answering";
      text = "IO Store tried to repair itself. Press Repair to try again now. If it still does not work, restart the " +
        "laptop or tell IT.";
      bad = true;
      repair = true;
    }
    else if (down >= SVC_QUIET_MS && !st) {
      // the window opened while the service is starting (after a restart or an IO Store update): no alarm
      title = "Connecting to the IO Store service";
      text = "This takes a moment after the laptop starts or IO Store updates. Nothing to do.";
    }
    else if (down) {
      // a short gap: quiet retries, nothing shown
    }
    else if (net && (asked || (S.netSince && Date.now() - S.netSince >= NET_QUIET_MS && S.netHiddenDay !== today()))) {
      // the server can't be reached: one thin line after a few minutes (the VPN message IT set for "not on the
      // office network"); the whole message at once when the person did something that needs IT
      title = net.title;
      text = asked ? (net.text || "") : (net.state === "office" ? "Connect to the VPN to request apps or admin time." :
        net.state === "offline" ? "Connect to a network to request apps or admin time." : "Requests to IT wait until it is back.");
      bad = net.state === "tls";
      slim = !asked;
      hide = !asked;
      sub = asked ? supportLine(st.support) : "";
      if (asked && S.appsOffline) sub = "You see the last list of apps." + (sub ? " " + sub : "");
    }
    else if (st && st.user && !st.user.work_account) {
      text = "You are signed in to Windows with an account that is not an Info Origin work account. You can look around, " +
        "but requests to IT need your work account.";
    } else if (st && !st.registered) { text = "This laptop is not connected to IT yet. Please tell IT."; bad = true; }
    else if (S.appsOffline && !net) { text = "The IO Store server can't be reached right now. You see the last list of apps."; }
    banner.className = "banner" + (bad ? " bad" : "") + (slim ? " slim" : "");
    $("bannerTitle").textContent = title;
    $("bannerTitle").hidden = !title;
    $("bannerText").textContent = text;
    $("bannerSub").textContent = sub;
    $("bannerSub").hidden = !sub;
    $("bannerBtn").hidden = !((net && text) || repair);
    $("bannerHide").hidden = !hide;
    $("bannerBtn").setAttribute("data-mode", repair ? "repair" : "retry");
    if (!$("bannerBtn").disabled) $("bannerBtn").textContent = repair ? "Repair" : "Try again";
    banner.hidden = !text;
  }

  // "Repair": the laptop package's watchdog repairs the IO Store service (it may take a minute)
  // a restart is needed to finish an install (or Windows waits for one): a strip on every page, Restart now or Later
  var restartKey = "";
  function drawRestartBar() {
    var bar = $("restartBar");
    var r = S.status && S.status.restart;
    var show = r && r.needed && Date.now() > S.restartLater;
    var key = show ? JSON.stringify([r.apps, r.windows]) : "";
    if (key === restartKey) return;
    restartKey = key;
    clear(bar);
    bar.hidden = !show;
    if (!show) return;
    var apps = r.apps || [];
    var what = apps.length ? "to finish installing " + (apps.length === 1 ? apps[0] : apps.slice(0, -1).join(", ") + " and " + apps[apps.length - 1])
      : "to finish Windows updates";
    add(bar, [icon("refresh"), h("div", { class: "btext" }, h("strong", null, "Restart needed"),
      h("span", { class: "bsub" }, "Restart your laptop " + what + ". Save your work first.")),
      h("button", { type: "button", class: "btn quiet small", onclick: function () {
        S.restartLater = Date.now() + 4 * 3600000; restartKey = ""; drawRestartBar();
        toast("We remind you again in 4 hours.", "ok");
      } }, "Later"),
      h("button", { type: "button", class: "btn primary small", onclick: askRestart }, "Restart now")]);
  }
  function askRestart() {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn primary" }, "Restart in 1 minute");
      yes.addEventListener("click", function () {
        busy(yes, true, "Starting...");
        call("restart_now").then(function (res) {
          busy(yes, false);
          if (!res.ok) { err.textContent = res.error || "It did not work. Restart from the Start menu."; return; }
          close();
          dialog(function (b2, c2) {
            var stop = h("button", { type: "button", class: "btn quiet" }, "Stop the restart");
            stop.addEventListener("click", function () {
              call("restart_cancel").then(function (x) {
                c2();
                toast(x.ok ? "The restart is stopped." : (x.error || "The restart could not be stopped."), x.ok ? "ok" : "bad");
              });
            });
            add(b2, [h("h2", { id: "dlgTitle" }, "Windows restarts in 1 minute"),
              h("p", null, "Save your work and close your apps now."),
              h("div", { class: "actions" }, stop, h("button", { type: "button", class: "btn primary", onclick: c2 }, "OK"))]);
          });
        });
      });
      add(box, [h("h2", { id: "dlgTitle" }, "Restart your laptop now?"),
        h("p", null, "Windows restarts in 1 minute. Save your work and close your apps first; anything not saved is lost."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Not now"), yes)]);
    });
  }

  function repairNow() {
    var btn = $("bannerBtn");
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "Repairing...";
    call("repair").then(function (r) {
      if (r.ok) toast("Repair started. IO Store is back in about a minute.", "ok");
      else toast(r.error || "Repair could not be started.", "bad");
      setTimeout(function () {
        btn.disabled = false;
        btn.textContent = "Repair";
        refreshStatus();
      }, r.ok ? 45000 : 3000);
    });
  }

  function supportLine(sp) {
    if (!sp) return "";
    var ways = [];
    if (sp.support_email) ways.push(sp.support_email);
    if (sp.support_phone) ways.push(sp.support_phone);
    return ways.length ? "Need help? IT support: " + ways.join(", ") : "";
  }

  // "Try again" in the banner: the agent tries the server now (a VPN that was just connected shows at once)
  function retryNow() {
    var btn = $("bannerBtn");
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "Trying...";
    call("retry").then(function (r) {
      btn.disabled = false;
      btn.textContent = "Try again";
      if (r.ok && r.net && r.net.state === "ok") {
        toast("Connected to the IO Store server.", "ok");
        refreshStore(true);
        refreshRequests(true);
      } else if (r.ok && r.net && r.net.title) {
        toast(r.net.title + ". " + (r.net.state === "office" ? "Connect to the VPN and try again." : ""), "bad");
      } else if (!r.ok) {
        toast(r.error || "The IO Store service did not answer.", "bad");
      }
      refreshStatus();
    });
  }

  // ------------------------------------------------------------------ pages
  var PAGES = {};

  function go(page, opts) {
    if (!PAGES[page]) page = "store";
    if (page === "app") {
      S.appId = opts && opts.id;
      S.appReqAll = false;          // an app's page shows its newest requests first (Show all for the rest)
      var froms = ["installed", "updates"];
      S.from = opts && froms.indexOf(opts.from) >= 0 ? opts.from : froms.indexOf(S.page) >= 0 ? S.page : "store";
    }
    if (page !== "store") S.pick = null;
    S.page = page;
    S.key = "";
    storeSig = "";
    var menuPage = page === "app" ? S.from : page;
    Array.prototype.forEach.call(document.querySelectorAll(".nv"), function (b) {
      b.classList.toggle("on", b.getAttribute("data-page") === menuPage);
      if (b.getAttribute("data-page") === menuPage) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    });
    var gs = $("gsearch");
    if (gs) {
      gs.placeholder = page === "installed" ? "Search installed apps" : "Search the IO Store";
      if (document.activeElement !== gs) gs.value = page === "installed" ? S.iq : S.q;
    }
    stopSpot();
    drawPickBar();
    var view = clear($("view"));
    PAGES[page].render(view);
    updatePage();
    document.querySelector(".main").scrollTop = 0;
    if (page === "requests" || page === "admin" || page === "app") refreshRequests(true);
    if (page === "laptop" || page === "admin") refreshHealth(false);
  }
  function openApp(a, from) { go("app", { id: a.id, from: from }); }

  function updatePage() {
    var p = PAGES[S.page];
    if (p && p.update) p.update();
  }

  // Refresh on pages with no button of their own: reads the page's data again now (it also comes by itself)
  function refreshBtn(load) {
    var b = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Refresh");
    b.addEventListener("click", function () {
      busy(b, true, "Refreshing...");
      Promise.resolve().then(load).catch(function () { return null; }).then(function () { busy(b, false); });
    });
    return b;
  }
  function head(title, text, right) {
    return h("div", { class: "head" }, h("div", null, h("h1", null, title), text ? h("p", null, text) : null), right || null);
  }

  // ---- Store: what is happening now, Featured, Popular and New rows, then every app (categories and sort)
  var storeGrid, storeChips, storeMsg, storeSpot, storeHead, storeNow, storeRows, storeSig = "";
  var SORTS = [["az", "Name, A to Z"], ["popular", "Most popular"], ["newest", "Newest"]];
  function newest(x, y) { return String(y.added_utc || "").localeCompare(String(x.added_utc || "")) || (y.id || 0) - (x.id || 0); }
  function popular(x, y) { return (y.installs || 0) - (x.installs || 0) || x.name.localeCompare(y.name); }
  function sortApps(list) {
    var by = S.sort === "popular" ? popular : S.sort === "newest" ? newest : function (x, y) { return x.name.localeCompare(y.name); };
    return list.slice().sort(by);
  }
  // the store is drawn again only when something it shows changed, so a click, the focus and the scroll are kept
  function storeSignature() {
    var a = myAdmin();
    return JSON.stringify([S.q, S.cat, S.sort, S.appsErr, !!S.apps, reqRulesKey(), Object.keys(S.mineBusy), S.pick && Object.keys(S.pick),
      a ? Math.ceil((toDate(a.ends_utc) - new Date()) / 60000) : 0,
      (S.apps || []).map(function (x) {
        return [x.id, x.name, x.publisher, x.version, x.description, x.category, x.needs_approval, x.testing, x.installed,
          x.installed_for, x.busy, x.progress, x.can_uninstall, x.mine_key, x.icon_sha256, x.installs, x.update, x.installed_version,
          x.for_person, x.last && [x.last.id, x.last.ok], x.wait_close, x.can_cancel, x.open];
      }),
      (S.rows || []).map(function (r) { return [r.id, r.status, r.job_status, r.ok, r.why, r.retry, r.fixed]; })]);
  }
  PAGES.store = {
    render: function (view) {
      var again = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Refresh");
      again.addEventListener("click", function () {
        busy(again, true, "Refreshing...");
        Promise.all([refreshStore(true), refreshRequests(true)]).then(function () { busy(again, false); });
      });
      storeChips = h("div", { class: "chips", role: "group", "aria-label": "Categories" });
      storeMsg = h("div");
      storeNow = h("div");
      storeSpot = h("div");
      storeRows = h("div");
      storeHead = h("div", { class: "sechead" });
      storeGrid = h("div", { class: "grid" });
      storeSig = "";
      add(view, [
        head("IO Store", "Apps IT made ready for your laptop. They install in the background, without admin rights.", again),
        storeNow, storeSpot, storeRows, storeHead, h("div", { class: "toolbar" }, storeChips),
        storeMsg, storeGrid
      ]);
      refreshStore(true);
    },
    update: function () {
      if (!storeGrid) return;
      var sig = storeSignature();
      if (sig === storeSig) return;
      storeSig = sig;
      drawNow(storeNow);
      clear(storeMsg);
      clear(storeRows);
      if (!S.apps) {
        clear(storeGrid);
        clear(storeHead);
        storeMsg.appendChild(h("div", { class: "card empty" }, S.appsErr || "Loading the IO Store..."));
        return;
      }
      var cats = [];
      S.apps.forEach(function (a) { if (a.category && cats.indexOf(a.category) < 0) cats.push(a.category); });
      cats.sort();
      if (S.cat && cats.indexOf(S.cat) < 0) S.cat = "";
      clear(storeChips);
      [""].concat(cats).forEach(function (c) {
        storeChips.appendChild(h("button", { type: "button", class: "chip", "aria-pressed": S.cat === c ? "true" : "false",
          onclick: function () { S.cat = c; PAGES.store.update(); } }, c || "All"));
      });
      var q = S.q.trim().toLowerCase();
      var list = sortApps(S.apps.filter(function (a) {
        if (S.cat && a.category !== S.cat) return false;
        if (!q) return true;
        return (a.name + " " + a.publisher + " " + a.description + " " + a.category).toLowerCase().indexOf(q) >= 0;
      }));
      clear(storeGrid);
      clear(storeHead);
      var live = S.apps.filter(function (x) { return !x.testing; });
      var news = live.slice().sort(newest).slice(0, 4);
      var pops = live.filter(function (x) { return (x.installs || 0) > 0; }).sort(popular).slice(0, 4);
      var home = !q && !S.cat;
      // Featured: the newest app, then the most installed ones (each says why it is there)
      var feat = [];
      if (news[0]) feat.push({ app: news[0], why: "New in the IO Store" });
      pops.forEach(function (x) { if (feat.length < 3 && x !== news[0]) feat.push({ app: x, why: "Popular at Info Origin" }); });
      news.slice(1).forEach(function (x) { if (feat.length < 3 && !feat.some(function (f) { return f.app === x; })) feat.push({ app: x, why: "New in the IO Store" }); });
      if (home && feat.length >= 2) drawSpot(feat); else { stopSpot(); clear(storeSpot); }
      if (home && live.length >= 6) {
        if (pops.length >= 2) storeRows.appendChild(appRow("Popular at Info Origin", "trend", "Installed most from the IO Store", pops));
        storeRows.appendChild(appRow("New in the IO Store", "spark", "The apps IT added last", news));
      }
      var sort = h("select", { class: "in sortsel", "aria-label": "Sort the apps",
        onchange: function () { S.sort = sort.value; PAGES.store.update(); } });
      SORTS.forEach(function (o) { sort.appendChild(h("option", { value: o[0], selected: S.sort === o[0] }, o[1])); });
      storeHead.appendChild(h("h2", null, q ? "Results for \u201c" + S.q.trim() + "\u201d" : S.cat || "All apps"));
      var selectBtn = h("button", { type: "button", class: "btn small" + (S.pick ? " primary" : ""), "aria-pressed": S.pick ? "true" : "false",
        title: "Choose several apps, then install them together",
        onclick: function () { S.pick = S.pick ? null : {}; drawPickBar(); PAGES.store.update(); } }, S.pick ? "Done" : "Select");
      storeHead.appendChild(h("div", { class: "headright" },
        h("span", { class: "count" }, list.length === 1 ? "1 app" : list.length + " apps"), sort, selectBtn));
      if (!S.apps.length) {
        storeMsg.appendChild(h("div", { class: "card empty" }, "IT has not added any apps yet. You can suggest one under \u201cSuggest an app\u201d."));
        return;
      }
      if (!list.length) {
        storeMsg.appendChild(h("div", { class: "card empty" }, "No app matches your search. You can suggest it under \u201cSuggest an app\u201d."));
        return;
      }
      list.forEach(function (a) { storeGrid.appendChild(appCard(a)); });
    }
  };

  // a row of small tiles under a heading (Popular, New)
  function appRow(title, ic, sub, apps) {
    var grid = h("div", { class: "grid mini" });
    apps.forEach(function (a) { grid.appendChild(miniCard(a)); });
    return h("section", { class: "rowsec", "aria-label": title },
      h("div", { class: "sechead" }, h("h2", null, icon(ic), title), h("span", { class: "count" }, sub)), grid);
  }
  // clicking a tile (not its buttons) opens the app's page; the name is a button for the keyboard
  function opener(card, a, from) {
    if (S.pick && from === "store") {
      card.classList.add("picking");
      card.classList.add(pickable(a) ? "canpick" : "nopick");
      if (S.pick[a.id]) card.classList.add("picked");
      card.insertBefore(h("span", { class: "pickmark", "aria-hidden": "true" }, icon("check")), card.firstChild);
    }
    card.addEventListener("click", function (e) {
      if (S.pick && from === "store") {
        if (!e.target.closest("button:not(.nmlink), a, input, select, textarea, summary")) togglePick(a);
        return;
      }
      if (e.target.closest("button, a, input, select, textarea, summary")) return;
      openApp(a, from);
    });
    return card;
  }
  function nameButton(a, from) {
    var picking = S.pick && from === "store";
    return h("button", { type: "button", class: "nm nmlink", title: picking ? (pickable(a) ? "Choose " + a.name : a.name + " can't be chosen now") : "About " + a.name,
      "aria-pressed": picking && pickable(a) ? (S.pick[a.id] ? "true" : "false") : null,
      onclick: function (e) { if (picking) { e.stopPropagation(); togglePick(a); } else openApp(a, from); } }, a.name);
  }
  // Select: apps that can be installed now (not installed, not busy, nothing waiting for them)
  function pickable(a) {
    var r = rowsFor(a.id)[0];
    return a.installed !== true && !a.busy && !(r && (r.status === "waiting" || r.status === "approved"));
  }
  function togglePick(a) {
    if (!S.pick || !pickable(a)) return;
    if (S.pick[a.id]) delete S.pick[a.id]; else S.pick[a.id] = true;
    drawPickBar();
    PAGES.store.update();
  }
  function drawPickBar() {
    var bar = $("pickBar");
    clear(bar);
    var on = !!S.pick && S.page === "store";
    bar.hidden = !on;
    if (!on) return;
    var ids = Object.keys(S.pick).map(Number);
    var apps = (S.apps || []).filter(function (a) { return ids.indexOf(a.id) >= 0 && pickable(a); });
    var go2 = h("button", { type: "button", class: "btn primary", disabled: !apps.length, onclick: function () { askMany(apps); } },
      apps.length ? "Install " + apps.length + " selected" : "Install selected");
    add(bar, [h("span", { class: "pcount" }, apps.length ? (apps.length === 1 ? "1 app selected" : apps.length + " apps selected") : "Click the apps you want"),
      h("button", { type: "button", class: "btn quiet", onclick: function () { S.pick = null; drawPickBar(); PAGES.store.update(); } }, "Cancel"), go2]);
  }
  // several apps at once: the ones that need IT approval share one reason
  function askMany(apps, opts) {
    opts = opts || {};
    apps = apps.slice(0, 20);
    if (!apps.length) return;
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var ask = apps.filter(function (a) { return a.needs_approval; });
      var now = apps.filter(function (a) { return !a.needs_approval; });
      var reason = null, fields = { nodes: [], read: function () { return {}; } };
      var body = [h("div", { class: "picklist" }, apps.map(function (a) {
        return h("span", { class: "pickchip" }, appIcon(a, 24), a.name, a.needs_approval ? h("span", { class: "tag ask" }, "IT approves") : null);
      }))];
      if (now.length) body.push(h("p", null, (now.length === 1 ? now[0].name + " installs" : now.length + " apps install") +
        " right away, one after the other, in the background. You can keep working."));
      if (ask.length) {
        reason = h("textarea", { class: "in", id: "manyWhy", maxlength: "500", placeholder: "For example: I need them for the new client project." });
        if (opts.reason) reason.value = opts.reason;
        fields = itFields(err);
        body.push(closedBanner(false), h("div", { class: "field" }, h("label", { for: "manyWhy" },
          (ask.length === 1 ? ask[0].name + " needs" : ask.length + " apps need") + " IT approval: why do you need " + (ask.length === 1 ? "it" : "them") + "?"),
          reason, h("span", { class: "hint" }, "IT sees your name, this laptop and your reason.")), fields.nodes);
      }
      var send = h("button", { type: "button", class: "btn primary" }, opts.button || ("Install " + (apps.length === 1 ? "1 app" : apps.length + " apps")));
      if (ask.length && requestsClosed(false) && !now.length) send.disabled = true;
      send.addEventListener("click", function () {
        err.textContent = "";
        var text = reason ? reason.value.trim() : "";
        if (reason && text.length < 5) { err.textContent = "Write a few words about why you need them."; reason.focus(); return; }
        var extra = ask.length ? fields.read() : {};
        if (!extra) return;
        busy(send, true, "Sending...");
        call("request_many", apps.map(function (a) {
          return { app_id: a.id, reason: a.needs_approval ? text : "", extra: a.needs_approval ? extra : {} };
        })).then(function (r) {
          busy(send, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          S.pick = null;
          drawPickBar();
          manyResult(r.results || [], apps, "installed");
          refreshStore(true);
          refreshRequests(true);
          if (opts.after) opts.after();
        });
      });
      add(box, [h("h2", { id: "dlgTitle" }, opts.title || ("Install " + (apps.length === 1 ? apps[0].name : apps.length + " apps"))),
        body, err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Cancel"), send)]);
    });
  }
  // what happened to each app of "Install selected", "Update all" or "Put back all"
  function manyResult(results, apps, word) {
    var byId = {};
    apps.forEach(function (a) { byId[a.id] = a; });
    var started = 0, toIt = 0, failed = [];
    results.forEach(function (x) {
      if (!x.ok) { failed.push(x); return; }
      if (x.request && x.request.status === "waiting") toIt++; else started++;
    });
    var parts = [];
    if (started) parts.push(started === 1 ? "1 app is being " + word : started + " apps are being " + word);
    if (toIt) parts.push(toIt === 1 ? "1 sent to IT" : toIt + " sent to IT");
    if (parts.length) toast(parts.join(", ") + ". You get a notification for each.", "ok");
    if (!failed.length) return;
    dialog(function (box, close) {
      add(box, [h("h2", { id: "dlgTitle" }, failed.length === 1 ? "1 app was not sent" : failed.length + " apps were not sent"),
        h("ul", { class: "list no" }, failed.map(function (x) {
          return h("li", null, h("span", null, h("b", null, (byId[x.app_id] || {}).name || "An app"), ": " + (x.error || "It did not work.")));
        })), h("div", { class: "actions" }, h("button", { type: "button", class: "btn primary", onclick: close }, "OK"))]);
    });
  }
  // updates: the version IT put in the IO Store is newer than the one on this laptop. No new approval is needed.
  function askUpdate(apps) {
    apps = apps.filter(function (a) { return a.update && !a.busy && !a.wait_close; }).slice(0, 20);
    if (!apps.length) return;
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var send = h("button", { type: "button", class: "btn primary" }, apps.length === 1 ? "Update" : "Update " + apps.length + " apps");
      send.addEventListener("click", function () {
        busy(send, true, "Starting...");
        call("request_many", apps.map(function (a) { return { app_id: a.id, update: true }; })).then(function (r) {
          busy(send, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          manyResult(r.results || [], apps, "updated");
          refreshStore(true);
          refreshRequests(true);
        });
      });
      var names = apps.map(function (a) { return a.name; });
      add(box, [h("h2", { id: "dlgTitle" }, apps.length === 1 ? "Update " + apps[0].name + "?" : "Update " + apps.length + " apps?"),
        h("p", null, (apps.length === 1 ? names[0] + " updates" : names.slice(0, -1).join(", ") + " and " + names[names.length - 1] + " update") +
          " in the background, without admin rights. You can keep working: " + (apps.length === 1 ? "if it is open, it updates" : "an app that is open updates") +
          " as soon as you close it. You get a notification when " + (apps.length === 1 ? "it is" : "each is") + " done."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Not now"), send)]);
    });
  }
  // update apps that are not in the IO Store: the agent updates an app for everyone as SYSTEM, your IO Store app
  // updates one in your own profile as you. No approval, no admin rights.
  function askOther(list) {
    list = list.filter(otherCanUpdate).slice(0, 20);
    if (!list.length) return;
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var send = h("button", { type: "button", class: "btn primary" }, list.length === 1 ? "Update" : "Update " + list.length + " apps");
      send.addEventListener("click", function () {
        busy(send, true, "Starting...");
        call("update_other", list.map(function (o) { return o.id; })).then(function (r) {
          busy(send, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          if (r.started) toast(r.started === 1 ? "1 app is being updated." : r.started + " apps are being updated.", "ok");
          if ((r.refused || []).length) {
            dialog(function (box2, close2) {
              add(box2, [h("h2", { id: "dlgTitle" }, r.refused.length === 1 ? "1 app was not updated" : r.refused.length + " apps were not updated"),
                h("ul", { class: "list no" }, r.refused.map(function (x) {
                  var o = list.filter(function (y) { return y.id === x.id; })[0];
                  return h("li", null, h("span", null, h("b", null, (o && plainName(o.name, o.installed)) || x.id), ": " + (x.why || "It did not work.")));
                })), h("div", { class: "actions" }, h("button", { type: "button", class: "btn primary", onclick: close2 }, "OK"))]);
            });
          }
          refreshStore(true);
        });
      });
      var names = list.map(function (o) { return plainName(o.name, o.installed); });
      add(box, [h("h2", { id: "dlgTitle" }, list.length === 1 ? "Update " + names[0] + "?" : "Update " + list.length + " apps?"),
        h("p", null, (list.length === 1 ? names[0] + " updates" : names.slice(0, -1).join(", ") + " and " + names[names.length - 1] + " update") +
          " in the background to the newest version, without admin rights. You can keep working: " +
          (list.length === 1 ? "if it is open, it updates" : "an app that is open updates") + " as soon as you close it."),
        h("p", { class: "note" }, "You get a notification when " + (list.length === 1 ? "it is" : "each is") +
          " done, and it is listed under Recently updated on the Updates page."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Not now"), send)]);
    });
  }
  // ---- an update that waits because the app is open (like the Microsoft Store): it runs the moment the app is
  // closed. Close and update: the small icon next to the clock closes it the normal way, updates it, opens it again.
  // a day and a time for a Date ("today at 17:30", "21 Dec at 17:30"). Its own name: it once shared the name dayText
  // with the day of a text date (above), replaced it, and the app's page stopped after its top card (rc.30)
  function dayAtText(d) {
    var now = new Date();
    return d.toDateString() === now.toDateString() ? "today at " + hm(d) : d.getDate() + " " + MONTHS[d.getMonth()] + " at " + hm(d);
  }
  function waitState(w, name, stop) {
    var at = toDate(w.close_at);
    if (w.closing) return h("span", { class: "state" }, h("span", { class: "spin", "aria-hidden": "true" }), "Closing " + name + "...");
    var btn = h("button", { type: "button", class: "btn primary", onclick: function () { askClose(w, name); } }, "Close and update");
    return h("span", { class: "state" }, at ? "Closes at " + hm(at) : "Updates when you close it",
      stop && w.can_cancel ? cancelBtn(stop, name, "") : null, btn);
  }
  // ---- Cancel (rc.39), like the Microsoft Store: an install or update that waits, downloads or runs is stopped.
  // stop: {app_id} for an IO Store app, {winget_id, mine} for another app. While its installer runs, the person is
  // asked first (stopping an installer half way can leave the app unusable until it is installed again).
  function cancelInstall(stop, name, progress) {
    function send(btn, done) {
      if (btn) busy(btn, true, "Stopping...");
      call("cancel_install", stop.app_id || null, stop.winget_id || null, !!stop.mine).then(function (r) {
        if (btn) busy(btn, false);
        if (done) done(r);
        if (!r.ok) { if (!done) toast(r.error || name + " could not be cancelled.", "bad"); return; }
        toast(r.state === "stopping" ? "Stopping " + name + "..." : name + ": cancelled.", "ok");
        refreshStore(true);
        refreshRequests(true);
      });
    }
    if (!/^(Installing|Updating|Removing|Setting)/.test(progress || "")) { send(null, null); return; }
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn danger" }, "Stop it");
      yes.addEventListener("click", function () {
        send(yes, function (r) {
          if (!r.ok) { err.textContent = r.error || name + " could not be cancelled."; return; }
          close();
        });
      });
      add(box, [h("h2", { id: "dlgTitle" }, "Stop " + name + "?"),
        h("p", null, "The installer of " + name + " is running now. If you stop it, " + name +
          " may not open until it is installed again. You can install or update it again any time."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep going"), yes)]);
    });
  }
  function cancelBtn(stop, name, progress) {
    if (progress === "Cancelling") return null;
    return h("button", { type: "button", class: "btn quiet small", "aria-label": "Cancel " + name,
      onclick: function () { cancelInstall(stop, name, progress); } }, "Cancel");
  }
  // ---- Progress (rc.40), like the Microsoft Store: the words and a bar. "Downloading 45 MB of 150 MB" and
  // "Installing 35%" fill the bar; "Getting ready", "Installing" without a percent and "Starting soon" move a
  // part of it (a still bar when animations are off).
  function progressPct(text) {
    var t = String(text || "");
    function mb(x) { if (/^less/.test(x)) return 0.5; var p = x.split(" "); return parseFloat(p[0]) * (p[1] === "GB" ? 1024 : 1); }
    var m = /Downloading (less than 1 MB|[\d.]+ (?:MB|GB)) of ([\d.]+ (?:MB|GB))/.exec(t);
    if (m) { var all = mb(m[2]); return all > 0 ? Math.max(0, Math.min(100, Math.round(mb(m[1]) / all * 100))) : null; }
    var pc = /(\d{1,3})%\s*$/.exec(t);
    return pc ? Math.min(100, parseInt(pc[1], 10)) : null;
  }
  // label: the words; stop: what Cancel stops (null: no Cancel here); running: the agent's own progress words
  // (Cancel asks first while the installer runs)
  function progressBox(label, stop, name, running) {
    var pct = progressPct(label);
    var bar = h("span", { class: "pbar" + (pct === null ? " ind" : ""), role: "progressbar", "aria-label": (name ? name + ": " : "") + label,
      "aria-valuemin": pct === null ? null : "0", "aria-valuemax": pct === null ? null : "100", "aria-valuenow": pct === null ? null : String(pct) },
      h("span", { class: "pfill", style: pct === null ? null : "transform:scaleX(" + (pct / 100) + ")" }));
    return h("span", { class: "prog" }, h("span", { class: "ptext" }, h("span", { class: "plabel", title: label }, label),
      stop ? cancelBtn(stop, name, running || "") : null), bar);
  }
  // ---- Open (rc.40), like the Microsoft Store: starts an installed app as you (what the Start menu starts)
  function openBtn(what, name, primary) {
    return h("button", { type: "button", class: primary ? "btn primary small" : "btn small", "aria-label": "Open " + name,
      onclick: function (e) {
        var b = e && e.currentTarget;
        if (b) busy(b, true, "Opening...");
        call("open_app", what.app_id || null, what.key || null).then(function (r) {
          if (b) setTimeout(function () { busy(b, false); }, 1500);
          if (!r.ok) toast(r.error || name + " could not be opened.", "bad");
        });
      } }, "Open");
  }
  function waitNote(w, name) {
    var at = toDate(w.close_at), until = toDate(w.deadline_utc);
    var text = w.still_open && w.still_open.length ? name + " is still open. It may be asking you to save something: finish there and close it. The update starts by itself."
      : at ? "IT set this update to run now. Save your work in " + name + ": it closes at " + hm(at) + " and opens again after the update."
      : w.in_use ? "Windows says " + name + " is in use. The IO Store tries again in a while; restarting the laptop also lets it update."
      : until ? name + " is open. It updates as soon as you close it. If it stays open, it is closed for the update " + dayAtText(until) + " (IT's rule); you are told 15 minutes before."
      : name + " is open. It updates as soon as you close it.";
    return h("div", { class: "note" + (w.still_open && w.still_open.length || at ? " warn" : ""), style: "margin:8px 0 0" }, text);
  }
  function askClose(w, name) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var send = h("button", { type: "button", class: "btn primary" }, "Close and update");
      send.addEventListener("click", function () {
        busy(send, true, "Closing...");
        call("close_for_update", w.job_id).then(function (r) {
          busy(send, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          toast(r.updating ? name + " is updating." : name + " closes now. It opens again after the update.", "ok");
          refreshStore(true);
        });
      });
      add(box, [h("h2", { id: "dlgTitle" }, "Close " + name + " and update it?"),
        h("p", null, "Save your work in " + name + " first. IO Store closes " + name + " the normal way, updates it, and opens it again. " +
          "If " + name + " asks you to save something, answer it there."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Not now"), send)]);
    });
  }
  function otherWhen(o) {
    if (o.stopped) return "IT is checking this version first";
    var d = toDate(o.when_utc);
    if (!d || d.getTime() <= Date.now()) return "Updates by itself soon";
    var now = new Date();
    return "Updates by itself " + (d.toDateString() === now.toDateString() ? "today" : "by " + d.getDate() + " " + MONTHS[d.getMonth()]);
  }
  function otherRow(o) {
    var right;
    var oname = plainName(o.name, o.installed);
    var ostop = { winget_id: o.id, mine: !!o.mine };
    if (o.busy) right = progressBox(o.progress || "Updating...", o.can_cancel ? ostop : null, oname, o.progress);
    else if (o.wait_close) right = waitState(o.wait_close, oname, o.can_cancel ? ostop : null);
    else if (o.stopped) right = h("span", { class: "state wait" }, otherWhen(o));
    else {
      var btn = h("button", { type: "button", class: "btn " + (othersRule() === "auto" ? "quiet" : "primary"), onclick: function () { askOther([o]); } },
        othersRule() === "auto" ? "Update now" : "Update");
      right = othersRule() === "auto" ? h("span", { class: "state" }, otherWhen(o), btn) : btn;
    }
    var l = o.last && !o.last.ok && !o.last.cancelled && !o.busy ? o.last : null;
    return h("div", { class: "card app updrow" },
      h("div", { class: "top" }, localIcon({ name: o.name, key: o.key }, 52),
        h("div", { style: "min-width:0;flex:1" }, h("div", { class: "nm" }, plainName(o.name, o.installed)),
          h("div", { class: "pub" }, "Version ", h("span", { class: "vfrom" }, o.installed || "?"), " \u2192 ", h("b", { class: "vto" }, o.available),
            o.mine ? h("span", { class: "tag", style: "margin-left:8px" }, "Only for you") : null)),
        right),
      o.wait_close && !o.busy ? waitNote(o.wait_close, oname) : null,
      l ? h("div", { class: "note", style: "margin:8px 0 0" }, "Last try did not work: " + forPerson(l.message, o.name)) : null);
  }
  function miniCard(a) {
    return opener(h("div", { class: "card app mini" },
      appIcon(a, 44),
      h("div", { class: "mtext" }, nameButton(a, "store"),
        h("div", { class: "pub" }, a.category || a.publisher || "")),
      h("div", { class: "mact" }, miniAction(a))), a, "store");
  }
  // the small tiles have room for one short thing: a button, or what is going on
  function miniAction(a) {
    var r = rowsFor(a.id)[0];
    if ((a.mine_key && S.mineBusy[a.mine_key]) || a.busy || (r && r.status === "approved")) {
      return h("span", { class: "state", title: a.progress || (a.busy === "uninstalling" ? "Uninstalling" : "Installing") }, h("span", { class: "spin", "aria-hidden": "true" }));
    }
    if (a.installed === true && a.update) return h("button", { type: "button", class: "btn small primary", onclick: function () { askUpdate([a]); } }, "Update");
    if (a.installed === true) return h("span", { class: "state ok", title: "Installed", "aria-label": "Installed" }, icon("check"));
    if (r && r.status === "waiting") return h("span", { class: "state wait" }, "Waiting");
    return h("button", { type: "button", class: "btn small" + (a.needs_approval ? "" : " primary"),
      onclick: function () { askInstall(a); } }, a.needs_approval ? "Request" : "Install");
  }
  function appCard(a) {
    return opener(h("div", { class: "card app" },
      h("div", { class: "top" }, appIcon(a, 52),
        h("div", { style: "min-width:0" }, nameButton(a, "store"),
          h("div", { class: "pub" }, [a.publisher, a.version ? "version " + a.version : ""].filter(Boolean).join(", ")))),
      a.description ? h("div", { class: "desc" }, a.description) : h("div", { class: "desc" }),
      h("div", { class: "bottom" },
        a.testing ? h("span", { class: "tag test", title: "IT is trying this app. Only IT's test laptops see it until IT publishes it." }, "Testing: only test laptops see it") :
        a.installed === true ? (a.update || a.update_auto ? h("span", { class: "tag test" }, "Version " + newVersion(a) + " available") : h("span")) :
          h("span", { class: "tag" + (a.needs_approval ? " ask" : "") }, a.needs_approval ? "Needs IT approval" : "Installs right away"),
        appAction(a))), a, "store");
  }

  // Now: what is happening for this person right now (installs, requests waiting for IT, admin time), each with what
  // they can do; nothing is shown when nothing is happening
  function drawNow(box) {
    clear(box);
    var items = [];
    function item(ic, title, sub, action, kind) {
      return h("div", { class: "nowc" + (kind ? " " + kind : "") }, ic,
        h("div", { class: "ntext" }, h("div", { class: "nt" }, title), h("div", { class: "ns" }, sub)), action || null);
    }
    function ico(name) { return h("span", { class: "ico sym" }, icon(name)); }
    var a = myAdmin();
    if (a) {
      var left = Math.max(0, Math.ceil((toDate(a.ends_utc) - new Date()) / 60000));
      items.push(item(ico("clock"), "Admin time on", minutesText(left) + " left, until " + hm(toDate(a.ends_utc)),
        h("button", { type: "button", class: "btn small", onclick: function () { go("admin"); } }, "Open"), "live"));
    } else {
      var open = openAdminRequest();
      if (open) items.push(item(ico("clock"), minutesText(open.minutes_given || open.minutes_asked) + " of admin time",
        open.status === "waiting" ? "Waiting for IT" : "Starting in a moment",
        h("button", { type: "button", class: "btn small", onclick: function () { go("admin"); } }, "Open"), open.status === "waiting" ? "wait" : ""));
    }
    (S.apps || []).forEach(function (x) {
      var r = rowsFor(x.id)[0];
      var running = x.busy || (r && r.status === "approved");
      if (!running) return;
      if (x.wait_close && !x.busy) { items.push(item(appIcon(x, 40), x.name, "Updates when you close it", "", "wait")); return; }
      var stoppable = x.busy !== "uninstalling" && (x.can_cancel || (!x.busy && r && r.status === "approved"));
      var said = x.busy === "uninstalling" ? (x.progress || "Uninstalling...") : r && r.status === "approved" && r.job_status !== "sent" && !x.busy ? "Starting soon..." : (x.progress || "Installing...");
      items.push(item(appIcon(x, 40), x.name, progressBox(said, null, x.name, ""),
        stoppable ? cancelBtn({ app_id: x.id }, x.name, x.busy ? x.progress : "") : null));
    });
    othersList().forEach(function (o) {
      if (!o.busy) return;
      items.push(item(localIcon({ name: o.name, key: o.key }, 40), plainName(o.name, o.installed), progressBox(o.progress || "Updating...", null, plainName(o.name, o.installed), ""),
        o.can_cancel ? cancelBtn({ winget_id: o.id, mine: !!o.mine }, plainName(o.name, o.installed), o.progress) : null));
    });
    var ups = updatesList().concat(othersList().filter(function (o) { return !o.busy; }));
    if (ups.length) {
      items.push(item(ico("refresh"), ups.length === 1 ? ups[0].name + " update" : ups.length + " updates", "New versions of your apps",
        h("button", { type: "button", class: "btn small", onclick: function () { go("updates"); } }, "See")));
    }
    var waiting = (S.rows || []).filter(function (r) { return r.status === "waiting" && r.kind !== "admin_time"; });
    if (waiting.length === 1) {
      var w = waiting[0];
      items.push(item(ico(w.kind === "suggestion" ? "bulb" : "inbox"), w.kind === "suggestion" ? "Suggested: " + (w.app_name || "an app") :
        (w.kind === "uninstall" ? "Uninstall " : "") + (w.app_name || "An app"), "Waiting for IT",
        h("button", { type: "button", class: "btn small", onclick: function () { S.reqTab = "open"; go("requests"); } }, "See"), "wait"));
    } else if (waiting.length > 1) {
      items.push(item(ico("inbox"), waiting.length + " requests", "Waiting for IT",
        h("button", { type: "button", class: "btn small", onclick: function () { S.reqTab = "open"; go("requests"); } }, "See"), "wait"));
    }
    var day = Date.now() - 86400000;
    (S.rows || []).forEach(function (r) {
      if (r.kind !== "app" || r.status !== "done" || r.ok || r.fixed || !r.store_app_id || (toDate(r.decided_utc || r.created_utc) || 0) < day) return;
      var x = (S.apps || []).filter(function (y) { return y.id === r.store_app_id; })[0];
      if (!x || x.installed === true || x.busy || rowsFor(x.id)[0] !== r) return;
      items.push(item(appIcon(x, 40), x.name, r.retry === false ? "Did not install. IT has been told." : "Did not install",
        r.retry === false ? h("button", { type: "button", class: "btn small", onclick: function () { openApp(x, "store"); } }, "Why")
          : h("button", { type: "button", class: "btn small", title: r.why || "", onclick: function () { askInstall(x); } }, "Try again"), "bad"));
    });
    if (!items.length) return;
    var more = items.length > 4 ? items.length - 3 : 0;
    var shown = more ? items.slice(0, 3) : items;
    var strip = h("div", { class: "nowstrip" }, shown);
    if (more) strip.appendChild(item(ico("inbox"), more + " more", "In My requests",
      h("button", { type: "button", class: "btn small", onclick: function () { go("requests"); } }, "See")));
    add(box, [h("div", { class: "sechead now-h" }, h("h2", null, "Now")), strip]);
  }

  // ---- One app's page (from a tile on the Store or Installed): what it is, how it installs, and your requests for it
  var appBox;
  var REQS_SHOWN = 3;          // requests shown on an app's page before Show all
  PAGES.app = {
    render: function (view) {
      appBox = h("div", { class: "apppage" });
      view.appendChild(appBox);
    },
    update: function () {
      if (!appBox) return;
      var a = (S.apps || []).filter(function (x) { return x.id === S.appId; })[0];
      var key = JSON.stringify([S.appId, !!S.apps, a && [a.name, a.publisher, a.version, a.description, a.category, a.needs_approval,
        a.update, a.installed_version, a.whats_new,
        a.testing, a.installed, a.installed_for, a.busy, a.progress, a.can_uninstall, a.mine_key, a.icon_sha256, a.installs, a.file_size,
        a.for_person, a.last && [a.last.id, a.last.ok], a.wait_close, a.can_cancel, a.open], rowsFor(S.appId).map(function (r) { return [r.id, r.status, r.job_status, r.ok, r.why, r.retry, r.fixed]; }),
        reqRulesKey(), Object.keys(S.mineBusy), S.appReqAll]);
      if (key === S.key) return;
      S.key = key;
      clear(appBox);
      var back = h("button", { type: "button", class: "btn quiet back", onclick: function () { go(S.from); } },
        icon("back"), S.from === "installed" ? "Installed" : S.from === "updates" ? "Updates" : "IO Store");
      appBox.appendChild(back);
      if (!a) {
        appBox.appendChild(h("div", { class: "card empty" }, S.apps ? "This app is no longer in the IO Store." : (S.appsErr || "Loading...")));
        return;
      }
      var tags = h("div", { class: "meta" },
        a.category ? h("span", { class: "tag" }, a.category) : null,
        a.testing ? h("span", { class: "tag test" }, "Testing: only test laptops see it") :
          h("span", { class: "tag" + (a.needs_approval ? " ask" : "") }, a.needs_approval ? "Needs IT approval" : "Installs right away"),
        a.for_person ? h("span", { class: "tag" }, "Only for you") : null);
      appBox.appendChild(h("section", { class: "card apphead", "aria-labelledby": "appName" },
        appIcon(a, 104),
        h("div", { class: "htext" }, h("h1", { id: "appName" }, a.name),
          h("div", { class: "pub" }, a.publisher || ""), tags),
        h("div", { class: "act" }, appAction(a, true))));
      var how = a.needs_approval
        ? ["IT decides on this app. When you ask, you write why you need it" + (reqRules().ticket !== "off" ? " (and your helpdesk ticket number)" : "") + ".",
          "When IT says yes, it installs in the background for this laptop, without admin rights.",
          "You get a notification when IT decides and when it is installed."]
        : [a.for_person ? "It installs in the background, without admin rights. You can keep working."
            : "It installs in the background for this laptop, without admin rights. You can keep working.",
          "You get a notification when it is installed."];
      if (a.for_person) how.splice(1, 0, "It installs only for you, into your own profile (other people on this laptop don't get it). " +
        "Stay signed in until it is done.");
      how.push(a.can_uninstall ? "You can uninstall it yourself, here or on the Installed page." :
        "IT keeps this app on the laptops: to remove it, ask IT.");
      var facts = h("dl", { class: "facts" });
      function fact(k, v) { if (v) add(facts, [h("dt", null, k), h("dd", null, v)]); }
      fact("Made by", a.publisher);
      fact("Version", a.version);
      fact("Category", a.category);
      fact("Download size", sizeText(a.file_size));
      fact("In the IO Store since", dayText(a.added_utc));
      fact("Installed from the IO Store", a.installs ? (a.installs === 1 ? "once" : a.installs + " times") : "");
      fact("On this laptop", a.installed === true ? (a.installed_for === "you" ? "Installed, only for you" : "Installed for everyone") +
        (a.installed_version ? ", version " + a.installed_version : "") : a.installed === false ? "Not installed" : "");
      var mine = rowsFor(a.id);
      var lastReq = mine[0];
      var whyBox = lastReq && lastReq.status === "done" && lastReq.ok === false && lastReq.why && !lastReq.fixed && !a.busy && a.installed !== true
        ? h("div", { class: "card pad whyfail" }, h("h2", { class: "sec" }, "Why it did not install"), h("p", { class: "about" }, lastReq.why)) : null;
      // the newest REQS_SHOWN requests; the rest behind Show all (so the right side never runs far below the left)
      var reqs = h("div", { class: "rows mini" + (S.appReqAll ? " all" : "") });
      mine.slice(0, S.appReqAll ? mine.length : REQS_SHOWN).forEach(function (r) { reqs.appendChild(requestMini(r)); });
      var reqMore = mine.length > REQS_SHOWN ? h("button", { type: "button", class: "btn quiet small reqmore",
        "aria-expanded": S.appReqAll ? "true" : "false", onclick: function () { S.appReqAll = !S.appReqAll; updatePage(); } },
        S.appReqAll ? "Show fewer" : "Show all " + mine.length) : null;
      appBox.appendChild(h("div", { class: "cols" },
        h("div", { class: "stack" }, whyBox,
          a.update || a.update_auto ? h("div", { class: "card pad newver" }, h("h2", { class: "sec" }, "Version " + newVersion(a) + " is ready"),
            h("p", { class: "about sel" }, a.whats_new || "A newer version of this app is out."),
            h("p", { class: "note" }, "You have version " + (a.installed_version || "?") + ". " +
              (a.update ? "Updating needs no approval." : autoWhen(a) + ", in the background."))) : null,
          h("div", { class: "card pad" }, h("h2", { class: "sec" }, "About this app"),
            h("p", { class: "about sel" }, a.description || "IT has not written a description for this app yet.")),
          h("div", { class: "card pad" }, h("h2", { class: "sec" }, "How it installs"),
            h("ul", { class: "list" }, how.map(function (t) { return h("li", null, t); })))),
        // Details stays in view on the right while the page scrolls (like the Microsoft Store)
        h("div", { class: "stack appside" },
          h("div", { class: "card pad" }, h("h2", { class: "sec" }, "Details"), facts))));
      // your requests across the whole width under both columns: a long list never leaves one side empty
      appBox.appendChild(h("div", { class: "card pad reqcard" }, h("h2", { class: "sec" }, "Your requests for it"),
        mine.length ? reqs : h("p", { class: "about" }, "You have not asked for it on this laptop in the last 30 days."),
        reqMore));
    }
  };

  // Featured: the newest apps IT added, one at a time in a big glass banner; it moves on every 8 seconds (not while the
  // mouse is on it, and never for people who turned animations off in Windows)
  var spot = { list: [], i: 0, timer: null, paused: false, key: "" };
  function stopSpot() { if (spot.timer) { clearInterval(spot.timer); spot.timer = null; } }
  function drawSpot(list) {
    var key = list.map(function (f) { var a = f.app; return a.id + ":" + f.why + ":" + (a.installed ? 1 : 0) + ":" + (a.busy || "") + ":" + (a.icon_sha256 || ""); }).join("|") +
      ":" + (S.rows || []).length;
    spot.list = list;
    if (spot.i >= list.length) spot.i = 0;
    if (key !== spot.key || !storeSpot.firstChild) { spot.key = key; showSpot(); }
    if (!spot.timer && list.length > 1 && !(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches)) {
      spot.timer = setInterval(function () {
        if (spot.paused || S.page !== "store" || document.hidden) return;
        spot.i = (spot.i + 1) % spot.list.length;
        showSpot();
      }, 8000);
    }
  }
  function showSpot() {
    var f = spot.list[spot.i];
    if (!f) return;
    var a = f.app;
    var dots = h("div", { class: "dots", role: "group", "aria-label": "Featured apps" });
    spot.list.forEach(function (x, i) {
      dots.appendChild(h("button", { type: "button", "aria-label": x.app.name, "aria-current": i === spot.i ? "true" : "false",
        onclick: function () { spot.i = i; showSpot(); } }));
    });
    var hero = h("section", { class: "hero glass", "aria-labelledby": "heroName" }, appIcon(a, 112),
      h("div", { class: "htext" },
        h("div", { class: "kick" }, icon(f.why.indexOf("Popular") === 0 ? "trend" : "spark"), f.why),
        h("h2", { id: "heroName" }, h("button", { type: "button", class: "nmlink", onclick: function () { openApp(a, "store"); } }, a.name)),
        h("p", null, a.description || (a.publisher ? "From " + a.publisher + "." : "")),
        h("div", { class: "meta" }, a.category ? h("span", { class: "tag" }, a.category) : null,
          a.needs_approval ? h("span", { class: "tag ask" }, "Needs IT approval") : h("span", { class: "tag" }, "Installs right away"))),
      h("div", { class: "act" }, appAction(a, true),
        h("button", { type: "button", class: "btn quiet small", onclick: function () { openApp(a, "store"); } }, "About this app", icon("chev"))),
      spot.list.length > 1 ? dots : null);
    hero.addEventListener("mouseenter", function () { spot.paused = true; });
    hero.addEventListener("mouseleave", function () { spot.paused = false; });
    hero.addEventListener("focusin", function () { spot.paused = true; });
    hero.addEventListener("focusout", function () { spot.paused = false; });
    clear(storeSpot).appendChild(hero);
  }

  function appAction(a, big) {
    var rows = rowsFor(a.id);
    var r = rows.length ? rows[0] : null;
    var right;
    function spin(text) { return h("span", { class: "state" }, h("span", { class: "spin", "aria-hidden": "true" }), text); }
    function unBtn(label) {
      if (a.installed_for === "you" && a.mine_key) {
        return h("button", { type: "button", class: "btn small",
          onclick: function () { askUninstallMine({ key: a.mine_key, name: a.name }, a); } }, label || "Uninstall");
      }
      return a.can_uninstall ? h("button", { type: "button", class: "btn small", onclick: function () { askUninstall(a); } },
        label || "Uninstall") : null;
    }
    if (a.mine_key && S.mineBusy[a.mine_key]) return spin("Uninstalling...");
    var lastUn = a.last && a.last.kind === "uninstall" ? a.last : null;
    if (a.busy === "uninstalling") {
      right = spin("Uninstalling...");
    } else if (a.busy === "installing") {
      right = progressBox(a.progress || "Installing...", a.can_cancel ? { app_id: a.id } : null, a.name, a.progress);
    } else if (r && r.status === "waiting") {
      right = h("span", { class: "state wait" }, "Waiting for IT",
        h("button", { type: "button", class: "btn quiet small", onclick: function () { cancelRequest(r, a.name); } }, "Cancel"));
    } else if (a.wait_close && a.installed === true) {
      right = waitState(a.wait_close, a.name, a.can_cancel ? { app_id: a.id } : null);
    } else if (r && r.status === "approved") {
      right = progressBox(r.job_status === "sent" ? "Installing..." : "Starting soon...", { app_id: a.id }, a.name, "");
    } else if (a.installed === true && a.update && !(lastUn && !lastUn.ok)) {
      right = h("span", { class: "state" }, h("button", { type: "button", class: "btn primary small", onclick: function () { askUpdate([a]); } },
        big ? "Update to " + newVersion(a) : "Update"));
    } else if (a.installed === true) {
      right = lastUn && !lastUn.ok
        ? h("span", { class: "state bad", title: forPerson(lastUn.message, a.name) }, "Not uninstalled", unBtn("Try again"))
        : h("span", { class: "state ok" }, icon("check"), "Installed", a.open ? openBtn({ app_id: a.id }, a.name, big) : null, unBtn());
    } else if (a.installed !== false && r && r.status === "done" && r.ok) {
      // the agent has not read the installed apps yet: the last request says it
      right = h("span", { class: "state ok" }, icon("check"), "Installed");
    } else if (r && r.status === "done" && !r.ok && !lastUn && !r.fixed) {
      right = h("span", { class: "state bad", title: r.why || "" }, "Did not install",
        r.retry === false ? null : h("button", { type: "button", class: "btn small", onclick: function () { askInstall(a); } }, "Try again"));
    } else if (r && r.status === "denied" && !lastUn) {
      right = h("span", { class: "state bad" }, "IT said no",
        h("button", { type: "button", class: "btn small", onclick: function () { askInstall(a); } }, "Ask again"));
    } else {
      right = h("button", { type: "button", class: a.needs_approval && !big ? "btn" : "btn primary",
        onclick: function () { askInstall(a); } }, a.needs_approval ? (big ? "Request it" : "Request") : (big ? "Install" : "Install"));
    }
    return right;
  }

  // the agent's words are written for IT; the person does not need "IT can add ... in the panel" (see notices.py)
  function forPerson(message, name) {
    var why = String(message || "");
    if (why.indexOf(name + ": ") === 0) why = why.slice(name.length + 2);
    why = why.replace(/[;,]\s*if not, IT can add[^.]*/, "");
    why = why.charAt(0).toUpperCase() + why.slice(1);
    var keep = why.split(/(?<=[.!?])\s+/).filter(function (x) {
      x = x.trim();
      return x && x.indexOf("panel") < 0 && x.indexOf("IT can add") !== 0;
    });
    var text = keep.join(" ").trim();
    if (text && ".!?".indexOf(text.charAt(text.length - 1)) < 0) text += ".";
    return text ? text + " IT can see what went wrong." : "IT can see what went wrong.";
  }

  function askUninstall(a) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn danger" }, "Uninstall");
      yes.addEventListener("click", function () {
        busy(yes, true, "Starting...");
        call("uninstall", a.id).then(function (r) {
          busy(yes, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          toast(a.name + " is being uninstalled. You get a notification when it is done.", "ok");
          refreshStore(true);
        });
      });
      add(box, [h("div", { class: "top" }, appIcon(a, 44), h("h2", { id: "dlgTitle" }, "Uninstall " + a.name + "?")),
        h("p", null, "It is removed from this laptop in the background, without asking for admin rights. Close " + a.name +
          " first. Your own files are kept."),
        a.needs_approval ? h("p", { class: "note" }, "To install it again later, you ask IT again.") : null,
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep it"), yes)]);
    });
  }

  function askInstall(a, again) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var okBtn = h("button", { type: "button", class: "btn primary" }, a.needs_approval ? "Send to IT" : "Install");
      var reason = null;
      var body;
      var fields = a.needs_approval ? itFields(err) : { nodes: [], read: function () { return {}; } };
      if (a.needs_approval) {
        reason = h("textarea", { class: "in", id: "why", maxlength: "500", placeholder: "For example: I need it for the ABC project database work." });
        body = [closedBanner(false), h("p", null, "IT decides on this app. Write why you need it; you get a notification when IT decides."),
          h("div", { class: "field" }, h("label", { for: "why" }, "Why do you need it?"), reason,
            h("span", { class: "hint" }, "IT sees your name, this laptop and your reason.")), fields.nodes];
      } else {
        body = [closedBanner(true), h("p", null, (again ? "It is installed again" : "It installs") +
          (a.for_person ? " only for you, into your own profile, in the background. Stay signed in until it is done; " +
            "you get a notification then." : " in the background for this laptop. You can keep working; you get a notification when it is done."))];
      }
      if (requestsClosed(!a.needs_approval)) okBtn.disabled = true;
      okBtn.addEventListener("click", function () {
        var text = reason ? reason.value.trim() : "";
        err.textContent = "";
        if (reason && text.length < 5) { err.textContent = "Write a few words about why you need it."; reason.focus(); return; }
        var extra = fields.read();
        if (!extra) return;
        busy(okBtn, true, a.needs_approval ? "Sending..." : "Starting...");
        call("request_app", a.id, text, extra).then(function (r) {
          busy(okBtn, false);
          if (!r.ok && r.code === "reason_needed" && !a.needs_approval) {
            // IT changed this app to need approval since the list was loaded: ask again with a reason
            close();
            refreshStore(true).then(function () {
              var now = (S.apps || []).filter(function (x) { return x.id === a.id; })[0];
              if (now) { askInstall(now); toast("IT changed " + a.name + ": it now needs IT approval.", "bad"); }
            });
            return;
          }
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          var waiting = r.request && r.request.status === "waiting";
          toast(waiting ? "Sent to IT. You get a notification when IT decides." :
            a.name + " is being installed. You get a notification when it is done.", "ok");
          refreshStore(true);
          refreshRequests(true);
        });
      });
      add(box, [h("div", { class: "top" }, appIcon(a, 44), h("h2", { id: "dlgTitle" },
        (a.needs_approval ? "Ask IT for " : (again ? "Install again: " : "Install ")) + a.name)),
        body, err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Cancel"), okBtn)]);
    });
  }

  function cancelRequest(r, what) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn danger" }, "Cancel request");
      yes.addEventListener("click", function () {
        busy(yes, true, "Cancelling...");
        call("cancel", r.id).then(function (res) {
          busy(yes, false);
          if (!res.ok) { err.textContent = res.error || "It did not work."; return; }
          close();
          toast("Request cancelled.", "ok");
          refreshRequests(true);
        });
      });
      add(box, [h("h2", { id: "dlgTitle" }, "Cancel your request?"),
        h("p", null, "Your request for " + what + " is taken back. IT sees that you cancelled it."), err,
        h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep it"), yes)]);
    });
  }

  // ---- Installed: every app on this laptop (from the IO Store, and the ones that were here before)
  var instList, instMsg, instHead, instTabs;
  function refreshInstalled() {
    return call("installed").then(function (r) {
      if (r.ok) { S.installed = r.apps; S.instAllowed = !!r.allowed; S.installedErr = ""; }
      else { S.installedErr = r.error || "The apps on this laptop could not be listed."; }
      if (S.page === "installed") PAGES.installed.update();
    });
  }
  function requestFor(key) {
    return (S.rows || []).filter(function (r) { return r.kind === "uninstall" && r.entry_key === key; })[0] || null;
  }
  PAGES.installed = {
    render: function (view) {
      var again = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Refresh");
      again.addEventListener("click", function () {
        busy(again, true, "Refreshing...");
        Promise.all([refreshInstalled(), refreshStore(true), refreshRequests(true)]).then(function () { busy(again, false); });
      });
      instMsg = h("div");
      instHead = h("div", { class: "sechead", style: "margin-top:0" });
      instList = h("div", { class: "grid" });
      instTabs = h("div", { class: "tabs", role: "tablist", "aria-label": "Installed" });
      add(view, [
        head("Installed", "The apps on this laptop, and the IO Store apps you had on your other laptops.", again),
        instTabs, instHead, instMsg, instList
      ]);
      refreshInstalled();
      refreshLibrary(true);
    },
    update: function () {
      if (!instList) return;
      // drawn again only when something it shows changed (the status comes every 5 seconds)
      var key = JSON.stringify([S.instTab, S.iq, S.installed, S.installedErr, S.library, S.libraryErr, S.appsErr, Object.keys(S.mineBusy),
        (S.apps || []).map(function (a) { return [a.id, a.installed, a.installed_for, a.busy, a.progress, a.update, a.icon_sha256, a.can_uninstall, a.mine_key, a.last && [a.last.id, a.last.ok], a.wait_close, a.can_cancel, a.open]; }),
        (S.rows || []).map(function (r) { return [r.id, r.status, r.job_status, r.ok]; })]);
      if (key === S.key) return;
      S.key = key;
      clear(instTabs);
      [["here", "On this laptop"], ["mine", "My apps"]].forEach(function (t) {
        instTabs.appendChild(h("button", { type: "button", role: "tab", class: "tab", "aria-selected": S.instTab === t[0] ? "true" : "false",
          onclick: function () { S.instTab = t[0]; S.key = ""; if (t[0] === "mine") refreshLibrary(true); PAGES.installed.update(); } }, t[1]));
      });
      if (S.instTab === "mine") { drawLibrary(); return; }
      clear(instMsg);
      clear(instList);
      if (!S.installed) {
        instList.hidden = true;
        instMsg.appendChild(h("div", { class: "card empty" }, S.installedErr || "Listing the apps on this laptop..."));
        return;
      }
      var q = S.iq.trim().toLowerCase();
      var list = S.installed.filter(function (a) { return !q || (a.name + " " + a.publisher).toLowerCase().indexOf(q) >= 0; });
      clear(instHead);
      instHead.appendChild(h("h2", null, q ? "Results for \u201c" + S.iq.trim() + "\u201d" : "On this laptop"));
      instHead.appendChild(h("span", { class: "count" }, list.length === 1 ? "1 app" : list.length + " apps"));
      instList.hidden = !list.length;
      if (!list.length) {
        instMsg.appendChild(h("div", { class: "card empty" }, q ? "No installed app matches your search." : "No apps found on this laptop."));
        return;
      }
      list.forEach(function (a) { instList.appendChild(installedTile(a)); });
    }
  };

  // My apps: the IO Store apps you installed before, on any of your laptops; put the missing ones back here
  function drawLibrary() {
    clear(instMsg);
    clear(instList);
    clear(instHead);
    if (!S.library || !S.apps) {
      instList.hidden = true;
      instMsg.appendChild(h("div", { class: "card empty" }, S.libraryErr || S.appsErr || "Listing your apps..."));
      return;
    }
    var byId = {};
    (S.apps || []).forEach(function (a) { byId[a.id] = a; });
    var q = S.iq.trim().toLowerCase();
    var rows = S.library.filter(function (r) { return byId[r.app_id] && (!q || byId[r.app_id].name.toLowerCase().indexOf(q) >= 0); });
    var missing = rows.map(function (r) { return byId[r.app_id]; }).filter(function (a) { return pickable(a); });
    instHead.appendChild(h("h2", null, q ? "Results for \u201c" + S.iq.trim() + "\u201d" : "My apps"));
    instHead.appendChild(h("div", { class: "headright" }, h("span", { class: "count" }, rows.length === 1 ? "1 app" : rows.length + " apps"),
      missing.length ? h("button", { type: "button", class: "btn primary small", onclick: function () {
        askMany(missing, { title: "Put back " + (missing.length === 1 ? missing[0].name : missing.length + " apps"),
          button: "Put back " + (missing.length === 1 ? "1 app" : missing.length + " apps"),
          reason: "I had " + (missing.length === 1 ? "it" : "them") + " on my other laptop. Putting " + (missing.length === 1 ? "it" : "them") +
            " back on this laptop.",
          after: function () { refreshLibrary(true); } });
      } }, missing.length === 1 ? "Put back 1 missing app" : "Put back all " + missing.length + " missing") : null));
    instList.hidden = !rows.length;
    if (!rows.length) {
      instMsg.appendChild(h("div", { class: "card empty" }, q ? "None of your apps matches your search." :
        "Apps you install from the IO Store show here, also the ones on your other laptops, so you can put them back on a new laptop in one click."));
      return;
    }
    rows.forEach(function (r) {
      var a = byId[r.app_id];
      var where = r.laptops && r.laptops.length ? "Installed on " + r.laptops.join(", ") : "Installed before";
      instList.appendChild(opener(h("div", { class: "card app inst" },
        h("div", { class: "top" }, appIcon(a, 52), h("div", { style: "min-width:0" }, nameButton(a, "installed"),
          h("div", { class: "pub" }, [a.publisher, a.version ? "version " + a.version : ""].filter(Boolean).join(", ")))),
        h("div", { class: "where lib" }, icon("laptop"), h("span", null, where + (r.last_utc ? ", last " + dayText(r.last_utc) : ""))),
        h("div", { class: "bottom" }, a.installed === true ? h("span", { class: "tag" }, "On this laptop") : h("span"), appAction(a))), a, "installed"));
    });
  }

  // one app on this laptop, as a tile like the Store's: its real icon, name, maker and version, who it is installed
  // for, and what the person can do with it
  function installedTile(a) {
    var store = a.store_app_id ? (S.apps || []).filter(function (x) { return x.id === a.store_app_id; })[0] : null;
    var where = a.scope === "user" ? "Only for you" : "For everyone on this laptop";
    var right;
    function spin(text) { return h("span", { class: "state" }, h("span", { class: "spin", "aria-hidden": "true" }), text); }
    function btn(label, fn, title) { return h("button", { type: "button", class: "btn small", title: title || null, onclick: fn }, label); }
    var r = requestFor(a.key);
    if (store) {
      right = appAction(store);
    } else if (a.action === "store") {
      right = h("span", { class: "state" }, "From the IO Store");
    } else if (a.busy === "uninstalling" || S.mineBusy[a.key] || (r && r.status === "approved")) {
      right = spin("Uninstalling...");
    } else if (a.action === "mine") {
      right = btn("Uninstall", function () { askUninstallMine(a); });
    } else if (r && r.status === "waiting") {
      right = h("span", { class: "state wait" }, "Waiting for IT",
        h("button", { type: "button", class: "btn quiet small", onclick: function () { cancelRequest(r, "uninstalling " + a.name); } }, "Cancel"));
    } else if (a.action === "uninstall") {
      right = a.last && !a.last.ok
        ? h("span", { class: "state bad", title: forPerson(a.last.message, a.name) }, "Not uninstalled",
          btn("Try again", function () { askUninstallOther(a); }))
        : btn("Uninstall", function () { askUninstallOther(a); });
    } else {
      var said = r && r.status === "denied" ? "IT said no" : (r && r.status === "done" && !r.ok ? "Not uninstalled" : "");
      right = h("span", { class: "state" + (said ? " bad" : "") }, said,
        btn("Ask IT to uninstall", function () { askItToUninstall(a); },
          a.protected ? "IT keeps this app on the laptops. Ask IT if you need it removed." : ""));
    }
    if (!store && a.open && a.action !== "store" && !a.busy && !S.mineBusy[a.key]) {
      right = h("span", { class: "state" }, openBtn({ key: a.key }, a.name, false), right);
    }
    var ic = store && store.icon_sha256 ? appIcon(store, 52) : localIcon(a, 52);
    if (store || a.action === "store") where = a.scope === "user" ? "IO Store app, only for you" : "IO Store app, for everyone";
    var kept = a.protected && !store && a.action !== "store"
      ? h("span", { class: "tag kept", title: "IT keeps this app on the laptops." }, "Kept by IT") : null;
    var card = h("div", { class: "card app inst" + (store ? "" : " still") },
      h("div", { class: "top" }, ic,
        h("div", { style: "min-width:0" }, store ? nameButton(store, "installed") : h("div", { class: "nm", title: a.name }, a.name),
          h("div", { class: "pub" }, [a.publisher, a.version ? "version " + a.version : ""].filter(Boolean).join(", ")))),
      h("div", { class: "where" }, icon(a.scope === "user" ? "user" : "laptop"), h("span", null, where), kept),
      h("div", { class: "bottom" }, h("span"), right));
    return store ? opener(card, store, "installed") : card;
  }

  function askUninstallOther(a) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn danger" }, "Uninstall");
      yes.addEventListener("click", function () {
        busy(yes, true, "Starting...");
        call("uninstall_other", a.key).then(function (r) {
          busy(yes, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          toast(a.name + " is being uninstalled. You get a notification when it is done.", "ok");
          refreshInstalled();
        });
      });
      add(box, [h("div", { class: "top" }, localIcon(a, 44), h("h2", { id: "dlgTitle" }, "Uninstall " + a.name + "?")),
        h("p", null, "It is removed from this laptop for everyone, in the background, without asking for admin rights. Close " +
          a.name + " first. Your own files are kept."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep it"), yes)]);
    });
  }

  function askItToUninstall(a) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var reason = h("textarea", { class: "in", id: "unWhy", maxlength: "500", placeholder: "For example: I don't use it any more." });
      var fields = itFields(err);
      var yes = h("button", { type: "button", class: "btn primary" }, "Send to IT");
      if (requestsClosed(false)) yes.disabled = true;
      yes.addEventListener("click", function () {
        err.textContent = "";
        var extra = fields.read();
        if (!extra) return;
        busy(yes, true, "Sending...");
        call("ask_uninstall", a.key, reason.value.trim(), extra).then(function (r) {
          busy(yes, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          close();
          toast("Sent to IT. You get a notification when IT decides.", "ok");
          refreshRequests(true);
        });
      });
      add(box, [h("div", { class: "top" }, localIcon(a, 44), h("h2", { id: "dlgTitle" }, "Ask IT to uninstall " + a.name + "?")),
        h("p", null, a.protected ? "IT keeps " + a.name + " on the laptops. IT decides whether it can be removed from yours."
          : a.name + " is installed for everyone on this laptop. When IT says yes, it is removed in the background, without admin rights."),
        closedBanner(false),
        h("div", { class: "field" }, h("label", { for: "unWhy" }, "Why (optional)"), reason), fields.nodes,
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Cancel"), yes)]);
    });
  }

  // an app only in the person's own profile: uninstalled by this app, as the person (no admin rights needed)
  function askUninstallMine(a, storeApp) {
    dialog(function (box, close) {
      var err = h("div", { class: "err", role: "alert" });
      var yes = h("button", { type: "button", class: "btn danger" }, "Uninstall");
      yes.addEventListener("click", function () {
        close();
        S.mineBusy[a.key] = true;
        updatePage();
        toast("Uninstalling " + a.name + "...", "ok");
        // the window's Python side starts it and answers at once; minePoll follows it until it has ended
        mineStarting[a.key] = true;
        callWithin(20000, "uninstall_mine", a.key, a.name).then(function (r) {
          delete mineStarting[a.key];
          if (!r.ok) {
            delete S.mineBusy[a.key];
            toast(r.error || (a.name + " could not be uninstalled."), "bad");
            updatePage();
            return;
          }
          minePoll();
        });
      });
      add(box, [h("div", { class: "top" }, storeApp ? appIcon(storeApp, 44) : localIcon(a, 44), h("h2", { id: "dlgTitle" }, "Uninstall " + a.name + "?")),
        h("p", null, a.name + " is installed only for you, so you can remove it without admin rights. Close " + a.name +
          " first. If its own uninstaller opens, answer it."),
        err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep it"), yes)]);
    });
  }

  // Own-profile uninstalls run in the window's Python side (minejobs.py): asked every 2 s until none is left.
  // It also finds them again after the page was reloaded. No answer 4 times in a row: the spinner stops and the
  // person is told to open the window again (never "Uninstalling..." for ever).
  var mineTimer = null, mineFails = 0, mineStarting = {};
  function minePoll() {
    if (mineTimer) return;
    mineFails = 0;
    mineTimer = setInterval(mineTick, 2000);
    mineTick();
  }
  function mineStop() {
    if (mineTimer) { clearInterval(mineTimer); mineTimer = null; }
  }
  var mineAsking = false;
  function mineTick() {
    if (mineAsking) return;
    mineAsking = true;
    callWithin(15000, "mine_state").then(function (r) {
      mineAsking = false;
      var changed = false;
      if (!r || !r.ok) {
        mineFails += 1;
        if (mineFails >= 4) {
          mineStop();
          if (Object.keys(S.mineBusy).length) {
            S.mineBusy = {};
            toast("The IO Store window lost track of the uninstall. Close the IO Store window and open it again, " +
              "then look in Installed.", "bad");
            updatePage();
          }
        }
        return;
      }
      mineFails = 0;
      var done = r.done || {}, busy = r.busy || [];
      Object.keys(done).forEach(function (k) {
        var d = done[k] || {}, name = d.name || "The app";
        delete S.mineBusy[k];
        changed = true;
        if (d.ok) toast(d.message || (name + " is uninstalled."), "ok");
        else toast(d.error || (name + " could not be uninstalled."), "bad");
      });
      busy.forEach(function (k) { if (!S.mineBusy[k]) { S.mineBusy[k] = true; changed = true; } });
      Object.keys(S.mineBusy).forEach(function (k) {
        if (busy.indexOf(k) < 0 && !done[k] && !mineStarting[k]) { delete S.mineBusy[k]; changed = true; }
      });
      if (changed) {
        refreshInstalled();
        refreshStore(true);
        updatePage();
      }
      if (!busy.length) mineStop();
    });
  }

  // ---- Admin time
  var adminBox;
  function adminMinutes() {
    var m = S.status && S.status.rules && S.status.rules.admin_minutes;
    return (m && m.length) ? m : [15, 30];
  }

  PAGES.admin = {
    render: function (view) {
      adminBox = h("div");
      var most = adminMinutes()[adminMinutes().length - 1];
      add(view, [head("Admin time", "Admin rights on this laptop for up to " + minutesText(most) + ", after IT says yes. You don't " +
        "need admin time to install apps from the IO Store.", refreshBtn(function () {
          return Promise.all([refreshStatus(), refreshRequests(true), refreshHealth(false)]);
        })), adminBox]);
    },
    update: function () {
      if (!adminBox) return;
      var a = myAdmin();
      var other = S.status && S.status.admin && S.status.admin.someone_else;
      var open = openAdminRequest();
      var t = S.adminToday;
      var key = a ? "run:" + a.ends_utc : other ? "other" : open ? "open:" + open.id + ":" + open.status :
        (S.status ? "form:" + (t ? t.left + ":" + t.limit + ":" + t.allowed : "-") + ":" + reqRulesKey() + ":" +
          adminMinutes().join(",") + ":" + (S.health ? S.health.admin_rule + healthBad().map(function (i) { return i.key; }).join(",") : "") : "loading");
      if (key === S.key) { tick(); return; }
      S.key = key;
      clear(adminBox);
      if (key === "loading") { adminBox.appendChild(h("div", { class: "card empty" }, S.statusErr ? S.statusErr.error : "Loading...")); return; }
      if (a) adminBox.appendChild(adminRunning(a));
      else if (other) adminBox.appendChild(h("div", { class: "cols" }, h("div", { class: "card pad" },
        h("h2", { class: "sec" }, "Someone else has admin time on this laptop"),
        h("p", { class: "note" }, "Only one person can have admin time on a laptop at once. You can ask when it has ended.")), rulesCard()));
      else if (open) adminBox.appendChild(adminOpen(open));
      else adminBox.appendChild(adminForm());
      tick();
    }
  };

  function adminRunning(a) {
    var end = h("button", { type: "button", class: "btn danger" }, "End admin time now");
    end.addEventListener("click", function () {
      dialog(function (box, close) {
        var err = h("div", { class: "err", role: "alert" });
        var yes = h("button", { type: "button", class: "btn danger" }, "End now");
        yes.addEventListener("click", function () {
          busy(yes, true, "Ending...");
          call("end_admin").then(function (r) {
            busy(yes, false);
            if (!r.ok) { err.textContent = r.error || "It did not work."; return; }
            close();
            toast(r.message || "Admin time ended.", r.clean === false ? "bad" : "ok");
            refreshStatus();
            refreshRequests(true);
          });
        });
        add(box, [h("h2", { id: "dlgTitle" }, "End admin time now?"),
          h("p", null, "Your account goes back to a standard account at once. " + (closesAtEnd()
            ? "Programs you opened as administrator are closed, so save your work in them first."
            : "Programs you already opened as administrator keep running until you close them.")),
          err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet", onclick: close }, "Keep it"), yes)]);
      });
    });
    var NS = "http://www.w3.org/2000/svg";
    function svgEl(tag, attrs) {
      var e = document.createElementNS(NS, tag);
      Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
      return e;
    }
    var ring = svgEl("svg", { viewBox: "0 0 176 176", "aria-hidden": "true" });
    var defs = svgEl("defs", {}), grad = svgEl("linearGradient", { id: "ringg", x1: "0", y1: "0", x2: "1", y2: "1" });
    grad.appendChild(svgEl("stop", { offset: "0", "stop-color": "var(--a1)", style: "stop-color:var(--a1)" }));
    grad.appendChild(svgEl("stop", { offset: "1", "stop-color": "var(--a2)", style: "stop-color:var(--a2)" }));
    defs.appendChild(grad);
    ring.appendChild(defs);
    ring.appendChild(svgEl("circle", { class: "trk", cx: "88", cy: "88", r: "76" }));
    ring.appendChild(svgEl("circle", { class: "val", id: "cdRing", cx: "88", cy: "88", r: "76", "stroke-dasharray": String(2 * Math.PI * 76),
      "stroke-dashoffset": "0" }));
    return h("div", { class: "cols" },
      h("div", { class: "card pad live" },
        h("div", { class: "kicker" }, "You are an administrator on this laptop"),
        h("div", { class: "ringbox" },
          h("div", { class: "ring" }, ring, h("div", { class: "mid" }, h("div", { class: "big", id: "cd" }, "--:--"),
            h("div", { class: "small" }, "left"))),
          h("div", null,
            h("div", { class: "sec", id: "cdUntil" }, "Until " + hm(toDate(a.ends_utc))),
            h("p", { class: "note", style: "margin-top:4px" }, a.changed_utc ? "IT changed the end time." :
              "It ends by itself, also without internet."),
            h("div", { class: "actions", style: "justify-content:flex-start" }, end))),
        signInTip()),
      rulesCard());
  }

  // Windows always shows its own box asking for an administrator's name and password (it cannot be switched off).
  // During admin time the person is an administrator, so their own work account is the answer: one short line, as
  // tools like this tell it, and the rare cases folded away under "Not working?".
  function signInTip() {
    var u = (S.status && S.status.user) || {};
    var more = h("details", { class: "more" },
      h("summary", null, "Not working?"),
      h("ul", { class: "list" },
        h("li", null, h("span", null, "Type your user name as ", h("b", { class: "sel" }, "AzureAD\\" + (u.upn || "your work email")), ".")),
        h("li", null, "A program says \u201cAccess is denied\u201d? Right-click it and choose \u201cRun as administrator\u201d."),
        h("li", null, "Still not working? Contact IT.")));
    return h("div", { class: "tip" },
      h("div", { class: "tipt" }, "When Windows asks for an admin password"),
      h("p", null, "Sign in with your own work account and your Windows password."),
      h("p", { class: "note", style: "margin:4px 0 0" }, "Another name shown, or want to use your PIN? Click \u201cMore choices\u201d."),
      more);
  }

  function tick() {
    var a = myAdmin();
    var cd = $("cd");
    if (!a || !cd) return;
    var end = toDate(a.ends_utc), start = toDate(a.started_utc);
    var left = Math.max(0, Math.floor((end - new Date()) / 1000));
    var hh = Math.floor(left / 3600), mm = Math.floor((left % 3600) / 60), ss = left % 60;
    cd.textContent = (hh ? hh + ":" + pad(mm) : String(mm)) + ":" + pad(ss);
    var ringEl = $("cdRing");
    if (ringEl && start && end > start) {
      var part = Math.max(0, Math.min(1, (end - new Date()) / (end - start)));
      ringEl.setAttribute("stroke-dashoffset", String(2 * Math.PI * 76 * (1 - part)));
    }
    if (left === 0) refreshStatus();
  }

  function adminOpen(r) {
    var waiting = r.status === "waiting";
    var fromIt = r.source === "it";
    var other = !waiting && !fromIt && r.minutes_given && r.minutes_asked && r.minutes_given !== r.minutes_asked;
    var box = h("div", { class: "card pad" },
      h("div", { class: "kicker" }, waiting ? "Waiting for IT" : fromIt ? "IT gave you admin time" : "IT approved it"),
      h("h2", { style: "font-size:22px" }, minutesText(r.minutes_given || r.minutes_asked) + " of admin time"),
      other ? h("p", { class: "note" }, "IT gave you " + minutesText(r.minutes_given) + ". You asked for " + minutesText(r.minutes_asked) + ".") : null,
      h("p", { class: "note" }, waiting ? "Asked " + when(r.created_utc) + ". You get a notification when IT decides."
        : "It starts on this laptop in a moment. You get a notification when it starts."),
      r.reason ? h("p", { class: "note sel" }, (fromIt ? "IT's reason: \u201c" : "Your reason: \u201c") + r.reason + "\u201d") : null);
    if (waiting) {
      box.appendChild(h("div", { class: "actions" }, h("button", { type: "button", class: "btn quiet",
        onclick: function () { cancelRequest(r, minutesText(r.minutes_asked) + " of admin time"); } }, "Cancel request")));
    }
    return h("div", { class: "cols" }, box, rulesCard());
  }

  // asking for admin time, in three short steps: how long, why, then a last look before it goes to IT
  function adminForm() {
    var choices = adminMinutes();
    var chosen = choices[choices.length - 1];
    var step = 1;
    var chips = h("div", { class: "chips", role: "radiogroup", "aria-label": "How long" });
    choices.forEach(function (m) {
      chips.appendChild(h("button", { type: "button", class: "chip", role: "radio", "aria-checked": m === chosen ? "true" : "false",
        "aria-pressed": m === chosen ? "true" : "false", "data-m": m,
        onclick: function () {
          chosen = m;
          Array.prototype.forEach.call(chips.children, function (c) {
            var on = parseInt(c.getAttribute("data-m"), 10) === chosen;
            c.setAttribute("aria-pressed", on ? "true" : "false");
            c.setAttribute("aria-checked", on ? "true" : "false");
          });
        } }, minutesText(m)));
    });
    var reason = h("textarea", { class: "in", id: "adminWhy", maxlength: "500",
      placeholder: "For example: install the printer driver for the 3rd floor printer." });
    var err = h("div", { class: "err", role: "alert" });
    var fields = itFields(err);
    var extra = null;
    var send = h("button", { type: "button", class: "btn primary" }, "Ask IT");
    var next1 = h("button", { type: "button", class: "btn primary" }, "Next", icon("chev"));
    var next2 = h("button", { type: "button", class: "btn primary" }, "Next", icon("chev"));
    var summary = h("dl", { class: "facts sumry" });
    send.addEventListener("click", function () {
      var text = reason.value.trim();
      err.textContent = "";
      busy(send, true, "Sending...");
      call("request_admin", chosen, text, extra || {}).then(function (r) {
        busy(send, false);
        if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
        toast("Sent to IT. You get a notification when IT decides.", "ok");
        refreshRequests(true);
      });
    });
    var noWork = S.status && S.status.user && !S.status.user.work_account;
    var blocked = !!noWork;
    var t = S.adminToday;
    var limitText = closedBanner(false);
    if (requestsClosed(false)) blocked = true;
    if (limitText && requestsClosed(false)) {
      // requests are paused or closed: that is what the person needs to know first
    } else if (t && !t.allowed) {
      limitText = h("div", { class: "banner bad", style: "margin:0" }, icon("alert"),
        h("span", null, "Admin time is turned off for you. If you need it, contact IT."));
      blocked = true;
    } else if (t && t.left <= 0) {
      limitText = h("div", { class: "banner", style: "margin:0" }, icon("alert"),
        h("span", null, "You have asked for admin time " + t.used + " times today, which is your limit of " + t.limit +
          ". You can ask again tomorrow; if you need it sooner, contact IT."));
      blocked = true;
    } else if (t && !limitText) {
      limitText = h("p", { class: "note", style: "margin:0" }, "You can ask " + t.left + (t.left === 1 ? " more time" : " more times") +
        " today (" + t.limit + " a day; cancelled and refused requests count too).");
    }
    var off = healthBad().filter(function (i) { return i.state === "bad" && ["defender", "bitlocker", "firewall"].indexOf(i.key) >= 0; });
    var healthNote = S.health && S.health.admin_rule === "block" && off.length ? h("div", { class: "banner bad", style: "margin:0" }, icon("alert"),
      h("span", null, off.map(function (i) { return i.title; }).join(", ") + (off.length === 1 ? " is" : " are") +
        " off. IT's rule: admin time is not given until it is on again. See My laptop for what to do.")) : null;
    if (blocked) { next1.disabled = true; next2.disabled = true; send.disabled = true; }

    var marks = h("ol", { class: "stepper", "aria-label": "Steps" });
    ["How long", "Why", "Check and send"].forEach(function (label, i) {
      marks.appendChild(h("li", { "data-n": i + 1 }, h("span", { class: "num" }, String(i + 1)), h("span", { class: "lab" }, label)));
    });
    var pane1 = h("div", { class: "pane stack" }, healthNote, limitText,
      h("div", { class: "field" }, h("span", { class: "lbl" }, "How long do you need admin rights?"), chips,
        h("span", { class: "hint" }, "Take the shortest time that is enough. It ends by itself.")),
      h("div", { class: "actions", style: "margin-top:0" }, next1));
    var pane2 = h("div", { class: "pane stack" },
      h("div", { class: "field" }, h("label", { for: "adminWhy" }, "What do you need it for?"), reason,
        h("span", { class: "hint" }, "IT sees your name, this laptop and your reason.")),
      fields.nodes,
      h("div", { class: "actions", style: "margin-top:0" },
        h("button", { type: "button", class: "btn quiet", onclick: function () { show(1); } }, icon("back"), "Back"), next2));
    var pane3 = h("div", { class: "pane stack" },
      h("p", { class: "note", style: "margin:0" }, "This goes to IT. You get a notification when IT decides; when it starts, it ends by itself."),
      summary,
      h("div", { class: "actions", style: "margin-top:0" },
        h("button", { type: "button", class: "btn quiet", onclick: function () { show(2); } }, icon("back"), "Back"), send));
    function show(n, quiet) {
      step = n;
      err.textContent = "";
      [pane1, pane2, pane3].forEach(function (p, i) { p.hidden = i + 1 !== n; });
      Array.prototype.forEach.call(marks.children, function (li, i) {
        li.className = i + 1 < n ? "done" : i + 1 === n ? "now" : "";
        if (i + 1 === n) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
      });
      var focus = n === 1 ? chips.querySelector('[aria-pressed="true"]') : n === 2 ? reason : send;
      if (!quiet && focus && !focus.disabled) setTimeout(function () { focus.focus(); }, 0);
    }
    next1.addEventListener("click", function () { show(2); });
    next2.addEventListener("click", function () {
      var text = reason.value.trim();
      err.textContent = "";
      if (text.length < 5) { err.textContent = "Write what you need admin rights for, so IT can decide."; reason.focus(); return; }
      extra = fields.read();
      if (!extra) return;
      clear(summary);
      add(summary, [h("dt", null, "Admin time"), h("dd", null, minutesText(chosen)),
        h("dt", null, "Your reason"), h("dd", { class: "sel" }, text),
        extra.ticket ? [h("dt", null, "Ticket"), h("dd", null, extra.ticket)] : null,
        extra.accepted ? [h("dt", null, "IT's rules"), h("dd", null, "Accepted")] : null,
        h("dt", null, "Laptop"), h("dd", null, (S.status && S.status.laptop) || "This laptop")]);
      show(3);
    });
    var card = h("div", { class: "card pad stack" }, h("h2", { class: "sec" }, "Ask IT for admin time"), marks, pane1, pane2, pane3, err);
    show(step, true);
    return h("div", { class: "cols" }, card, rulesCard());
  }

  function closesAtEnd() {
    var r = S.status && S.status.rules;
    return !r || r.admin_close_at_end !== false;
  }
  function warnMinutes() {
    var r = S.status && S.status.rules;
    return (r && r.admin_warn_minutes) || 5;
  }
  function rulesCard() {
    return h("div", { class: "card pad" },
      h("h2", { class: "sec" }, "During admin time"),
      h("ul", { class: "list yes" },
        h("li", null, "Your account is in the Administrators group of this laptop until the time is up. It ends by itself, also without internet."),
        h("li", null, "When Windows asks for an admin password, sign in with your own work account."),
        h("li", null, "You get a reminder " + minutesText(warnMinutes()) + " before the end." +
          (closesAtEnd() ? " At the end, programs you opened as administrator are closed: save your work in them first." : "")),
        h("li", null, "Remote-support apps such as Quick Assist or AnyDesk keep working.")),
      h("h2", { class: "sec", style: "margin-top:16px" }, "Not allowed"),
      h("ul", { class: "list no" },
        h("li", null, "\u201cReset this PC\u201d (always)."),
        h("li", null, "Turning off or pausing BitLocker.")),
      h("p", { class: "note" }, "IT can end admin time early. Accounts added to Administrators during admin time are removed at the end."));
  }

  // ---- Updates: the IO Store apps on this laptop that have a newer version. Most come by themselves (IT tries each
  // new version on its own laptops first); the others the person updates here. Check now asks winget at once.
  var updBox;
  function checkUpdatesNow(btn) {
    busy(btn, true, "Checking...");
    call("check_updates").then(function (r) {
      if (r.ok && r.updates) S.updState = r.updates;
      S.key = "";
      updatePage();
      var tries = 0;
      function poll() {
        refreshStore(true).then(function () {
          tries += 1;
          if (S.updState && S.updState.running && tries < 60) { setTimeout(poll, 3000); return; }
          busy(btn, false);
          if (r.ok && !r.started && !(S.updState && S.updState.running)) toast("The IO Store checked a moment ago. The list below is up to date.", "ok");
        });
      }
      setTimeout(poll, r.ok && r.started ? 3000 : 0);
    });
  }
  function updRow(a, right) {
    return opener(h("div", { class: "card app updrow" },
      h("div", { class: "top" }, appIcon(a, 52),
        h("div", { style: "min-width:0;flex:1" }, nameButton(a, "updates"),
          h("div", { class: "pub" }, "Version ", h("span", { class: "vfrom" }, a.installed_version || "?"), " \u2192 ", h("b", { class: "vto" }, newVersion(a)))),
        right),
      a.wait_close && !a.busy ? waitNote(a.wait_close, a.name) : null,
      a.whats_new ? h("div", { class: "whatsnew sel" }, h("div", { class: "wnt" }, "What's new"), a.whats_new) : null), a, "updates");
  }
  // what an update row shows on the right: updating, waiting for the app to close, or the button
  function updRight(a, idle) {
    if (a.busy) return progressBox(a.progress || "Updating...", a.can_cancel ? { app_id: a.id } : null, a.name, a.progress);
    if (a.wait_close) return waitState(a.wait_close, a.name, a.can_cancel ? { app_id: a.id } : null);
    return idle();
  }
  PAGES.updates = {
    render: function (view) {
      updBox = h("div");
      var again = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Check now");
      again.addEventListener("click", function () { checkUpdatesNow(again); });
      add(view, [head("Updates", "New versions of the apps on this laptop. Most IO Store apps update by themselves after IT tries them; the others you update here, without approval or admin rights.", again), updBox]);
      refreshStore(true);
    },
    update: function () {
      if (!updBox) return;
      var list = updatesList();
      var others = othersList();
      var st = S.updState || {};
      var recent = recentList();
      if (!S.notifyAsked) {
        S.notifyAsked = true;
        call("notifications").then(function (r) { if (r && r.ok) { S.notify = r; S.key = ""; updatePage(); } });
      }
      var key = JSON.stringify([!!S.apps, S.appsErr, st, othersRule(), others, recent, S.notify, S.settings && S.settings.held, list.map(function (a) {
        return [a.id, newVersion(a), a.installed_version, a.update, a.update_auto, a.update_when, a.update_stopped, a.busy, a.progress, a.whats_new, a.icon_sha256, (rowsFor(a.id)[0] || {}).status, a.wait_close, a.can_cancel];
      })]);
      if (key === S.key) return;
      S.key = key;
      clear(updBox);
      if (!S.apps) { updBox.appendChild(h("div", { class: "card empty" }, S.appsErr || "Checking for updates...")); return; }
      var nn = notifyNote();
      if (nn) updBox.appendChild(nn);
      var held = S.settings && S.settings.held;
      if (held) {
        updBox.appendChild(h("div", { class: "card hrow warn solo" }, h("span", { class: "hdot", "aria-hidden": "true" }),
          h("div", { class: "htext" }, h("div", { class: "ht" }, held === "auto_off" ? "Automatic updates are off" : "On a metered connection"),
            h("div", { class: "hs" }, held === "auto_off" ? "Nothing updates by itself on this laptop. Update the apps you want below."
              : "Automatic updates wait until this laptop is not on a mobile hotspot or metered Wi-Fi. You can still update apps below.")),
          h("button", { type: "button", class: "btn small", onclick: function () { go("settings"); } }, "Settings")));
      }
      function recentBox() {
        if (!recent.length) return null;
        var rb = h("div", null, h("div", { class: "sechead" }, h("h2", null, "Recently updated")),
          h("p", { class: "note", style: "margin:-6px 0 10px" }, "The updates on this laptop in the last 30 days, newest first."));
        var rs = h("div", { class: "stack" });
        recent.slice(0, 30).forEach(function (e) { rs.appendChild(recentRow(e)); });
        rb.appendChild(rs);
        return rb;
      }
      var checked = st.running ? "Checking for new versions now..." : st.checked_utc ? "Last checked " + when(st.checked_utc) + ". The IO Store checks once a day by itself." : "The IO Store checks once a day by itself.";
      var foot = h("p", { class: "note", style: "margin-top:14px" }, checked + (st.ok === false && st.message ? " The last check did not work: " + st.message : ""));
      if (!list.length && !others.length) {
        updBox.appendChild(h("div", { class: "card allgood" }, h("span", { class: "okmark" }, icon("check")),
          h("div", null, h("b", null, "Your apps are up to date"),
            h("div", { class: "note", style: "margin:2px 0 0" }, "When a newer version of an app on this laptop comes out, it shows here."))));
        var rb0 = recentBox();
        if (rb0) updBox.appendChild(rb0);
        updBox.appendChild(foot);
        return;
      }
      var mine = list.filter(function (a) { return a.update; });
      var auto = list.filter(function (a) { return a.update_auto && !a.update; });
      var first = true;
      function sechead(title, action) {
        var el = h("div", { class: "sechead", style: first ? "margin-top:0" : null }, h("h2", null, title), action || null);
        first = false;
        return el;
      }
      if (mine.length) {
        var idle = mine.filter(function (a) { return !a.busy && !a.wait_close; });
        updBox.appendChild(sechead(mine.length === 1 ? "1 update for you" : mine.length + " updates for you",
          idle.length > 1 ? h("button", { type: "button", class: "btn primary", onclick: function () { askUpdate(idle); } }, "Update all") : null));
        var box = h("div", { class: "stack" });
        mine.forEach(function (a) {
          box.appendChild(updRow(a, updRight(a, function () {
            return h("button", { type: "button", class: "btn primary", onclick: function () { askUpdate([a]); } }, "Update");
          })));
        });
        updBox.appendChild(box);
      }
      if (auto.length) {
        updBox.appendChild(sechead(auto.length === 1 ? "1 update on its way" : auto.length + " updates on their way"));
        updBox.appendChild(h("p", { class: "note", style: "margin:-6px 0 10px" }, "These update by themselves in the background. IT tries each new version on its own laptops first. An app that is open updates as soon as you close it."));
        var abox = h("div", { class: "stack" });
        auto.forEach(function (a) {
          abox.appendChild(updRow(a, updRight(a, function () {
            return h("span", { class: "state" + (a.update_stopped ? " wait" : "") }, autoWhen(a));
          })));
        });
        updBox.appendChild(abox);
      }
      if (others.length) {
        var free = others.filter(otherCanUpdate);
        updBox.appendChild(sechead("Other apps on this laptop",
          free.length > 1 ? h("button", { type: "button", class: "btn primary", onclick: function () { askOther(free); } }, "Update all") : null));
        updBox.appendChild(h("p", { class: "note", style: "margin:-6px 0 10px" }, othersRule() === "auto"
          ? "Apps on this laptop that were not installed from the IO Store. They update by themselves after IT's test laptops have them; you can update them now too."
          : "Apps on this laptop that were not installed from the IO Store. Update them here: no approval and no admin rights needed."));
        var obox = h("div", { class: "stack" });
        others.forEach(function (o) { obox.appendChild(otherRow(o)); });
        updBox.appendChild(obox);
      }
      var rb1 = recentBox();
      if (rb1) updBox.appendChild(rb1);
      updBox.appendChild(foot);
    }
  };

  // ---- My laptop: its health, in words, with what to do (the agent reads it; "Check again" reads it now)
  var lapBox;
  PAGES.laptop = {
    render: function (view) {
      lapBox = h("div");
      var again = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Check again");
      again.addEventListener("click", function () {
        busy(again, true, "Checking...");
        S.checking = true;
        S.key = "";
        updatePage();
        refreshHealth(true).then(function () {
          setTimeout(function () { refreshHealth(false); }, 6000);
          setTimeout(function () {
            S.checking = false;
            S.key = "";
            refreshHealth(false).then(function () { busy(again, false); });
          }, 14000);
        });
      });
      add(view, [head("My laptop", "How this laptop is doing. IT sees the same.", again), lapBox]);
    },
    update: function () {
      if (!lapBox) return;
      var hd = S.health;
      var key = JSON.stringify([!!hd, S.healthErr, S.checking, hd && hd.health, hd && hd.restart, hd && hd.admin_rule]);
      if (key === S.key) return;
      S.key = key;
      clear(lapBox);
      if (!hd) { lapBox.appendChild(h("div", { class: "card empty" }, S.healthErr || "Reading this laptop's health...")); return; }
      var items = (hd.health && hd.health.items) || [];
      if (!items.length) {
        lapBox.appendChild(h("div", { class: "card empty" }, "The IO Store service has not read this laptop's health yet. Press Check again in a minute."));
        return;
      }
      var bad = items.filter(function (i) { return i.state !== "good"; });
      var serious = bad.filter(function (i) { return i.state === "bad"; });
      lapBox.appendChild(h("div", { class: "card lapsum " + (serious.length ? "bad" : bad.length ? "warn" : "good") },
        h("span", { class: "okmark" }, icon(bad.length ? "alert" : "check")),
        h("div", { style: "flex:1;min-width:0" },
          h("b", null, bad.length ? (bad.length === 1 ? "1 thing needs your attention" : bad.length + " things need your attention") : "All good"),
          h("div", { class: "note", style: "margin:2px 0 0" }, (hd.laptop || "This laptop") +
            (S.checking ? ". Checking now..." : bad.length ? ". What to do is under each one." : ". Nothing to do."))),
        S.checking ? h("span", { class: "spin", "aria-hidden": "true" }) : null));
      if (hd.restart && hd.restart.needed) {
        var apps = hd.restart.apps || [];
        lapBox.appendChild(h("div", { class: "card hrow warn solo" }, h("span", { class: "hdot", "aria-hidden": "true" }),
          h("div", { class: "htext" }, h("div", { class: "ht" }, "Restart needed"),
            h("div", { class: "hs" }, apps.length ? "To finish installing " + apps.join(", ") + "." : "Windows waits for a restart to finish updates.")),
          h("button", { type: "button", class: "btn primary small", onclick: askRestart }, "Restart now")));
      }
      var list = h("div", { class: "card hlist" });
      items.forEach(function (i) {
        list.appendChild(h("div", { class: "hrow " + i.state }, h("span", { class: "hdot", "aria-hidden": "true" }),
          h("div", { class: "htext" }, h("div", { class: "ht" }, i.title),
            h("div", { class: "hs" }, i.text), i.todo ? h("div", { class: "htodo" }, i.todo) : null),
          h("span", { class: "hstate" }, i.state === "good" ? "Good" : i.state === "warn" ? "Check" : "Fix")));
      });
      lapBox.appendChild(list);
      var rule = hd.admin_rule;
      if (rule === "block" || rule === "flag") {
        lapBox.appendChild(h("p", { class: "note" }, rule === "block"
          ? "IT's rule: admin time is not given while Microsoft Defender, BitLocker or the Windows Firewall is off."
          : "If Microsoft Defender, BitLocker or the Windows Firewall is off when you ask for admin time, IT sees it with your request."));
      }
      lapBox.appendChild(fixCard());
      // the IO Store's version is not in the menu; IT support may ask for it, so it is here, quietly
      if (S.about && S.about.version) lapBox.appendChild(h("p", { class: "note", style: "margin-top:18px" }, "IO Store version " + S.about.version));
    }
  };

  // ---- My laptop: fix a common problem yourself (a few fixed repairs; each is in IT's activity log)
  var FIXES = [
    ["disk", "Free up disk space", "Removes temporary files older than a day (yours and Windows') and Windows' download cache. Your documents are not touched."],
    ["network", "Fix the network connection", "Clears the address cache and renews the connection. It drops for a few seconds; the VPN may reconnect."],
    ["teams", "Fix Microsoft Teams", "Closes Teams and clears its cache, which fixes most sign-in, loading and display problems. Save what you are typing in Teams first."],
    ["printing", "Fix printing", "Restarts printing on this laptop and removes stuck print jobs. Print again after it."]
  ];
  function fixCard() {
    var list = h("div", { class: "card hlist" });
    FIXES.forEach(function (f) {
      var b = h("button", { type: "button", class: "btn small" }, "Fix");
      b.addEventListener("click", function () {
        busy(b, true, "Fixing...");
        call("fix", f[0]).then(function (r) {
          busy(b, false);
          if (r && r.ok) toast(r.message || "Done", "ok");
          else toast((r && (r.error || r.message)) || "It could not be done. Try again, or tell IT.", "bad");
        });
      });
      list.appendChild(h("div", { class: "hrow good" }, h("span", { class: "hdot", "aria-hidden": "true" }),
        h("div", { class: "htext" }, h("div", { class: "ht" }, f[1]), h("div", { class: "hs" }, f[2])), b));
    });
    return h("div", null, h("div", { class: "sechead" }, h("h2", null, "Fix a problem yourself")), list);
  }


  // ---- Settings (rc.30), like the Microsoft Store's: app updates for this laptop (the agent keeps them and tells
  // IT), notifications and colours for you (app.json), and about and help
  var setBox;
  function refreshSettings() {
    return callWithin(20000, "settings").then(function (r) {
      if (r.ok) { S.settings = r.laptop || null; S.settingsErr = ""; }
      else { S.settingsErr = r.error || "The settings could not be read."; }
      if (S.page === "settings" || S.page === "updates") updatePage();
    });
  }
  function switchBtn(on, label, fn) {
    var b = h("button", { type: "button", class: "sw", role: "switch", "aria-checked": on ? "true" : "false", "aria-label": label });
    b.addEventListener("click", function () { fn(b.getAttribute("aria-checked") !== "true", b); });
    return b;
  }
  function settingRow(title, text, control) {
    return h("div", { class: "srow" }, h("div", { style: "min-width:0" }, h("div", { class: "stt" }, title),
      text ? h("div", { class: "ss" }, text) : null), control || null);
  }
  function setLaptop(name, value, b) {
    b.disabled = true;
    var d = {};
    d[name] = value;
    callWithin(20000, "set_settings", d).then(function (r) {
      b.disabled = false;
      if (!r.ok) { toast(r.error || "It could not be changed. Try again.", "bad"); return; }
      S.settings = r.laptop || S.settings;
      S.key = "";
      updatePage();
      refreshStore(true);
      if (name === "auto_updates") {
        toast(value ? "Apps update by themselves again." : "Automatic updates are off. Update apps yourself on the Updates page.", "ok");
      }
    });
  }
  function setMine(name, value, b) {
    if (b) b.disabled = true;
    return call("set_pref", name, value).then(function (r) {
      if (b) b.disabled = false;
      if (!r.ok) { toast("It could not be saved. Try again.", "bad"); return; }
      S.about.prefs = r.prefs || S.about.prefs;
      S.key = "";
      updatePage();
    });
  }
  PAGES.settings = {
    render: function (view) {
      setBox = h("div");
      add(view, [head("Settings", "How the IO Store works on this laptop.", refreshBtn(function () {
        return Promise.all([refreshSettings(), refreshStatus()]);
      })), setBox]);
      refreshSettings();
    },
    update: function () {
      if (!setBox) return;
      var p = S.settings, prefs = (S.about && S.about.prefs) || {};
      var st = S.status || {};
      var key = JSON.stringify([p, S.settingsErr, prefs.theme, prefs.notify_apps, st.laptop, st.support, st.user,
        S.about && S.about.version]);
      if (key === S.key) return;
      S.key = key;
      clear(setBox);
      var upd = h("div", { class: "card hlist" });
      if (!p) upd.appendChild(h("div", { class: "empty" }, S.settingsErr || "Loading..."));
      else {
        upd.appendChild(settingRow("Update apps automatically", p.auto_updates
          ? "New versions install by themselves, the way IT set each app up. Turn it off to decide yourself when each app updates."
          : "Off: nothing updates by itself on this laptop, and IT doesn't update apps here. Update them yourself on the Updates page." +
            (p.by ? " Turned off by " + p.by + (p.utc ? ", " + dayText(p.utc) : "") + "." : ""),
          switchBtn(p.auto_updates, "Update apps automatically", function (v, b) { setLaptop("auto_updates", v, b); })));
        upd.appendChild(settingRow("Wait on a metered connection",
          "Automatic updates wait while this laptop uses a mobile hotspot or metered Wi-Fi." +
            (p.metered === true ? " It is on one now." : p.metered === false ? " It is not on one now." : ""),
          switchBtn(p.hold_metered, "Wait on a metered connection", function (v, b) { setLaptop("hold_metered", v, b); })));
      }
      var notes = h("div", { class: "card hlist" }, settingRow("Apps installed, updated or uninstalled",
        "A notification when an app is ready, updated or removed. Problems, IT's answers and admin time are always shown.",
        switchBtn(prefs.notify_apps !== false, "Notifications for apps", function (v, b) { setMine("notify_apps", v, b); })));
      var mode = h("div", { class: "mode three", role: "group", "aria-label": "Colours" });
      [["dark", "Dark"], ["light", "Light"], ["system", "Same as Windows"]].forEach(function (m) {
        var on = (prefs.theme === "light" || prefs.theme === "system" ? prefs.theme : "dark") === m[0];
        mode.appendChild(h("button", { type: "button", "aria-pressed": on ? "true" : "false",
          onclick: function () { setTheme(m[0]); setMine("theme", m[0]); } }, m[1]));
      });
      var look = h("div", { class: "card hlist" }, settingRow("Colours",
        "Dark is the Midnight star sky, Light is pale blue, and Same as Windows follows your Windows colours.", mode));
      var sup = st.support || {};
      var help = [sup.support_email ? "Email " + sup.support_email : "", sup.support_phone ? "phone " + sup.support_phone : "",
        sup.support_url || ""].filter(Boolean).join(", ");
      var who = st.user && st.user.display_name ? ", signed in as " + st.user.display_name : "";
      var about = h("div", { class: "card hlist" },
        settingRow("IO Store", "Version " + ((S.about && S.about.version) || "") + ". Made by Info Origin IT for Info Origin's laptops."),
        settingRow("This laptop", (st.laptop || "This laptop") + who + "."),
        settingRow("Help from IT", help ? help + "." : "Ask Info Origin IT."));
      add(setBox, [h("div", { class: "sechead" }, h("h2", null, "App updates")), upd,
        h("div", { class: "sechead" }, h("h2", null, "Notifications")), notes,
        h("div", { class: "sechead" }, h("h2", null, "Appearance")), look,
        h("div", { class: "sechead" }, h("h2", null, "About and help")), about]);
    }
  };

  // ---- My requests: two tabs (still open, finished), each request with a line of its steps
  var reqBox;
  function isOpen(r) { return r.status === "waiting" || r.status === "approved"; }
  PAGES.requests = {
    render: function (view) {
      reqBox = h("div");
      var again = h("button", { type: "button", class: "btn quiet" }, icon("refresh"), "Refresh");
      again.addEventListener("click", function () { busy(again, true, "Refreshing..."); refreshRequests(true).then(function () { busy(again, false); }); });
      add(view, [head("My requests", "Your requests on this laptop in the last 30 days.", again), reqBox]);
    },
    update: function () {
      if (!reqBox) return;
      var key = JSON.stringify([S.reqTab, S.rowsErr, !!S.rows, (S.rows || []).map(function (r) { return [r.id, r.status, r.job_status, r.ok, r.decided_utc]; }),
        (S.apps || []).filter(function (x) { return x.wait_close; }).map(function (x) { return x.id; })]);
      if (key === S.key) return;
      S.key = key;
      clear(reqBox);
      if (!S.rows) { reqBox.appendChild(h("div", { class: "card empty" }, S.rowsErr || "Loading...")); return; }
      if (S.rowsErr) reqBox.appendChild(h("div", { class: "banner bad" }, icon("alert"), h("span", null, S.rowsErr)));
      if (!S.rows.length) {
        reqBox.appendChild(h("div", { class: "card empty" }, "No requests in the last 30 days. Apps you install or ask for show here."));
        return;
      }
      var open = S.rows.filter(isOpen), done = S.rows.filter(function (r) { return !isOpen(r); });
      var tab = S.reqTab || (open.length ? "open" : "done");
      var tabs = h("div", { class: "tabs", role: "tablist", "aria-label": "Requests" });
      [["open", "Waiting and in progress", open.length], ["done", "Finished", done.length]].forEach(function (t) {
        tabs.appendChild(h("button", { type: "button", role: "tab", class: "tab", "aria-selected": tab === t[0] ? "true" : "false",
          onclick: function () { S.reqTab = t[0]; PAGES.requests.update(); } }, t[1], h("span", { class: "n" }, String(t[2]))));
      });
      var shown = tab === "open" ? open : done;
      reqBox.appendChild(tabs);
      if (!shown.length) {
        reqBox.appendChild(h("div", { class: "card empty", role: "tabpanel" }, tab === "open" ? "Nothing is waiting. Everything you asked for is finished." :
          "Nothing finished in the last 30 days."));
        return;
      }
      var list = h("div", { class: "card rows", role: "tabpanel" });
      shown.forEach(function (r) { list.appendChild(requestRow(r)); });
      reqBox.appendChild(list);
    }
  };

  // the steps of a request, from asking to the end, and how far it got: done, now (in progress), bad, off (stopped)
  function requestSteps(r) {
    var fromIt = r.source === "it";
    var decided = toDate(r.decided_utc), asked = toDate(r.created_utc);
    var noIt = !fromIt && r.status !== "waiting" && r.status !== "denied" && r.status !== "cancelled" && r.status !== "expired" &&
      decided && asked && Math.abs(decided - asked) < 5000;          // no IT decision (an app that installs right away)
    var it = r.status === "waiting" ? ["IT decides", "now"] : r.status === "denied" ? ["IT said no", "bad"] :
      r.status === "cancelled" ? ["Cancelled", "off"] : r.status === "expired" ? ["Not decided in time", "off"] : ["IT said yes", "done"];
    var stopped = it[1] !== "done";
    function act(label, okLabel, badLabel) {
      if (stopped) return [label, ""];
      if (r.status === "approved") return [label, "now"];
      if (r.status === "done") return r.ok ? [okLabel, "done"] : [badLabel, "bad"];
      return [label, ""];
    }
    var steps;
    if (r.kind === "admin_time") {
      var on = act("Admin time starts", "Admin time given", "Did not start");
      steps = fromIt ? [["Given by IT", "done"], on] : [["Asked", "done"], it, on];
    } else if (r.kind === "suggestion") {
      var took = r.status === "done" ? (r.ok ? ["Taken by IT", "done"] : ["IT said no", "bad"]) : it;
      steps = [["Suggested", "done"], took[1] === "done" && r.status !== "done" ? ["IT said yes", "done"] : took];
    } else if (r.kind === "uninstall") {
      var un = act("Uninstalling", "Uninstalled", "Not uninstalled");
      steps = noIt ? [["Asked", "done"], un] : [["Asked", "done"], it, un];
    } else {
      var inst = act("Installing", "Installed", "Did not install");
      steps = noIt ? [["Asked", "done"], inst] : [["Asked", "done"], it, inst];
    }
    var ol = h("ol", { class: "steps", "aria-label": "Steps" });
    steps.forEach(function (st) {
      ol.appendChild(h("li", { class: st[1] || null, "aria-current": st[1] === "now" ? "step" : null }, h("i", { "aria-hidden": "true" }), st[0]));
    });
    return ol;
  }

  function statusChip(r) {
    var s = r.status;
    if (s === "waiting") return h("span", { class: "st wait" }, "Waiting for IT");
    if (s === "approved") {
      if (r.kind === "admin_time") return h("span", { class: "st run" }, r.source === "it" ? "Given by IT, starting" : "Approved, starting");
      var app = (S.apps || []).filter(function (x) { return x.id === r.store_app_id; })[0];
      if (r.kind === "app" && app && app.wait_close && !app.busy) return h("span", { class: "st wait" }, "Updates when you close it");
      return h("span", { class: "st run" }, h("span", { class: "spin", "aria-hidden": "true" }),
        r.job_status === "sent" ? (r.kind === "uninstall" ? "Uninstalling" : "Installing") : "Starting soon");
    }
    if (s === "done") {
      if (!r.ok) return h("span", { class: "st bad" }, r.kind === "admin_time" ? "Did not start" : r.kind === "uninstall" ? "Not uninstalled" : "Did not install");
      if (r.kind === "app") return h("span", { class: "st ok" }, "Installed");
      if (r.kind === "uninstall") return h("span", { class: "st ok" }, "Uninstalled");
      if (r.kind === "admin_time") return h("span", { class: "st ok" }, "Given");
      return h("span", { class: "st ok" }, "Taken by IT");
    }
    if (s === "denied") return h("span", { class: "st bad" }, "IT said no");
    if (s === "cancelled") return h("span", { class: "st" }, "Cancelled");
    if (s === "expired") return h("span", { class: "st" }, "Expired");
    return h("span", { class: "st" }, r.status_text || s);
  }

  function requestMini(r) {
    var sub = "Asked " + when(r.created_utc) + (r.decided_utc && r.status !== "waiting" ? ", decided " + when(r.decided_utc) : "");
    if (r.ticket) sub += ", ticket " + r.ticket;
    var notes = [];
    if (r.decision_note && r.status !== "cancelled") notes.push(h("div", { class: "note2 sel" }, "IT: \u201c" + r.decision_note + "\u201d"));
    if (r.status === "done" && !r.ok && r.why && !r.fixed) notes.push(h("div", { class: "note2" }, r.why));
    var right = h("div", { class: "right" }, statusChip(r));
    if (r.status === "waiting") {
      right.appendChild(h("button", { type: "button", class: "btn quiet small",
        onclick: function () { cancelRequest(r, r.app_name || "this app"); } }, "Cancel"));
    }
    return h("div", { class: "row mini" }, h("div", { style: "min-width:0" }, h("div", { class: "sub" }, sub),
      requestSteps(r), notes), right);
  }
  function requestRow(r) {
    var what, sub, ic;
    var fromIt = r.source === "it";
    if (r.kind === "admin_time") {
      what = minutesText(r.minutes_given || r.minutes_asked) + " of admin time" + (fromIt ? ", given by IT" : "");
      if (!fromIt && r.minutes_given && r.minutes_asked && r.minutes_given !== r.minutes_asked) what += " (you asked for " + minutesText(r.minutes_asked) + ")";
      ic = h("span", { class: "ico" }, icon("clock"));
    } else if (r.kind === "suggestion") {
      what = "Suggested: " + (r.app_name || "an app");
      ic = h("span", { class: "ico" }, icon("bulb"));
    } else if (r.kind === "uninstall") {
      what = "Uninstall " + (r.app_name || "an app");
      ic = h("span", { class: "ico" }, icon("laptop"));
    } else {
      what = r.app_name || "An app";
      var app = (S.apps || []).filter(function (a) { return a.id === r.store_app_id; })[0];
      ic = app ? appIcon(app, 40) : h("span", { class: "ico" }, icon("app"));
    }
    sub = fromIt ? "Given " + when(r.created_utc) :
      "Asked " + when(r.created_utc) + (r.decided_utc && r.status !== "waiting" ? ", decided " + when(r.decided_utc) : "");
    if (r.ticket) sub += ", ticket " + r.ticket;
    var notes = [];
    if (r.reason && !fromIt) notes.push(h("div", { class: "note2 sel" }, "Your reason: \u201c" + r.reason + "\u201d"));
    if (r.decision_note && r.status !== "cancelled") notes.push(h("div", { class: "note2 sel" }, "IT: \u201c" + r.decision_note + "\u201d"));
    if (r.status === "done" && !r.ok && r.result) notes.push(h("div", { class: "note2 sel" }, r.result));
    var right = h("div", { class: "right" }, statusChip(r));
    if (r.status === "waiting") {
      right.appendChild(h("button", { type: "button", class: "btn quiet small",
        onclick: function () { cancelRequest(r, what); } }, "Cancel"));
    }
    return h("div", { class: "row" }, ic, h("div", { style: "min-width:0" }, h("div", { class: "main1" }, what),
      h("div", { class: "sub" }, sub), requestSteps(r), notes), right);
  }

  // ---- Suggest an app
  var sugList, sugAll = false;
  var SUGS_SHOWN = 4;            // suggestions shown before Show all (the list never runs far below the form)
  PAGES.suggest = {
    render: function (view) {
      var name = h("input", { class: "in", id: "sugName", maxlength: "100", placeholder: "For example: Figma" });
      var why = h("textarea", { class: "in", id: "sugWhy", maxlength: "500", placeholder: "What would you use it for? (optional)" });
      var err = h("div", { class: "err", role: "alert" });
      var send = h("button", { type: "button", class: "btn primary" }, "Send suggestion");
      send.addEventListener("click", function () {
        var n = name.value.trim();
        if (n.length < 2) { err.textContent = "Write the name of the app."; name.focus(); return; }
        err.textContent = "";
        busy(send, true, "Sending...");
        call("suggest", n, why.value.trim()).then(function (r) {
          busy(send, false);
          if (!r.ok) { err.textContent = r.error || "It did not work. Try again."; return; }
          name.value = ""; why.value = "";
          toast("Thank you. IT sees your suggestion; you get a notification when IT decides.", "ok");
          refreshRequests(true);
        });
      });
      sugList = h("div");
      sugAll = false;
      add(view, [head("Suggest an app", "Missing an app you need for work? Tell IT. If IT agrees, it is added to the IO Store for everyone.",
        refreshBtn(function () { return refreshRequests(true); })),
        h("div", { class: "cols" },
          h("div", { class: "card pad stack" },
            h("div", { class: "field" }, h("label", { for: "sugName" }, "App name"), name),
            h("div", { class: "field" }, h("label", { for: "sugWhy" }, "Why it helps"), why),
            err, h("div", { class: "actions", style: "margin-top:0" }, send)),
          h("div", null, h("h2", { class: "sec" }, "Your suggestions"), sugList))]);
    },
    update: function () {
      if (!sugList) return;
      clear(sugList);
      var mine = (S.rows || []).filter(function (r) { return r.kind === "suggestion"; });
      if (!mine.length) { sugList.appendChild(h("div", { class: "card empty" }, "None in the last 30 days.")); return; }
      var list = h("div", { class: "card rows" + (sugAll ? " capped" : "") });
      mine.slice(0, sugAll ? mine.length : SUGS_SHOWN).forEach(function (r) { list.appendChild(requestRow(r)); });
      sugList.appendChild(list);
      if (mine.length > SUGS_SHOWN) {
        sugList.appendChild(h("button", { type: "button", class: "btn quiet small listmore", "aria-expanded": sugAll ? "true" : "false",
          onclick: function () { sugAll = !sugAll; PAGES.suggest.update(); } }, sugAll ? "Show fewer" : "Show all " + mine.length));
      }
    }
  };

  // ------------------------------------------------------------------ theme and start
  // Dark, Light, or the same as Windows (Settings, Appearance); "system" follows Windows when it changes
  var themeNow = "dark", themeMq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function setTheme(t) {
    themeNow = t === "light" || t === "system" ? t : "dark";
    $("root").classList.toggle("day", themeNow === "light" || (themeNow === "system" && !!themeMq && !themeMq.matches));
  }
  if (themeMq && themeMq.addEventListener) {
    themeMq.addEventListener("change", function () { if (themeNow === "system") setTheme("system"); });
  }

  // Live: the agent answers "wait" as soon as something changes (IT decided, an app installed, admin time
  // started or ended, the IO Store changed), so the window shows it within a second. The timers below
  // only catch up if a live answer was missed.
  var live = { version: -1, store: null };
  function liveLoop() {
    call("wait", live.version).then(function (r) {
      if (!r.ok) { setTimeout(liveLoop, 10000); return; }
      var changed = live.version !== -1 && r.version !== live.version;
      var storeChanged = live.store !== null && r.store !== live.store;
      live.version = r.version;
      live.store = r.store;
      if (changed) {
        refreshStatus();
        refreshRequests(true);
        if (storeChanged) refreshStore(true);
        if (storeChanged && S.page === "installed") refreshInstalled();
      }
      setTimeout(liveLoop, 50);
    });
  }

  var timers = { requests: 0 };
  function schedule() {
    liveLoop();
    setInterval(refreshStatus, 5000);
    setInterval(function () {
      paintChrome();
      if (S.page === "admin") tick();
    }, 1000);
    setInterval(function () {
      var now = Date.now();
      if (now >= timers.requests) {
        timers.requests = now + (anyOpen() ? 15000 : 60000);
        refreshRequests(false);
      }
    }, 2000);
    setInterval(function () { refreshStore(false); }, 30000);
    setInterval(function () { if (S.page !== "laptop") refreshHealth(false); }, 300000);
    // coming back to the window: show what changed meanwhile (for example an app IT just changed)
    var lastFocus = 0;
    function back() {
      if (document.visibilityState === "hidden" || Date.now() - lastFocus < 3000) return;
      lastFocus = Date.now();
      refreshStatus();
      refreshStore(true);
      refreshRequests(true);
    }
    window.addEventListener("focus", back);
    document.addEventListener("visibilitychange", back);
  }

  function start() {
    API = window.pywebview.api;
    call("about").then(function (a) {
      S.about = a || {};
      if (a.logo) { $("logo").src = a.logo; $("logo").hidden = false; }
      if (a.logo_day || a.logo) { $("logoDay").src = a.logo_day || a.logo; $("logoDay").hidden = false; }
      setTheme(a.prefs && a.prefs.theme);
      $("bannerHide").addEventListener("click", function () {
        S.netHiddenDay = today();
        try { window.localStorage.setItem("iostore.netHiddenDay", S.netHiddenDay); } catch (e) { /* kept for this window */ }
        paintChrome();
        toast("Hidden until tomorrow. It comes back if you do something that needs IT.", "ok");
      });
      $("bannerBtn").addEventListener("click", function () {
        if ($("bannerBtn").getAttribute("data-mode") === "repair") repairNow(); else retryNow();
      });
      Array.prototype.forEach.call(document.querySelectorAll(".nv"), function (b) {
        b.addEventListener("click", function () { go(b.getAttribute("data-page")); });
      });
      // the logo goes to the Store's start (rc.42), like the Microsoft Store: the search is cleared
      $("brandHome").addEventListener("click", function () {
        S.q = "";
        go("store");
        var main = document.querySelector(".main");
        if (main && main.scrollTo) main.scrollTo(0, 0);
      });
      // one search box for every page: on Installed it searches the apps on this laptop, elsewhere the IO Store
      var gs = $("gsearch");
      gs.addEventListener("input", function () {
        if (S.page === "installed") { S.iq = gs.value; PAGES.installed.update(); return; }
        S.q = gs.value;
        if (S.page !== "store") { go("store"); gs.focus(); }
        PAGES.store.update(true);
      });
      gs.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && gs.value) { gs.value = ""; gs.dispatchEvent(new Event("input")); }
      });
      document.addEventListener("keydown", function (e) {
        // Ctrl+E goes to the search box (rc.40; it was Ctrl+K), as in File Explorer
        if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === "e" || e.key === "E")) { e.preventDefault(); gs.focus(); gs.select(); }
      });
      document.addEventListener("contextmenu", function (e) {
        if (!e.target.closest("input, textarea")) e.preventDefault();
      });
      go(a.page || "store");
      minePoll();                         // own-profile uninstalls still running (the page was reloaded)
      refreshSettings();                  // automatic updates on or off here (the Updates page says so)
      refreshHealth(false);
      Promise.all([refreshStatus(), refreshStore(), refreshRequests(false)]).then(function () {
        timers.requests = Date.now() + (anyOpen() ? 8000 : 30000);
        call("ready", { page: S.page, apps: S.apps ? S.apps.length : -1, status: !!S.status,
          agent: !(S.statusErr && S.statusErr.agent === false), requests: S.rows ? S.rows.length : -1 });
      });
      schedule();
    });
  }

  window.IOStore = { go: go };
  if (window.pywebview && window.pywebview.api) start();
  else window.addEventListener("pywebviewready", start);
})();
