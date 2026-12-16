window.APP_I18N = {
 "no log loaded": "geen log geladen",
 "Reset": "Wissen",
 "Save case": "Casus opslaan",
 "Case report": "Casusrapport",
 "Export": "Exporteren",
 "Timeline": "Tijdlijn",
 "Inspector": "Inspecteur",
 "Findings": "Bevindingen",
 "Activity histogram will appear after a log file is ingested.": "Het activiteitshistogram verschijnt nadat een logbestand is geladen.",
 "Try Example Logs": "Probeer voorbeeldlogs",
 "AWS CloudTrail": "AWS CloudTrail",
 "Azure Activity": "Azure Activity",
 "Demo: AWS credential compromise": "Demo: AWS-inloggegevens gecompromitteerd",
 "Demo: GCP insider exfiltration": "Demo: GCP-insider exfiltratie",
 "Drop a log file to ingest": "Sleep een logbestand om te laden",
 "Drop a CloudTrail, Okta System Log, or Azure Activity JSON file into the sidebar,": "Sleep een CloudTrail-, Okta System Log- of Azure Activity JSON-bestand naar de zijbalk,",
 "Click any timeline row to inspect the raw log record.": "Klik op een rij in de tijdlijn om het ruwe logrecord te bekijken.",
 "No logs ingested": "Geen logs geladen",
 "No event selected": "Geen gebeurtenis geselecteerd",
 "No suspicious patterns detected": "Geen verdachte patronen gevonden",
 "Load or drop a log to run detections": "Laad of sleep een log om detecties uit te voeren"
};
(function () {
  "use strict";
  var dict = window.APP_I18N || {};
  var lang = "en";
  try { lang = localStorage.getItem("app-lang") || "en"; } catch (e) { lang = "en"; }
  if (lang !== "nl") lang = "en";
  var meta = typeof WeakMap !== "undefined" ? new WeakMap() : null;

  function translateTextNode(node) {
    var current = node.nodeValue;
    var original = meta ? (meta.get(node) || current) : current;
    if (meta && !meta.has(node)) meta.set(node, current);
    var trimmed = String(original).trim();
    if (!trimmed) return;
    var out = original;
    if (lang === "nl" && Object.prototype.hasOwnProperty.call(dict, trimmed)) {
      var idx = original.indexOf(trimmed);
      out = original.slice(0, idx) + dict[trimmed] + original.slice(idx + trimmed.length);
    }
    if (node.nodeValue !== out) node.nodeValue = out;
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateTextNode(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 11) return;
    if (root.nodeType === 1 && /^(SCRIPT|STYLE|NOSCRIPT)$/.test(root.tagName)) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var n;
    while ((n = walker.nextNode())) translateTextNode(n);
    if (root.nodeType === 1) {
      var ph = root.getAttribute("placeholder");
      if (ph) {
        var key = root.getAttribute("data-i18n-ph") || ph;
        root.setAttribute("data-i18n-ph", key);
        var next = lang === "nl" && Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : key;
        if (root.placeholder !== next) root.placeholder = next;
      }
    }
  }

  function updateButton() {
    var btn = document.getElementById("lang-toggle");
    if (!btn) return;
    btn.textContent = lang === "nl" ? "EN" : "NL";
    btn.title = lang === "nl" ? "Switch to English" : "Schakel naar Nederlands";
    btn.setAttribute("aria-pressed", lang === "nl" ? "true" : "false");
  }

  function setLang(next) {
    lang = next === "nl" ? "nl" : "en";
    try { localStorage.setItem("app-lang", lang); } catch (e) { /* ignore */ }
    document.documentElement.lang = lang;
    updateButton();
    walk(document.body);
  }

  function addButton() {
    if (document.getElementById("lang-toggle")) return;
    var btn = document.createElement("button");
    btn.id = "lang-toggle";
    btn.type = "button";
    btn.setAttribute("aria-label", "Switch language / Wissel taal");
    btn.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:9999;padding:8px 12px;border-radius:999px;border:1px solid rgba(148,178,255,.4);background:#0f172a;color:#eef3ff;font:600 12px system-ui,sans-serif;cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,.35)";
    btn.addEventListener("click", function () { setLang(lang === "nl" ? "en" : "nl"); });
    document.body.appendChild(btn);
    updateButton();
  }

  function start() {
    addButton();
    document.documentElement.lang = lang;
    if (lang === "nl") walk(document.body);
    if (typeof MutationObserver !== "undefined") {
      var obs = new MutationObserver(function (muts) {
        if (lang !== "nl") return;
        muts.forEach(function (m) {
          if (m.type === "characterData") translateTextNode(m.target);
          m.addedNodes.forEach(function (n) { walk(n); });
        });
      });
      obs.observe(document.body, { childList: true, subtree: true, characterData: true });
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
