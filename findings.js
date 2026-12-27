/* ============================================================
   CloudChef - findings engine (v3.0)
   Detection rules run 100% in the browser on the normalised log
   records. Also provides the Case Report export and the built-in
   demo attack scenario. Read-only: nothing ever leaves the page.
   ============================================================ */
(function () {
  'use strict';

  var SEV = {
    critical: { label: 'CRITICAL', weight: 40 },
    high:     { label: 'HIGH',     weight: 25 },
    medium:   { label: 'MEDIUM',   weight: 12 },
    low:      { label: 'LOW',      weight: 5 }
  };
  var state = { findings: [], score: 0, level: 'Low' };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function act(r) { return String(r.__action || ''); }
  function actorQuery(a) { return (a && a !== '\u2014') ? 'actor:"' + String(a).replace(/"/g, '') + '"' : ''; }
  function ipQuery(ip) { return (ip && ip !== '\u2014') ? 'ip:' + ip : ''; }
  function evOf(r) { return (r.__actor || '\u2014') + ' @ ' + (r.__ip || '\u2014') + ' \u00b7 ' + (r.__time || '\u2014'); }
  function isFailure(r) {
    if (r.errorCode || r.errorMessage) return true;
    if (r.outcome && r.outcome.result && /FAILURE|DENY/i.test(String(r.outcome.result))) return true;
    if (r.resultType && /fail/i.test(String(r.resultType))) return true;
    if (r.status && typeof r.status === 'object' && (/fail/i.test(String(r.status.value || '')) || Number(r.status.errorCode) > 0)) return true;
    if (r.ResultStatus && /fail|false|denied/i.test(String(r.ResultStatus))) return true;
    return false;
  }
  function groupBy(arr, keyFn) {
    var m = new Map();
    for (var i = 0; i < arr.length; i++) {
      var k = keyFn(arr[i]);
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(arr[i]);
    }
    return m;
  }

  var RX = {
    loginLike: /consolelogin|signin|login|authenticate|session.*start|user\.session\.start/i,
    mfa: /deactivate.?mfa|delete.?virtual.?mfa|delete.?mfa|disable.?mfa|mfa.*(reset|deactivat|disabl|bypass)|user\.mfa\.factor\.(deactivate|reset|suspend)|factor.*(reset|deactivat)/i,
    creds: /createaccesskey|createloginprofile|createservicespecificcredential|user\.api_token\.create|addserviceprincipalcredentials|createapppassword|create.*(api.?key|secret.?key|client.?secret)/i,
    priv: /attach(user|role|group|policy)policy|put(user|role|group)policy|createpolicyversion|addusertogroup|add member to role|roleassignments\/write|set-azroleassignment|create.*roleassignment|setiampolicy/i,
    tamper: /stoplogging|deletetrail|updatetrail|deletedetector|updatedetector|diagnosticsettings\/delete|delete.*activitylogalert|delete.*flowlog|stop.*logging|deletesink|delete.*sink/i,
    public: /putbucketpolicy|putbucketacl|putobjectacl|putaccountpublicaccessblock|deletepublicaccessblock|set-azstoragecontaineracl|allowblobpublicaccess/i,
    destructive: /delete(bucket|objects?|user|role|policy|trail|dbinstance|dbcluster|cluster|snapshot|table|cachecluster|vault|key|secret|group|queue|topic|function|stack)|terminateinstances|drop\s+table|purge|google\.storage\.objects\.delete|google\.storage\.buckets\.delete|storage\.objects\.delete/i,
    readLike: /getobject|listobjects|download|export|getsecretvalue|downloadcredentials|read|select.*from|listbuckets|google\.storage\.objects\.(get|list)/i,
    oauthConsent: /consent to application|add oauth2permissiongrant|add delegated permission grant|add app role assignment/i,
    inboxRule: /new-inboxrule|set-inboxrule|set-mailbox/i
  };


  function mitreFor(title) {
    var map = [
      [/^Root console login/, 'T1078.004', 'Valid Accounts: Cloud Accounts'],
      [/^MFA disabled or reset/, 'T1556.006', 'Modify Authentication Process: Multi-Factor Authentication'],
      [/^New credentials created/, 'T1098.001', 'Account Manipulation: Additional Cloud Credentials'],
      [/^Privilege or policy change/, 'T1098.003', 'Account Manipulation: Additional Cloud Roles'],
      [/^Audit trail tampered/, 'T1562.008', 'Impair Defenses: Disable Cloud Logs'],
      [/^Public exposure change/, 'T1530', 'Data from Cloud Storage'],
      [/^Destructive operations/, 'T1485', 'Data Destruction'],
      [/^Brute force/, 'T1110.001', 'Brute Force: Password Guessing'],
      [/^Access denied burst/, 'T1087', 'Account Discovery'],
      [/^Bulk data access/, 'T1530', 'Data from Cloud Storage'],
      [/^Sensitive changes during off-hours/, 'T1078', 'Valid Accounts'],
      [/^GuardDuty:.*CryptoMining/i, 'T1496', 'Resource Hijacking'],
      [/^GuardDuty:.*Exfiltration/i, 'T1530', 'Data from Cloud Storage'],
      [/^GuardDuty:.*BruteForce/i, 'T1110', 'Brute Force'],
      [/^GuardDuty:/, 'T1078', 'Valid Accounts'],
      [/^Rejected network traffic/, 'T1046', 'Network Service Discovery'],
      [/^Suspected AiTM \/ token replay/, 'T1528', 'Steal Application Access Token'],
      [/^OAuth application consent abuse/, 'T1550.001', 'Use Alternate Authentication Material: Application Access Token'],
      [/^Suspicious inbox forwarding or hiding rule/, 'T1114.003', 'Email Collection: Email Forwarding Rule']
    ];
    for (var i = 0; i < map.length; i++) if (map[i][0].test(title)) return [{ id: map[i][1], name: map[i][2] }];
    return [];
  }

  function analyze() {
    var logs = window.allLogs || [];
    var findings = [];
    if (!logs.length) { state.findings = []; state.score = 0; state.level = 'Low'; render(); return; }

    var hits = logs.filter(function (r) {
      if (!RX.loginLike.test(act(r))) return false;
      var u = r.userIdentity || {};
      if (String(u.type) === 'Root' || /:root$/i.test(String(u.arn || ''))) return true;
      return /^root$/i.test(String(r.__actor || ''));
    });
    if (hits.length) findings.push({ severity: 'critical', title: 'Root console login', count: hits.length,
      detail: 'The root identity signed in. Root access bypasses permission boundaries and should only be used as break-glass.',
      evidence: evOf(hits[0]), query: ipQuery(hits[0].__ip) || 'consolelogin' });

    hits = logs.filter(function (r) { return RX.mfa.test(act(r)); });
    if (hits.length) findings.push({ severity: 'high', title: 'MFA disabled or reset', count: hits.length,
      detail: 'Multi-factor authentication was turned off or reset for an identity. Attackers do this to keep access with just a password.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    hits = logs.filter(function (r) { return RX.creds.test(act(r)); });
    if (hits.length) findings.push({ severity: 'high', title: 'New credentials created', count: hits.length,
      detail: 'A new access key, password or API token was created. Often used to persist access after an initial compromise.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    hits = logs.filter(function (r) { return RX.priv.test(act(r)); });
    if (hits.length) findings.push({ severity: 'high', title: 'Privilege or policy change', count: hits.length,
      detail: 'A policy or role attachment was changed, which can grant wider permissions to an identity or resource.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    hits = logs.filter(function (r) { return RX.tamper.test(act(r)); });
    if (hits.length) findings.push({ severity: 'critical', title: 'Audit trail tampered with', count: hits.length,
      detail: 'Logging was stopped, a trail was deleted or updated, or an alert/diagnostic setting was removed - classic anti-forensics.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    hits = logs.filter(function (r) { return RX.public.test(act(r)); });
    if (hits.length) findings.push({ severity: 'high', title: 'Public exposure change', count: hits.length,
      detail: 'A bucket or storage ACL/policy was changed. Verify it did not open data to the public internet.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    hits = logs.filter(function (r) { return RX.destructive.test(act(r)); });
    if (hits.length) findings.push({ severity: 'medium', title: 'Destructive operations', count: hits.length,
      detail: 'Resources were deleted or terminated. Check whether this was planned change or impact from an attacker.',
      evidence: evOf(hits[0]), query: actorQuery(hits[0].__actor) });

    var fails = logs.filter(function (r) { return RX.loginLike.test(act(r)) && isFailure(r); });
    var byIp = groupBy(fails, function (r) { return (r.__ip && r.__ip !== '\u2014') ? r.__ip : (r.__actor || 'unknown'); });
    var bursts = [];
    byIp.forEach(function (arr, key) { if (arr.length >= 3) bursts.push([key, arr]); });
    bursts.sort(function (a, b) { return b[1].length - a[1].length; });
    bursts.slice(0, 5).forEach(function (b) {
      findings.push({ severity: 'high', title: 'Brute force: ' + b[1].length + ' failed sign-ins from ' + b[0], count: b[1].length,
        detail: 'Repeated failed authentication attempts from one source suggest password guessing or credential stuffing.',
        evidence: evOf(b[1][0]), query: /^\d/.test(b[0]) || b[0].indexOf(':') >= 0 ? 'ip:' + b[0].replace(/:.*/, '') : actorQuery(b[0]) });
    });

    var denied = logs.filter(function (r) { return isFailure(r) && !RX.loginLike.test(act(r)); });
    var bySrc = groupBy(denied, function (r) { return (r.__ip && r.__ip !== '\u2014') ? r.__ip : (r.__actor || 'unknown'); });
    var dbursts = [];
    bySrc.forEach(function (arr, key) { if (arr.length >= 5) dbursts.push([key, arr]); });
    dbursts.sort(function (a, b) { return b[1].length - a[1].length; });
    dbursts.slice(0, 3).forEach(function (b) {
      var isIp = /^\d/.test(b[0]);
      findings.push({ severity: 'medium', title: 'Access denied burst: ' + b[1].length + ' failed calls from ' + b[0], count: b[1].length,
        detail: 'Many denied API calls from one source. This is typical for permission probing or an attacker testing stolen credentials.',
        evidence: evOf(b[1][0]), query: isIp ? 'ip:' + b[0] : actorQuery(b[0]) });
    });

    var reads = logs.filter(function (r) { return RX.readLike.test(act(r)) && !RX.destructive.test(act(r)); });
    var byActor = groupBy(reads, function (r) { return r.__actor || '\u2014'; });
    var rbursts = [];
    byActor.forEach(function (arr, key) { if (arr.length >= 8) rbursts.push([key, arr]); });
    rbursts.sort(function (a, b) { return b[1].length - a[1].length; });
    rbursts.slice(0, 3).forEach(function (b) {
      findings.push({ severity: 'high', title: 'Bulk data access: ' + b[1].length + ' reads by ' + b[0], count: b[1].length,
        detail: 'A single identity performed many read or download operations - consistent with collection or exfiltration.',
        evidence: evOf(b[1][0]), query: actorQuery(b[0]) });
    });

    var off = logs.filter(function (r) {
      if (!r.__ts) return false;
      var a = act(r);
      if (!(RX.priv.test(a) || RX.tamper.test(a) || RX.creds.test(a) || RX.destructive.test(a))) return false;
      var h = new Date(r.__ts).getUTCHours();
      return h >= 0 && h < 5;
    });
    if (off.length) findings.push({ severity: 'low', title: 'Sensitive changes during off-hours (00:00-05:00 UTC)', count: off.length,
      detail: 'Privileged or destructive changes at unusual hours can indicate an attacker operating from another time zone.',
      evidence: evOf(off[0]), query: actorQuery(off[0].__actor) });

    var gdHits = logs.filter(function (r) {
      var a = act(r);
      return /^(Recon|UnauthorizedAccess|CryptoMining|Trojan|Backdoor|Exfiltration|Impact|Persistence|PrivilegeEscalation|Discovery|InitialAccess|Execution|DefenseEvasion|CredentialAccess|LateralMovement|Collection|CommandAndControl)[^:]*:/.test(a) || /GuardDuty/i.test(a);
    });
    var gdTypes = groupBy(gdHits, act);
    var gdDone = 0;
    gdTypes.forEach(function (arr, type) {
      if (gdDone >= 4) return;
      gdDone += 1;
      var low = String(type).toLowerCase();
      var sev = /cryptomining|backdoor|trojan|exfiltration|impact/.test(low) ? 'critical' : 'high';
      findings.push({ severity: sev, title: 'GuardDuty: ' + type, count: arr.length,
        detail: 'AWS GuardDuty reported ' + arr.length + ' finding(s) of type ' + type + '. Triage the affected resource and the remote IP.',
        evidence: evOf(arr[0]), query: ipQuery(arr[0].__ip) || actorQuery(arr[0].__actor) });
    });

    var rejects = logs.filter(function (r) { return /^REJECT\b/.test(act(r)); });
    var rejByIp = groupBy(rejects, function (r) { return (r.__ip && r.__ip !== '\u2014') ? r.__ip : 'unknown'; });
    rejByIp.forEach(function (arr, key) {
      if (arr.length >= 10) findings.push({ severity: 'medium', title: 'Rejected network traffic: ' + arr.length + ' rejects from ' + key, count: arr.length,
        detail: 'VPC Flow Logs show repeated rejected connections from one source - likely port scanning or a misconfigured client.',
        evidence: evOf(arr[0]), query: 'ip:' + key });
    });

    /* ---- Microsoft Entra ID AiTM / Token Replay (T1528) ---- */
    var aitmHits = logs.filter(function (r) {
      if (!('userPrincipalName' in r)) return false;
      var risk = String(r.riskLevelDuringSignIn || r.riskLevelAggregated || '').toLowerCase();
      var evTypes = Array.isArray(r.riskEventTypes) ? r.riskEventTypes.join(' ') : String(r.riskEventTypes || '');
      var tokenType = String(r.incomingTokenType || '').toLowerCase();
      if (risk === 'high' || /tokenissueranomaly|anomaloustoken|unfamiliarfeatures|anonymizedipaddress/i.test(evTypes)) return true;
      if ((tokenType === 'primaryrefreshtoken' || tokenType === 'refreshtoken') && risk === 'medium') return true;
      return false;
    });
    if (!aitmHits.length) {
      var bySession = groupBy(logs.filter(function (r) { return ('userPrincipalName' in r) && r.sessionId; }), function (r) { return r.sessionId; });
      bySession.forEach(function (arr) {
        var ips = new Set(arr.map(function (x) { return x.__ip; }).filter(function (ip) { return ip && ip !== '\u2014'; }));
        if (ips.size >= 2) aitmHits = aitmHits.concat(arr);
      });
    }
    if (aitmHits.length) findings.push({ severity: 'critical', title: 'Suspected AiTM / token replay sign-in', count: aitmHits.length,
      detail: 'Entra ID sign-in logs indicate high-risk session activity, anomalous token usage, or the same session token replayed from multiple IPs.',
      evidence: evOf(aitmHits[0]), query: actorQuery(aitmHits[0].__actor) });

    /* ---- Entra ID / M365 OAuth App Consent Abuse (T1550.001) ---- */
    var oauthHits = logs.filter(function (r) { return RX.oauthConsent.test(act(r)); });
    if (oauthHits.length) findings.push({ severity: 'high', title: 'OAuth application consent abuse', count: oauthHits.length,
      detail: 'Delegated OAuth permissions or app role assignments were granted. Attackers abuse illicit OAuth apps to maintain persistent mailbox/Graph access without credentials.',
      evidence: evOf(oauthHits[0]), query: actorQuery(oauthHits[0].__actor) });

    /* ---- M365 Malicious Inbox Forwarding / Hiding Rules (T1114.003) ---- */
    var inboxHits = logs.filter(function (r) {
      if (!RX.inboxRule.test(act(r))) return false;
      var rawParams = JSON.stringify(r.Parameters || r.ModifiedProperties || r);
      return /forwardto|redirectto|forwardingsmtpaddress|deletemessage|markasread|movetofolder|rss\s*feeds|conversation\s*history/i.test(rawParams);
    });
    if (inboxHits.length) findings.push({ severity: 'high', title: 'Suspicious inbox forwarding or hiding rule', count: inboxHits.length,
      detail: 'An Exchange Online inbox or mailbox rule configured external forwarding, redirection, or silent folder/delete hiding - a primary BEC persistence pattern.',
      evidence: evOf(inboxHits[0]), query: actorQuery(inboxHits[0].__actor) });

    findings.forEach(function (f) { f.mitre = mitreFor(f.title); });

    findings.sort(function (a, b) { return SEV[b.severity].weight - SEV[a.severity].weight || b.count - a.count; });
    var pts = 0;
    findings.forEach(function (f) { pts += SEV[f.severity].weight * (1 + Math.log2(Math.max(1, f.count))); });
    state.findings = findings;
    state.score = Math.min(100, Math.round(pts));
    state.level = state.score >= 70 ? 'Critical' : state.score >= 45 ? 'High' : state.score >= 20 ? 'Elevated' : 'Low';
    render();
  }

  function render() {
    var list = document.getElementById('findings-list');
    var badge = document.getElementById('findings-count');
    var meta = document.getElementById('findings-score');
    if (!list) return;
    if (badge) badge.textContent = String(state.findings.length);
    if (meta) {
      if (!(window.allLogs || []).length) { meta.textContent = 'Load or drop a log to run detections'; meta.className = 'findings-score muted'; }
      else { meta.textContent = 'Risk score ' + state.score + '/100  -  ' + state.level + '  (' + state.findings.length + ' finding' + (state.findings.length === 1 ? '' : 's') + ')'; meta.className = 'findings-score lvl-' + state.level.toLowerCase(); }
    }
    if (!state.findings.length) { list.innerHTML = '<li class="muted">' + ((window.allLogs || []).length ? 'No suspicious patterns detected' : 'No data yet') + '</li>'; return; }
    list.innerHTML = state.findings.map(function (f, i) {
      return '<li class="finding-item sev-' + f.severity + '" data-idx="' + i + '" title="Click to filter the timeline">' +
        '<div class="fi-head"><span class="sev-chip sev-' + f.severity + '">' + SEV[f.severity].label + '</span>' +
        '<span class="fi-title">' + esc(f.title) + '</span></div>' +
        '<div class="fi-desc">' + esc(f.detail) + '</div>' +
        '<div class="fi-meta">' + f.count + ' event' + (f.count === 1 ? '' : 's') + ' - e.g. ' + esc(f.evidence) + '</div>' +
        (f.mitre && f.mitre.length ? '<div class="fi-mitre">MITRE ATT&CK: ' + f.mitre.map(function (m) { return '<a href="https://attack.mitre.org/techniques/' + m.id.split('.')[0] + '/" target="_blank" rel="noopener noreferrer">' + esc(m.id) + '</a> ' + esc(m.name); }).join(', ') + '</div>' : '') + '</li>';
    }).join('');
    Array.prototype.forEach.call(list.querySelectorAll('.finding-item'), function (li) {
      li.addEventListener('click', function () {
        var f = state.findings[parseInt(li.getAttribute('data-idx'), 10)];
        if (!f || !f.query) return;
        var input = document.getElementById('master-search');
        input.value = f.query;
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    });
  }

  function reset() { state.findings = []; state.score = 0; state.level = 'Low'; render(); }

  function buildCaseReport() {
    var logs = window.allLogs || [];
    var m = window.metrics || {};
    var provider = (window.currentProvider && window.currentProvider.label) || 'Unknown source';
    var now = new Date();
    var maxRows = 300;
    var rows = logs.slice(0, maxRows).map(function (r) {
      return '<tr><td>' + esc(r.__time) + '</td><td>' + esc(r.__actor) + '</td><td>' + esc(r.__action) + '</td><td>' + esc(r.__ip) + '</td></tr>';
    }).join('');
    var fHtml = state.findings.length ? state.findings.map(function (f) {
      return '<div class="f sev-' + f.severity + '"><div class="fh"><span class="chip sev-' + f.severity + '">' + SEV[f.severity].label + '</span> <b>' + esc(f.title) + '</b> <span class="cnt">' + f.count + ' event' + (f.count === 1 ? '' : 's') + '</span></div><p>' + esc(f.detail) + '</p><div class="ev">Evidence: ' + esc(f.evidence) + '</div>' + (f.mitre && f.mitre.length ? '<div class="ev">MITRE ATT&CK: ' + esc(f.mitre.map(function (m) { return m.id + ' ' + m.name; }).join(', ')) + '</div>' : '') + '</div>';
    }).join('') : '<p class="muted">No suspicious patterns were detected.</p>';
    var top = function (arr, title) {
      if (!arr || !arr.length) return '';
      return '<h3>' + title + '</h3><table><tr><th>Value</th><th>Events</th></tr>' + arr.map(function (p) { return '<tr><td>' + esc(p[0]) + '</td><td>' + p[1] + '</td></tr>'; }).join('') + '</table>';
    };
    var css = 'body{font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#0f172a;margin:0;background:#f8fafc}main{max-width:980px;margin:0 auto;padding:34px 26px 60px}h1{margin:0 0 4px;font-size:26px}h2{font-size:17px;margin:28px 0 10px;border-bottom:2px solid #e2e8f0;padding-bottom:5px}h3{font-size:14px;margin:18px 0 6px;color:#334155}.sub{color:#64748b;font-size:13px}.stats{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}.stat{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:9px 14px;min-width:110px}.stat b{display:block;font-size:19px}.stat span{font-size:12px;color:#64748b}.f{background:#fff;border:1px solid #e2e8f0;border-left:4px solid #eab308;border-radius:8px;padding:10px 14px;margin:8px 0;break-inside:avoid}.f.sev-critical{border-left-color:#dc2626}.f.sev-high{border-left-color:#ea580c}.f.sev-medium{border-left-color:#ca8a04}.f.sev-low{border-left-color:#0284c7}.f p{margin:6px 0}.fh{font-size:14px}.cnt{color:#64748b;font-size:12px}.ev{color:#64748b;font-size:12px}.chip{display:inline-block;font-size:10.5px;font-weight:700;letter-spacing:.4px;border-radius:5px;padding:2px 7px;color:#fff;background:#64748b}.chip.sev-critical{background:#dc2626}.chip.sev-high{background:#ea580c}.chip.sev-medium{background:#ca8a04}.chip.sev-low{background:#0284c7}table{border-collapse:collapse;width:100%;font-size:12.5px;background:#fff}th,td{border:1px solid #e2e8f0;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f1f5f9}tbody tr:nth-child(even){background:#f8fafc}.muted{color:#64748b}.foot{margin-top:28px;color:#94a3b8;font-size:12px;border-top:1px solid #e2e8f0;padding-top:10px}.print-btn{position:fixed;top:14px;right:16px;background:#0f172a;color:#fff;border:0;border-radius:8px;padding:8px 14px;font:600 13px system-ui,sans-serif;cursor:pointer}@media print{.print-btn{display:none}body{background:#fff}.stat,.f,table{break-inside:avoid}}';
    var html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CloudChef Case Report - ' + esc(now.toISOString().slice(0, 16).replace('T', ' ')) + '</title><style>' + css + '</style></head><body><main>';
    html += '<button class="print-btn" onclick="window.print()">Print / Save as PDF</button>';
    html += '<h1>CloudChef Case Report</h1><div class="sub">Generated ' + esc(now.toLocaleString()) + '  |  Source: ' + esc(provider) + '  |  Risk score: ' + state.score + '/100 (' + state.level + ')</div>';
    html += '<div class="stats"><div class="stat"><b>' + (m.total != null ? m.total : logs.length) + '</b><span>Events</span></div><div class="stat"><b>' + (m.actors != null ? m.actors : '-') + '</b><span>Actors</span></div><div class="stat"><b>' + (m.ips != null ? m.ips : '-') + '</b><span>Source IPs</span></div><div class="stat"><b>' + (m.risk != null ? m.risk : '-') + '</b><span>High-risk ops</span></div><div class="stat"><b>' + state.findings.length + '</b><span>Detections</span></div></div>';
    html += '<h2>Findings (' + state.findings.length + ')</h2>' + fHtml;
    html += '<h2>Top indicators</h2>' + top(m.topIps, 'Top source IPs') + top(m.topActors, 'Top actors') + top(m.topRisk, 'High-risk operations');
    html += '<h2>Timeline (' + logs.length + ' events' + (logs.length > maxRows ? ', first ' + maxRows + ' shown' : '') + ')</h2><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Source IP</th></tr>' + rows + '</table>';
    html += '<div class="foot">Generated in the browser by CloudChef - all processing was local, no log data left this machine. Share this report carefully: it can contain sensitive identities, IP addresses and raw event details.</div></main></body></html>';
    return html;
  }
  function downloadReport() {
    if (!(window.allLogs || []).length) { alert('Load a log file first.'); return; }
    var html = buildCaseReport();
    var blob = new Blob([html], { type: 'text/html' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = 'cloudchef-case-report-' + new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '.html';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function demoRecords() {
    function aws(time, name, source, actor, type, ip, extra) {
      var r = { eventVersion: '1.09', eventTime: time, eventSource: source, eventName: name, awsRegion: 'eu-west-1',
        sourceIPAddress: ip, userAgent: 'AWS Internal',
        userIdentity: { type: type, arn: 'arn:aws:iam::123456789012:' + (type === 'Root' ? 'root' : 'user/' + actor), userName: actor, accountId: '123456789012' } };
      if (extra) for (var k in extra) r[k] = extra[k];
      return r;
    }
    return [
      aws('2026-12-14T02:14:03Z', 'ConsoleLogin', 'signin.amazonaws.com', 'Root', 'Root', '203.0.113.66', { responseElements: { ConsoleLogin: 'Success' }, additionalEventData: { MFAUsed: 'No' } }),
      aws('2026-12-14T02:15:10Z', 'CreateAccessKey', 'iam.amazonaws.com', 'Root', 'Root', '203.0.113.66', { requestParameters: { userName: 'svc-backup' } }),
      aws('2026-12-14T02:16:42Z', 'ListAttachedUserPolicies', 'iam.amazonaws.com', 'Root', 'Root', '203.0.113.66'),
      aws('2026-12-14T02:17:20Z', 'AttachUserPolicy', 'iam.amazonaws.com', 'Root', 'Root', '203.0.113.66', { requestParameters: { userName: 'svc-backup', policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' } }),
      aws('2026-12-14T02:19:05Z', 'PutBucketPolicy', 's3.amazonaws.com', 'Root', 'Root', '203.0.113.66', { requestParameters: { bucketName: 'acme-prod-logs' } }),
      aws('2026-12-14T02:21:33Z', 'StopLogging', 'cloudtrail.amazonaws.com', 'Root', 'Root', '203.0.113.66', { requestParameters: { name: 'acme-org-trail' } }),
      aws('2026-12-14T02:23:12Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-01.csv' } }),
      aws('2026-12-14T02:23:55Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-02.csv' } }),
      aws('2026-12-14T02:24:31Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-03.csv' } }),
      aws('2026-12-14T02:25:02Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-04.csv' } }),
      aws('2026-12-14T02:25:44Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-05.csv' } }),
      aws('2026-12-14T02:26:15Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-06.csv' } }),
      aws('2026-12-14T02:26:58Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-07.csv' } }),
      aws('2026-12-14T02:27:40Z', 'GetObject', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports', key: '2026-11/customers-08.csv' } }),
      aws('2026-12-14T02:31:09Z', 'DeleteObjects', 's3.amazonaws.com', 'svc-backup', 'IAMUser', '203.0.113.66', { requestParameters: { bucketName: 'acme-customer-exports' } }),
      aws('2026-12-14T09:02:11Z', 'ConsoleLogin', 'signin.amazonaws.com', 'jdoe', 'IAMUser', '198.51.100.23', { errorMessage: 'Failed authentication', responseElements: { ConsoleLogin: 'Failure' } }),
      aws('2026-12-14T09:02:29Z', 'ConsoleLogin', 'signin.amazonaws.com', 'jdoe', 'IAMUser', '198.51.100.23', { errorMessage: 'Failed authentication', responseElements: { ConsoleLogin: 'Failure' } }),
      aws('2026-12-14T09:02:48Z', 'ConsoleLogin', 'signin.amazonaws.com', 'jdoe', 'IAMUser', '198.51.100.23', { errorMessage: 'Failed authentication', responseElements: { ConsoleLogin: 'Failure' } }),
      aws('2026-12-14T09:03:07Z', 'ConsoleLogin', 'signin.amazonaws.com', 'jdoe', 'IAMUser', '198.51.100.23', { errorMessage: 'Failed authentication', responseElements: { ConsoleLogin: 'Failure' } }),
      aws('2026-12-14T09:03:25Z', 'ConsoleLogin', 'signin.amazonaws.com', 'jdoe', 'IAMUser', '198.51.100.23', { errorMessage: 'Failed authentication', responseElements: { ConsoleLogin: 'Failure' } }),
      aws('2026-12-14T11:40:02Z', 'GetParameter', 'ssm.amazonaws.com', 'svc-report', 'IAMUser', '198.51.100.77', { errorCode: 'AccessDenied', errorMessage: 'User is not authorized to perform: ssm:GetParameter' }),
      aws('2026-12-14T11:40:19Z', 'GetParameter', 'ssm.amazonaws.com', 'svc-report', 'IAMUser', '198.51.100.77', { errorCode: 'AccessDenied', errorMessage: 'User is not authorized to perform: ssm:GetParameter' }),
      aws('2026-12-14T11:40:37Z', 'DescribeInstances', 'ec2.amazonaws.com', 'svc-report', 'IAMUser', '198.51.100.77', { errorCode: 'UnauthorizedOperation', errorMessage: 'You are not authorized to perform this operation' }),
      aws('2026-12-14T11:40:55Z', 'ListSecrets', 'secretsmanager.amazonaws.com', 'svc-report', 'IAMUser', '198.51.100.77', { errorCode: 'AccessDenied', errorMessage: 'User is not authorized' }),
      aws('2026-12-14T11:41:12Z', 'GetSecretValue', 'secretsmanager.amazonaws.com', 'svc-report', 'IAMUser', '198.51.100.77', { errorCode: 'AccessDenied', errorMessage: 'User is not authorized' })
    ];
  }


  function openReportPrint() {
    if (!(window.allLogs || []).length) { alert('Load a log file first.'); return; }
    var w = window.open('', '_blank');
    if (!w) { alert('Pop-up blocked. Export the HTML case report and use its Print / Save as PDF button instead.'); return; }
    w.document.write(buildCaseReport());
    w.document.close();
    setTimeout(function () { try { w.focus(); w.print(); } catch (e) { /* ignore */ } }, 500);
  }

  function demoRecordsInsider() {
    function gcp(time, service, method, resourceName) {
      return { insertId: 'demo-gcp-' + time, timestamp: time, resource: { type: 'project' },
        protoPayload: { '@type': 'type.googleapis.com/google.cloud.audit.AuditLog', serviceName: service, methodName: method,
          authenticationInfo: { principalEmail: 'analyst@acme.io' }, requestMetadata: { callerIp: '198.51.100.44' }, resourceName: resourceName } };
    }
    var logs = [];
    for (var i = 0; i < 10; i++) {
      var mm = String(10 + i).padStart(2, '0');
      logs.push(gcp('2026-12-15T01:' + mm + ':00Z', 'storage.googleapis.com', 'google.storage.objects.get',
        'projects/_/buckets/acme-customer-exports/objects/export-' + String(i + 1).padStart(3, '0') + '.csv'));
    }
    logs.push(gcp('2026-12-15T01:29:00Z', 'iam.googleapis.com', 'google.iam.admin.v1.SetIamPolicy', 'projects/acme-prod'));
    logs.push(gcp('2026-12-15T01:30:05Z', 'logging.googleapis.com', 'google.logging.v2.ConfigServiceV2.DeleteSink', 'projects/acme-prod/sinks/audit-export'));
    for (var j = 0; j < 3; j++) logs.push(gcp('2026-12-15T01:32:' + (40 + j * 5) + 'Z', 'storage.googleapis.com', 'google.storage.objects.delete',
      'projects/_/buckets/acme-customer-exports/objects/export-' + String(j + 1).padStart(3, '0') + '.csv'));
    logs.push(gcp('2026-12-15T02:02:00Z', 'storage.googleapis.com', 'google.storage.objects.get', 'projects/_/buckets/acme-customer-exports/objects/export-014.csv'));
    logs.push(gcp('2026-12-15T02:05:00Z', 'storage.googleapis.com', 'google.storage.objects.get', 'projects/_/buckets/acme-customer-exports/objects/export-015.csv'));
    logs.push(gcp('2026-12-15T02:08:00Z', 'storage.googleapis.com', 'google.storage.objects.list', 'projects/_/buckets/acme-customer-exports/objects'));
    return logs;
  }

  function init() {
    var reportBtn = document.getElementById('export-report-btn');
    if (reportBtn) reportBtn.addEventListener('click', function (e) {
      e.stopPropagation();
      var menu = document.getElementById('export-menu');
      if (menu) menu.classList.add('hidden');
      downloadReport();
    });
    var pdfBtn = document.getElementById('export-report-pdf-btn');
    if (pdfBtn) pdfBtn.addEventListener('click', function (e) {
      e.stopPropagation();
      var menu = document.getElementById('export-menu');
      if (menu) menu.classList.add('hidden');
      openReportPrint();
    });
    var demoBtn = document.getElementById('demo-data-btn');
    if (demoBtn) demoBtn.addEventListener('click', function () {
      if (typeof window.cloudchefIngest === 'function') window.cloudchefIngest(demoRecords(), 'Demo scenario · AWS CloudTrail');
    });
    var insiderBtn = document.getElementById('demo-insider-btn');
    if (insiderBtn) insiderBtn.addEventListener('click', function () {
      if (typeof window.cloudchefIngest === 'function') window.cloudchefIngest(demoRecordsInsider(), 'Demo scenario · GCP Audit');
    });
  }

  window.CloudChefFindings = { analyze: analyze, reset: reset, getFindings: function () { return state.findings.slice(); }, demoRecords: demoRecords, demoRecordsInsider: demoRecordsInsider, buildCaseReport: buildCaseReport, openReportPrint: openReportPrint };
  init();
})();
