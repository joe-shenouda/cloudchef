/* ============================================================
   CloudChef — Threat Hunting Workbench (v4.1)
   Zero-upload browser-only module:
   - Entity Attack Graph (Actor -> IP -> High-Risk Action SVG)
   - MITRE ATT&CK Tactic Heatmap & Navigator JSON Export
   - 1-Click Sigma YAML & Microsoft Sentinel KQL Rule Generator
   - Bulk IOC Extractor & Defanger
   ============================================================ */
(function (global) {
  'use strict';

  var TACTIC_MAP = {
    'T1078': 'Initial Access',
    'T1078.004': 'Initial Access',
    'T1110': 'Credential Access',
    'T1110.001': 'Credential Access',
    'T1528': 'Credential Access',
    'T1556.006': 'Defense Evasion',
    'T1562.008': 'Defense Evasion',
    'T1098.001': 'Persistence',
    'T1098.003': 'Privilege Escalation',
    'T1550.001': 'Lateral Movement',
    'T1087': 'Discovery',
    'T1046': 'Discovery',
    'T1114.003': 'Collection',
    'T1530': 'Collection',
    'T1485': 'Impact',
    'T1496': 'Impact'
  };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function defang(value) {
    var s = String(value || '');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return s.replace(/\./g, '[.]');
    return s.replace(/^https?:\/\//i, function (m) { return m.replace(/t/ig, 'x'); }).replace(/\./g, '[.]');
  }

  function isPrivateIp(ip) {
    return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1|fe80:)/i.test(ip);
  }

  /** Extract unique IPs, actors/principals, ARNs, and domains from normalized CloudChef logs. */
  function extractIocs(logs, options) {
    var opts = options || {};
    var ips = new Set();
    var externalIps = new Set();
    var actors = new Set();
    var arns = new Set();
    var domains = new Set();
    var arnRe = /arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s"',}\]]+/gi;
    var emailDomainRe = /@([a-z0-9.-]+\.[a-z]{2,})/gi;

    (logs || []).forEach(function (r) {
      var ip = r && r.__ip && r.__ip !== '\u2014' ? String(r.__ip).trim() : '';
      if (ip && /^[\d.:a-fA-F]+$/.test(ip)) {
        ips.add(ip);
        if (!isPrivateIp(ip)) externalIps.add(ip);
      }
      var actor = r && r.__actor && r.__actor !== '\u2014' ? String(r.__actor).trim() : '';
      if (actor) {
        actors.add(actor);
        var m;
        emailDomainRe.lastIndex = 0;
        while ((m = emailDomainRe.exec(actor)) !== null) domains.add(m[1].toLowerCase());
      }
      try {
        var raw = JSON.stringify(r);
        var am;
        arnRe.lastIndex = 0;
        while ((am = arnRe.exec(raw)) !== null) arns.add(am[0]);
      } catch (e) { /* ignore */ }
    });

    var fmt = function (set) {
      var arr = Array.from(set).sort();
      return opts.defang ? arr.map(defang) : arr;
    };

    return {
      ips: fmt(ips),
      externalIps: fmt(externalIps),
      actors: Array.from(actors).sort(),
      arns: Array.from(arns).sort(),
      domains: fmt(domains)
    };
  }

  /** Build Actor -> IP -> Action correlation graph for top entities. */
  function buildEntityGraph(logs) {
    var actorCounts = new Map();
    var ipCounts = new Map();
    var actionCounts = new Map();
    var actorIpEdges = new Map();
    var ipActionEdges = new Map();

    (logs || []).forEach(function (r) {
      var actor = (r && r.__actor && r.__actor !== '\u2014') ? String(r.__actor) : 'unknown';
      var ip = (r && r.__ip && r.__ip !== '\u2014') ? String(r.__ip) : 'no-ip';
      var action = (r && r.__action && r.__action !== '\u2014') ? String(r.__action) : 'unknown';

      actorCounts.set(actor, (actorCounts.get(actor) || 0) + 1);
      ipCounts.set(ip, (ipCounts.get(ip) || 0) + 1);
      actionCounts.set(action, (actionCounts.get(action) || 0) + 1);

      var k1 = actor + '|||' + ip;
      actorIpEdges.set(k1, (actorIpEdges.get(k1) || 0) + 1);
      var k2 = ip + '|||' + action;
      ipActionEdges.set(k2, (ipActionEdges.get(k2) || 0) + 1);
    });

    var top = function (m, lim) {
      return Array.from(m.entries()).sort(function (a, b) { return b[1] - a[1]; }).slice(0, lim)
        .map(function (p) { return { id: p[0], count: p[1] }; });
    };

    var actors = top(actorCounts, 8);
    var ips = top(ipCounts, 8);
    var actions = top(actionCounts, 10);
    var actorSet = new Set(actors.map(function (n) { return n.id; }));
    var ipSet = new Set(ips.map(function (n) { return n.id; }));
    var actionSet = new Set(actions.map(function (n) { return n.id; }));

    var edges = [];
    actorIpEdges.forEach(function (count, key) {
      var p = key.split('|||');
      if (actorSet.has(p[0]) && ipSet.has(p[1])) edges.push({ fromType: 'actor', from: p[0], toType: 'ip', to: p[1], count: count });
    });
    ipActionEdges.forEach(function (count, key) {
      var p = key.split('|||');
      if (ipSet.has(p[0]) && actionSet.has(p[1])) edges.push({ fromType: 'ip', from: p[0], toType: 'action', to: p[1], count: count });
    });

    return { actors: actors, ips: ips, actions: actions, edges: edges };
  }

  /** Group findings into MITRE ATT&CK tactics for heatmap display. */
  function buildMitreMatrix(findings) {
    var byTactic = {};
    (findings || []).forEach(function (f) {
      (f.mitre || []).forEach(function (m) {
        var tactic = TACTIC_MAP[m.id] || TACTIC_MAP[m.id.split('.')[0]] || 'Defense Evasion';
        if (!byTactic[tactic]) byTactic[tactic] = [];
        byTactic[tactic].push({
          id: m.id,
          name: m.name,
          severity: f.severity,
          title: f.title,
          count: f.count
        });
      });
    });
    return byTactic;
  }

  /** Build an ATT&CK Navigator v4.5 compatible JSON layer from CloudChef findings. */
  function buildNavigatorLayer(findings, sourceName) {
    var techMap = new Map();
    var sevScore = { critical: 100, high: 75, medium: 45, low: 20 };
    (findings || []).forEach(function (f) {
      var sc = sevScore[f.severity] || 25;
      (f.mitre || []).forEach(function (m) {
        var prev = techMap.get(m.id);
        if (!prev || sc > prev.score) {
          techMap.set(m.id, {
            techniqueID: m.id,
            score: sc,
            color: sc >= 100 ? '#dc2626' : sc >= 75 ? '#ea580c' : sc >= 45 ? '#ca8a04' : '#0284c7',
            comment: f.title + ' (' + f.count + ' events)',
            enabled: true
          });
        }
      });
    });
    return {
      name: 'CloudChef Investigation - ' + (sourceName || 'Cloud Logs'),
      versions: { attack: '15', navigator: '4.9.1', layer: '4.5' },
      domain: 'enterprise-attack',
      description: 'Exported locally from CloudChef zero-upload log workbench.',
      techniques: Array.from(techMap.values())
    };
  }

  /** Generate a ready-to-use Sigma YAML detection rule from a CloudChef finding. */
  function generateSigmaRule(finding, providerLabel) {
    var title = String((finding && finding.title) || 'CloudChef Suspicious Activity').replace(/[\r\n]/g, ' ');
    var sev = (finding && finding.severity) || 'high';
    var mitreTags = ((finding && finding.mitre) || []).map(function (m) {
      return '    - attack.' + m.id.toLowerCase();
    });
    var provider = String(providerLabel || 'cloudtrail').toLowerCase();
    var product = /okta/.test(provider) ? 'okta'
      : (/entra|azure|m365/.test(provider) ? 'azure'
        : (/gcp/.test(provider) ? 'gcp' : 'aws'));
    var service = /okta/.test(provider) ? 'okta'
      : (/entra/.test(provider) ? 'signinlogs'
        : (/m365/.test(provider) ? 'auditlogs'
          : (/azure/.test(provider) ? 'activitylogs'
            : (/gcp/.test(provider) ? 'gcp.audit' : 'cloudtrail'))));
    var field = product === 'aws' ? 'eventName' : (product === 'gcp' ? 'gcp.audit.method_name' : 'OperationName');
    var qTerm = String((finding && finding.query) || title).replace(/["\r\n]/g, '').slice(0, 64);

    return [
      'title: ' + title,
      'status: experimental',
      'description: ' + String((finding && finding.detail) || 'Generated from CloudChef browser triage.').replace(/[\r\n]/g, ' '),
      'author: CloudChef Rule Generator',
      'logsource:',
      '    product: ' + product,
      '    service: ' + service,
      'detection:',
      '    selection:',
      '        ' + field + '|contains:',
      "            - '" + qTerm.replace(/'/g, "''") + "'",
      '    condition: selection',
      'level: ' + sev,
      'tags:',
      mitreTags.length ? mitreTags.join('\n') : '    - attack.initial_access'
    ].join('\n') + '\n';
  }

  /** Generate a ready-to-paste Microsoft Sentinel KQL hunting query from a CloudChef finding. */
  function generateKqlRule(finding, providerLabel) {
    var title = String((finding && finding.title) || 'CloudChef Detection');
    var provider = String(providerLabel || 'aws').toLowerCase();
    var table = /entra/.test(provider) ? 'SigninLogs'
      : (/m365/.test(provider) ? 'OfficeActivity'
        : (/azure/.test(provider) ? 'AzureActivity'
          : (/okta/.test(provider) ? 'Okta_CL'
            : (/gcp/.test(provider) ? 'GCPAuditLogs' : 'AWSCloudTrail'))));
    var filterExpr = '';
    var q = String((finding && finding.query) || '');
    if (/^ip:/.test(q)) {
      var ip = q.slice(3).replace(/"/g, '');
      filterExpr = table === 'AWSCloudTrail'
        ? '| where SourceIpAddress == "' + ip + '"'
        : '| where IPAddress == "' + ip + '" or CallerIpAddress == "' + ip + '"';
    } else if (/^actor:/.test(q)) {
      var actor = q.slice(6).replace(/"/g, '');
      filterExpr = '| where tostring(*) contains "' + actor + '"';
    } else {
      filterExpr = '| where tostring(*) contains "' + title.split(':')[0].replace(/"/g, '') + '"';
    }
    var mitre = ((finding && finding.mitre) || []).map(function (m) { return m.id; }).join(', ');
    return [
      '// CloudChef KQL Hunt: ' + title + (mitre ? ' [' + mitre + ']' : ''),
      table,
      '| where TimeGenerated > ago(24h)',
      filterExpr,
      '| summarize EventCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by bin(TimeGenerated, 1h)',
      '| sort by LastSeen desc'
    ].join('\n') + '\n';
  }

  function renderSvgGraph(graph) {
    var W = 820;
    var rows = Math.max(graph.actors.length, graph.ips.length, graph.actions.length, 1);
    var H = Math.max(220, rows * 40 + 52);
    var colX = { actor: 20, ip: 295, action: 570 };
    var boxW = 225, boxH = 28;
    var pos = {};

    function place(list, type, fill) {
      var out = [];
      list.forEach(function (n, idx) {
        var y = 38 + idx * 38;
        pos[type + ':' + n.id] = { x: colX[type], y: y + boxH / 2 };
        var shortLabel = n.id.length > 26 ? n.id.slice(0, 24) + '..' : n.id;
        var q = type === 'actor' ? 'actor:"' + n.id.replace(/"/g, '') + '"' : (type === 'ip' ? 'ip:' + n.id : 'action:"' + n.id.replace(/"/g, '') + '"');
        out.push(
          '<g class="wb-node" data-query="' + esc(q) + '" style="cursor:pointer">' +
          '<rect x="' + colX[type] + '" y="' + y + '" width="' + boxW + '" height="' + boxH + '" rx="6" fill="' + fill + '" stroke="#334155"/>' +
          '<text x="' + (colX[type] + 8) + '" y="' + (y + 18) + '" fill="#f8fafc" font-size="11" font-family="monospace">' + esc(shortLabel) + ' (' + n.count + ')</text></g>'
        );
      });
      return out.join('');
    }

    var nodesHtml =
      place(graph.actors, 'actor', '#1e3a8a') +
      place(graph.ips, 'ip', '#7c2d12') +
      place(graph.actions, 'action', '#1e293b');

    var edgesHtml = graph.edges.map(function (e) {
      var p1 = pos[e.fromType + ':' + e.from];
      var p2 = pos[e.toType + ':' + e.to];
      if (!p1 || !p2) return '';
      var x1 = p1.x + boxW, y1 = p1.y, x2 = p2.x, y2 = p2.y;
      var mx = (x1 + x2) / 2;
      var sw = Math.min(4, 1 + Math.log2(e.count));
      return '<path d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + x2 + ' ' + y2 + '" fill="none" stroke="#38bdf8" stroke-opacity="0.45" stroke-width="' + sw.toFixed(1) + '"/>';
    }).join('');

    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;background:#0b1120;border-radius:8px;border:1px solid #1e293b">' +
      '<text x="20" y="22" fill="#94a3b8" font-size="11" font-weight="700">ACTORS</text>' +
      '<text x="295" y="22" fill="#94a3b8" font-size="11" font-weight="700">SOURCE IPS</text>' +
      '<text x="570" y="22" fill="#94a3b8" font-size="11" font-weight="700">TOP ACTIONS</text>' +
      edgesHtml + nodesHtml + '</svg>';
  }

  function downloadBlob(text, filename, mime) {
    var blob = new Blob([text], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function openWorkbench() {
    var modal = document.getElementById('workbench-modal');
    if (!modal) return;
    var logs = (global.allLogs || []);
    if (!logs.length) {
      alert('Load a log file or click an Example / Demo scenario first.');
      return;
    }
    var provider = (global.currentProvider && global.currentProvider.label) || 'Cloud Log';
    var findings = (global.CloudChefFindings && typeof global.CloudChefFindings.getFindings === 'function')
      ? global.CloudChefFindings.getFindings() : [];

    // Graph
    var graphEl = document.getElementById('wb-graph-body');
    if (graphEl) {
      graphEl.innerHTML = renderSvgGraph(buildEntityGraph(logs));
      Array.prototype.forEach.call(graphEl.querySelectorAll('.wb-node'), function (node) {
        node.addEventListener('click', function () {
          var q = node.getAttribute('data-query');
          var input = document.getElementById('master-search');
          if (q && input) {
            input.value = q;
            input.dispatchEvent(new Event('input', { bubbles: true }));
            modal.classList.add('hidden');
          }
        });
      });
    }

    // MITRE Heatmap
    var mitreEl = document.getElementById('wb-mitre-body');
    if (mitreEl) {
      var matrix = buildMitreMatrix(findings);
      var tactics = Object.keys(matrix);
      mitreEl.innerHTML = tactics.length
        ? tactics.map(function (tac) {
            return '<div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px">' +
              '<div style="font-size:11px;font-weight:700;color:#38bdf8;margin-bottom:6px;text-transform:uppercase">' + esc(tac) + '</div>' +
              matrix[tac].map(function (t) {
                var bg = t.severity === 'critical' ? '#7f1d1d' : t.severity === 'high' ? '#7c2d12' : '#713f12';
                return '<div style="background:' + bg + ';border-radius:5px;padding:5px 7px;margin-bottom:5px;font-size:11px;color:#fff">' +
                  '<b>' + esc(t.id) + '</b> ' + esc(t.name) + ' <span style="opacity:.75">(' + t.count + ')</span></div>';
              }).join('') + '</div>';
          }).join('')
        : '<p style="color:#94a3b8;font-size:12px">No MITRE ATT&CK techniques triggered on this log set.</p>';
    }

    // Detection Rule Generator (Sigma + KQL)
    var rulesEl = document.getElementById('wb-rules-body');
    if (rulesEl) {
      rulesEl.innerHTML = findings.length
        ? findings.map(function (f, idx) {
            return '<div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px;margin-bottom:8px">' +
              '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">' +
              '<b style="font-size:12px;color:#f8fafc">' + esc(f.title) + '</b>' +
              '<div style="display:flex;gap:6px">' +
              '<button type="button" class="ghost-btn wb-copy-sigma" data-idx="' + idx + '">Copy Sigma YAML</button>' +
              '<button type="button" class="ghost-btn wb-copy-kql" data-idx="' + idx + '">Copy Sentinel KQL</button>' +
              '</div></div>' +
              '<pre style="margin:0;font-size:11px;color:#cbd5e1;white-space:pre-wrap;background:#020617;padding:8px;border-radius:6px">' + esc(generateKqlRule(f, provider)) + '</pre></div>';
          }).join('')
        : '<p style="color:#94a3b8;font-size:12px">No findings to convert into rules yet.</p>';
      Array.prototype.forEach.call(rulesEl.querySelectorAll('.wb-copy-sigma'), function (btn) {
        btn.addEventListener('click', function () {
          var f = findings[Number(btn.getAttribute('data-idx'))];
          if (navigator.clipboard) navigator.clipboard.writeText(generateSigmaRule(f, provider)).catch(function () {});
          btn.textContent = 'Sigma Copied!';
        });
      });
      Array.prototype.forEach.call(rulesEl.querySelectorAll('.wb-copy-kql'), function (btn) {
        btn.addEventListener('click', function () {
          var f = findings[Number(btn.getAttribute('data-idx'))];
          if (navigator.clipboard) navigator.clipboard.writeText(generateKqlRule(f, provider)).catch(function () {});
          btn.textContent = 'KQL Copied!';
        });
      });
    }

    // IOC Extractor
    function renderIocView() {
      var defangChk = document.getElementById('wb-defang-toggle');
      var iocs = extractIocs(logs, { defang: Boolean(defangChk && defangChk.checked) });
      var iocEl = document.getElementById('wb-iocs-body');
      if (iocEl) {
        iocEl.textContent =
          '# External Source IPs (' + iocs.externalIps.length + ')\n' + (iocs.externalIps.join('\n') || '(none)') +
          '\n\n# Actors / Principals (' + iocs.actors.length + ')\n' + (iocs.actors.join('\n') || '(none)') +
          '\n\n# Domains (' + iocs.domains.length + ')\n' + (iocs.domains.join('\n') || '(none)') +
          '\n\n# Cloud ARNs (' + iocs.arns.length + ')\n' + (iocs.arns.join('\n') || '(none)');
      }
    }
    renderIocView();
    var defangEl = document.getElementById('wb-defang-toggle');
    if (defangEl) defangEl.onchange = renderIocView;

    var navBtn = document.getElementById('wb-export-nav-btn');
    if (navBtn) {
      navBtn.onclick = function () {
        downloadBlob(JSON.stringify(buildNavigatorLayer(findings, provider), null, 2), 'cloudchef-attack-navigator.json', 'application/json');
      };
    }
    var iocBtn = document.getElementById('wb-export-ioc-btn');
    if (iocBtn) {
      iocBtn.onclick = function () {
        var defangChk = document.getElementById('wb-defang-toggle');
        var iocs = extractIocs(logs, { defang: Boolean(defangChk && defangChk.checked) });
        downloadBlob(JSON.stringify(iocs, null, 2), 'cloudchef-iocs.json', 'application/json');
      };
    }

    modal.classList.remove('hidden');
  }

  function initWorkbenchUI() {
    if (typeof document === 'undefined') return;
    var openBtn = document.getElementById('workbench-btn');
    var closeBtn = document.getElementById('workbench-close');
    var modal = document.getElementById('workbench-modal');
    if (openBtn) openBtn.addEventListener('click', openWorkbench);
    if (closeBtn && modal) closeBtn.addEventListener('click', function () { modal.classList.add('hidden'); });
  }

  global.CloudChefWorkbench = {
    defang: defang,
    extractIocs: extractIocs,
    buildEntityGraph: buildEntityGraph,
    buildMitreMatrix: buildMitreMatrix,
    buildNavigatorLayer: buildNavigatorLayer,
    generateSigmaRule: generateSigmaRule,
    generateKqlRule: generateKqlRule,
    renderSvgGraph: renderSvgGraph,
    openWorkbench: openWorkbench
  };

  initWorkbenchUI();
})(typeof window !== 'undefined' ? window : globalThis);
