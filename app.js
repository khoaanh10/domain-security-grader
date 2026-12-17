import {
  normalizeDomain,
  auditDomainLive,
  COMMON_DKIM_SELECTORS,
} from './src/grader.mjs';

const RING_CIRCUMFERENCE = 2 * Math.PI * 52; // 326.7256

const API_SNIPPETS = {
  curl: `curl -X POST "https://api.apify.com/v2/acts/murmuring_booth~domain-whois-dns-security/runs?token=YOUR_APIFY_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{
    "domains": ["stripe.com", "linear.app", "resend.com"],
    "includeRdap": true,
    "checkDkim": true
  }'`,
  python: `import httpx

resp = httpx.post(
    "https://api.apify.com/v2/acts/murmuring_booth~domain-whois-dns-security/run-sync-get-dataset-items",
    params={"token": "YOUR_APIFY_TOKEN"},
    json={
        "domains": ["stripe.com", "linear.app", "resend.com"],
        "includeRdap": True,
        "checkDkim": True,
    },
    timeout=120,
)
resp.raise_for_status()
for row in resp.json():
    print(row["domain"], row["grade"], row["score"], row["emailProvider"])`,
  n8n: `{
  "method": "POST",
  "url": "https://api.apify.com/v2/acts/murmuring_booth~domain-whois-dns-security/run-sync-get-dataset-items?token={{$env.APIFY_TOKEN}}",
  "sendBody": true,
  "specifyBody": "json",
  "jsonBody": {
    "domains": ["{{$json.company_domain}}"],
    "includeRdap": true,
    "checkDkim": true
  }
}`,
};

const state = {
  currentAudit: null,
  batchResults: [],
  remediationMode: 'strict', // 'strict' | 'rollout'
  activeApiLang: 'curl',
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function setStatus(type, message) {
  const banner = el('status-banner');
  if (!message) {
    banner.className = 'status-banner';
    banner.textContent = '';
    return;
  }
  banner.className = `status-banner visible ${type}`;
  banner.textContent = message;
}

function gradeColorInfo(grade) {
  switch (grade) {
    case 'A+':
      return { color: '#10b981', css: 'grade-a-plus' };
    case 'A':
      return { color: '#10b981', css: 'grade-a' };
    case 'B':
      return { color: '#22d3ee', css: 'grade-b' };
    case 'C':
      return { color: '#f59e0b', css: 'grade-c' };
    case 'D':
      return { color: '#fb7185', css: 'grade-d' };
    default:
      return { color: '#f43f5e', css: 'grade-f' };
  }
}

function formatDateShort(iso) {
  if (!iso) return 'Unavailable';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().slice(0, 10);
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => {
        btn.textContent = prev;
      }, 1500);
    }
  } catch {
    setStatus('error', 'Clipboard access denied by browser; please copy the text manually.');
  }
}

function renderScorecard(audit) {
  state.currentAudit = audit;
  const { assessment, spf, dmarc, dkim, caa, mx, ns, a, rdap, domain, auditedAt, dnssec } = audit;
  const { color, css } = gradeColorInfo(assessment.grade);

  // Print header
  el('print-exec-meta').textContent =
    `Audited Domain: ${domain} | Grade: ${assessment.grade} (${assessment.score}/100) | Provider: ${assessment.provider} | Generated: ${new Date(auditedAt).toLocaleString()}`;

  // Ring & top summary
  const arc = el('grade-ring-arc');
  const offset = RING_CIRCUMFERENCE * (1 - assessment.score / 100);
  arc.style.stroke = color;
  arc.style.strokeDashoffset = offset.toFixed(2);

  const gradeEl = el('grade-letter');
  gradeEl.textContent = assessment.grade;
  gradeEl.className = `grade-letter ${css}`;
  el('grade-score').textContent = `${assessment.score} / 100`;

  el('audited-domain-heading').textContent = domain;

  const riskClass =
    assessment.score >= 85 ? 'pass' : assessment.score >= 72 ? 'info' : assessment.score >= 45 ? 'warn' : 'critical';

  const badges = [
    `<span class="pill ${riskClass}">${escapeHtml(assessment.riskLevel)}</span>`,
    `<span class="pill info">Provider: ${escapeHtml(assessment.provider)}</span>`,
    `<span class="pill ${dnssec ? 'pass' : ''}">${dnssec ? 'DNSSEC Validated (AD)' : 'DNSSEC Unsigned'}</span>`,
    rdap?.available && rdap.domainAgeDays !== null
      ? `<span class="pill">Domain Age: ${rdap.domainAgeDays.toLocaleString()}d</span>`
      : `<span class="pill">RDAP: Graceful Fallback</span>`,
  ];
  el('summary-badges').innerHTML = badges.join('');

  el('bd-dmarc').textContent = `${assessment.breakdown.dmarc}`;
  el('bd-spf').textContent = `${assessment.breakdown.spf}`;
  el('bd-dkim').textContent = `${assessment.breakdown.dkim}`;
  el('bd-caa').textContent = `${assessment.breakdown.caa}`;
  el('bd-mx').textContent = `${assessment.breakdown.mx}`;

  // 1. DMARC Card
  const dmarcPill = el('pill-dmarc');
  if (dmarc.policy === 'reject') {
    dmarcPill.className = 'pill pass';
    dmarcPill.textContent = 'p=reject';
  } else if (dmarc.policy === 'quarantine') {
    dmarcPill.className = 'pill warn';
    dmarcPill.textContent = 'p=quarantine';
  } else if (dmarc.policy === 'none') {
    dmarcPill.className = 'pill warn';
    dmarcPill.textContent = 'p=none (Monitor)';
  } else {
    dmarcPill.className = 'pill critical';
    dmarcPill.textContent = 'Missing';
  }

  el('kv-dmarc').innerHTML = [
    ['Policy', dmarc.policy],
    ['Subdomain Policy (sp)', dmarc.subdomainPolicy || 'Inherited'],
    ['Enforcement % (pct)', `${dmarc.pct}%`],
    ['Alignment (DKIM / SPF)', `${dmarc.adkim.toUpperCase()} / ${dmarc.aspf.toUpperCase()}`],
    ['Aggregate Reports (rua)', dmarc.rua.length ? dmarc.rua.join(', ') : 'None configured'],
  ]
    .map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
    .join('');

  el('raw-dmarc').textContent = dmarc.record || `No TXT record found at _dmarc.${domain}`;

  // 2. SPF Card
  const spfPill = el('pill-spf');
  if (!spf.present) {
    spfPill.className = 'pill critical';
    spfPill.textContent = 'Missing';
  } else if (spf.multipleRecords || spf.qualifier === '+all') {
    spfPill.className = 'pill critical';
    spfPill.textContent = spf.multipleRecords ? 'PermError (Multi)' : '+all Exposed';
  } else if (spf.qualifier === '-all') {
    spfPill.className = 'pill pass';
    spfPill.textContent = '-all HardFail';
  } else if (spf.qualifier === '~all') {
    spfPill.className = 'pill pass';
    spfPill.textContent = '~all SoftFail';
  } else {
    spfPill.className = 'pill warn';
    spfPill.textContent = spf.qualifier;
  }

  const lookupClass = spf.estimatedLookups > 10 ? 'critical' : '';
  el('kv-spf').innerHTML = [
    ['Qualifier', spf.present ? spf.qualifier : 'Missing'],
    ['DNS Lookups (RFC 7208)', `${spf.estimatedLookups} / 10 max`],
    ['Multiple SPF Records', spf.multipleRecords ? 'Yes (Invalid)' : 'No (Valid)'],
    ['Included Senders', spf.includes?.length ? spf.includes.join(', ') : 'None'],
  ]
    .map(
      ([k, v], i) =>
        `<div class="kv-row"><span>${escapeHtml(k)}</span><strong class="${i === 1 && lookupClass ? 'grade-f' : ''}">${escapeHtml(v)}</strong></div>`
    )
    .join('');

  el('raw-spf').textContent = spf.record || `No v=spf1 TXT record found on ${domain}`;

  // 3. DKIM Card
  const dkimPill = el('pill-dkim');
  if (dkim.present) {
    dkimPill.className = 'pill pass';
    dkimPill.textContent = `${dkim.found.length} Selector Hit${dkim.found.length > 1 ? 's' : ''}`;
  } else {
    dkimPill.className = 'pill warn';
    dkimPill.textContent = 'No Common Hit';
  }

  const foundMap = new Map(dkim.found.map((f) => [f.selector, f]));
  el('dkim-matrix').innerHTML = COMMON_DKIM_SELECTORS.map((sel) => {
    const hit = foundMap.get(sel);
    return `<div class="selector-cell ${hit ? 'hit' : ''}">
      <span>${escapeHtml(sel)}</span>
      <span>${hit ? escapeHtml(hit.recordType) : '—'}</span>
    </div>`;
  }).join('');

  el('raw-dkim').textContent = dkim.found.length
    ? dkim.found.map((k) => `${k.fqdn} (${k.recordType}): ${k.record}`).join('\n\n')
    : `No DKIM records matched selectors (${COMMON_DKIM_SELECTORS.join(', ')}).`;

  // 4. CAA & Infra Card
  const caaPill = el('pill-caa');
  caaPill.className = caa.present ? 'pill pass' : 'pill info';
  caaPill.textContent = caa.present ? `${caa.authorizedCas.length || caa.records.length} CA Rule(s)` : 'Unrestricted';

  el('kv-caa').innerHTML = [
    ['Authorized CAs', caa.authorizedCas.length ? caa.authorizedCas.join(', ') : 'Any public CA'],
    ['CAA Incident Alert (iodef)', caa.hasIodef ? 'Configured' : 'Not set'],
    ['Nameservers (NS)', ns.length ? ns.slice(0, 4).join(', ') : 'None'],
    ['Apex IPv4 (A)', a.length ? a.join(', ') : 'None'],
  ]
    .map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
    .join('');

  el('raw-caa').textContent = caa.records.length
    ? caa.records.map((r) => r.raw).join('\n')
    : `No CAA records published at ${domain}.`;

  // 5. MX & RDAP Card
  const mxPill = el('pill-mx');
  mxPill.className = mx.length >= 2 ? 'pill pass' : mx.length === 1 ? 'pill info' : 'pill warn';
  mxPill.textContent = mx.length ? `${mx.length} MX Host${mx.length > 1 ? 's' : ''}` : 'No MX';

  el('kv-mx-rdap').innerHTML = [
    ['Mail Provider', assessment.provider],
    ['MX Host Count', `${mx.length}`],
    ['RDAP Registrar', rdap?.available && rdap.registrar ? rdap.registrar : 'Fallback (Browser CORS/403)'],
    ['Registered / Expires', rdap?.available ? `${formatDateShort(rdap.createdAt)} / ${formatDateShort(rdap.expiresAt)}` : 'RDAP Skipped Gracefully'],
  ]
    .map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
    .join('');

  const mxText = mx.length
    ? mx.map((m) => `${String(m.priority).padStart(2, ' ')}  ${m.exchange}`).join('\n')
    : 'No inbound MX records published.';
  const rdapNote = rdap?.available
    ? `RDAP Statuses: ${(rdap.statuses || []).join(', ') || 'active'}`
    : rdap?.fallbackReason || 'RDAP unavailable.';
  el('raw-mx').textContent = `${mxText}\n\n${rdapNote}`;

  // 6. Findings Feed
  const severityRank = { critical: 0, warn: 1, info: 2, pass: 3 };
  const sortedFindings = [...assessment.findings].sort(
    (x, y) => (severityRank[x.severity] ?? 9) - (severityRank[y.severity] ?? 9)
  );
  el('findings-count').textContent = `${sortedFindings.length} checks`;
  el('findings-list').innerHTML = sortedFindings
    .map(
      (f) => `<article class="finding-item ${escapeHtml(f.severity)}">
        <div class="finding-title">
          <span>${escapeHtml(f.title)}</span>
          <span class="pill ${escapeHtml(f.severity)}">${escapeHtml(f.category)}</span>
        </div>
        <p class="finding-detail">${escapeHtml(f.detail)}</p>
      </article>`
    )
    .join('');

  // 7. Copy-Paste Remediation Studio
  renderRemediationPanel();
}

function renderRemediationPanel() {
  const audit = state.currentAudit;
  if (!audit) return;

  const { remediation } = audit;
  el('dkim-guidance-banner').textContent = `DKIM Guidance (${remediation.provider}): ${remediation.dkimGuidance}`;

  const useRollout = state.remediationMode === 'rollout';
  const container = el('remediation-list');
  container.innerHTML = remediation.records
    .map((rec, idx) => {
      const displayVal = useRollout && rec.safeTransitionValue ? rec.safeTransitionValue : rec.value;
      const badgeClass = rec.status === 'optimal' ? 'pass' : rec.status === 'consolidate' ? 'critical' : 'info';
      const badgeText = rec.status === 'optimal' ? 'Verified' : rec.status === 'consolidate' ? 'Action Required' : 'Recommended';

      return `<div class="remediation-card">
        <div class="remediation-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong>${escapeHtml(rec.label)}</strong>
            <span class="pill ${badgeClass}">${badgeText}</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm copy-rec-btn" data-rec-idx="${idx}">Copy Value</button>
        </div>
        <div class="dns-meta-tags">
          <span>Type: ${escapeHtml(rec.type)}</span>
          <span>Host: ${escapeHtml(rec.host)}</span>
          <span>FQDN: ${escapeHtml(rec.fqdn)}</span>
          <span>TTL: ${escapeHtml(rec.ttl)}s</span>
        </div>
        <div class="raw-record">${escapeHtml(displayVal)}</div>
        <p style="margin:8px 0 0;font-size:0.8rem;color:var(--text-secondary);">${escapeHtml(rec.notes)}</p>
      </div>`;
    })
    .join('');

  container.querySelectorAll('.copy-rec-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-rec-idx'));
      const rec = remediation.records[idx];
      if (!rec) return;
      const val = useRollout && rec.safeTransitionValue ? rec.safeTransitionValue : rec.value;
      copyText(val, btn);
    });
  });
}

function renderBatchTable(results) {
  state.batchResults = results;
  const section = el('batch-results-section');
  section.classList.remove('hidden');

  const tbody = el('batch-tbody');
  tbody.innerHTML = results
    .map((item, idx) => {
      if (item.error) {
        return `<tr>
          <td class="mono">${escapeHtml(item.input)}</td>
          <td><span class="pill critical">ERR</span></td>
          <td>—</td>
          <td colspan="5" style="color:#fda4af;">${escapeHtml(item.error)}</td>
          <td>—</td>
        </tr>`;
      }

      const { domain, assessment, spf, dmarc, dkim, caa } = item.audit;
      const { css } = gradeColorInfo(assessment.grade);
      return `<tr>
        <td class="mono"><strong>${escapeHtml(domain)}</strong></td>
        <td><strong class="${css}" style="font-size:1.08rem;">${escapeHtml(assessment.grade)}</strong></td>
        <td class="mono">${assessment.score}/100</td>
        <td>${escapeHtml(assessment.provider)}</td>
        <td><span class="pill ${dmarc.policy === 'reject' ? 'pass' : dmarc.policy === 'missing' ? 'critical' : 'warn'}">${escapeHtml(dmarc.policy)}</span></td>
        <td class="mono">${escapeHtml(spf.present ? spf.qualifier : 'missing')}</td>
        <td>${dkim.present ? `${dkim.found.length} hit` : 'none'}</td>
        <td>${caa.present ? 'Yes' : 'No'}</td>
        <td><button type="button" class="btn btn-secondary btn-sm inspect-batch-btn" data-idx="${idx}">Inspect</button></td>
      </tr>`;
    })
    .join('');

  tbody.querySelectorAll('.inspect-batch-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-idx'));
      const entry = state.batchResults[idx];
      if (entry?.audit) {
        el('domain-input').value = entry.audit.domain;
        renderScorecard(entry.audit);
        el('scorecard-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  });
}

async function runSingleAudit(rawDomain) {
  const btn = el('run-single-btn');
  let normalized;
  try {
    normalized = normalizeDomain(rawDomain);
  } catch (err) {
    setStatus('error', err.message);
    return;
  }

  el('domain-input').value = normalized;
  btn.disabled = true;
  setStatus('loading', `Querying live DNS-over-HTTPS (MX, SPF, DMARC, 6 DKIM selectors, CAA, NS, A) & RDAP for ${normalized}...`);

  try {
    const audit = await auditDomainLive(normalized);
    renderScorecard(audit);
    setStatus(
      'info',
      `Live audit complete for ${audit.domain}: Grade ${audit.assessment.grade} (${audit.assessment.score}/100 · ${audit.assessment.provider}).`
    );

    // Sync query param without reloading page
    const url = new URL(window.location.href);
    url.searchParams.set('domain', audit.domain);
    window.history.replaceState({}, '', url.toString());
  } catch (err) {
    setStatus('error', err?.message || `Failed auditing ${normalized}.`);
  } finally {
    btn.disabled = false;
  }
}

async function runBatchAudit(rawText) {
  const rawTokens = String(rawText || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (rawTokens.length === 0) {
    setStatus('error', 'Enter 1 to 5 domains to run a batch mini-audit.');
    return;
  }

  const uniqueDomains = [];
  const invalidEntries = [];
  for (const tok of rawTokens) {
    try {
      const norm = normalizeDomain(tok);
      if (!uniqueDomains.includes(norm)) uniqueDomains.push(norm);
    } catch (err) {
      invalidEntries.push({ input: tok, error: err.message });
    }
  }

  const capped = uniqueDomains.slice(0, 5);
  const truncatedCount = Math.max(0, uniqueDomains.length - 5);

  const btn = el('run-batch-btn');
  btn.disabled = true;
  setStatus(
    'loading',
    `Running concurrent live DNS audits for ${capped.length} domain(s)${truncatedCount ? ` (capped to 5 browser audits; use Apify Actor for ${uniqueDomains.length}+ domains)` : ''}...`
  );

  try {
    const settled = await Promise.allSettled(capped.map((d) => auditDomainLive(d)));
    const results = settled.map((res, i) =>
      res.status === 'fulfilled'
        ? { input: capped[i], audit: res.value }
        : { input: capped[i], error: res.reason?.message || 'DNS query failed' }
    );
    const allRows = [...results, ...invalidEntries];
    renderBatchTable(allRows);

    const firstSuccess = results.find((r) => r.audit)?.audit;
    if (firstSuccess) {
      renderScorecard(firstSuccess);
    }

    const okCount = results.filter((r) => r.audit).length;
    setStatus(
      'info',
      `Batch complete: ${okCount}/${capped.length} domains audited live.${truncatedCount ? ' Cap of 5 reached — use the Bulk Apify Actor below for 1,000–50,000 domains.' : ''}`
    );
  } finally {
    btn.disabled = false;
  }
}

function renderApiSnippet(lang) {
  state.activeApiLang = lang;
  el('api-code-pre').textContent = API_SNIPPETS[lang] || API_SNIPPETS.curl;
  document.querySelectorAll('.code-tab').forEach((tab) => {
    tab.classList.toggle('active', tab.dataset.lang === lang);
  });
}

function initEvents() {
  // Single vs Batch tabs
  el('tab-single').addEventListener('click', () => {
    el('tab-single').classList.add('active');
    el('tab-single').setAttribute('aria-selected', 'true');
    el('tab-batch').classList.remove('active');
    el('tab-batch').setAttribute('aria-selected', 'false');
    el('single-audit-form').classList.remove('hidden');
    el('single-quick-tests').classList.remove('hidden');
    el('batch-audit-form').classList.add('hidden');
  });

  el('tab-batch').addEventListener('click', () => {
    el('tab-batch').classList.add('active');
    el('tab-batch').setAttribute('aria-selected', 'true');
    el('tab-single').classList.remove('active');
    el('tab-single').setAttribute('aria-selected', 'false');
    el('batch-audit-form').classList.remove('hidden');
    el('single-audit-form').classList.add('hidden');
    el('single-quick-tests').classList.add('hidden');
  });

  el('single-audit-form').addEventListener('submit', (e) => {
    e.preventDefault();
    runSingleAudit(el('domain-input').value);
  });

  el('single-quick-tests').querySelectorAll('[data-domain]').forEach((chip) => {
    chip.addEventListener('click', () => {
      runSingleAudit(chip.dataset.domain);
    });
  });

  el('load-batch-preset').addEventListener('click', () => {
    el('batch-input').value = 'stripe.com\nvercel.com\nlinear.app\nresend.com\ncloudflare.com';
  });

  el('batch-audit-form').addEventListener('submit', (e) => {
    e.preventDefault();
    runBatchAudit(el('batch-input').value);
  });

  // Remediation strict vs rollout toggle
  el('rem-strict-btn').addEventListener('click', () => {
    state.remediationMode = 'strict';
    el('rem-strict-btn').classList.add('active');
    el('rem-rollout-btn').classList.remove('active');
    renderRemediationPanel();
  });

  el('rem-rollout-btn').addEventListener('click', () => {
    state.remediationMode = 'rollout';
    el('rem-rollout-btn').classList.add('active');
    el('rem-strict-btn').classList.remove('active');
    renderRemediationPanel();
  });

  // Exports
  el('print-pdf-btn').addEventListener('click', () => window.print());

  el('download-json-btn').addEventListener('click', () => {
    if (!state.currentAudit) return;
    const blob = new Blob([JSON.stringify(state.currentAudit, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${state.currentAudit.domain}-security-audit.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  el('download-batch-json-btn').addEventListener('click', () => {
    if (!state.batchResults.length) return;
    const payload = state.batchResults.map((r) => r.audit || { input: r.input, error: r.error });
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `batch-domain-security-audit.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  el('copy-link-btn').addEventListener('click', () => {
    if (!state.currentAudit) return;
    const url = new URL(window.location.href);
    url.searchParams.set('domain', state.currentAudit.domain);
    copyText(url.toString(), el('copy-link-btn'));
  });

  // API Code Switcher
  document.querySelectorAll('.code-tab').forEach((tab) => {
    tab.addEventListener('click', () => renderApiSnippet(tab.dataset.lang));
  });

  el('copy-api-code-btn').addEventListener('click', () => {
    copyText(API_SNIPPETS[state.activeApiLang] || API_SNIPPETS.curl, el('copy-api-code-btn'));
  });
}

function bootstrap() {
  initEvents();
  renderApiSnippet('curl');

  const params = new URLSearchParams(window.location.search);
  const initialDomain = params.get('domain') || 'stripe.com';
  runSingleAudit(initialDomain);
}

bootstrap();
