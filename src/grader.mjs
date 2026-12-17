/**
 * Pure Browser & Node.js Domain Security, Email Authentication & Posture Grader
 * Zero dependencies. Uses Google DNS-over-HTTPS (dns.google) and RDAP (rdap.org).
 */

export const DNS_OVER_HTTPS_ENDPOINT = 'https://dns.google/resolve';
export const RDAP_ENDPOINT = 'https://rdap.org/domain';

export const COMMON_DKIM_SELECTORS = Object.freeze([
  'google',
  'selector1',
  'selector2',
  'k1',
  's1',
  'resend',
]);

const DNS_TYPE_NUMBERS = Object.freeze({
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  CAA: 257,
});

const VALID_DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const VALID_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/**
 * Normalize and validate a domain name from user input, URLs, or host:port strings.
 * Strips protocol, credentials, paths, query strings, hashes, ports, trailing dots, and leading `www.`.
 * @param {string} input
 * @returns {string}
 */
export function normalizeDomain(input) {
  if (typeof input !== 'string') {
    throw new Error('Domain input must be a non-empty string.');
  }

  let candidate = input.trim().toLowerCase();
  if (!candidate) {
    throw new Error('Please enter a domain name (for example, stripe.com).');
  }

  // Strip protocol if present
  candidate = candidate.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  // Reject email-style user@domain only if '@' precedes first slash? Better: explicitly reject '@' to prevent accidental PII/email ambiguity,
  // or strip only path/query/hash first, then reject '@'
  candidate = candidate.split(/[/?#]/, 1)[0];

  if (candidate.includes('@')) {
    throw new Error('Enter a domain name without an "@" address prefix (for example, stripe.com).');
  }

  // Strip port suffix
  candidate = candidate.replace(/:\d+$/, '');
  // Strip trailing dots
  candidate = candidate.replace(/\.+$/, '');
  // Strip leading www. only when at least two labels remain (e.g. stripe.com, bbc.co.uk)
  candidate = candidate.replace(/^www\.(?=[^.]+\.)/, '');

  if (!candidate || candidate.length > 253) {
    throw new Error('Domain name length must be between 1 and 253 characters.');
  }

  if (IPV4_RE.test(candidate)) {
    throw new Error('IP addresses cannot be graded as domains; enter a hostname like stripe.com.');
  }

  const labels = candidate.split('.');
  if (labels.length < 2) {
    throw new Error(`"${candidate}" is missing a valid top-level domain (e.g., .com, .app, .io).`);
  }

  for (const label of labels) {
    if (!VALID_DNS_LABEL_RE.test(label)) {
      throw new Error(`Invalid domain label "${label}" in "${candidate}".`);
    }
  }

  const tld = labels[labels.length - 1];
  if (!VALID_TLD_RE.test(tld)) {
    throw new Error(`Invalid top-level domain ".${tld}" in "${candidate}".`);
  }

  return candidate;
}

/**
 * Unquote and concatenate Google DoH TXT record segments (handles multi-chunk quoted TXT strings).
 * @param {string} raw
 * @returns {string}
 */
export function cleanTxtData(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) return trimmed;

  // Match consecutive quoted chunks like `"v=spf1 " "include:_spf.google.com ~all"`
  const chunks = [];
  let i = 0;
  while (i < trimmed.length) {
    while (i < trimmed.length && /\s/.test(trimmed[i])) i++;
    if (i >= trimmed.length) break;
    if (trimmed[i] !== '"') {
      return trimmed.replace(/^"|"$/g, '');
    }
    i++; // skip opening quote
    let segment = '';
    while (i < trimmed.length) {
      if (trimmed[i] === '\\' && i + 1 < trimmed.length) {
        segment += trimmed[i + 1];
        i += 2;
      } else if (trimmed[i] === '"') {
        i++; // skip closing quote
        break;
      } else {
        segment += trimmed[i];
        i++;
      }
    }
    chunks.push(segment);
  }
  return chunks.join('');
}

/**
 * Query Google DNS-over-HTTPS JSON API for a domain and record type.
 * @param {string} domain
 * @param {string} type
 * @param {typeof fetch} [fetchImpl=fetch]
 */
export async function fetchDnsRecord(domain, type, fetchImpl = fetch) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('A valid fetch implementation is required.');
  }

  const cleanName = String(domain || '').trim().replace(/\.+$/, '').toLowerCase();
  const cleanType = String(type || 'A').trim().toUpperCase();
  if (!cleanName) {
    throw new Error('DNS query name cannot be empty.');
  }

  const url = `${DNS_OVER_HTTPS_ENDPOINT}?name=${encodeURIComponent(cleanName)}&type=${encodeURIComponent(cleanType)}`;
  let response;
  try {
    response = await fetchImpl(url);
  } catch (err) {
    throw new Error(`DNS-over-HTTPS network request failed for ${cleanName} (${cleanType}): ${err?.message || err}`);
  }

  if (!response || !response.ok) {
    throw new Error(`DNS-over-HTTPS HTTP ${response ? response.status : 'unknown'} for ${cleanName} (${cleanType})`);
  }

  let payload;
  try {
    payload = await response.json();
  } catch (err) {
    throw new Error(`Invalid JSON from DNS-over-HTTPS for ${cleanName} (${cleanType}): ${err?.message || err}`);
  }

  if (!payload || typeof payload.Status !== 'number') {
    throw new Error(`Malformed DNS-over-HTTPS payload for ${cleanName} (${cleanType})`);
  }

  return {
    domain: cleanName,
    type: cleanType,
    status: payload.Status,
    ad: Boolean(payload.AD),
    answers: Array.isArray(payload.Answer) ? payload.Answer : [],
    authority: Array.isArray(payload.Authority) ? payload.Authority : [],
    comment: payload.Comment || null,
  };
}

/**
 * Query RDAP safely with graceful fallback when TLD RDAP lacks CORS headers, blocks requests, or rate-limits.
 * @param {string} domain
 * @param {typeof fetch} [fetchImpl=fetch]
 */
export async function fetchRdapInfo(domain, fetchImpl = fetch) {
  const url = `${RDAP_ENDPOINT}/${encodeURIComponent(domain)}`;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timeoutId = controller ? setTimeout(() => controller.abort(), 4500) : null;

  try {
    const resp = await fetchImpl(url, {
      headers: { Accept: 'application/rdap+json, application/json' },
      ...(controller ? { signal: controller.signal } : {}),
    });

    if (!resp || !resp.ok) {
      return {
        available: false,
        source: 'rdap.org',
        httpStatus: resp ? resp.status : null,
        registrar: null,
        createdAt: null,
        expiresAt: null,
        updatedAt: null,
        domainAgeDays: null,
        statuses: [],
        fallbackReason: `RDAP endpoint returned HTTP ${resp ? resp.status : 'error'} (rate-limited or restricted); DNS audit unaffected.`,
      };
    }

    const contentType = resp.headers?.get?.('content-type') || '';
    if (contentType && !contentType.includes('json')) {
      return {
        available: false,
        source: 'rdap.org',
        httpStatus: resp.status,
        registrar: null,
        createdAt: null,
        expiresAt: null,
        updatedAt: null,
        domainAgeDays: null,
        statuses: [],
        fallbackReason: 'RDAP returned non-JSON response; DNS audit unaffected.',
      };
    }

    const data = await resp.json();
    return parseRdapPayload(data);
  } catch (err) {
    const msg = err?.name === 'AbortError'
      ? 'RDAP request timed out (4.5s)'
      : 'RDAP lookup blocked by TLD CORS policy or network limit';
    return {
      available: false,
      source: 'rdap.org',
      httpStatus: null,
      registrar: null,
      createdAt: null,
      expiresAt: null,
      updatedAt: null,
      domainAgeDays: null,
      statuses: [],
      fallbackReason: `${msg}; DNS audit unaffected.`,
    };
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
  }
}

function parseRdapPayload(data) {
  if (!data || typeof data !== 'object') {
    return {
      available: false,
      source: 'rdap.org',
      httpStatus: 200,
      registrar: null,
      createdAt: null,
      expiresAt: null,
      updatedAt: null,
      domainAgeDays: null,
      statuses: [],
      fallbackReason: 'Empty RDAP payload.',
    };
  }

  let registrar = null;
  if (Array.isArray(data.entities)) {
    const regEntity = data.entities.find(
      (e) => Array.isArray(e?.roles) && e.roles.includes('registrar')
    );
    if (regEntity?.vcardArray?.[1] && Array.isArray(regEntity.vcardArray[1])) {
      const fnEntry = regEntity.vcardArray[1].find((item) => Array.isArray(item) && item[0] === 'fn');
      if (fnEntry && typeof fnEntry[3] === 'string') {
        registrar = fnEntry[3].trim();
      }
    }
    if (!registrar && regEntity?.handle) {
      registrar = String(regEntity.handle);
    }
  }

  const events = Array.isArray(data.events) ? data.events : [];
  const findEvent = (action) =>
    events.find((e) => String(e?.eventAction || '').toLowerCase() === action)?.eventDate || null;

  const createdAt = findEvent('registration');
  const expiresAt = findEvent('expiration');
  const updatedAt = findEvent('last changed') || findEvent('last update of rdap database');

  let domainAgeDays = null;
  if (createdAt) {
    const createdMs = Date.parse(createdAt);
    if (!Number.isNaN(createdMs)) {
      domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86400000));
    }
  }

  return {
    available: true,
    source: 'rdap.org',
    httpStatus: 200,
    registrar,
    createdAt,
    expiresAt,
    updatedAt,
    domainAgeDays,
    statuses: Array.isArray(data.status) ? data.status.map(String) : [],
    fallbackReason: null,
  };
}

/**
 * Parse MX answer rows into sorted `{ priority, exchange }` entries.
 * @param {Array} answers
 */
export function parseMxRecords(answers = []) {
  return answers
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.MX || a.type === 'MX') && typeof a.data === 'string')
    .map((a) => {
      const parts = a.data.trim().split(/\s+/);
      const priority = Number.parseInt(parts[0], 10);
      const rawEx = (parts[1] || '').trim().toLowerCase();
      const exchange = rawEx === '.' ? '.' : rawEx.replace(/\.+$/, '');
      return {
        priority: Number.isFinite(priority) ? priority : 0,
        exchange,
      };
    })
    .filter((m) => m.exchange.length > 0)
    .sort((a, b) => a.priority - b.priority);
}

/**
 * Parse SPF record(s) from TXT strings.
 * @param {string[]} txtStrings
 */
export function parseSpfRecords(txtStrings = []) {
  const spfRecords = txtStrings.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      record: null,
      records: [],
      multipleRecords: false,
      qualifier: 'none',
      includes: [],
      ips: [],
      mechanisms: [],
      estimatedLookups: 0,
    };
  }

  const primary = spfRecords[0].trim();
  const tokens = primary.split(/\s+/).slice(1);
  let qualifier = 'none';
  const includes = [];
  const ips = [];
  let estimatedLookups = 0;

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (/^[+\-~?]?all$/.test(lower)) {
      qualifier = lower === 'all' ? '+all' : lower;
    } else if (/^[+\-~?]?include:/.test(lower)) {
      includes.push(lower.replace(/^[+\-~?]?include:/, ''));
      estimatedLookups += 1;
    } else if (/^[+\-~?]?ip[46]:/.test(lower)) {
      ips.push(token);
    } else if (/^[+\-~?]?(?:a|mx|ptr|exists)(?::|\/|$)/.test(lower) || /^redirect=/.test(lower)) {
      estimatedLookups += 1;
    }
  }

  return {
    present: true,
    record: primary,
    records: spfRecords,
    multipleRecords: spfRecords.length > 1,
    qualifier,
    includes,
    ips,
    mechanisms: tokens,
    estimatedLookups,
  };
}

/**
 * Parse DMARC record(s) from `_dmarc.<domain>` TXT strings.
 * @param {string[]} txtStrings
 */
export function parseDmarcRecords(txtStrings = []) {
  const dmarcRecords = txtStrings.filter((t) => /^v=DMARC1\b/i.test(t.trim()));
  if (dmarcRecords.length === 0) {
    return {
      present: false,
      record: null,
      records: [],
      multipleRecords: false,
      policy: 'missing',
      subdomainPolicy: null,
      pct: 100,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      fo: null,
    };
  }

  const primary = dmarcRecords[0].trim();
  const tags = {};
  for (const part of primary.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim().toLowerCase();
    const val = part.slice(idx + 1).trim();
    if (key) tags[key] = val;
  }

  const rawPolicy = (tags.p || '').toLowerCase();
  const policy = ['reject', 'quarantine', 'none'].includes(rawPolicy) ? rawPolicy : 'invalid';
  const rawSp = (tags.sp || '').toLowerCase();
  const subdomainPolicy = ['reject', 'quarantine', 'none'].includes(rawSp) ? rawSp : null;

  const pctNum = tags.pct !== undefined ? Number.parseInt(tags.pct, 10) : 100;
  const pct = Number.isFinite(pctNum) ? Math.max(0, Math.min(100, pctNum)) : 100;

  const parseUriList = (str) =>
    str
      ? str
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  return {
    present: true,
    record: primary,
    records: dmarcRecords,
    multipleRecords: dmarcRecords.length > 1,
    policy,
    subdomainPolicy,
    pct,
    adkim: (tags.adkim || 'r').toLowerCase() === 's' ? 's' : 'r',
    aspf: (tags.aspf || 'r').toLowerCase() === 's' ? 's' : 'r',
    rua: parseUriList(tags.rua),
    ruf: parseUriList(tags.ruf),
    fo: tags.fo || null,
  };
}

/**
 * Parse CAA records from Google DoH Answer rows.
 * @param {Array} answers
 */
export function parseCaaRecords(answers = []) {
  const rows = answers.filter((a) => a && (a.type === DNS_TYPE_NUMBERS.CAA || a.type === 'CAA') && typeof a.data === 'string');
  const records = rows.map((row) => {
    const match = row.data.trim().match(/^(\d+)\s+([a-zA-Z0-9-]+)\s+"?([^"]+)"?$/);
    if (!match) {
      return { flags: 0, tag: 'unknown', value: row.data.trim(), raw: row.data.trim() };
    }
    return {
      flags: Number.parseInt(match[1], 10),
      tag: match[2].toLowerCase(),
      value: match[3].trim(),
      raw: row.data.trim(),
    };
  });

  const authorizedCas = [
    ...new Set(
      records
        .filter((r) => (r.tag === 'issue' || r.tag === 'issuewild') && r.value && r.value !== ';')
        .map((r) => r.value.split(';')[0].trim().toLowerCase())
        .filter(Boolean)
    ),
  ];

  return {
    present: records.length > 0,
    records,
    authorizedCas,
    hasIodef: records.some((r) => r.tag === 'iodef'),
  };
}

function parseDkimAnswer(selector, fqdn, answers = []) {
  const txtRows = answers
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.TXT || a.type === 'TXT') && typeof a.data === 'string')
    .map((a) => cleanTxtData(a.data));
  const cnameRow = answers.find((a) => a && (a.type === DNS_TYPE_NUMBERS.CNAME || a.type === 'CNAME') && typeof a.data === 'string');

  const dkimTxt = txtRows.find((t) => /v=DKIM1|p=/i.test(t));
  if (dkimTxt) {
    const keyMatch = dkimTxt.match(/\bp=([^;\s]*)/i);
    const keyTypeMatch = dkimTxt.match(/\bk=([^;\s]+)/i);
    const publicKey = keyMatch ? keyMatch[1].trim() : '';
    return {
      selector,
      fqdn,
      recordType: cnameRow ? 'CNAME+TXT' : 'TXT',
      record: dkimTxt,
      cnameTarget: cnameRow ? cnameRow.data.replace(/\.+$/, '').toLowerCase() : null,
      keyType: keyTypeMatch ? keyTypeMatch[1].toLowerCase() : 'rsa',
      hasPublicKey: publicKey.length > 0,
      revoked: Boolean(keyMatch && publicKey.length === 0),
    };
  }

  if (cnameRow) {
    const target = cnameRow.data.replace(/\.+$/, '').toLowerCase();
    return {
      selector,
      fqdn,
      recordType: 'CNAME',
      record: `CNAME -> ${target}`,
      cnameTarget: target,
      keyType: 'delegated',
      hasPublicKey: true,
      revoked: false,
    };
  }

  return null;
}

/**
 * Classify primary email provider from MX hosts (with SPF/DKIM hints for gateway/custom setups).
 * Returns one of:
 * Google Workspace | Microsoft 365 | Cloudflare Email | Proofpoint | Mimecast | Zoho | Proton | Amazon SES | Custom | None
 * @param {object} auditData
 * @returns {string}
 */
export function classifyEmailProvider(auditData = {}) {
  const mxList = Array.isArray(auditData.mx) ? auditData.mx : [];
  if (mxList.length === 0) {
    return 'None';
  }

  const hosts = mxList.map((m) => String(m?.exchange || m || '').toLowerCase()).filter(Boolean);
  if (hosts.length === 0 || (hosts.length === 1 && hosts[0] === '.')) {
    return 'None';
  }

  const joined = hosts.join(' ');
  if (/(?:aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com|\bgmr-smtp-in\.l\.google\.com)/.test(joined)) {
    return 'Google Workspace';
  }
  if (/(?:protection\.outlook\.com|mail\.eo\.outlook\.com|outlook\.com)/.test(joined)) {
    return 'Microsoft 365';
  }
  if (/mx\.cloudflare\.net/.test(joined)) {
    return 'Cloudflare Email';
  }
  if (/(?:pphosted\.com|ppe-hosted\.com|proofpoint\.com)/.test(joined)) {
    return 'Proofpoint';
  }
  if (/mimecast/.test(joined)) {
    return 'Mimecast';
  }
  if (/zoho(?:mail)?\./.test(joined)) {
    return 'Zoho';
  }
  if (/(?:protonmail\.ch|proton\.me)/.test(joined)) {
    return 'Proton';
  }
  if (/(?:amazonaws\.com|amazonses\.com)/.test(joined)) {
    return 'Amazon SES';
  }
  return 'Custom';
}

/**
 * Perform a full live browser/Node DNS + RDAP security audit of a domain.
 * @param {string} domainInput
 * @param {typeof fetch} [fetchImpl=fetch]
 */
export async function auditDomainLive(domainInput, fetchImpl = fetch) {
  const domain = normalizeDomain(domainInput);

  const dkimQueries = COMMON_DKIM_SELECTORS.map((selector) => {
    const fqdn = `${selector}._domainkey.${domain}`;
    return fetchDnsRecord(fqdn, 'TXT', fetchImpl).then((res) => ({ selector, fqdn, res }));
  });

  const [
    mxSettled,
    txtSettled,
    dmarcSettled,
    caaSettled,
    nsSettled,
    aSettled,
    rdapSettled,
    ...dkimSettled
  ] = await Promise.allSettled([
    fetchDnsRecord(domain, 'MX', fetchImpl),
    fetchDnsRecord(domain, 'TXT', fetchImpl),
    fetchDnsRecord(`_dmarc.${domain}`, 'TXT', fetchImpl),
    fetchDnsRecord(domain, 'CAA', fetchImpl),
    fetchDnsRecord(domain, 'NS', fetchImpl),
    fetchDnsRecord(domain, 'A', fetchImpl),
    fetchRdapInfo(domain, fetchImpl),
    ...dkimQueries,
  ]);

  const unwrapDns = (settled) => (settled.status === 'fulfilled' ? settled.value : null);

  const mxRes = unwrapDns(mxSettled);
  const txtRes = unwrapDns(txtSettled);
  const dmarcRes = unwrapDns(dmarcSettled);
  const caaRes = unwrapDns(caaSettled);
  const nsRes = unwrapDns(nsSettled);
  const aRes = unwrapDns(aSettled);

  // If core DNS queries all failed (e.g. offline), throw an actionable error
  if (!mxRes && !txtRes && !dmarcRes && !nsRes && !aRes) {
    const firstErr = [mxSettled, txtSettled, dmarcSettled].find((s) => s.status === 'rejected');
    throw new Error(firstErr?.reason?.message || `Unable to resolve DNS records for ${domain}.`);
  }

  const mx = parseMxRecords(mxRes?.answers || []);
  const txt = (txtRes?.answers || [])
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.TXT || a.type === 'TXT'))
    .map((a) => cleanTxtData(a.data))
    .filter(Boolean);

  const dmarcTxt = (dmarcRes?.answers || [])
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.TXT || a.type === 'TXT'))
    .map((a) => cleanTxtData(a.data))
    .filter(Boolean);

  const spf = parseSpfRecords(txt);
  const dmarc = parseDmarcRecords(dmarcTxt);
  const caa = parseCaaRecords(caaRes?.answers || []);

  const ns = (nsRes?.answers || [])
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.NS || a.type === 'NS'))
    .map((a) => String(a.data || '').replace(/\.+$/, '').toLowerCase())
    .filter(Boolean);

  const aRecords = (aRes?.answers || [])
    .filter((a) => a && (a.type === DNS_TYPE_NUMBERS.A || a.type === 'A'))
    .map((a) => String(a.data || '').trim())
    .filter(Boolean);

  const dkimFound = [];
  for (const item of dkimSettled) {
    if (item.status !== 'fulfilled') continue;
    const { selector, fqdn, res } = item.value;
    const parsed = parseDkimAnswer(selector, fqdn, res.answers || []);
    if (parsed) dkimFound.push(parsed);
  }

  const rdap =
    rdapSettled.status === 'fulfilled'
      ? rdapSettled.value
      : {
          available: false,
          source: 'rdap.org',
          httpStatus: null,
          registrar: null,
          createdAt: null,
          expiresAt: null,
          updatedAt: null,
          domainAgeDays: null,
          statuses: [],
          fallbackReason: 'RDAP request failed; DNS audit unaffected.',
        };

  const baseAudit = {
    domain,
    auditedAt: new Date().toISOString(),
    dnssec: Boolean(mxRes?.ad || txtRes?.ad || dmarcRes?.ad || aRes?.ad),
    domainExists: [mxRes, txtRes, nsRes, aRes].some((r) => r && r.status !== 3),
    mx,
    txt,
    spf,
    dmarc,
    dkim: {
      checkedSelectors: [...COMMON_DKIM_SELECTORS],
      found: dkimFound,
      present: dkimFound.some((k) => k.hasPublicKey),
    },
    caa,
    ns,
    a: aRecords,
    rdap,
  };

  const assessment = scoreSecurityPosture(baseAudit);
  const enrichedAudit = {
    ...baseAudit,
    provider: assessment.provider,
    assessment,
  };
  const remediation = generateDnsRemediationRecords(enrichedAudit);

  return {
    ...enrichedAudit,
    remediation,
  };
}

/**
 * Score a domain's email & DNS security posture (0..100) and assign A+..F letter grade.
 * Works with both full `auditDomainLive` outputs and lightweight unit test objects.
 * @param {object} auditData
 */
export function scoreSecurityPosture(auditData = {}) {
  const provider = classifyEmailProvider(auditData);
  const spf = auditData.spf || { present: false, qualifier: 'none', multipleRecords: false, estimatedLookups: 0 };
  const dmarc = auditData.dmarc || { present: false, policy: 'missing', pct: 100, rua: [], multipleRecords: false };
  const dkimFound = Array.isArray(auditData.dkim?.found) ? auditData.dkim.found : [];
  const dkimPresent = Boolean(auditData.dkim?.present ?? dkimFound.some((k) => k.hasPublicKey !== false));
  const caaPresent = Boolean(auditData.caa?.present || (Array.isArray(auditData.caa?.records) && auditData.caa.records.length > 0));
  const mxList = Array.isArray(auditData.mx) ? auditData.mx : [];
  const validMxCount = mxList.filter((m) => (m?.exchange || m) && (m?.exchange || m) !== '.').length;

  const findings = [];

  // 1. DMARC (35 pts)
  let dmarcScore = 0;
  if (!dmarc.present || dmarc.policy === 'missing' || dmarc.policy === 'invalid') {
    dmarcScore = 0;
    findings.push({
      severity: 'critical',
      category: 'DMARC',
      title: 'Missing DMARC Policy',
      detail: 'No valid _dmarc TXT record exists. Attackers can trivially spoof exact-domain emails to customers and prospects.',
    });
  } else if (dmarc.policy === 'reject') {
    dmarcScore = dmarc.pct !== undefined && dmarc.pct < 100 ? 28 : 35;
    findings.push({
      severity: 'pass',
      category: 'DMARC',
      title: `DMARC Enforced (p=reject, pct=${dmarc.pct ?? 100}%)`,
      detail: 'Unauthenticated emails failing SPF and DKIM alignment are actively rejected by receiving mail servers.',
    });
  } else if (dmarc.policy === 'quarantine') {
    dmarcScore = dmarc.pct !== undefined && dmarc.pct < 100 ? 19 : 24;
    findings.push({
      severity: 'warn',
      category: 'DMARC',
      title: `DMARC Partial Enforcement (p=quarantine, pct=${dmarc.pct ?? 100}%)`,
      detail: 'Spoofed messages are routed to spam rather than blocked outright. Upgrade to p=reject for maximum protection.',
    });
  } else {
    dmarcScore = 10;
    findings.push({
      severity: 'warn',
      category: 'DMARC',
      title: 'DMARC Monitoring Only (p=none)',
      detail: 'Policy collects telemetry but provides zero active blocking against domain spoofing or BEC phishing.',
    });
  }

  if (dmarc.present && (!dmarc.rua || dmarc.rua.length === 0)) {
    findings.push({
      severity: 'info',
      category: 'DMARC',
      title: 'No Aggregate Reporting URI (rua=)',
      detail: 'Add a rua=mailto: tag so you receive XML visibility on sender spoofing and ESP misalignment.',
    });
  }

  // 2. SPF (25 pts)
  let spfScore = 0;
  if (!spf.present) {
    spfScore = 0;
    findings.push({
      severity: 'critical',
      category: 'SPF',
      title: 'Missing SPF Record',
      detail: 'No v=spf1 TXT record found. Major inbox providers (Google & Yahoo) require SPF or DKIM and penalize missing SPF.',
    });
  } else if (spf.multipleRecords) {
    spfScore = 5;
    findings.push({
      severity: 'critical',
      category: 'SPF',
      title: 'Multiple SPF Records (RFC 7208 PermError)',
      detail: 'Domains must publish only one v=spf1 TXT record. Multiple SPF records invalidate SPF evaluation.',
    });
  } else {
    const q = spf.qualifier || 'none';
    if (q === '-all') {
      spfScore = 25;
      findings.push({
        severity: 'pass',
        category: 'SPF',
        title: 'Strict SPF HardFail (-all)',
        detail: 'Unauthorized sending IPs are explicitly rejected via -all.',
      });
    } else if (q === '~all') {
      spfScore = 20;
      findings.push({
        severity: 'pass',
        category: 'SPF',
        title: 'SPF SoftFail (~all)',
        detail: 'Standard SaaS configuration (~all). Pair with DMARC p=reject or tighten to -all once all ESPs are verified.',
      });
    } else if (q === '+all') {
      spfScore = 0;
      findings.push({
        severity: 'critical',
        category: 'SPF',
        title: 'Dangerous Wildcard SPF (+all)',
        detail: '+all authorizes every IP address on the internet to send email on behalf of your domain.',
      });
    } else {
      spfScore = 10;
      findings.push({
        severity: 'warn',
        category: 'SPF',
        title: `Weak SPF Qualifier (${q})`,
        detail: 'SPF ends with ?all or lacks an explicit -all/~all enforcement mechanism.',
      });
    }

    if ((spf.estimatedLookups || 0) > 10) {
      spfScore = Math.max(0, spfScore - 5);
      findings.push({
        severity: 'critical',
        category: 'SPF',
        title: `SPF Exceeds 10-Lookup Limit (${spf.estimatedLookups} mechanisms)`,
        detail: 'RFC 7208 enforces a hard cap of 10 DNS lookups; exceeding it causes SPF PermError and delivery drops.',
      });
    }
  }

  // 3. DKIM (20 pts)
  let dkimScore = 0;
  const revokedOnly = dkimFound.length > 0 && dkimFound.every((k) => k.revoked);
  if (dkimPresent) {
    dkimScore = 20;
    const names = dkimFound.filter((k) => k.hasPublicKey !== false).map((k) => k.selector).join(', ');
    findings.push({
      severity: 'pass',
      category: 'DKIM',
      title: `Active DKIM Selector Detected (${names || 'verified'})`,
      detail: 'Cryptographic message signatures verify email integrity across forwarding hops and enable DMARC alignment.',
    });
  } else if (revokedOnly) {
    dkimScore = 4;
    findings.push({
      severity: 'warn',
      category: 'DKIM',
      title: 'Revoked DKIM Key Detected (empty p=)',
      detail: 'The probed DKIM selector contains an empty public key tag, indicating a decommissioned key.',
    });
  } else {
    dkimScore = 0;
    findings.push({
      severity: 'warn',
      category: 'DKIM',
      title: 'No Common DKIM Selector Hit',
      detail: `Checked ${COMMON_DKIM_SELECTORS.join(', ')} without a match. Verify your ESP uses a custom selector or publish DKIM keys.`,
    });
  }

  // 4. CAA (10 pts)
  let caaScore = caaPresent ? 10 : 0;
  if (caaPresent) {
    const cas = (auditData.caa?.authorizedCas || []).join(', ') || 'configured';
    findings.push({
      severity: 'pass',
      category: 'CAA',
      title: `CAA TLS Restrictions Active (${cas})`,
      detail: 'DNS CAA prevents unauthorized Certificate Authorities from issuing TLS/SSL certificates for your domain.',
    });
  } else {
    findings.push({
      severity: 'info',
      category: 'CAA',
      title: 'Missing CAA Record',
      detail: 'Any public Certificate Authority can issue certificates for this domain unless restricted via DNS CAA records.',
    });
  }

  // 5. MX Redundancy (10 pts)
  let mxScore = 0;
  if (validMxCount >= 2) {
    mxScore = 10;
    findings.push({
      severity: 'pass',
      category: 'MX',
      title: `Redundant Mail Routing (${validMxCount} MX hosts · ${provider})`,
      detail: 'Multiple MX priorities ensure inbound email continuity during primary gateway maintenance or outages.',
    });
  } else if (validMxCount === 1) {
    mxScore = 6;
    findings.push({
      severity: 'info',
      category: 'MX',
      title: `Single MX Host (${provider})`,
      detail: 'Only 1 MX record is configured. Adding backup MX targets improves inbound mail availability.',
    });
  } else {
    mxScore = 0;
    findings.push({
      severity: 'info',
      category: 'MX',
      title: 'No Active Inbound MX Records',
      detail: 'Domain does not advertise inbound mail exchangers (normal for parked or outbound-only domains, otherwise misconfigured).',
    });
  }

  let totalScore = dmarcScore + spfScore + dkimScore + caaScore + mxScore;

  // Hard security cap if domain explicitly allows everyone (+all) without enforcing DMARC
  if (spf.qualifier === '+all' && (!dmarc.present || dmarc.policy === 'none' || dmarc.policy === 'missing')) {
    totalScore = Math.min(totalScore, 35);
  }

  totalScore = Math.max(0, Math.min(100, Math.round(totalScore)));

  let grade;
  if (totalScore >= 93 && dmarc.policy === 'reject' && dkimPresent) {
    grade = 'A+';
  } else if (totalScore >= 85) {
    grade = 'A';
  } else if (totalScore >= 72) {
    grade = 'B';
  } else if (totalScore >= 58) {
    grade = 'C';
  } else if (totalScore >= 40) {
    grade = 'D';
  } else {
    grade = 'F';
  }

  let riskLevel;
  if (totalScore >= 85) riskLevel = 'Hardened';
  else if (totalScore >= 72) riskLevel = 'Moderate Risk';
  else if (totalScore >= 45) riskLevel = 'Elevated Risk';
  else riskLevel = 'Critical Spoofing Exposure';

  return {
    score: totalScore,
    grade,
    riskLevel,
    provider,
    breakdown: {
      dmarc: dmarcScore,
      spf: spfScore,
      dkim: dkimScore,
      caa: caaScore,
      mx: mxScore,
    },
    findings,
  };
}

const PROVIDER_SPF_INCLUDES = Object.freeze({
  'Google Workspace': 'include:_spf.google.com',
  'Microsoft 365': 'include:spf.protection.outlook.com',
  'Cloudflare Email': 'include:_spf.mx.cloudflare.net',
  Proofpoint: 'include:spf.pphosted.com',
  Mimecast: 'include:_netblocks.mimecast.com',
  Zoho: 'include:zoho.com',
  Proton: 'include:_spf.protonmail.ch',
  'Amazon SES': 'include:amazonses.com',
});

const PROVIDER_DKIM_GUIDANCE = Object.freeze({
  'Google Workspace': 'Enable DKIM in Google Admin Console -> Apps -> Gmail -> Authenticate Email and publish TXT at google._domainkey.',
  'Microsoft 365': 'Enable DKIM in Microsoft Defender -> Email Authentication -> DKIM and publish selector1._domainkey & selector2._domainkey CNAMEs.',
  'Cloudflare Email': 'Cloudflare Email Routing signs forwarded mail; configure your outbound ESP DKIM selectors separately.',
  Proofpoint: 'Publish the 2048-bit DKIM TXT/CNAME record generated in Proofpoint Essentials / Enterprise Sending Settings.',
  Mimecast: 'Create a DNS Authentication Outbound Signing definition in Mimecast and publish the generated _domainkey TXT record.',
  Zoho: 'Open Zoho Mail Admin -> Domains -> DKIM Configuration and publish zoho._domainkey TXT.',
  Proton: 'Publish the three Proton CNAME records (protonmail._domainkey, protonmail2._domainkey, protonmail3._domainkey).',
  'Amazon SES': 'Enable Easy DKIM in AWS SES Verified Identities and add the 3 generated *_domainkey CNAME records.',
  Custom: 'Generate a 2048-bit RSA DKIM keypair on your MTA or ESP (e.g., resend._domainkey or s1._domainkey) and publish the TXT/CNAME.',
  None: 'If this domain does not send email, no DKIM key is needed; publish SPF "v=spf1 -all" and DMARC "p=reject".',
});

/**
 * Generate exact copy-pasteable SPF, DMARC, and CAA DNS remediation records tailored to the detected email provider.
 * @param {object} auditData
 */
export function generateDnsRemediationRecords(auditData = {}) {
  const domain = auditData.domain || 'yourdomain.invalid';
  const provider = auditData.provider || classifyEmailProvider(auditData);
  const spf = auditData.spf || {};
  const dmarc = auditData.dmarc || {};
  const caa = auditData.caa || {};

  // Build optimal SPF value preserving valid existing mechanisms while adding provider include & -all enforcement
  const mechanisms = [];
  const seen = new Set();
  const addMech = (m) => {
    const key = m.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      mechanisms.push(m);
    }
  };

  const providerInclude = PROVIDER_SPF_INCLUDES[provider];
  if (providerInclude) {
    addMech(providerInclude);
  }

  if (Array.isArray(spf.ips)) {
    for (const ip of spf.ips) addMech(ip.replace(/^[+~?]/, ''));
  }
  if (Array.isArray(spf.includes)) {
    for (const inc of spf.includes) addMech(`include:${inc}`);
  }

  if (mechanisms.length === 0) {
    if (provider === 'Custom') {
      addMech('mx');
    }
    // For 'None' (parked/non-sending), `v=spf1 -all` explicitly blocks all senders
  }

  const spfHardValue = `v=spf1 ${mechanisms.length ? `${mechanisms.join(' ')} ` : ''}-all`;
  const spfSoftValue = `v=spf1 ${mechanisms.length ? `${mechanisms.join(' ')} ` : ''}~all`;

  const spfStatus = !spf.present
    ? 'create'
    : spf.multipleRecords
      ? 'consolidate'
      : spf.qualifier === '-all' && (spf.estimatedLookups || 0) <= 10
        ? 'optimal'
        : 'upgrade';

  const existingRua = Array.isArray(dmarc.rua) && dmarc.rua.length > 0
    ? dmarc.rua.join(',')
    : `mailto:dmarc-reports@${domain}`;

  const dmarcRejectValue = `v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; pct=100; rua=${existingRua}; fo=1;`;
  const dmarcRolloutValue = `v=DMARC1; p=quarantine; pct=25; rua=${existingRua}; fo=1;`;

  const dmarcStatus = !dmarc.present
    ? 'create'
    : dmarc.policy === 'reject'
      ? 'optimal'
      : 'upgrade';

  const records = [
    {
      id: 'spf',
      label: spfStatus === 'optimal' ? 'SPF Record (Verified HardFail)' : 'Recommended SPF TXT Record',
      status: spfStatus,
      type: 'TXT',
      host: '@',
      fqdn: domain,
      ttl: 300,
      value: spfHardValue,
      safeTransitionValue: spfSoftValue,
      notes:
        spfStatus === 'consolidate'
          ? 'Merge all v=spf1 TXT records into this single record to eliminate RFC 7208 PermError.'
          : provider === 'None'
            ? 'No MX hosts detected; "v=spf1 -all" prevents attackers from spoofing parked/non-sending domains.'
            : `Tailored for ${provider}. Test with ~all briefly if adding new outbound tools, then lock to -all.`,
    },
    {
      id: 'dmarc',
      label: dmarcStatus === 'optimal' ? 'DMARC Record (Verified p=reject)' : 'Recommended DMARC TXT Record',
      status: dmarcStatus,
      type: 'TXT',
      host: '_dmarc',
      fqdn: `_dmarc.${domain}`,
      ttl: 300,
      value: dmarcRejectValue,
      safeTransitionValue: dmarcRolloutValue,
      notes:
        dmarcStatus === 'optimal'
          ? 'Active p=reject enforcement confirmed. Monitor aggregate rua reports for unauthorized senders.'
          : 'If migrating from missing DMARC or p=none, stage with p=quarantine; pct=25 for 7 days, then enforce p=reject.',
    },
  ];

  if (!caa.present) {
    records.push({
      id: 'caa',
      label: 'Recommended CAA Record (TLS Issuance Lock)',
      status: 'create',
      type: 'CAA',
      host: '@',
      fqdn: domain,
      ttl: 3600,
      value: '0 issue "letsencrypt.org"',
      safeTransitionValue: `0 iodef "mailto:security@${domain}"`,
      notes: 'Restrict certificate issuance to your chosen CA (replace letsencrypt.org with digicert.com or pki.goog if used).',
    });
  }

  return {
    domain,
    provider,
    records,
    dkimGuidance: PROVIDER_DKIM_GUIDANCE[provider] || PROVIDER_DKIM_GUIDANCE.Custom,
  };
}
