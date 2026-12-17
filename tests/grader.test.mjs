import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeDomain,
  cleanTxtData,
  fetchDnsRecord,
  parseSpfRecords,
  parseDmarcRecords,
  parseCaaRecords,
  parseMxRecords,
  classifyEmailProvider,
  scoreSecurityPosture,
  generateDnsRemediationRecords,
  auditDomainLive,
} from '../src/grader.mjs';

test('normalizeDomain strips protocols, paths, ports, trailing dots, and www.', () => {
  assert.equal(normalizeDomain('https://www.Stripe.COM:8443/pricing?utm=1#top'), 'stripe.com');
  assert.equal(normalizeDomain('http://WWW.linear.app./issues'), 'linear.app');
  assert.equal(normalizeDomain('www.bbc.co.uk'), 'bbc.co.uk');
  assert.equal(normalizeDomain('resend.com/docs/send'), 'resend.com');
  assert.equal(normalizeDomain('  VERCEL.COM  '), 'vercel.com');
});

test('normalizeDomain rejects invalid domains, IPs, emails, and single labels', () => {
  assert.throws(() => normalizeDomain(''), /enter a domain/i);
  assert.throws(() => normalizeDomain('localhost'), /missing a valid top-level domain/i);
  assert.throws(() => normalizeDomain('192.168.1.1'), /IP addresses/i);
  assert.throws(() => normalizeDomain('security@stripe.com'), /without an "@"/i);
  assert.throws(() => normalizeDomain('bad_host.com'), /Invalid domain label/i);
  assert.equal(normalizeDomain('www.com'), 'www.com');
  assert.throws(() => normalizeDomain('com'), /missing a valid top-level domain/i);
});

test('cleanTxtData concatenates multi-chunk quoted TXT strings cleanly', () => {
  assert.equal(
    cleanTxtData('"v=spf1 " "include:_spf.google.com " "-all"'),
    'v=spf1 include:_spf.google.com -all'
  );
  assert.equal(cleanTxtData('"v=DMARC1; p=reject;"'), 'v=DMARC1; p=reject;');
  assert.equal(cleanTxtData('v=spf1 -all'), 'v=spf1 -all');
});

test('fetchDnsRecord validates response and handles HTTP failures cleanly', async () => {
  const mockFetch = async (url) => {
    assert.ok(url.startsWith('https://dns.google/resolve?name=stripe.com&type=MX'));
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          Status: 0,
          AD: false,
          Answer: [{ name: 'stripe.com.', type: 15, TTL: 300, data: '10 aspmx.l.google.com.' }],
        };
      },
    };
  };

  const res = await fetchDnsRecord('stripe.com', 'MX', mockFetch);
  assert.equal(res.status, 0);
  assert.equal(res.answers.length, 1);

  await assert.rejects(
    () => fetchDnsRecord('stripe.com', 'MX', async () => ({ ok: false, status: 503 })),
    /HTTP 503/
  );
});

test('classifyEmailProvider identifies all major email providers and None/Custom', () => {
  assert.equal(classifyEmailProvider({ mx: [{ priority: 1, exchange: 'aspmx.l.google.com' }] }), 'Google Workspace');
  assert.equal(
    classifyEmailProvider({ mx: [{ priority: 0, exchange: 'acme-com.mail.protection.outlook.com' }] }),
    'Microsoft 365'
  );
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'route1.mx.cloudflare.net' }] }), 'Cloudflare Email');
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'mxa-001234.gslb.pphosted.com' }] }), 'Proofpoint');
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'us-smtp-inbound-1.mimecast.com' }] }), 'Mimecast');
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'mx.zoho.com' }] }), 'Zoho');
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'mail.protonmail.ch' }] }), 'Proton');
  assert.equal(
    classifyEmailProvider({ mx: [{ priority: 10, exchange: 'inbound-smtp.us-east-1.amazonaws.com' }] }),
    'Amazon SES'
  );
  assert.equal(classifyEmailProvider({ mx: [{ priority: 10, exchange: 'mx1.fastmail.com' }] }), 'Custom');
  assert.equal(classifyEmailProvider({ mx: [] }), 'None');
});

test('scoreSecurityPosture scores A+ through F edge cases deterministically', () => {
  // 1. Perfect A+ (100)
  const perfect = scoreSecurityPosture({
    mx: [
      { priority: 10, exchange: 'aspmx.l.google.com' },
      { priority: 20, exchange: 'alt1.aspmx.l.google.com' },
    ],
    spf: { present: true, qualifier: '-all', multipleRecords: false, estimatedLookups: 2 },
    dmarc: { present: true, policy: 'reject', pct: 100, rua: ['mailto:dmarc@acme.dev'] },
    dkim: { present: true, found: [{ selector: 'google', hasPublicKey: true }] },
    caa: { present: true, authorizedCas: ['letsencrypt.org'] },
  });
  assert.equal(perfect.score, 100);
  assert.equal(perfect.grade, 'A+');
  assert.equal(perfect.provider, 'Google Workspace');

  // 2. Grade B (p=quarantine + ~all + DKIM + CAA + redundant MX = 24+20+20+10+10 = 84)
  const gradeB = scoreSecurityPosture({
    mx: [
      { priority: 1, exchange: 'aspmx.l.google.com' },
      { priority: 5, exchange: 'alt1.aspmx.l.google.com' },
    ],
    spf: { present: true, qualifier: '~all', multipleRecords: false, estimatedLookups: 4 },
    dmarc: { present: true, policy: 'quarantine', pct: 100, rua: ['mailto:d@v.io'] },
    dkim: { present: true, found: [{ selector: 'google', hasPublicKey: true }] },
    caa: { present: true, authorizedCas: ['letsencrypt.org'] },
  });
  assert.equal(gradeB.score, 84);
  assert.equal(gradeB.grade, 'B');

  // 3. Multiple SPF records + SPF > 10 lookups + p=none -> Grade D/C
  const bloated = scoreSecurityPosture({
    mx: [{ priority: 10, exchange: 'mx.zoho.com' }],
    spf: { present: true, qualifier: '-all', multipleRecords: true, estimatedLookups: 12 },
    dmarc: { present: true, policy: 'none', pct: 100, rua: [] },
    dkim: { present: false, found: [] },
    caa: { present: false, authorizedCas: [] },
  });
  // DMARC p=none (10) + multi SPF (5) + DKIM (0) + CAA (0) + 1 MX (6) = 21 -> F
  assert.equal(bloated.score, 21);
  assert.equal(bloated.grade, 'F');

  // 4. Dangerous SPF +all with missing DMARC is capped <= 35 (Grade F)
  const spoofable = scoreSecurityPosture({
    mx: [
      { priority: 10, exchange: 'mail1.protection.outlook.com' },
      { priority: 20, exchange: 'mail2.protection.outlook.com' },
    ],
    spf: { present: true, qualifier: '+all', multipleRecords: false, estimatedLookups: 1 },
    dmarc: { present: false, policy: 'missing' },
    dkim: { present: true, found: [{ selector: 'selector1', hasPublicKey: true }] },
    caa: { present: true, authorizedCas: ['digicert.com'] },
  });
  assert.ok(spoofable.score <= 35);
  assert.equal(spoofable.grade, 'F');
  assert.equal(spoofable.riskLevel, 'Critical Spoofing Exposure');
});

test('generateDnsRemediationRecords tailors SPF, DMARC, and CAA per provider', () => {
  const m365Remediation = generateDnsRemediationRecords({
    domain: 'northstar-ops.io',
    provider: 'Microsoft 365',
    spf: { present: true, qualifier: '~all', includes: ['sendgrid.net'], ips: ['ip4:198.51.100.10'] },
    dmarc: { present: false, policy: 'missing', rua: [] },
    caa: { present: false },
  });

  const spfRec = m365Remediation.records.find((r) => r.id === 'spf');
  const dmarcRec = m365Remediation.records.find((r) => r.id === 'dmarc');
  const caaRec = m365Remediation.records.find((r) => r.id === 'caa');

  assert.ok(spfRec.value.includes('include:spf.protection.outlook.com'));
  assert.ok(spfRec.value.includes('include:sendgrid.net'));
  assert.ok(spfRec.value.includes('ip4:198.51.100.10'));
  assert.ok(spfRec.value.endsWith(' -all'));
  assert.equal(dmarcRec.host, '_dmarc');
  assert.ok(dmarcRec.value.includes('p=reject'));
  assert.ok(dmarcRec.value.includes('mailto:dmarc-reports@northstar-ops.io'));
  assert.ok(caaRec);

  const parkedRemediation = generateDnsRemediationRecords({
    domain: 'defensive-brand.net',
    provider: 'None',
    spf: { present: false },
    dmarc: { present: false },
    caa: { present: true },
  });
  assert.equal(parkedRemediation.records.find((r) => r.id === 'spf').value, 'v=spf1 -all');
  assert.equal(parkedRemediation.records.find((r) => r.id === 'caa'), undefined);
});

test('auditDomainLive handles RDAP 403/CORS gracefully and parses CNAME DKIM selectors', async () => {
  const mockFetch = async (url) => {
    if (url.startsWith('https://rdap.org/')) {
      return {
        ok: false,
        status: 403,
        headers: { get: () => 'text/html' },
      };
    }

    const parsed = new URL(url);
    const name = parsed.searchParams.get('name');
    const type = parsed.searchParams.get('type');

    if (name === 'contoso-sec.io' && type === 'MX') {
      return {
        ok: true,
        async json() {
          return {
            Status: 0,
            AD: true,
            Answer: [
              { type: 15, data: '0 contoso-sec-io.mail.protection.outlook.com.' },
              { type: 15, data: '10 backup-mx.mail.protection.outlook.com.' },
            ],
          };
        },
      };
    }
    if (name === 'contoso-sec.io' && type === 'TXT') {
      return {
        ok: true,
        async json() {
          return {
            Status: 0,
            Answer: [{ type: 16, data: '"v=spf1 " "include:spf.protection.outlook.com -all"' }],
          };
        },
      };
    }
    if (name === '_dmarc.contoso-sec.io' && type === 'TXT') {
      return {
        ok: true,
        async json() {
          return {
            Status: 0,
            Answer: [{ type: 16, data: '"v=DMARC1; p=reject; pct=100; rua=mailto:sec@contoso-sec.io"' }],
          };
        },
      };
    }
    if (name === 'selector1._domainkey.contoso-sec.io' && type === 'TXT') {
      return {
        ok: true,
        async json() {
          return {
            Status: 0,
            Answer: [
              { type: 5, data: 'selector1-contoso-sec-io._domainkey.contososec.onmicrosoft.com.' },
            ],
          };
        },
      };
    }
    if (name === 'contoso-sec.io' && type === 'CAA') {
      return {
        ok: true,
        async json() {
          return {
            Status: 0,
            Answer: [{ type: 257, data: '0 issue "digicert.com"' }],
          };
        },
      };
    }

    return {
      ok: true,
      async json() {
        return { Status: 0, Answer: [] };
      },
    };
  };

  const result = await auditDomainLive('https://www.contoso-sec.io/login', mockFetch);
  assert.equal(result.domain, 'contoso-sec.io');
  assert.equal(result.rdap.available, false);
  assert.equal(result.rdap.httpStatus, 403);
  assert.equal(result.provider, 'Microsoft 365');
  assert.equal(result.dkim.present, true);
  assert.equal(result.dkim.found[0].selector, 'selector1');
  assert.equal(result.dkim.found[0].recordType, 'CNAME');
  assert.equal(result.assessment.grade, 'A+');
  assert.equal(result.assessment.score, 100);
});

test('LIVE integration: auditDomainLive("stripe.com") against dns.google', async () => {
  const audit = await auditDomainLive('https://www.stripe.com/docs');

  assert.equal(audit.domain, 'stripe.com');
  assert.ok(audit.mx.length >= 2, 'Expected redundant MX hosts for stripe.com');
  assert.equal(audit.provider, 'Google Workspace');
  assert.equal(audit.spf.present, true);
  assert.ok(audit.spf.record.startsWith('v=spf1'));
  assert.equal(audit.dmarc.present, true);
  assert.equal(audit.dmarc.policy, 'reject');
  assert.equal(audit.dkim.present, true);
  assert.ok(audit.dkim.found.some((k) => k.selector === 'google'));
  assert.equal(audit.caa.present, true);
  assert.ok(audit.assessment.score >= 90, `Expected stripe.com score >= 90, got ${audit.assessment.score}`);
  assert.ok(['A+', 'A'].includes(audit.assessment.grade));
  assert.ok(audit.remediation.records.length >= 2);
});
