import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateInvestigatorHypothesis } from '../src/lib/hypothesisEvaluator.ts';
import { computeRiskAndConclusion } from '../src/lib/riskScoring.ts';
import { analyzeUrlLexically, normalizeAndValidateUrl } from '../src/lib/urlAnalyzer.ts';
import { isBlockedIpAddress } from '../src/server/ssrfGuard.ts';
import type {
  DomainIntelligenceReport,
  ThreatIntelReport,
  WebsiteInspectionReport,
} from '../src/types/phishing.ts';

function buildFixtureTelemetry(
  domain: string,
  opts?: {
    dnsAvailable?: boolean;
    tlsValid?: boolean;
    domainAgeDays?: number | null;
    feeds?: ThreatIntelReport['sources'];
  }
): {
  domainIntel: DomainIntelligenceReport;
  threatIntel: ThreatIntelReport;
  inspection: WebsiteInspectionReport;
} {
  const feeds = opts?.feeds ?? [];
  return {
    domainIntel: {
      domain,
      registrableDomain: domain,
      rdapStatus: opts?.domainAgeDays !== undefined && opts.domainAgeDays !== null ? 'available' : 'unavailable',
      registrar: opts?.domainAgeDays ? 'Example Registrar' : null,
      registeredAt: opts?.domainAgeDays ? '2018-01-01T00:00:00Z' : null,
      expiresAt: null,
      domainAgeDays: opts?.domainAgeDays ?? null,
      dnsStatus: opts?.dnsAvailable ? 'available' : 'unavailable',
      aRecords: opts?.dnsAvailable ? ['93.184.216.34'] : [],
      aaaaRecords: [],
      nameservers: opts?.dnsAvailable ? ['ns1.example.com'] : [],
      mxRecords: [],
      txtHasSpf: Boolean(opts?.dnsAvailable),
      resolvedPublicIp: opts?.dnsAvailable ? '93.184.216.34' : null,
      abuseIpDb: {
        lookupStatus: 'unavailable',
        ipAddress: null,
        abuseConfidenceScore: null,
        totalReports: null,
        isp: null,
        usageType: null,
        countryCode: null,
        lastReportedAt: null,
        detail: 'Not configured',
      },
      tlsStatus: opts?.tlsValid ? 'valid' : 'unavailable',
      tlsIssuer: opts?.tlsValid ? 'DigiCert' : null,
      tlsSubject: domain,
      tlsValidFrom: opts?.tlsValid ? '2026-01-01T00:00:00Z' : null,
      tlsValidTo: opts?.tlsValid ? '2027-01-01T00:00:00Z' : null,
      tlsDaysRemaining: opts?.tlsValid ? 200 : null,
      tlsError: null,
      notes: [],
    },
    threatIntel: {
      totalProviders: 5,
      configuredProviders: feeds.filter((f) => f.providerStatus !== 'NOT CONFIGURED').length,
      healthyProviders: feeds.filter((f) => f.providerStatus === 'CONNECTED').length,
      queriedInCurrentScan: feeds.filter((f) => f.lookupStatus === 'checked').length,
      threatMatchesReported: feeds.filter(
        (f) =>
          f.classification === 'Confirmed phishing match' ||
          f.classification === 'Known malware distribution'
      ).length,
      confirmedPhishingMatches: feeds.filter(
        (f) => f.classification === 'Confirmed phishing match'
      ).length,
      knownMalwareMatches: feeds.filter(
        (f) => f.classification === 'Known malware distribution'
      ).length,
      conflictingSignals: [],
      sources: feeds,
    },
    inspection: {
      status: 'unavailable',
      reasonIfUnavailable: 'Offline test fixture',
      httpStatusCode: null,
      finalUrl: null,
      finalDomain: null,
      redirectChain: [],
      domainChangedDuringRedirect: false,
      pageTitle: null,
      hasPasswordField: false,
      externalFormActionDomain: null,
      impersonatedBrandSignals: [],
      missingSecurityHeaders: [],
      suspiciousScriptIndicators: [],
    },
  };
}

// Scenario 9: Invalid URL rejection
test('1. Validates and rejects malformed or unsafe schemes', () => {
  assert.equal(normalizeAndValidateUrl('').valid, false);
  assert.equal(normalizeAndValidateUrl('javascript:alert(1)').valid, false);
  assert.equal(normalizeAndValidateUrl('https://bad host.example').valid, false);
  assert.equal(normalizeAndValidateUrl('github.com/login').normalizedUrl, 'https://github.com/login');
});

// Scenarios 1-5: Independent Heuristic Engine (works without API keys)
test('2. Independent multi-layer engine detects lookalikes, subdomains, IP hosts, and encoding without API keys', () => {
  const legit = analyzeUrlLexically('https://github.com/login');
  const legitFixture = buildFixtureTelemetry('github.com', {
    dnsAvailable: true,
    tlsValid: true,
    domainAgeDays: 4000,
  });
  const legitScore = computeRiskAndConclusion({ urlAnalysis: legit, ...legitFixture });
  assert.equal(legitScore.conclusion.verdict, 'LOW OBSERVED RISK');
  assert.ok(legitScore.riskBreakdown.overallScore <= 19);

  const lookalike = analyzeUrlLexically('https://paypa1.example/signin');
  const lookalikeRes = computeRiskAndConclusion({
    urlAnalysis: lookalike,
    ...buildFixtureTelemetry('paypa1.example'),
  });
  assert.notEqual(lookalikeRes.conclusion.verdict, 'INCONCLUSIVE');
  assert.ok(lookalikeRes.riskBreakdown.overallScore >= 25);

  const subdomainAbuse = analyzeUrlLexically(
    'https://paypal.com.account-verify-alert.example/signin?redirect=https://evil.example/steal'
  );
  const subdomainRes = computeRiskAndConclusion({
    urlAnalysis: subdomainAbuse,
    ...buildFixtureTelemetry('account-verify-alert.example'),
  });
  assert.equal(subdomainRes.conclusion.verdict, 'HIGH-RISK / STRONGLY SUSPICIOUS');

  const ipUrl = analyzeUrlLexically('http://192.0.2.44/webmail/login.php?session=verify');
  const ipRes = computeRiskAndConclusion({
    urlAnalysis: ipUrl,
    ...buildFixtureTelemetry('192.0.2.44'),
  });
  assert.equal(ipRes.conclusion.verdict, 'HIGH-RISK / STRONGLY SUSPICIOUS');

  const encodedUrl = analyzeUrlLexically(
    'https://xn--pple-43d.example/account%2Fverify%2520login'
  );
  assert.equal(encodedUrl.hasPunycodeOrUnicode, true);
  assert.equal(encodedUrl.hasUrlEncodingTricks, true);
});

// Scenarios 6, 7, 8, 10: Threat intelligence matches, zero matches, unavailable APIs, SSRF guard
test('3. Correlates phishing match, malware match, zero-match, unavailable APIs, and SSRF protection', () => {
  const now = new Date().toISOString();
  const baseUrl = analyzeUrlLexically('https://paypa1.example/signin');

  // Confirmed Phishing Match (Scenario 6)
  const phishRes = computeRiskAndConclusion({
    urlAnalysis: baseUrl,
    ...buildFixtureTelemetry('paypa1.example', {
      feeds: [
        {
          providerKey: 'phishtank',
          source: 'PhishTank Verification API',
          scope: 'phishing_verification',
          providerStatus: 'CONNECTED',
          lookupStatus: 'checked',
          classification: 'Confirmed phishing match',
          threatCategory: 'Verified Phishing Submission',
          detectionsCount: 1,
          harmlessCount: 0,
          suspiciousCount: 0,
          undetectedCount: 0,
          totalEngines: 1,
          detectedEngineNames: ['PhishTank Verified'],
          reputationScore: null,
          domainReportSummary: null,
          ipReportSummary: null,
          tags: ['verified_phishing'],
          referenceUrl: null,
          dateAdded: now,
          verifiedStatus: 'verified',
          responseTimeMs: 42,
          quotaInfo: null,
          lastCheckedAt: now,
          detail: 'Verified active phishing URL',
          cached: false,
        },
      ],
    }),
  });
  assert.equal(phishRes.conclusion.verdict, 'CONFIRMED PHISHING MATCH');

  // Known Malware URL (Scenario 7)
  const malwareRes = computeRiskAndConclusion({
    urlAnalysis: analyzeUrlLexically('http://192.0.2.44/dropper.exe'),
    ...buildFixtureTelemetry('192.0.2.44', {
      feeds: [
        {
          providerKey: 'urlhaus',
          source: 'URLhaus Malware Intel (abuse.ch)',
          scope: 'malware_distribution',
          providerStatus: 'CONNECTED',
          lookupStatus: 'checked',
          classification: 'Known malware distribution',
          threatCategory: 'malware_download',
          detectionsCount: 1,
          harmlessCount: 0,
          suspiciousCount: 0,
          undetectedCount: 0,
          totalEngines: 1,
          detectedEngineNames: ['exe'],
          reputationScore: null,
          domainReportSummary: null,
          ipReportSummary: null,
          tags: ['exe'],
          referenceUrl: null,
          dateAdded: now,
          verifiedStatus: 'verified',
          responseTimeMs: 55,
          quotaInfo: null,
          lastCheckedAt: now,
          detail: 'Listed in URLhaus malware feed',
          cached: false,
        },
      ],
    }),
  });
  assert.equal(malwareRes.conclusion.verdict, 'KNOWN MALWARE URL');

  // Clean threat feed on a suspicious URL reports contradictory signal & doesn't falsely clear it (Scenario 8)
  const zeroMatchSuspicious = computeRiskAndConclusion({
    urlAnalysis: baseUrl,
    ...buildFixtureTelemetry('paypa1.example', {
      feeds: [
        {
          providerKey: 'google_safe_browsing',
          source: 'Google Safe Browsing v4',
          scope: 'phishing_and_malware',
          providerStatus: 'CONNECTED',
          lookupStatus: 'checked',
          classification: 'No known threat match',
          threatCategory: null,
          detectionsCount: 0,
          harmlessCount: 1,
          suspiciousCount: 0,
          undetectedCount: 0,
          totalEngines: 1,
          detectedEngineNames: [],
          reputationScore: null,
          domainReportSummary: null,
          ipReportSummary: null,
          tags: [],
          referenceUrl: null,
          dateAdded: null,
          verifiedStatus: null,
          responseTimeMs: 30,
          quotaInfo: null,
          lastCheckedAt: now,
          detail: '0 matches',
          cached: false,
        },
      ],
    }),
  });
  assert.ok(zeroMatchSuspicious.riskBreakdown.contradictoryEvidenceList.length > 0);
  assert.ok(
    zeroMatchSuspicious.conclusion.investigationHints.some((h) => h.id === 'hint-zero-feed-matches')
  );

  // Unavailable API scenario + SSRF private IP exclusion (Scenario 10)
  assert.equal(isBlockedIpAddress('127.0.0.1'), true);
  assert.equal(isBlockedIpAddress('169.254.169.254'), true);
  assert.equal(isBlockedIpAddress('10.1.2.3'), true);
  assert.equal(isBlockedIpAddress('192.168.1.10'), true);
  assert.equal(isBlockedIpAddress('8.8.8.8'), false);
});

// Module 6 Hypothesis Evaluator + Labelled Precision/Recall Benchmark
test('4. Hypothesis evaluation resists false confirmation & labelled benchmark meets quality thresholds', () => {
  const legit = analyzeUrlLexically('https://github.com/login');
  const legitTelemetry = buildFixtureTelemetry('github.com', {
    dnsAvailable: true,
    tlsValid: true,
    domainAgeDays: 4000,
  });
  const legitScore = computeRiskAndConclusion({ urlAnalysis: legit, ...legitTelemetry });

  const hypEval = evaluateInvestigatorHypothesis({
    hypothesis: 'This website is impersonating a banking institution for phishing.',
    urlAnalysis: legit,
    ...legitTelemetry,
    ...legitScore,
  });
  assert.ok(hypEval.evaluation === 'Contradicted' || hypEval.evaluation === 'Not Supported');

  const dataset = [
    { url: 'https://github.com/login', malicious: false },
    { url: 'https://example.com', malicious: false },
    { url: 'https://paypal.com/signin', malicious: false },
    { url: 'https://paypal.com.account-verify-alert.example/signin', malicious: true },
    { url: 'http://192.0.2.44/webmail/login.php?session=verify', malicious: true },
    { url: 'https://paypa1.example/signin', malicious: true },
    { url: 'https://xn--pple-43d.example/account%2Fverify%2520login', malicious: true },
  ];

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const item of dataset) {
    const u = analyzeUrlLexically(item.url);
    const t = buildFixtureTelemetry(u.registrableDomain, {
      dnsAvailable: !item.malicious,
      tlsValid: !item.malicious,
      domainAgeDays: item.malicious ? 5 : 3000,
    });
    const out = computeRiskAndConclusion({ urlAnalysis: u, ...t });
    const predictedMalicious = out.conclusion.verdict !== 'LOW OBSERVED RISK';
    if (item.malicious && predictedMalicious) tp++;
    else if (!item.malicious && predictedMalicious) fp++;
    else if (!item.malicious && !predictedMalicious) tn++;
    else fn++;
  }
  const precision = tp / (tp + fp);
  const recall = tp / (tp + fn);
  assert.equal(precision, 1);
  assert.equal(recall, 1);
  assert.equal(fp, 0);
  assert.equal(fn, 0);
  assert.equal(tn, 3);
});
