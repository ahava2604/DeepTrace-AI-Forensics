import type {
  AiPhishingAssessment,
  ConfidenceBreakdown,
  DomainIntelligenceReport,
  InvestigationHintItem,
  RiskCategoryLabel,
  RiskContributionItem,
  RiskScoringResult,
  SecurityVerdictCategory,
  StructuredSecurityConclusion,
  SupportingEvidenceItem,
  ThreatIntelReport,
  UrlLexicalAnalysis,
  WebsiteInspectionReport,
} from '../types/phishing.ts';

export interface ScoringThresholdsConfig {
  veryLowMax: number;
  lowMax: number;
  moderateMax: number;
  highMax: number;
}

export const DEFAULT_SCORING_THRESHOLDS: ScoringThresholdsConfig = {
  veryLowMax: 19,
  lowMax: 39,
  moderateMax: 59,
  highMax: 79,
};

export function computeRiskAndConclusion(params: {
  urlAnalysis: UrlLexicalAnalysis;
  domainIntel: DomainIntelligenceReport;
  threatIntel: ThreatIntelReport;
  inspection: WebsiteInspectionReport;
  aiSummary?: AiPhishingAssessment;
  thresholds?: ScoringThresholdsConfig;
}): {
  riskBreakdown: RiskScoringResult;
  conclusion: StructuredSecurityConclusion;
} {
  const {
    urlAnalysis,
    domainIntel,
    threatIntel,
    inspection,
    aiSummary,
    thresholds = DEFAULT_SCORING_THRESHOLDS,
  } = params;
  const now = new Date().toISOString();

  const contributions: RiskContributionItem[] = [];
  const strongestIndicators: string[] = [];
  const supportingEvidenceList: string[] = [];
  const contradictoryEvidenceList: string[] = [];
  const positiveObservations: string[] = [];
  const suspiciousIndicators: string[] = [];
  const missingInformation: string[] = [];

  const supportingEvidence: SupportingEvidenceItem[] = [];
  const contradictoryEvidence: SupportingEvidenceItem[] = [];

  let activeModuleCount = 1; // Layer 1 & 5 always run
  const totalPossibleChecks = 5; // Lexical, Threat Feeds, DNS/RDAP/IP, TLS, Live Web Inspection

  // =========================================================================
  // LAYER 4: THREAT INTELLIGENCE CORRELATION (deduplicated primary + corroboration)
  // =========================================================================
  const phishingMatches = threatIntel.sources.filter(
    (s) => s.classification === 'Confirmed phishing match'
  );
  const malwareMatches = threatIntel.sources.filter(
    (s) => s.classification === 'Known malware distribution'
  );
  const suspiciousRepSources = threatIntel.sources.filter(
    (s) =>
      s.classification === 'Suspicious reputation indicator' ||
      s.classification === 'Unverified community report'
  );
  const cleanCheckedSources = threatIntel.sources.filter(
    (s) => s.classification === 'No known threat match'
  );
  const checkedSources = threatIntel.sources.filter((s) => s.lookupStatus === 'checked');
  const unconfiguredOrErrored = threatIntel.sources.filter(
    (s) => s.lookupStatus !== 'checked' && s.lookupStatus !== 'not_checked'
  );

  if (checkedSources.length > 0) activeModuleCount++;
  if (unconfiguredOrErrored.length > 0) {
    missingInformation.push(
      `Threat feeds not queried or errored: ${unconfiguredOrErrored
        .map((s) => `${s.source} (${s.providerStatus})`)
        .join(', ')}`
    );
  }

  const confirmedThreatCount = phishingMatches.length + malwareMatches.length;
  if (confirmedThreatCount > 0) {
    // Primary confirmed match = +48, independent corroborating feed = +12 (no blind double-counting)
    const primarySource = phishingMatches[0] ?? malwareMatches[0];
    const extraIndependentCount = confirmedThreatCount - 1;
    const pts = Math.min(68, 48 + extraIndependentCount * 12);

    const matchNames = [...phishingMatches, ...malwareMatches].map((s) => s.source).join(', ');
    contributions.push({
      id: 'rule-threat-confirmed',
      evidenceId: 'EV-THREAT-CONFIRMED',
      category: 'Threat Intelligence',
      rule:
        phishingMatches.length > 0
          ? 'Confirmed Phishing Feed Match'
          : 'Known Malware Distribution Match',
      points: pts,
      maxPoints: 68,
      weight: 1.0,
      reliability: 'high',
      severity: 'critical',
      deduplicatedFrom:
        extraIndependentCount > 0
          ? `Base match (${primarySource.source}: +48) + ${extraIndependentCount} independent corroboration (+${extraIndependentCount * 12})`
          : undefined,
      explanation: `Confirmed match from ${matchNames}.`,
    });
    strongestIndicators.push(`Confirmed threat feed hit: ${matchNames}`);
    supportingEvidenceList.push(`${matchNames} reported confirmed threat match.`);
    suspiciousIndicators.push(`Confirmed threat intelligence match (${matchNames}).`);

    supportingEvidence.push({
      id: 'EV-THREAT-CONFIRMED',
      title: `Confirmed Threat Feed Match (${confirmedThreatCount} provider(s))`,
      description: `Verified match from: ${matchNames}.`,
      source: matchNames,
      severity: 'critical',
      polarity: 'supporting',
      analysisStatus: 'verified',
      timestamp: primarySource.lastCheckedAt,
      technicalDetails: [...phishingMatches, ...malwareMatches]
        .map((s) => `${s.source}: ${s.detail} [Category: ${s.threatCategory ?? 'N/A'}]`)
        .join('\n'),
    });
  }

  if (suspiciousRepSources.length > 0) {
    const pts = Math.min(18, 10 + (suspiciousRepSources.length - 1) * 5);
    const names = suspiciousRepSources.map((s) => s.source).join(', ');
    contributions.push({
      id: 'rule-threat-reputation',
      evidenceId: 'EV-THREAT-REP',
      category: 'Threat Intelligence',
      rule: 'Suspicious / Unverified Threat Feed Signal',
      points: pts,
      maxPoints: 18,
      weight: 0.65,
      reliability: 'medium',
      severity: 'medium',
      explanation: `Supporting reputation or unverified community indicator from ${names}.`,
    });
    supportingEvidenceList.push(`Supporting reputation indicator from ${names}.`);
    suspiciousIndicators.push(`Supporting reputation signal from ${names}.`);
    supportingEvidence.push({
      id: 'EV-THREAT-REP',
      title: `Supporting Reputation / Unverified Reports (${names})`,
      description: suspiciousRepSources.map((s) => s.detail).join(' '),
      source: names,
      severity: 'medium',
      polarity: 'supporting',
      analysisStatus: 'heuristic',
      timestamp: now,
      technicalDetails: suspiciousRepSources.map((s) => `${s.source}: ${s.detail}`).join('\n'),
    });
  }

  if (cleanCheckedSources.length > 0) {
    const cleanNames = cleanCheckedSources.map((s) => s.source).join(', ');
    positiveObservations.push(
      `${cleanCheckedSources.length} checked feed(s) reported no known threat match (${cleanNames}).`
    );
    if (confirmedThreatCount > 0 || urlAnalysis.indicators.some((i) => i.polarity === 'suspicious')) {
      contradictoryEvidenceList.push(
        `No known threat match reported by ${cleanNames}, contrasting with other suspicious signals.`
      );
      contradictoryEvidence.push({
        id: 'EV-THREAT-CLEAN-CONTRA',
        title: `Clean Lookup on ${cleanCheckedSources.length} Feed(s)`,
        description: `${cleanNames} returned no known match at check time (zero-day or unlisted phishing sites frequently return 0 matches initially).`,
        source: cleanNames,
        severity: 'info',
        polarity: 'contradictory',
        analysisStatus: 'verified',
        timestamp: now,
        technicalDetails: cleanCheckedSources.map((s) => `${s.source}: ${s.detail}`).join('\n'),
      });
    } else {
      contradictoryEvidenceList.push(`Clean reputation confirmed by ${cleanNames}.`);
    }
  }

  // =========================================================================
  // LAYER 1 & LAYER 5: DEDUPLICATED URL LEXICAL & HEURISTIC DETECTION
  // =========================================================================
  const suspiciousLexical = urlAnalysis.indicators.filter((i) => i.polarity === 'suspicious');
  const officialBrandSignal = urlAnalysis.indicators.find((i) => i.polarity === 'negative_evidence');

  // Group by evidenceGroup so duplicate rules in the same group don't inflate score
  const groupBest = new Map<string, (typeof suspiciousLexical)[number]>();
  for (const ind of suspiciousLexical) {
    const rank = (s: string) => (s === 'critical' ? 4 : s === 'high' ? 3 : s === 'medium' ? 2 : 1);
    const existing = groupBest.get(ind.evidenceGroup);
    if (!existing || rank(ind.severity) > rank(existing.severity)) {
      groupBest.set(ind.evidenceGroup, ind);
    }
  }

  let lexicalTotalPts = 0;
  for (const [group, best] of groupBest.entries()) {
    const pts =
      group === 'brand_impersonation'
        ? 26
        : group === 'ip_host_literal'
          ? 24
          : group === 'credential_lure_path'
            ? 18
            : group === 'url_obfuscation'
              ? best.severity === 'high'
                ? 20
                : 12
              : best.severity === 'medium'
                ? 10
                : 6;
    lexicalTotalPts += pts;
    suspiciousIndicators.push(`${best.title}: ${best.description}`);
    if (best.severity === 'high' || best.severity === 'critical') {
      strongestIndicators.push(best.title);
    }
    supportingEvidenceList.push(`${best.title} (${best.source})`);
    supportingEvidence.push({
      id: `EV-LEX-${group.toUpperCase()}`,
      title: best.title,
      description: best.description,
      source: best.source,
      severity: best.severity,
      polarity: 'supporting',
      analysisStatus: 'heuristic',
      timestamp: now,
      technicalDetails: `Layer: ${best.layer} | Group: ${group} | Value: ${best.matchedValue ?? 'N/A'}`,
    });
  }

  lexicalTotalPts = Math.min(48, lexicalTotalPts);
  if (lexicalTotalPts > 0) {
    contributions.push({
      id: 'rule-lexical-heuristics',
      evidenceId: 'EV-LEX-SUMMARY',
      category: 'URL & Heuristics',
      rule: `Deduplicated URL Structural & Impersonation Signals (${groupBest.size} independent group(s))`,
      points: lexicalTotalPts,
      maxPoints: 48,
      weight: 0.9,
      reliability: 'high',
      severity: lexicalTotalPts >= 32 ? 'high' : lexicalTotalPts >= 16 ? 'medium' : 'low',
      deduplicatedFrom:
        suspiciousLexical.length > groupBest.size
          ? `Suppressed ${suspiciousLexical.length - groupBest.size} overlapping sub-indicator(s)`
          : undefined,
      explanation: Array.from(groupBest.values())
        .map((v) => v.title)
        .join('; '),
    });
  } else {
    positiveObservations.push(
      'No typosquatting, Punycode homographs, raw IP literals, or URL encoding obfuscation detected.'
    );
  }

  // Negative evidence: official canonical brand match
  if (officialBrandSignal) {
    positiveObservations.push(officialBrandSignal.description);
    contradictoryEvidenceList.push(
      `Host "${urlAnalysis.registrableDomain}" matches verified canonical brand domain.`
    );
    contradictoryEvidence.push({
      id: 'EV-BRAND-OFFICIAL',
      title: officialBrandSignal.title,
      description: officialBrandSignal.description,
      source: officialBrandSignal.source,
      severity: 'info',
      polarity: 'contradictory',
      analysisStatus: 'verified',
      timestamp: now,
      technicalDetails: `Registrable domain: ${urlAnalysis.registrableDomain}`,
    });
  }

  // =========================================================================
  // LAYER 2: DOMAIN, DNS, RDAP, TLS & PUBLIC IP REPUTATION
  // =========================================================================
  let domainPts = 0;
  if (domainIntel.dnsStatus === 'available' || domainIntel.rdapStatus === 'available') {
    activeModuleCount++;
  } else {
    missingInformation.push('DNS resolution and RDAP registration records unavailable');
  }

  if (domainIntel.rdapStatus === 'unavailable') {
    missingInformation.push('Domain registration date / age (RDAP) unavailable');
  } else if (domainIntel.domainAgeDays !== null) {
    if (domainIntel.domainAgeDays < 14) {
      domainPts += 14;
      suspiciousIndicators.push(
        `Domain registered ${domainIntel.domainAgeDays} day(s) ago (supporting indicator; age alone does not prove malice).`
      );
      supportingEvidenceList.push(`Newly registered domain (${domainIntel.domainAgeDays}d old).`);
    } else if (domainIntel.domainAgeDays < 60) {
      domainPts += 7;
      suspiciousIndicators.push(`Domain registered ${domainIntel.domainAgeDays} days ago.`);
    } else if (domainIntel.domainAgeDays >= 365) {
      positiveObservations.push(
        `Established domain registration age (${domainIntel.domainAgeDays} days, registered ${domainIntel.registeredAt?.slice(0, 10) ?? 'N/A'}).`
      );
      contradictoryEvidenceList.push(
        `Long-lived domain age (${domainIntel.domainAgeDays} days) reduces likelihood of disposable phishing kit.`
      );
      contradictoryEvidence.push({
        id: 'EV-DOMAIN-AGE-EST',
        title: `Established Domain Registration (${domainIntel.domainAgeDays} days)`,
        description: `RDAP records show domain registered on ${domainIntel.registeredAt?.slice(0, 10) ?? 'N/A'} via ${domainIntel.registrar ?? 'registrar'}.`,
        source: 'RDAP Registration Registry',
        severity: 'info',
        polarity: 'contradictory',
        analysisStatus: 'verified',
        timestamp: now,
        technicalDetails: `Registered: ${domainIntel.registeredAt ?? 'N/A'} | Expires: ${domainIntel.expiresAt ?? 'N/A'} | Registrar: ${domainIntel.registrar ?? 'N/A'}`,
      });
    }
  }

  if (domainIntel.tlsStatus !== 'unavailable') {
    activeModuleCount++;
  } else {
    missingInformation.push('TLS certificate inspection unavailable');
  }

  if (domainIntel.tlsStatus === 'invalid') {
    domainPts += 12;
    suspiciousIndicators.push(`TLS certificate invalid (${domainIntel.tlsError ?? 'untrusted'}).`);
    supportingEvidenceList.push('Invalid TLS certificate.');
  } else if (domainIntel.tlsStatus === 'valid') {
    positiveObservations.push(
      `Valid TLS certificate (${domainIntel.tlsIssuer ?? 'trusted CA'}) — proves encryption only, not domain legitimacy.`
    );
  }

  if (domainIntel.abuseIpDb.lookupStatus === 'checked' && domainIntel.abuseIpDb.abuseConfidenceScore !== null) {
    if (domainIntel.abuseIpDb.abuseConfidenceScore >= 50) {
      domainPts += 10;
      suspiciousIndicators.push(
        `Public host IP ${domainIntel.abuseIpDb.ipAddress} has ${domainIntel.abuseIpDb.abuseConfidenceScore}% AbuseIPDB confidence (${domainIntel.abuseIpDb.totalReports ?? 0} reports).`
      );
      supportingEvidence.push({
        id: 'EV-ABUSEIPDB',
        title: `Elevated Host IP Abuse Score (${domainIntel.abuseIpDb.abuseConfidenceScore}%)`,
        description: domainIntel.abuseIpDb.detail,
        source: 'AbuseIPDB API v2',
        severity: 'medium',
        polarity: 'supporting',
        analysisStatus: 'verified',
        timestamp: now,
        technicalDetails: `IP: ${domainIntel.abuseIpDb.ipAddress} | ISP: ${domainIntel.abuseIpDb.isp ?? 'N/A'} | Usage: ${domainIntel.abuseIpDb.usageType ?? 'N/A'}`,
      });
    }
  }

  domainPts = Math.min(26, domainPts);
  if (domainPts > 0) {
    contributions.push({
      id: 'rule-domain-ip-tls',
      evidenceId: 'EV-DOMAIN-RISK',
      category: 'Domain & Infrastructure',
      rule: 'Domain Age, TLS Validity & Host IP Signals',
      points: domainPts,
      maxPoints: 26,
      weight: 0.75,
      reliability: 'medium',
      severity: domainPts >= 16 ? 'high' : 'medium',
      explanation: 'Risk points from young registration age, invalid TLS, or elevated public IP abuse history.',
    });
  }

  // =========================================================================
  // LAYER 3: WEBSITE BEHAVIOUR & REDIRECT INSPECTION
  // =========================================================================
  let behaviourPts = 0;
  if (inspection.status === 'inspected') {
    activeModuleCount++;
    if (inspection.domainChangedDuringRedirect) {
      behaviourPts += 14;
      const msg = `Redirect chain crossed domains to "${inspection.finalDomain ?? 'external host'}".`;
      suspiciousIndicators.push(msg);
      strongestIndicators.push('Cross-domain HTTP redirect transition');
      supportingEvidenceList.push(msg);
    }
    if (inspection.externalFormActionDomain) {
      behaviourPts += 20;
      const msg = `HTML form submits credentials/data externally to "${inspection.externalFormActionDomain}".`;
      suspiciousIndicators.push(msg);
      strongestIndicators.push('External form credential submission target');
      supportingEvidenceList.push(msg);
    }
    if (inspection.hasPasswordField && inspection.impersonatedBrandSignals.length > 0) {
      behaviourPts += 18;
      const msg = `Password input paired with non-official brand cues: ${inspection.impersonatedBrandSignals.join(', ')}.`;
      suspiciousIndicators.push(msg);
      strongestIndicators.push(`Password form impersonating ${inspection.impersonatedBrandSignals.join(', ')}`);
      supportingEvidenceList.push(msg);
    }
    if (inspection.suspiciousScriptIndicators.length > 0) {
      behaviourPts += 8;
      suspiciousIndicators.push(`Suspicious script/DOM cues: ${inspection.suspiciousScriptIndicators.join(', ')}.`);
    }
  } else if (inspection.status === 'blocked_ssrf') {
    behaviourPts += 20;
    suspiciousIndicators.push(
      inspection.reasonIfUnavailable ||
        'Target resolved to restricted/private network space and was blocked by SSRF guard.'
    );
    strongestIndicators.push('SSRF restricted internal IP resolution');
  } else {
    missingInformation.push(
      `Live webpage inspection unavailable (${inspection.reasonIfUnavailable || 'host unreachable'})`
    );
  }

  behaviourPts = Math.min(34, behaviourPts);
  if (behaviourPts > 0) {
    contributions.push({
      id: 'rule-web-behaviour',
      evidenceId: 'EV-WEB-BEHAVIOUR',
      category: 'Website Behaviour',
      rule: 'Redirects, Credential Forms & Brand Impersonation HTML',
      points: behaviourPts,
      maxPoints: 34,
      weight: 0.95,
      reliability: 'high',
      severity: behaviourPts >= 20 ? 'high' : 'medium',
      explanation: 'Cross-domain redirect hops, external form actions, or password lures detected safely.',
    });
    supportingEvidence.push({
      id: 'EV-WEB-BEHAVIOUR',
      title: 'Website Behaviour & Redirect Indicators',
      description: `Inspected ${inspection.redirectChain.length} hop(s); final domain: ${inspection.finalDomain ?? 'N/A'}.`,
      source: 'Isolated SSRF-Safe HTTP Inspector',
      severity: behaviourPts >= 20 ? 'high' : 'medium',
      polarity: 'supporting',
      analysisStatus: 'verified',
      timestamp: now,
      technicalDetails: `Title: ${inspection.pageTitle ?? 'N/A'} | Password Field: ${inspection.hasPasswordField} | External Form: ${inspection.externalFormActionDomain ?? 'None'} | Brand Signals: ${inspection.impersonatedBrandSignals.join(', ') || 'None'}`,
    });
  } else if (inspection.status === 'inspected') {
    positiveObservations.push('Read-only page inspection detected no cross-domain redirects or external password forms.');
  }

  // =========================================================================
  // NEGATIVE EVIDENCE CORROBORATION OFFSET (NEVER BLINDLY OVERRIDES FEED HITS)
  // =========================================================================
  let negativeOffset = 0;
  if (confirmedThreatCount === 0) {
    if (officialBrandSignal && domainIntel.tlsStatus === 'valid') {
      negativeOffset -= 12;
      contributions.push({
        id: 'rule-negative-ownership',
        evidenceId: 'EV-BRAND-OFFICIAL',
        category: 'Negative Evidence',
        rule: 'Official Domain Identity & Valid TLS',
        points: -12,
        maxPoints: 0,
        weight: 0.8,
        reliability: 'high',
        severity: 'positive',
        explanation: 'Recognized canonical brand hostname backed by valid TLS mitigates minor query/length signals.',
      });
    } else if (
      domainIntel.domainAgeDays !== null &&
      domainIntel.domainAgeDays >= 730 &&
      cleanCheckedSources.length >= 1 &&
      lexicalTotalPts <= 12
    ) {
      negativeOffset -= 8;
      contributions.push({
        id: 'rule-negative-maturity',
        evidenceId: 'EV-DOMAIN-AGE-EST',
        category: 'Negative Evidence',
        rule: 'Established Domain Maturity & Clean Threat Lookups',
        points: -8,
        maxPoints: 0,
        weight: 0.6,
        reliability: 'medium',
        severity: 'positive',
        explanation: `Domain age (${domainIntel.domainAgeDays}d) and clean threat feed check(s) lower risk of transient phishing infrastructure.`,
      });
    }
  }
  void negativeOffset;

  const rawSum = contributions.reduce((acc, c) => acc + c.points, 0);
  const overallScore = Math.max(0, Math.min(100, rawSum));

  const riskCategory: RiskCategoryLabel =
    overallScore <= thresholds.veryLowMax
      ? 'Very Low Observed Risk'
      : overallScore <= thresholds.lowMax
        ? 'Low Risk'
        : overallScore <= thresholds.moderateMax
          ? 'Moderate Risk'
          : overallScore <= thresholds.highMax
            ? 'High Risk'
            : 'Critical Risk';

  // =========================================================================
  // SEPARATE CONFIDENCE METRIC & EXPLANATION
  // =========================================================================
  const coveragePct = Math.round((activeModuleCount / totalPossibleChecks) * 100);
  const confidenceScore = Math.max(
    25,
    Math.min(
      96,
      Math.round(coveragePct * 0.72 + (checkedSources.length > 0 ? 18 : 0) + (confirmedThreatCount > 0 || groupBest.size >= 2 ? 10 : 0))
    )
  );
  const confidenceLevel: ConfidenceBreakdown['level'] =
    confidenceScore >= 75 ? 'High' : confidenceScore >= 50 ? 'Moderate' : 'Limited';

  const confidenceBreakdown: ConfidenceBreakdown = {
    score: confidenceScore,
    level: confidenceLevel,
    evidenceStrength:
      confirmedThreatCount > 0
        ? 'High — corroborated by external threat intelligence match.'
        : groupBest.size >= 2 || behaviourPts >= 20
          ? 'Strong — multiple independent technical/heuristic indicator groups triggered.'
          : groupBest.size === 1
            ? 'Moderate — single technical heuristic group observed.'
            : activeModuleCount >= 3
              ? 'Adequate — multiple infrastructure checks returned clean telemetry.'
              : 'Limited — relying primarily on lexical URL analysis.',
    sourceCoverage: `${activeModuleCount} of ${totalPossibleChecks} analysis layers completed (${checkedSources.length} threat feed(s) queried).`,
    corroborationLevel:
      confirmedThreatCount >= 2 || (confirmedThreatCount >= 1 && groupBest.size >= 1)
        ? 'Multi-source corroborated'
        : groupBest.size >= 2
          ? 'Multi-layer heuristic corroborated'
          : 'Single-layer or partial corroboration',
    limitations: [
      ...missingInformation,
      'Confidence measures telemetry coverage and corroboration—never absolute proof of safety or malicious intent.',
    ],
  };

  // =========================================================================
  // 6 EVIDENCE-BASED VERDICT CATEGORIES (NEVER UNIVERSAL INCONCLUSIVE)
  // =========================================================================
  const independentSuspiciousGroups =
    groupBest.size +
    (domainPts > 0 ? 1 : 0) +
    (behaviourPts > 0 ? 1 : 0) +
    (suspiciousRepSources.length > 0 ? 1 : 0);

  let verdict: SecurityVerdictCategory;
  if (phishingMatches.length > 0) {
    verdict = 'CONFIRMED PHISHING MATCH';
  } else if (malwareMatches.length > 0) {
    verdict = 'KNOWN MALWARE URL';
  } else if (
    independentSuspiciousGroups >= 2 &&
    (overallScore >= 45 || strongestIndicators.length >= 2)
  ) {
    verdict = 'HIGH-RISK / STRONGLY SUSPICIOUS';
  } else if (overallScore >= 20 || independentSuspiciousGroups >= 1) {
    verdict = 'SUSPICIOUS';
  } else if (activeModuleCount >= 2 && overallScore <= 19) {
    verdict = 'LOW OBSERVED RISK';
  } else {
    verdict = 'INCONCLUSIVE';
  }

  const recommendedAction =
    verdict === 'CONFIRMED PHISHING MATCH'
      ? 'Block immediately, purge related emails/links, and reset credentials + MFA for any exposed users.'
      : verdict === 'KNOWN MALWARE URL'
        ? 'Block network access immediately, quarantine any downloaded payloads, and run endpoint malware scans.'
        : verdict === 'HIGH-RISK / STRONGLY SUSPICIOUS'
          ? 'Do not visit or enter credentials. Escalate for blocklisting and independently verify via official bookmarked domains.'
          : verdict === 'SUSPICIOUS'
            ? 'Treat with caution until verified. Inspect domain ownership, redirect target, and page intent before trusting.'
            : verdict === 'LOW OBSERVED RISK'
              ? 'No significant phishing or malware indicators were observed in executed checks, though absence of matches is never a guarantee of safety.'
              : 'Essential telemetry could not be completed. Gather additional DNS, WHOIS/RDAP, or threat feed checks before trusting.';

  // =========================================================================
  // CONTEXT-AWARE INVESTIGATION HINTS (MODULE 6C)
  // =========================================================================
  const hints: InvestigationHintItem[] = [];
  if (
    urlAnalysis.typosquattingTarget ||
    groupBest.has('brand_impersonation') ||
    inspection.impersonatedBrandSignals.length > 0
  ) {
    const brand =
      urlAnalysis.typosquattingTarget ||
      inspection.impersonatedBrandSignals[0] ||
      'the referenced organization';
    hints.push({
      id: 'hint-brand-impersonation',
      trigger: 'Brand Similarity / Impersonation Cues',
      title: `Verify Official Ownership vs "${brand}" Lookalike`,
      priority: 'high',
      steps: [
        `Compare registrable domain "${urlAnalysis.registrableDomain}" against the official domain of ${brand}.`,
        'Inspect subdomain labels before the registrable domain for deceptive brand stuffing.',
        'Check RDAP registrar/creation date separately from the TLS certificate issuance date.',
        'Inspect redirects and check all configured phishing feeds (Google Safe Browsing, VirusTotal, PhishTank).',
      ],
    });
  }

  if (inspection.domainChangedDuringRedirect || urlAnalysis.suspiciousQueryParams.length > 0) {
    hints.push({
      id: 'hint-redirect-chain',
      trigger: 'Redirect / Cross-Domain Transition',
      title: 'Audit Full Redirect Chain & Destination Host',
      priority: 'high',
      steps: [
        'Inspect every HTTP redirect hop and confirm whether the final domain matches the expected sender.',
        'Check query parameters (`redirect=`, `next=`, `url=`) for open-redirect abuse.',
        'Preserve redirect chain evidence and timestamps before the landing kit is taken down.',
      ],
    });
  }

  if (checkedSources.length > 0 && confirmedThreatCount === 0) {
    hints.push({
      id: 'hint-zero-feed-matches',
      trigger: 'Threat Feeds Returned Zero Matches',
      title: 'Do Not Assume Safety from Clean Threat Feeds Alone',
      priority: 'medium',
      steps: [
        'Zero-day phishing pages often go live hours before community/commercial blocklists index them.',
        'Review structural URL heuristics, RDAP registration age, and live webpage form targets.',
        'Document which threat feeds were NOT CONFIGURED or ERRORED in your final case report.',
      ],
    });
  }

  if (domainIntel.abuseIpDb.abuseConfidenceScore !== null && domainIntel.abuseIpDb.abuseConfidenceScore >= 25) {
    hints.push({
      id: 'hint-ip-reputation',
      trigger: 'Elevated Host IP Abuse Reputation',
      title: 'Separate Shared Hosting Infrastructure from Website Intent',
      priority: 'medium',
      steps: [
        `Review AbuseIPDB ISP (${domainIntel.abuseIpDb.isp ?? 'unknown'}) and usage type (${domainIntel.abuseIpDb.usageType ?? 'unknown'}).`,
        'Verify whether the IP belongs to shared CDN/cloud hosting where unrelated tenants trigger reports.',
        'Do not attribute malicious intent to the website solely from shared IP reputation.',
      ],
    });
  }

  if (hints.length === 0) {
    hints.push({
      id: 'hint-standard-verification',
      trigger: 'Standard Baseline Hygiene',
      title: 'Complete Independent Destination Verification',
      priority: 'standard',
      steps: [
        'Confirm sender authenticity (SPF/DKIM/DMARC headers) if this URL arrived via email or messaging.',
        'Navigate via a trusted bookmark rather than an embedded link if authentication is required.',
      ],
    });
  }

  // Dynamic Narrative Conclusion Generator (Module 7)
  const cleanFeedNames =
    cleanCheckedSources.length > 0
      ? cleanCheckedSources.map((s) => s.source).join(', ')
      : 'None (no feeds returned clean results)';
  const findingsPhrase =
    suspiciousIndicators.length > 0
      ? suspiciousIndicators.slice(0, 3).join('; ')
      : 'no significant phishing, obfuscation, or malware indicators across executed modules';
  const strongestPhrase =
    strongestIndicators.length > 0
      ? strongestIndicators.join('; ')
      : suspiciousIndicators[0] || 'clean structural & infrastructure telemetry';
  const contraOrMissingPhrase =
    contradictoryEvidenceList.length > 0 || missingInformation.length > 0
      ? [...contradictoryEvidenceList.slice(0, 2), ...missingInformation.slice(0, 2)].join('; ')
      : 'no major contradictory signals or missing local checks';

  const narrativeConclusion = [
    `Based on the available URL structural analysis, domain inspection, threat intelligence lookups, and technical indicators, ${urlAnalysis.registrableDomain} exhibits ${findingsPhrase}.`,
    `The strongest supporting evidence includes: ${strongestPhrase}.`,
    `The following checks returned no known threat matches: ${cleanFeedNames}.`,
    `The investigation also identified: ${contraOrMissingPhrase}.`,
    `Recommended next steps are: ${recommendedAction}`,
    `This assessment reflects the available evidence at the time of analysis (${now}) and is not a definitive legal determination.`,
  ].join(' ');

  const investigationSummary = `Analysed ${urlAnalysis.normalizedUrl} (${urlAnalysis.registrableDomain}) — Risk Score: ${overallScore}/100 (${riskCategory}) · Verdict: ${verdict} · Coverage Confidence: ${confidenceScore}% (${confidenceLevel}).`;

  const recommendations = new Set<string>([recommendedAction]);
  for (const h of hints) {
    if (h.steps[0]) recommendations.add(h.steps[0]);
  }
  for (const r of aiSummary?.recommendations ?? []) {
    if (r.trim()) recommendations.add(r.trim());
  }

  const riskBreakdown: RiskScoringResult = {
    overallScore,
    riskCategory,
    confidencePercent: confidenceScore,
    confidenceBreakdown,
    contributions,
    strongestIndicators,
    supportingEvidenceList,
    contradictoryEvidenceList,
    positiveObservations,
    suspiciousIndicators,
    missingInformation,
    recommendedAction,
  };

  if (aiSummary && aiSummary.status === 'available') {
    supportingEvidence.push({
      id: 'EV-AI-BRIEF',
      title: `AI Analytical Synthesis (${aiSummary.model})`,
      description: aiSummary.summary,
      source: 'Gemini Reasoning Layer (Non-Proof)',
      severity: overallScore >= 60 ? 'medium' : 'info',
      polarity: 'contextual',
      analysisStatus: 'heuristic',
      timestamp: aiSummary.analyzedAt,
      technicalDetails: `${aiSummary.impersonationAssessment}\n${aiSummary.indicatorRelationships}`,
    });
  }

  const conclusion: StructuredSecurityConclusion = {
    verdict,
    investigationSummary,
    narrativeConclusion,
    supportingEvidence,
    contradictoryEvidence,
    investigationHints: hints,
    recommendations: Array.from(recommendations),
    limitationsAndUnavailableChecks: [
      ...missingInformation,
      'Heuristic risk scores and AI interpretations are decision-support signals, never definitive legal proof.',
      'HTTPS/TLS certificate validity proves encrypted transport only and does not establish domain ownership legitimacy.',
    ],
  };

  return { riskBreakdown, conclusion };
}
