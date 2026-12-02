import type {
  DomainIntelligenceReport,
  HypothesisEvaluationResult,
  HypothesisEvaluationStatus,
  RiskScoringResult,
  StructuredSecurityConclusion,
  ThreatIntelReport,
  UrlLexicalAnalysis,
  WebsiteInspectionReport,
} from '../types/phishing.ts';

export function evaluateInvestigatorHypothesis(params: {
  hypothesis: string;
  urlAnalysis: UrlLexicalAnalysis;
  domainIntel: DomainIntelligenceReport;
  threatIntel: ThreatIntelReport;
  inspection: WebsiteInspectionReport;
  riskBreakdown: RiskScoringResult;
  conclusion: StructuredSecurityConclusion;
}): HypothesisEvaluationResult {
  const {
    hypothesis,
    urlAnalysis,
    domainIntel,
    threatIntel,
    inspection,
    riskBreakdown,
    conclusion,
  } = params;

  const hLower = hypothesis.toLowerCase();
  const now = new Date().toISOString();

  const supporting: HypothesisEvaluationResult['supportingEvidence'] = [];
  const contradictory: HypothesisEvaluationResult['contradictoryEvidence'] = [];
  const missing: string[] = [...riskBreakdown.missingInformation];
  const guidance: string[] = [];

  // Map topic focus from hypothesis text
  const asksImpersonationOrBank =
    /bank|impersonat|brand|lookalike|typosquat|spoof|paypal|microsoft|apple|google|chase/.test(
      hLower
    );
  const asksRedirect = /redirect|forward|jump|destination|bounce/.test(hLower);
  const asksCredentials = /credential|login|password|harvest|signin|form/.test(hLower);
  const asksMalware = /malware|payload|trojan|download|exploit|virus/.test(hLower);
  const asksSafe = /safe|legitimate|benign|authentic|official/.test(hLower);

  // Collect matching evidence
  for (const ev of conclusion.supportingEvidence) {
    if (ev.id === 'EV-AI-BRIEF') continue;
    supporting.push({
      evidenceId: ev.id,
      title: ev.title,
      source: ev.source,
      detail: ev.description,
    });
  }
  for (const cev of conclusion.contradictoryEvidence) {
    contradictory.push({
      evidenceId: cev.id,
      title: cev.title,
      source: cev.source,
      detail: cev.description,
    });
  }

  let evaluation: HypothesisEvaluationStatus;

  if (asksSafe) {
    // Investigator suspects site is safe
    if (
      threatIntel.confirmedPhishingMatches > 0 ||
      threatIntel.knownMalwareMatches > 0 ||
      riskBreakdown.overallScore >= 40
    ) {
      evaluation = 'Contradicted';
      guidance.push(
        'Available technical findings strongly contradict safety assumptions. Block or avoid interaction.'
      );
    } else if (
      riskBreakdown.overallScore <= 19 &&
      riskBreakdown.confidenceBreakdown.level !== 'Limited' &&
      supporting.length === 0
    ) {
      evaluation = 'Supported';
      guidance.push(
        'Executed checks found no malicious indicators, though verify sender context independently.'
      );
    } else {
      evaluation = 'Requires Further Verification';
      guidance.push(
        'Missing external checks or minor anomalies prevent confirming safety from telemetry alone.'
      );
    }
  } else if (asksMalware) {
    if (threatIntel.knownMalwareMatches > 0) {
      evaluation = 'Supported';
      guidance.push('Confirmed malware distribution match found; isolate any endpoints that accessed this URL.');
    } else if (inspection.suspiciousScriptIndicators.length > 0 || riskBreakdown.overallScore >= 40) {
      evaluation = 'Partially Supported';
      guidance.push('URL shows elevated risk cues, though URLhaus/malware feeds did not confirm a payload match.');
    } else if (threatIntel.queriedInCurrentScan > 0 && riskBreakdown.overallScore < 20) {
      evaluation = 'Not Supported';
      guidance.push('Checked malware feeds and structural analysis found no malware-distribution evidence.');
    } else {
      evaluation = 'Requires Further Verification';
      guidance.push('Configure URLhaus / VirusTotal feeds to confirm or rule out malware hosting.');
    }
  } else if (asksRedirect) {
    if (inspection.domainChangedDuringRedirect || urlAnalysis.suspiciousQueryParams.some((q) => /http/i.test(q))) {
      evaluation = 'Supported';
      guidance.push('Inspect every hop in the redirect chain and confirm whether the final destination is authorized.');
    } else if (inspection.status === 'inspected' && inspection.redirectChain.length <= 1) {
      evaluation = 'Not Supported';
      guidance.push('Live SSRF-safe GET inspection observed no cross-domain HTTP redirects on initial load.');
    } else {
      evaluation = 'Requires Further Verification';
      guidance.push('HTTP inspection was unavailable or blocked; redirect behavior could not be observed live.');
    }
  } else if (asksCredentials) {
    if (inspection.externalFormActionDomain || (inspection.hasPasswordField && inspection.impersonatedBrandSignals.length > 0)) {
      evaluation = 'Supported';
      guidance.push('Preserve DOM evidence of the password form and external submission target.');
    } else if (
      urlAnalysis.indicators.some((i) => i.evidenceGroup === 'credential_lure_path') ||
      inspection.hasPasswordField
    ) {
      evaluation = 'Partially Supported';
      guidance.push('Credential-oriented path or password input detected; verify domain ownership before proceeding.');
    } else if (inspection.status === 'inspected' && !inspection.hasPasswordField && riskBreakdown.overallScore < 20) {
      evaluation = 'Not Supported';
      guidance.push('Inspected HTML contained no password input fields or external credential forms.');
    } else {
      evaluation = 'Requires Further Verification';
      guidance.push('Page content could not be fully inspected (e.g. client-rendered SPA or unreachable host).');
    }
  } else if (asksImpersonationOrBank) {
    const hasBrandCue =
      Boolean(urlAnalysis.typosquattingTarget) ||
      urlAnalysis.hasPunycodeOrUnicode ||
      inspection.impersonatedBrandSignals.length > 0 ||
      urlAnalysis.indicators.some((i) => i.evidenceGroup === 'brand_impersonation');
    const isOfficial = urlAnalysis.indicators.some((i) => i.id === 'url-official-brand-domain');

    if (isOfficial && riskBreakdown.overallScore < 20 && threatIntel.confirmedPhishingMatches === 0) {
      evaluation = 'Contradicted';
      guidance.push(
        `Registrable domain "${urlAnalysis.registrableDomain}" matches the official domain, contradicting third-party impersonation unless an open redirect is abused.`
      );
    } else if (hasBrandCue && (threatIntel.confirmedPhishingMatches > 0 || riskBreakdown.overallScore >= 40)) {
      evaluation = 'Supported';
      guidance.push(
        `Compare "${urlAnalysis.registrableDomain}" against the official institution domain and inspect RDAP registrar history.`
      );
    } else if (hasBrandCue) {
      evaluation = 'Partially Supported';
      guidance.push('Lookalike or brand-keyword signals exist, but external threat feeds have not yet confirmed abuse.');
    } else if (riskBreakdown.overallScore < 20 && riskBreakdown.confidenceBreakdown.level !== 'Limited') {
      evaluation = 'Not Supported';
      guidance.push('No lookalike typosquatting, Punycode homographs, or HTML brand mismatches were observed.');
    } else {
      evaluation = 'Requires Further Verification';
      guidance.push('Obtain additional registration/WHOIS and visual brand inspection before concluding.');
    }
  } else {
    // General phishing / malicious hypothesis
    if (threatIntel.confirmedPhishingMatches > 0 || riskBreakdown.overallScore >= 60) {
      evaluation = 'Supported';
    } else if (riskBreakdown.overallScore >= 25 || supporting.length >= 1) {
      evaluation = 'Partially Supported';
    } else if (
      riskBreakdown.overallScore <= 19 &&
      contradictory.length > 0 &&
      riskBreakdown.confidenceBreakdown.level !== 'Limited'
    ) {
      evaluation = 'Contradicted';
    } else if (riskBreakdown.overallScore <= 19 && riskBreakdown.confidenceBreakdown.level !== 'Limited') {
      evaluation = 'Not Supported';
    } else {
      evaluation = 'Requires Further Verification';
    }
  }

  for (const h of conclusion.investigationHints) {
    for (const step of h.steps.slice(0, 2)) {
      if (!guidance.includes(step)) guidance.push(step);
    }
  }

  if (domainIntel.rdapStatus === 'unavailable' && !missing.includes('RDAP domain registration record unavailable')) {
    missing.push('RDAP domain registration record unavailable');
  }

  return {
    hypothesis,
    evaluation,
    confidenceExplanation: `${riskBreakdown.confidenceBreakdown.level} coverage confidence (${riskBreakdown.confidencePercent}%): ${riskBreakdown.confidenceBreakdown.evidenceStrength}`,
    supportingEvidence: supporting,
    contradictoryEvidence: contradictory,
    missingEvidence: missing,
    investigatorGuidance: guidance.slice(0, 6),
    evaluatedAt: now,
  };
}
