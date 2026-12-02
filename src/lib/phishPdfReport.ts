import { jsPDF } from 'jspdf';
import type { PhishScanRecord } from '../types/phishing.ts';

function ensureSpace(doc: jsPDF, y: number, needed = 20): number {
  if (y + needed > 274) {
    doc.addPage();
    return 20;
  }
  return y;
}

function addHeading(doc: jsPDF, title: string, y: number): number {
  y = ensureSpace(doc, y, 16);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(0, 120, 168);
  doc.text(title.toUpperCase(), 14, y);
  doc.setDrawColor(210, 220, 235);
  doc.line(14, y + 2, 196, y + 2);
  return y + 7;
}

function addParagraph(doc: jsPDF, text: string, y: number, mono = false): number {
  doc.setFont(mono ? 'courier' : 'helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(30, 41, 59);
  const lines = doc.splitTextToSize(text, 182) as string[];
  for (const line of lines) {
    y = ensureSpace(doc, y, 6);
    doc.text(line, 14, y);
    y += 4.8;
  }
  return y + 2;
}

export function exportPhishInvestigationPdf(
  scan: PhishScanRecord,
  remarksOverride?: string,
  approvedByOverride?: string
): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const finalRemarks = (remarksOverride ?? scan.investigatorRemarks ?? '').trim();
  const hypotheses = scan.hypotheses ?? [];
  const di = scan.domainIntelJson;

  // =========================================================================
  // COVER PAGE
  // =========================================================================
  doc.setFillColor(11, 16, 32);
  doc.rect(0, 0, 210, 92, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.setTextColor(0, 212, 255);
  doc.text('PHISHGUARD AI 2.0', 16, 30);
  doc.setFontSize(14);
  doc.setTextColor(245, 247, 255);
  doc.text('DIGITAL THREAT INTELLIGENCE & FORENSIC ASSESSMENT', 16, 42);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(`Investigation / Scan ID: ${scan.scanCode}`, 16, 60);
  doc.text(`Report Generated: ${new Date().toISOString()}`, 16, 68);
  doc.text(`Analysed Domain: ${scan.domain}`, 16, 76);

  let y = 108;
  y = addHeading(doc, 'Submitted Target & Executive Summary', y);
  y = addParagraph(
    doc,
    `Submitted URL: ${scan.submittedUrl}\nNormalized URL: ${scan.normalizedUrl}\nSHA-256 (UTF-8 digest of submitted URL): ${scan.urlSha256}`,
    y,
    true
  );

  // Executive Verdict Box on Cover Page
  doc.setFillColor(241, 245, 249);
  doc.roundedRect(14, y + 2, 182, 42, 3, 3, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`FINAL VERDICT: ${scan.conclusionJson.verdict}`, 18, y + 12);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.text(
    `Risk Score: ${scan.riskScore}/100 (${scan.riskCategory})   |   Coverage Confidence: ${scan.confidencePercent}% (${scan.riskBreakdownJson.confidenceBreakdown.level})`,
    18,
    y + 21
  );
  doc.text(
    `Threat Feeds Queried: ${scan.threatIntelJson.queriedInCurrentScan}/${scan.threatIntelJson.totalProviders}   |   Matches Reported: ${scan.threatIntelJson.threatMatchesReported}`,
    18,
    y + 29
  );
  doc.text(
    `Approval Status: ${approvedByOverride || scan.reviewedBy ? `Reviewed by ${approvedByOverride ?? scan.reviewedBy}` : 'Pending Investigator Sign-Off'}`,
    18,
    y + 37
  );

  // =========================================================================
  // PAGE 2+: TECHNICAL ANALYSIS
  // =========================================================================
  doc.addPage();
  y = 20;

  y = addHeading(doc, '1. URL Structural & Lexical Analysis', y);
  y = addParagraph(
    doc,
    `Protocol: ${scan.urlAnalysisJson.protocol} | Hostname: ${scan.urlAnalysisJson.hostname} | Registrable Domain: ${scan.urlAnalysisJson.registrableDomain}\nLength: ${scan.urlAnalysisJson.urlLength} chars | Subdomains: ${scan.urlAnalysisJson.subdomainCount} | IP Literal: ${scan.urlAnalysisJson.isIpAddress} | Punycode/IDN: ${scan.urlAnalysisJson.hasPunycodeOrUnicode} | Encoding Tricks: ${scan.urlAnalysisJson.hasUrlEncodingTricks}`,
    y
  );

  y = addHeading(doc, '2. Domain, DNS, TLS & Public IP Intelligence', y);
  y = addParagraph(
    doc,
    `RDAP Registration: ${di.rdapStatus} | Registered: ${di.registeredAt ?? 'Unavailable'} | Age: ${di.domainAgeDays !== null ? `${di.domainAgeDays} days` : 'Unavailable'} | Registrar: ${di.registrar ?? 'Unavailable'}\nDNS A Records: ${di.aRecords.join(', ') || 'None'} | NS: ${di.nameservers.join(', ') || 'Unavailable'} | SPF: ${di.txtHasSpf}\nTLS Certificate: ${di.tlsStatus} | Issuer: ${di.tlsIssuer ?? 'Unavailable'} | Valid From: ${di.tlsValidFrom ?? 'Unavailable'} | Valid To: ${di.tlsValidTo ?? 'Unavailable'}\nAbuseIPDB (${di.resolvedPublicIp ?? 'N/A'}): ${di.abuseIpDb.detail}`,
    y
  );

  y = addHeading(doc, '3. Website Behaviour & Redirect Inspection', y);
  const redText =
    scan.inspectionJson.redirectChain.length > 0
      ? scan.inspectionJson.redirectChain
          .map(
            (h) =>
              `- Hop ${h.step} [HTTP ${h.statusCode}]: ${h.url}${h.domainChanged ? ' [DOMAIN CHANGED]' : ''}`
          )
          .join('\n')
      : `Status: ${scan.inspectionJson.status} (${scan.inspectionJson.reasonIfUnavailable ?? 'N/A'})`;
  y = addParagraph(
    doc,
    `${redText}\nPage Title: ${scan.inspectionJson.pageTitle ?? 'N/A'} | Password Input: ${scan.inspectionJson.hasPasswordField} | External Form Target: ${scan.inspectionJson.externalFormActionDomain ?? 'None'}`,
    y
  );

  y = addHeading(doc, '4. Threat Intelligence Provider Results', y);
  const tiText = scan.threatIntelJson.sources
    .map(
      (s) =>
        `- ${s.source} [${s.providerStatus}]: ${s.classification} — ${s.detail} (Checked: ${s.lastCheckedAt})`
    )
    .join('\n');
  y = addParagraph(doc, tiText, y);

  // Risk Contribution Bar Visual inside PDF
  y = addHeading(doc, '5. Deduplicated Risk Score Contributions', y);
  for (const c of scan.riskBreakdownJson.contributions) {
    y = ensureSpace(doc, y, 12);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9);
    doc.setTextColor(30, 41, 59);
    doc.text(`${c.category}: ${c.rule} (${c.points >= 0 ? `+${c.points}` : c.points} pts)`, 14, y);
    const barW = Math.min(120, Math.max(4, Math.abs(c.points) * 1.6));
    doc.setFillColor(c.points < 0 ? 16 : c.points >= 25 ? 255 : 0, c.points < 0 ? 185 : c.points >= 25 ? 77 : 180, c.points < 0 ? 129 : c.points >= 25 ? 109 : 216);
    doc.rect(14, y + 2, barW, 3.5, 'F');
    y += 9;
  }

  // =========================================================================
  // EVIDENCE ANALYSIS
  // =========================================================================
  y = addHeading(doc, '6. Technical Indicators & Evidence Analysis', y);
  const evLines = [
    'SUPPORTING EVIDENCE:',
    ...(scan.conclusionJson.supportingEvidence.length > 0
      ? scan.conclusionJson.supportingEvidence.map(
          (e) => `- [${e.id}] (${e.severity.toUpperCase()} / ${e.source}): ${e.title} — ${e.description}`
        )
      : ['- None observed.']),
    '',
    'CONTRADICTORY / MITIGATING EVIDENCE:',
    ...(scan.conclusionJson.contradictoryEvidence.length > 0
      ? scan.conclusionJson.contradictoryEvidence.map(
          (e) => `- [${e.id}] (${e.source}): ${e.title} — ${e.description}`
        )
      : ['- None observed.']),
  ].join('\n');
  y = addParagraph(doc, evLines, y);

  // =========================================================================
  // INVESTIGATOR SECTION
  // =========================================================================
  y = addHeading(doc, '7. Investigator Hypotheses, Guidance & Remarks', y);
  const hypText =
    hypotheses.length > 0
      ? hypotheses
          .map(
            (h, i) =>
              `Hypothesis ${i + 1}: ${h.hypothesis}\nEvaluation: ${h.evaluation}\nGuidance: ${h.investigatorGuidance.join(' | ')}`
          )
          .join('\n\n')
      : 'No manual investigator hypotheses submitted prior to report generation.';
  y = addParagraph(doc, hypText, y);

  const hintsText = scan.conclusionJson.investigationHints
    .map((h) => `- ${h.title} [${h.priority.toUpperCase()}]: ${h.steps.join(' ')}`)
    .join('\n');
  y = addParagraph(doc, `Investigation Hints:\n${hintsText}`, y);
  y = addParagraph(doc, `Investigator Remarks:\n${finalRemarks || 'None recorded.'}`, y);

  // =========================================================================
  // FINAL ASSESSMENT
  // =========================================================================
  y = addHeading(doc, '8. Final Assessment, Narrative Conclusion & Limitations', y);
  y = addParagraph(
    doc,
    `Verdict: ${scan.conclusionJson.verdict}\nScore: ${scan.riskScore}/100 (${scan.riskCategory}) | Coverage Confidence: ${scan.confidencePercent}% (${scan.riskBreakdownJson.confidenceBreakdown.level})\n\n${scan.conclusionJson.narrativeConclusion}`,
    y
  );
  addParagraph(
    doc,
    `Limitations:\n${scan.conclusionJson.limitationsAndUnavailableChecks.map((l) => `- ${l}`).join('\n')}`,
    y
  );

  // Page Numbers Footer
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `PhishGuard AI 2.0 · Investigation ${scan.scanCode} · Page ${p} of ${totalPages}`,
      14,
      290
    );
  }

  doc.save(`PhishGuard-${scan.scanCode}.pdf`);
}
