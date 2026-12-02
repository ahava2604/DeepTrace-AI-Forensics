import { GoogleGenAI, Type } from '@google/genai';
import type {
  AiPhishingAssessment,
  DomainIntelligenceReport,
  HypothesisEvaluationResult,
  RiskScoringResult,
  StructuredSecurityConclusion,
  ThreatIntelReport,
  UrlLexicalAnalysis,
  WebsiteInspectionReport,
} from '../types/phishing.ts';

let cachedClient: GoogleGenAI | null = null;

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim() === '' || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: { 'User-Agent': 'aistudio-build' },
      },
    });
  }
  return cachedClient;
}

const AI_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    summary: {
      type: Type.STRING,
      description: 'Concise, evidence-grounded summary of the extracted findings.',
    },
    impersonationAssessment: {
      type: Type.STRING,
      description: 'Assessment of any brand impersonation or lookalike cues grounded strictly in extracted indicators.',
    },
    indicatorRelationships: {
      type: Type.STRING,
      description: 'Explanation of how multiple observed indicators reinforce or contradict one another.',
    },
    recommendations: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: '2 to 4 practical user security actions appropriate to the observed risk.',
    },
    limitations: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: '2 to 3 explicit analytical caveats or unavailable checks.',
    },
  },
  required: [
    'summary',
    'impersonationAssessment',
    'indicatorRelationships',
    'recommendations',
    'limitations',
  ],
};

export async function generateAiPhishingInterpretation(params: {
  urlAnalysis: UrlLexicalAnalysis;
  domainIntel: DomainIntelligenceReport;
  threatIntel: ThreatIntelReport;
  inspection: WebsiteInspectionReport;
  riskBreakdown: RiskScoringResult;
}): Promise<AiPhishingAssessment> {
  const now = new Date().toISOString();
  const ai = getGeminiClient();
  if (!ai) {
    return {
      model: 'gemini-4-hydrogen',
      status: 'unavailable',
      summary:
        'AI-assisted interpretation unavailable because GEMINI_API_KEY is not configured on the server.',
      impersonationAssessment: 'Unavailable without server-side AI inference key.',
      indicatorRelationships: 'Deterministic multi-layer detection completed without AI synthesis.',
      recommendations: [],
      limitations: ['GEMINI_API_KEY not configured on server.'],
      analyzedAt: now,
    };
  }

  try {
    const prompt = [
      'You are an experienced DFIR & phishing investigation specialist interpreting ONLY the verified telemetry below.',
      'STRICT RULES:',
      '- Never invent indicators, domain ages, or threat matches that are not in the telemetry.',
      '- Never claim absolute certainty or declare criminal intent.',
      '- Explicitly acknowledge unavailable checks and contradictory evidence.',
      '',
      `Submitted URL: ${params.urlAnalysis.normalizedUrl}`,
      `Registrable domain: ${params.urlAnalysis.registrableDomain}`,
      `Risk Score: ${params.riskBreakdown.overallScore}/100 (${params.riskBreakdown.riskCategory}), Confidence: ${params.riskBreakdown.confidencePercent}% (${params.riskBreakdown.confidenceBreakdown.level})`,
      `URL Indicators: ${JSON.stringify(params.urlAnalysis.indicators.map((i) => ({ id: i.id, title: i.title, polarity: i.polarity, severity: i.severity })))}`,
      `Domain & IP: rdap=${params.domainIntel.rdapStatus}, ageDays=${params.domainIntel.domainAgeDays}, dns=${params.domainIntel.dnsStatus}, tls=${params.domainIntel.tlsStatus}, abuseIpDb=${JSON.stringify(params.domainIntel.abuseIpDb)}`,
      `Threat Intel Sources: ${JSON.stringify(params.threatIntel.sources.map((s) => ({ source: s.source, status: s.providerStatus, class: s.classification, detail: s.detail })))}`,
      `Contradictory Evidence: ${JSON.stringify(params.riskBreakdown.contradictoryEvidenceList)}`,
      `Web Inspection: status=${params.inspection.status}, redirects=${params.inspection.redirectChain.length}, domainChanged=${params.inspection.domainChangedDuringRedirect}, passwordField=${params.inspection.hasPasswordField}, externalForm=${params.inspection.externalFormActionDomain}, brands=${params.inspection.impersonatedBrandSignals.join(', ')}`,
    ].join('\n');

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction:
          'You are a careful cybersecurity analyst. Base every sentence strictly on the supplied technical telemetry and cite missing or contradictory evidence.',
        responseMimeType: 'application/json',
        responseSchema: AI_SCHEMA,
        seed: 42,
      },
    });

    const parsed = JSON.parse((response.text ?? '{}').trim()) as {
      summary?: string;
      impersonationAssessment?: string;
      indicatorRelationships?: string;
      recommendations?: string[];
      limitations?: string[];
    };

    return {
      model: 'gemini-4-hydrogen',
      status: 'available',
      summary: parsed.summary ?? 'AI interpretation completed based on extracted telemetry.',
      impersonationAssessment:
        parsed.impersonationAssessment ?? 'No definitive brand impersonation mismatch confirmed.',
      indicatorRelationships:
        parsed.indicatorRelationships ??
        'Indicators evaluated jointly across lexical, domain, threat feed, and HTTP behaviour layers.',
      recommendations: Array.isArray(parsed.recommendations) ? parsed.recommendations : [],
      limitations: Array.isArray(parsed.limitations) ? parsed.limitations : [],
      analyzedAt: now,
    };
  } catch (err: unknown) {
    return {
      model: 'gemini-4-hydrogen',
      status: 'unavailable',
      summary: `AI-assisted interpretation unavailable (${err instanceof Error ? err.message : 'upstream API error'}).`,
      impersonationAssessment: 'Unavailable due to upstream AI service error.',
      indicatorRelationships: 'Deterministic multi-layer detection remained active.',
      recommendations: [],
      limitations: ['Server-side Gemini API call failed; deterministic telemetry remains valid.'],
      analyzedAt: now,
    };
  }
}

export async function answerInvestigatorQuestion(params: {
  question: string;
  normalizedUrl: string;
  domain: string;
  riskBreakdown: RiskScoringResult;
  threatIntel: ThreatIntelReport;
  domainIntel: DomainIntelligenceReport;
  inspection: WebsiteInspectionReport;
  conclusion: StructuredSecurityConclusion;
  hypotheses: HypothesisEvaluationResult[];
}): Promise<{
  answer: string;
  citedEvidenceIds: string[];
  modelUsed: string;
}> {
  const supportingIds = params.conclusion.supportingEvidence.map((e) => e.id);
  const contraIds = params.conclusion.contradictoryEvidence.map((e) => e.id);
  const allIds = [...supportingIds, ...contraIds];

  const ai = getGeminiClient();
  if (!ai) {
    // Grounded deterministic synthesis fallback
    const lines = [
      `Assessment for ${params.normalizedUrl} (${params.domain}): Verdict is ${params.conclusion.verdict} with Risk Score ${params.riskBreakdown.overallScore}/100 (${params.riskBreakdown.riskCategory}) and ${params.riskBreakdown.confidenceBreakdown.level} coverage confidence (${params.riskBreakdown.confidencePercent}%).`,
      params.riskBreakdown.strongestIndicators.length > 0
        ? `Strongest evidence (${supportingIds.join(', ') || 'lexical'}): ${params.riskBreakdown.strongestIndicators.join('; ')}.`
        : 'No high-severity malicious indicators were triggered in the completed checks.',
      params.riskBreakdown.contradictoryEvidenceList.length > 0
        ? `Contradictory / mitigating signals (${contraIds.join(', ') || 'telemetry'}): ${params.riskBreakdown.contradictoryEvidenceList.join('; ')}.`
        : 'No contradictory clean signals offset the observed findings.',
      params.threatIntel.conflictingSignals.length > 0
        ? `Provider disagreement note: ${params.threatIntel.conflictingSignals.join(' ')}`
        : `Threat feeds queried: ${params.threatIntel.queriedInCurrentScan} of ${params.threatIntel.totalProviders}; matches reported: ${params.threatIntel.threatMatchesReported}.`,
      `Recommended next step: ${params.riskBreakdown.recommendedAction}`,
    ];
    return {
      answer: lines.join('\n\n'),
      citedEvidenceIds: allIds,
      modelUsed: 'deterministic-evidence-synthesizer',
    };
  }

  try {
    const evidenceContext = {
      url: params.normalizedUrl,
      domain: params.domain,
      verdict: params.conclusion.verdict,
      riskScore: params.riskBreakdown.overallScore,
      riskCategory: params.riskBreakdown.riskCategory,
      confidence: params.riskBreakdown.confidenceBreakdown,
      strongestIndicators: params.riskBreakdown.strongestIndicators,
      supportingEvidence: params.conclusion.supportingEvidence.map((e) => ({
        evidenceId: e.id,
        title: e.title,
        source: e.source,
        description: e.description,
      })),
      contradictoryEvidence: params.conclusion.contradictoryEvidence.map((e) => ({
        evidenceId: e.id,
        title: e.title,
        source: e.source,
        description: e.description,
      })),
      threatSources: params.threatIntel.sources.map((s) => ({
        source: s.source,
        status: s.providerStatus,
        classification: s.classification,
        detail: s.detail,
      })),
      conflictingSignals: params.threatIntel.conflictingSignals,
      missingInformation: params.riskBreakdown.missingInformation,
      evaluatedHypotheses: params.hypotheses,
    };

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Investigator Question: ${params.question}\n\nVerified Evidence Telemetry:\n${JSON.stringify(evidenceContext, null, 2)}`,
      config: {
        systemInstruction: [
          'You are the PhishGuard AI Investigator Reasoning Assistant.',
          'Cite exact evidenceId values (e.g. [EV-LEX-BRAND_IMPERSONATION], [EV-THREAT-CONFIRMED], [EV-DOMAIN-AGE-EST]) and source names from the supplied telemetry.',
          'NEVER agree with an investigator hypothesis if the telemetry does not support it—explain plainly why it is unsupported, contradicted, or requires further verification.',
          'NEVER invent evidence, never declare criminal intent, and explain disagreements between threat intelligence providers objectively (e.g. different update latency or scope like URLhaus malware-only vs PhishTank phishing-only).',
        ].join(' '),
        seed: 42,
      },
    });

    const text = (response.text ?? '').trim();
    const cited = allIds.filter((id) => text.includes(id));
    return {
      answer: text || params.conclusion.narrativeConclusion,
      citedEvidenceIds: cited.length > 0 ? cited : allIds,
      modelUsed: 'gemini-4-hydrogen',
    };
  } catch {
    return {
      answer: params.conclusion.narrativeConclusion,
      citedEvidenceIds: allIds,
      modelUsed: 'deterministic-fallback',
    };
  }
}
