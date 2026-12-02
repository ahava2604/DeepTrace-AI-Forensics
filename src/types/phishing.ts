export type {
  AbuseIpDbResult,
  AiPhishingAssessment,
  ConfidenceBreakdown,
  DomainIntelligenceReport,
  HypothesisEvaluationResult,
  HypothesisEvaluationStatus,
  InvestigationHintItem,
  ProviderStatusLabel,
  RedirectHop,
  RiskCategoryLabel,
  RiskContributionItem,
  RiskScoringResult,
  SecurityVerdictCategory,
  StructuredSecurityConclusion,
  SupportingEvidenceItem,
  ThreatIntelReport,
  ThreatIntelSourceResult,
  ThreatProviderDiagnostic,
  UrlIndicatorItem,
  UrlLexicalAnalysis,
  WebsiteInspectionReport,
} from '../db/schema.ts';

import type {
  AiPhishingAssessment,
  DomainIntelligenceReport,
  HypothesisEvaluationResult,
  RiskCategoryLabel,
  RiskScoringResult,
  SecurityVerdictCategory,
  StructuredSecurityConclusion,
  ThreatIntelReport,
  UrlLexicalAnalysis,
  WebsiteInspectionReport,
} from '../db/schema.ts';

export interface PhishInvestigationRecord {
  id: number;
  investigationCode: string;
  userId: number;
  title: string;
  status: 'open' | 'in_review' | 'closed' | string;
  notes: string | null;
  createdAt: string;
  updatedAt: string;
  scanCount?: number;
}

export interface PhishScanRecord {
  id: number;
  scanCode: string;
  investigationId: number | null;
  userId: number;
  submittedUrl: string;
  normalizedUrl: string;
  domain: string;
  urlSha256: string;
  riskScore: number;
  riskCategory: RiskCategoryLabel;
  verdict: SecurityVerdictCategory;
  confidencePercent: number;
  urlAnalysisJson: UrlLexicalAnalysis;
  domainIntelJson: DomainIntelligenceReport;
  threatIntelJson: ThreatIntelReport;
  inspectionJson: WebsiteInspectionReport;
  riskBreakdownJson: RiskScoringResult;
  aiSummaryJson: AiPhishingAssessment;
  conclusionJson: StructuredSecurityConclusion;
  hypotheses?: HypothesisEvaluationResult[];
  investigatorRemarks: string | null;
  reviewedBy: string | null;
  reviewedAt: string | null;
  createdAt: string;
}
