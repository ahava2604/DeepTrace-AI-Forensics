import { relations } from 'drizzle-orm';
import {
  boolean,
  doublePrecision,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Preserved tables from existing Cloud SQL instance
export const forensicCases = pgTable('forensic_cases', {
  id: serial('id').primaryKey(),
  caseCode: text('case_code').notNull().unique(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  filename: text('filename').notNull(),
  mediaType: text('media_type').notNull(),
  mimeType: text('mime_type').notNull(),
  fileSizeBytes: integer('file_size_bytes').notNull(),
  sha256Hash: text('sha256_hash').notNull(),
  width: integer('width'),
  height: integer('height'),
  durationSeconds: doublePrecision('duration_seconds'),
  conclusion: text('conclusion').notNull(),
  confidenceScore: integer('confidence_score').notNull(),
  summary: text('summary').notNull(),
  metadataJson: jsonb('metadata_json').notNull(),
  forensicMetricsJson: jsonb('forensic_metrics_json').notNull(),
  findingsJson: jsonb('findings_json').notNull(),
  aiAssessmentJson: jsonb('ai_assessment_json').notNull(),
  conclusionDataJson: jsonb('conclusion_data_json'),
  investigatorRemarks: text('investigator_remarks'),
  approvedAssessment: text('approved_assessment'),
  approvedBy: text('approved_by'),
  approvedAt: timestamp('approved_at'),
  thumbnailDataUrl: text('thumbnail_data_url'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const videoFrameAnalyses = pgTable('video_frame_analyses', {
  id: serial('id').primaryKey(),
  caseId: integer('case_id')
    .references(() => forensicCases.id, { onDelete: 'cascade' })
    .notNull(),
  frameIndex: integer('frame_index').notNull(),
  timestampSeconds: doublePrecision('timestamp_seconds').notNull(),
  suspicionScore: integer('suspicion_score').notNull(),
  elaMean: doublePrecision('ela_mean').notNull(),
  findingsSummary: text('findings_summary').notNull(),
  aiNotes: text('ai_notes').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// PhishGuard AI 2.0 Shared Domain Types
export type SecurityVerdictCategory =
  | 'CONFIRMED PHISHING MATCH'
  | 'KNOWN MALWARE URL'
  | 'HIGH-RISK / STRONGLY SUSPICIOUS'
  | 'SUSPICIOUS'
  | 'LOW OBSERVED RISK'
  | 'INCONCLUSIVE';

export type RiskCategoryLabel =
  | 'Very Low Observed Risk'
  | 'Low Risk'
  | 'Moderate Risk'
  | 'High Risk'
  | 'Critical Risk';

export type ProviderStatusLabel =
  | 'CONNECTED'
  | 'NOT CONFIGURED'
  | 'ERROR'
  | 'RATE LIMITED'
  | 'NOT CHECKED'
  | 'AVAILABLE';

export type HypothesisEvaluationStatus =
  | 'Supported'
  | 'Partially Supported'
  | 'Not Supported'
  | 'Contradicted'
  | 'Requires Further Verification';

export interface UrlIndicatorItem {
  id: string;
  title: string;
  layer: 'Layer 1: URL Structure' | 'Layer 2: Domain & IP' | 'Layer 3: Website Behaviour' | 'Layer 4: Threat Intel' | 'Layer 5: Independent Heuristics';
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  polarity: 'suspicious' | 'negative_evidence' | 'contextual';
  description: string;
  matchedValue?: string;
  source: string;
  evidenceGroup: string;
}

export interface UrlLexicalAnalysis {
  submittedUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  registrableDomain: string;
  tld: string;
  path: string;
  queryString: string;
  urlLength: number;
  subdomainCount: number;
  isIpAddress: boolean;
  hasPunycodeOrUnicode: boolean;
  hasUrlEncodingTricks: boolean;
  hasSuspiciousChars: boolean;
  hasSensitiveQueryParams: boolean;
  typosquattingTarget: string | null;
  typosquattingDistance: number | null;
  suspiciousQueryParams: string[];
  indicators: UrlIndicatorItem[];
}

export interface AbuseIpDbResult {
  lookupStatus: 'checked' | 'skipped_private_ip' | 'unavailable' | 'error' | 'rate_limited';
  ipAddress: string | null;
  abuseConfidenceScore: number | null;
  totalReports: number | null;
  isp: string | null;
  usageType: string | null;
  countryCode: string | null;
  lastReportedAt: string | null;
  detail: string;
}

export interface DomainIntelligenceReport {
  domain: string;
  registrableDomain: string;
  rdapStatus: 'available' | 'unavailable';
  registrar: string | null;
  registeredAt: string | null;
  expiresAt: string | null;
  domainAgeDays: number | null;
  dnsStatus: 'available' | 'unavailable';
  aRecords: string[];
  aaaaRecords: string[];
  nameservers: string[];
  mxRecords: string[];
  txtHasSpf: boolean;
  resolvedPublicIp: string | null;
  abuseIpDb: AbuseIpDbResult;
  tlsStatus: 'valid' | 'invalid' | 'unavailable';
  tlsIssuer: string | null;
  tlsSubject: string | null;
  tlsValidFrom: string | null;
  tlsValidTo: string | null;
  tlsDaysRemaining: number | null;
  tlsError: string | null;
  notes: string[];
}

export interface ThreatIntelSourceResult {
  providerKey: string;
  source: string;
  scope: 'phishing_and_malware' | 'malware_distribution' | 'phishing_verification' | 'ip_reputation';
  providerStatus: ProviderStatusLabel;
  lookupStatus: 'checked' | 'not_configured' | 'error' | 'rate_limited' | 'not_checked';
  classification:
    | 'Confirmed phishing match'
    | 'Known malware distribution'
    | 'Suspicious reputation indicator'
    | 'Unverified community report'
    | 'No known threat match'
    | 'Not checked or unavailable';
  threatCategory: string | null;
  detectionsCount: number | null;
  harmlessCount: number | null;
  suspiciousCount: number | null;
  undetectedCount: number | null;
  totalEngines: number | null;
  detectedEngineNames: string[];
  reputationScore: number | null;
  domainReportSummary: string | null;
  ipReportSummary: string | null;
  tags: string[];
  referenceUrl: string | null;
  dateAdded: string | null;
  verifiedStatus: 'verified' | 'unverified' | 'not_in_database' | null;
  responseTimeMs: number | null;
  quotaInfo: string | null;
  lastCheckedAt: string;
  detail: string;
  cached: boolean;
}

export interface ThreatIntelReport {
  totalProviders: number;
  configuredProviders: number;
  healthyProviders: number;
  queriedInCurrentScan: number;
  threatMatchesReported: number;
  confirmedPhishingMatches: number;
  knownMalwareMatches: number;
  conflictingSignals: string[];
  sources: ThreatIntelSourceResult[];
}

export interface RedirectHop {
  step: number;
  url: string;
  domain: string;
  statusCode: number;
  domainChanged: boolean;
  latencyMs: number;
}

export interface WebsiteInspectionReport {
  status: 'inspected' | 'blocked_ssrf' | 'unavailable';
  reasonIfUnavailable: string | null;
  httpStatusCode: number | null;
  finalUrl: string | null;
  finalDomain: string | null;
  redirectChain: RedirectHop[];
  domainChangedDuringRedirect: boolean;
  pageTitle: string | null;
  hasPasswordField: boolean;
  externalFormActionDomain: string | null;
  impersonatedBrandSignals: string[];
  missingSecurityHeaders: string[];
  suspiciousScriptIndicators: string[];
}

export interface RiskContributionItem {
  id: string;
  evidenceId: string;
  category: string;
  rule: string;
  points: number;
  maxPoints: number;
  weight: number;
  reliability: 'high' | 'medium' | 'low';
  explanation: string;
  severity: 'positive' | 'info' | 'low' | 'medium' | 'high' | 'critical';
  deduplicatedFrom?: string;
}

export interface ConfidenceBreakdown {
  score: number;
  level: 'High' | 'Moderate' | 'Limited';
  evidenceStrength: string;
  sourceCoverage: string;
  corroborationLevel: string;
  limitations: string[];
}

export interface RiskScoringResult {
  overallScore: number;
  riskCategory: RiskCategoryLabel;
  confidencePercent: number;
  confidenceBreakdown: ConfidenceBreakdown;
  contributions: RiskContributionItem[];
  strongestIndicators: string[];
  supportingEvidenceList: string[];
  contradictoryEvidenceList: string[];
  positiveObservations: string[];
  suspiciousIndicators: string[];
  missingInformation: string[];
  recommendedAction: string;
}

export interface AiPhishingAssessment {
  model: string;
  status: 'available' | 'unavailable';
  summary: string;
  impersonationAssessment: string;
  indicatorRelationships: string;
  recommendations: string[];
  limitations: string[];
  analyzedAt: string;
}

export interface SupportingEvidenceItem {
  id: string;
  title: string;
  description: string;
  source: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  polarity: 'supporting' | 'contradictory' | 'missing' | 'contextual';
  analysisStatus: 'verified' | 'heuristic' | 'unavailable';
  timestamp: string;
  technicalDetails: string;
}

export interface HypothesisEvaluationResult {
  id?: number;
  hypothesis: string;
  evaluation: HypothesisEvaluationStatus;
  confidenceExplanation: string;
  supportingEvidence: Array<{ evidenceId: string; title: string; source: string; detail: string }>;
  contradictoryEvidence: Array<{ evidenceId: string; title: string; source: string; detail: string }>;
  missingEvidence: string[];
  investigatorGuidance: string[];
  evaluatedAt: string;
}

export interface InvestigationHintItem {
  id: string;
  trigger: string;
  title: string;
  priority: 'high' | 'medium' | 'standard';
  steps: string[];
}

export interface StructuredSecurityConclusion {
  verdict: SecurityVerdictCategory;
  investigationSummary: string;
  narrativeConclusion: string;
  supportingEvidence: SupportingEvidenceItem[];
  contradictoryEvidence: SupportingEvidenceItem[];
  investigationHints: InvestigationHintItem[];
  recommendations: string[];
  limitationsAndUnavailableChecks: string[];
}

export interface ThreatProviderDiagnostic {
  providerKey: string;
  displayName: string;
  envVarName: string;
  configured: boolean;
  status: ProviderStatusLabel;
  lastSuccessfulCheck: string | null;
  lastError: string | null;
  requestsPerformed: number;
  quotaInfo: string;
  lastResponseTimeMs: number | null;
  configurationInstructions: string;
}

export const phishInvestigations = pgTable('phish_investigations', {
  id: serial('id').primaryKey(),
  investigationCode: text('investigation_code').notNull().unique(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  title: text('title').notNull(),
  status: text('status').notNull().default('open'),
  notes: text('notes'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const phishScans = pgTable('phish_scans', {
  id: serial('id').primaryKey(),
  scanCode: text('scan_code').notNull().unique(),
  investigationId: integer('investigation_id').references(() => phishInvestigations.id, {
    onDelete: 'set null',
  }),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  submittedUrl: text('submitted_url').notNull(),
  normalizedUrl: text('normalized_url').notNull(),
  domain: text('domain').notNull(),
  urlSha256: text('url_sha256').notNull(),
  riskScore: integer('risk_score').notNull(),
  riskCategory: text('risk_category').$type<RiskCategoryLabel>().notNull(),
  verdict: text('verdict').$type<SecurityVerdictCategory>().notNull(),
  confidencePercent: integer('confidence_percent').notNull(),
  urlAnalysisJson: jsonb('url_analysis_json').$type<UrlLexicalAnalysis>().notNull(),
  domainIntelJson: jsonb('domain_intel_json').$type<DomainIntelligenceReport>().notNull(),
  threatIntelJson: jsonb('threat_intel_json').$type<ThreatIntelReport>().notNull(),
  inspectionJson: jsonb('inspection_json').$type<WebsiteInspectionReport>().notNull(),
  riskBreakdownJson: jsonb('risk_breakdown_json').$type<RiskScoringResult>().notNull(),
  aiSummaryJson: jsonb('ai_summary_json').$type<AiPhishingAssessment>().notNull(),
  conclusionJson: jsonb('conclusion_json').$type<StructuredSecurityConclusion>().notNull(),
  investigatorRemarks: text('investigator_remarks'),
  reviewedBy: text('reviewed_by'),
  reviewedAt: timestamp('reviewed_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Module 10 Relational Tables
export const threatIntelProviders = pgTable('threat_intel_providers', {
  id: serial('id').primaryKey(),
  providerKey: text('provider_key').notNull().unique(),
  displayName: text('display_name').notNull(),
  envVarName: text('env_var_name').notNull(),
  status: text('status').$type<ProviderStatusLabel>().notNull().default('NOT CONFIGURED'),
  isConfigured: boolean('is_configured').notNull().default(false),
  requestsPerformed: integer('requests_performed').notNull().default(0),
  lastSuccessfulCheck: timestamp('last_successful_check'),
  lastError: text('last_error'),
  lastResponseTimeMs: integer('last_response_time_ms'),
  quotaInfo: text('quota_info'),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const apiHealthChecks = pgTable('api_health_checks', {
  id: serial('id').primaryKey(),
  providerKey: text('provider_key').notNull(),
  status: text('status').$type<ProviderStatusLabel>().notNull(),
  responseTimeMs: integer('response_time_ms'),
  errorMessage: text('error_message'),
  checkedAt: timestamp('checked_at').defaultNow().notNull(),
});

export const intelligenceResults = pgTable('intelligence_results', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id').references(() => phishScans.id, { onDelete: 'cascade' }),
  cacheKey: text('cache_key').notNull(),
  providerKey: text('provider_key').notNull(),
  lookupStatus: text('lookup_status').notNull(),
  classification: text('classification').notNull(),
  detectionsCount: integer('detections_count'),
  responseTimeMs: integer('response_time_ms'),
  rawPayloadJson: jsonb('raw_payload_json').notNull(),
  expiresAt: timestamp('expires_at').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const technicalIndicators = pgTable('technical_indicators', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id')
    .references(() => phishScans.id, { onDelete: 'cascade' })
    .notNull(),
  indicatorCode: text('indicator_code').notNull(),
  layer: text('layer').notNull(),
  severity: text('severity').notNull(),
  polarity: text('polarity').notNull(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  source: text('source').notNull(),
  matchedValue: text('matched_value'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const riskAssessments = pgTable('risk_assessments', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id')
    .references(() => phishScans.id, { onDelete: 'cascade' })
    .notNull(),
  overallScore: integer('overall_score').notNull(),
  riskCategory: text('risk_category').notNull(),
  confidencePercent: integer('confidence_percent').notNull(),
  confidenceLevel: text('confidence_level').notNull(),
  verdict: text('verdict').notNull(),
  breakdownJson: jsonb('breakdown_json').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const investigatorHypotheses = pgTable('investigator_hypotheses', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id')
    .references(() => phishScans.id, { onDelete: 'cascade' })
    .notNull(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  hypothesisText: text('hypothesis_text').notNull(),
  evaluationStatus: text('evaluation_status').$type<HypothesisEvaluationStatus>().notNull(),
  evaluationJson: jsonb('evaluation_json').$type<HypothesisEvaluationResult>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const investigationHints = pgTable('investigation_hints', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id')
    .references(() => phishScans.id, { onDelete: 'cascade' })
    .notNull(),
  hintCode: text('hint_code').notNull(),
  priority: text('priority').notNull(),
  title: text('title').notNull(),
  stepsJson: jsonb('steps_json').$type<string[]>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const phishReports = pgTable('phish_reports', {
  id: serial('id').primaryKey(),
  reportCode: text('report_code').notNull().unique(),
  scanId: integer('scan_id')
    .references(() => phishScans.id, { onDelete: 'cascade' })
    .notNull(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  approvedBy: text('approved_by'),
  approvedAt: timestamp('approved_at'),
  reportSummaryJson: jsonb('report_summary_json').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditEvents = pgTable('audit_events', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
  eventType: text('event_type').notNull(),
  targetRef: text('target_ref'),
  detailJson: jsonb('detail_json'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  phishInvestigations: many(phishInvestigations),
  phishScans: many(phishScans),
  hypotheses: many(investigatorHypotheses),
  reports: many(phishReports),
}));

export const phishInvestigationsRelations = relations(
  phishInvestigations,
  ({ one, many }) => ({
    investigator: one(users, {
      fields: [phishInvestigations.userId],
      references: [users.id],
    }),
    scans: many(phishScans),
  })
);

export const phishScansRelations = relations(phishScans, ({ one, many }) => ({
  investigator: one(users, {
    fields: [phishScans.userId],
    references: [users.id],
  }),
  investigation: one(phishInvestigations, {
    fields: [phishScans.investigationId],
    references: [phishInvestigations.id],
  }),
  indicators: many(technicalIndicators),
  hypotheses: many(investigatorHypotheses),
  hints: many(investigationHints),
  reports: many(phishReports),
}));
