import { and, desc, eq, ilike, or, sql } from 'drizzle-orm';
import { db } from './index.ts';
import {
  type AiPhishingAssessment,
  type DomainIntelligenceReport,
  type HypothesisEvaluationResult,
  type RiskCategoryLabel,
  type RiskScoringResult,
  type SecurityVerdictCategory,
  type StructuredSecurityConclusion,
  type ThreatIntelReport,
  type UrlLexicalAnalysis,
  type WebsiteInspectionReport,
  auditEvents,
  investigationHints,
  investigatorHypotheses,
  phishInvestigations,
  phishReports,
  phishScans,
  riskAssessments,
  technicalIndicators,
  users,
} from './schema.ts';

export async function logAuditEvent(params: {
  userId?: number | null;
  eventType: string;
  targetRef?: string;
  detailJson?: Record<string, unknown>;
}) {
  try {
    await db.insert(auditEvents).values({
      userId: params.userId ?? null,
      eventType: params.eventType,
      targetRef: params.targetRef ?? null,
      detailJson: params.detailJson ?? null,
    });
  } catch {
    // Non-fatal audit logging
  }
}

export async function createInvestigationForUser(params: {
  userId: number;
  investigationCode: string;
  title: string;
  notes?: string;
}) {
  try {
    const [row] = await db
      .insert(phishInvestigations)
      .values({
        userId: params.userId,
        investigationCode: params.investigationCode,
        title: params.title,
        status: 'open',
        notes: params.notes ?? null,
      })
      .returning();

    await logAuditEvent({
      userId: params.userId,
      eventType: 'investigation_created',
      targetRef: params.investigationCode,
      detailJson: { title: params.title },
    });
    return row;
  } catch (error) {
    console.error('Database error in createInvestigationForUser:', error);
    throw new Error('Failed to create phishing investigation.', { cause: error });
  }
}

export async function listInvestigationsForUser(uid: string) {
  try {
    const rows = await db
      .select({
        investigation: phishInvestigations,
        scanCount: sql<number>`count(${phishScans.id})::int`,
      })
      .from(phishInvestigations)
      .innerJoin(users, eq(phishInvestigations.userId, users.id))
      .leftJoin(phishScans, eq(phishScans.investigationId, phishInvestigations.id))
      .where(eq(users.uid, uid))
      .groupBy(phishInvestigations.id)
      .orderBy(desc(phishInvestigations.updatedAt));

    return rows.map((r) => ({
      ...r.investigation,
      scanCount: r.scanCount ?? 0,
    }));
  } catch (error) {
    console.error('Database error in listInvestigationsForUser:', error);
    throw new Error('Failed to load investigations.', { cause: error });
  }
}

export async function updateInvestigationForUser(params: {
  investigationCode: string;
  uid: string;
  title?: string;
  status?: string;
  notes?: string;
}) {
  try {
    const existing = await db
      .select({ id: phishInvestigations.id, userId: phishInvestigations.userId })
      .from(phishInvestigations)
      .innerJoin(users, eq(phishInvestigations.userId, users.id))
      .where(
        and(
          eq(phishInvestigations.investigationCode, params.investigationCode),
          eq(users.uid, params.uid)
        )
      )
      .limit(1);

    if (existing.length === 0) return null;

    const [updated] = await db
      .update(phishInvestigations)
      .set({
        ...(params.title !== undefined ? { title: params.title } : {}),
        ...(params.status !== undefined ? { status: params.status } : {}),
        ...(params.notes !== undefined ? { notes: params.notes } : {}),
        updatedAt: new Date(),
      })
      .where(eq(phishInvestigations.id, existing[0].id))
      .returning();

    await logAuditEvent({
      userId: existing[0].userId,
      eventType: 'investigation_updated',
      targetRef: params.investigationCode,
      detailJson: { status: params.status },
    });

    return updated;
  } catch (error) {
    console.error('Database error in updateInvestigationForUser:', error);
    throw new Error('Failed to update investigation.', { cause: error });
  }
}

export async function resolveInvestigationIdForUser(
  investigationCode: string,
  uid: string
): Promise<number | null> {
  try {
    const rows = await db
      .select({ id: phishInvestigations.id })
      .from(phishInvestigations)
      .innerJoin(users, eq(phishInvestigations.userId, users.id))
      .where(
        and(
          eq(phishInvestigations.investigationCode, investigationCode),
          eq(users.uid, uid)
        )
      )
      .limit(1);
    return rows[0]?.id ?? null;
  } catch {
    return null;
  }
}

export async function savePhishScan(input: {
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
}) {
  try {
    const [inserted] = await db.insert(phishScans).values(input).returning();

    // Populate normalized relational Module 10 tables in parallel
    await Promise.allSettled([
      input.urlAnalysisJson.indicators.length > 0
        ? db.insert(technicalIndicators).values(
            input.urlAnalysisJson.indicators.map((ind) => ({
              scanId: inserted.id,
              indicatorCode: ind.id,
              layer: ind.layer,
              severity: ind.severity,
              polarity: ind.polarity,
              title: ind.title,
              description: ind.description,
              source: ind.source,
              matchedValue: ind.matchedValue ?? null,
            }))
          )
        : Promise.resolve(),
      db.insert(riskAssessments).values({
        scanId: inserted.id,
        overallScore: input.riskScore,
        riskCategory: input.riskCategory,
        confidencePercent: input.confidencePercent,
        confidenceLevel: input.riskBreakdownJson.confidenceBreakdown.level,
        verdict: input.verdict,
        breakdownJson: input.riskBreakdownJson as unknown as Record<string, unknown>,
      }),
      input.conclusionJson.investigationHints.length > 0
        ? db.insert(investigationHints).values(
            input.conclusionJson.investigationHints.map((h) => ({
              scanId: inserted.id,
              hintCode: h.id,
              priority: h.priority,
              title: h.title,
              stepsJson: h.steps,
            }))
          )
        : Promise.resolve(),
      input.investigationId
        ? db
            .update(phishInvestigations)
            .set({ updatedAt: new Date() })
            .where(eq(phishInvestigations.id, input.investigationId))
        : Promise.resolve(),
      logAuditEvent({
        userId: input.userId,
        eventType: 'url_scan_completed',
        targetRef: inserted.scanCode,
        detailJson: {
          domain: input.domain,
          riskScore: input.riskScore,
          verdict: input.verdict,
        },
      }),
    ]);

    return { ...inserted, hypotheses: [] };
  } catch (error) {
    console.error('Database error in savePhishScan:', error);
    throw new Error('Failed to save scan record.', { cause: error });
  }
}

export async function listScansForUser(
  uid: string,
  filters?: { search?: string; verdict?: string; investigationCode?: string }
) {
  try {
    const conditions = [eq(users.uid, uid)];

    if (filters?.verdict && filters.verdict !== 'all') {
      conditions.push(eq(phishScans.verdict, filters.verdict as SecurityVerdictCategory));
    }
    if (filters?.search && filters.search.trim()) {
      const pattern = `%${filters.search.trim()}%`;
      conditions.push(
        or(
          ilike(phishScans.submittedUrl, pattern),
          ilike(phishScans.domain, pattern),
          ilike(phishScans.scanCode, pattern),
          ilike(phishScans.urlSha256, pattern)
        )!
      );
    }

    const rows = await db
      .select({ scan: phishScans })
      .from(phishScans)
      .innerJoin(users, eq(phishScans.userId, users.id))
      .leftJoin(phishInvestigations, eq(phishScans.investigationId, phishInvestigations.id))
      .where(
        filters?.investigationCode
          ? and(
              ...conditions,
              eq(phishInvestigations.investigationCode, filters.investigationCode)
            )
          : and(...conditions)
      )
      .orderBy(desc(phishScans.createdAt))
      .limit(100);

    return rows.map((r) => r.scan);
  } catch (error) {
    console.error('Database error in listScansForUser:', error);
    throw new Error('Failed to load scan history.', { cause: error });
  }
}

export async function getScanByCodeForUser(scanCode: string, uid: string) {
  try {
    const rows = await db
      .select({ scan: phishScans })
      .from(phishScans)
      .innerJoin(users, eq(phishScans.userId, users.id))
      .where(and(eq(phishScans.scanCode, scanCode), eq(users.uid, uid)))
      .limit(1);

    const scan = rows[0]?.scan;
    if (!scan) return null;

    const hypRows = await db
      .select()
      .from(investigatorHypotheses)
      .where(eq(investigatorHypotheses.scanId, scan.id))
      .orderBy(desc(investigatorHypotheses.createdAt));

    return {
      ...scan,
      hypotheses: hypRows.map((h) => ({ ...h.evaluationJson, id: h.id })),
    };
  } catch (error) {
    console.error('Database error in getScanByCodeForUser:', error);
    throw new Error('Failed to load scan details.', { cause: error });
  }
}

export async function saveHypothesisForScan(params: {
  scanCode: string;
  uid: string;
  evaluation: HypothesisEvaluationResult;
}) {
  const rows = await db
    .select({ id: phishScans.id, userId: phishScans.userId })
    .from(phishScans)
    .innerJoin(users, eq(phishScans.userId, users.id))
    .where(and(eq(phishScans.scanCode, params.scanCode), eq(users.uid, params.uid)))
    .limit(1);

  if (rows.length === 0) return null;

  const [saved] = await db
    .insert(investigatorHypotheses)
    .values({
      scanId: rows[0].id,
      userId: rows[0].userId,
      hypothesisText: params.evaluation.hypothesis,
      evaluationStatus: params.evaluation.evaluation,
      evaluationJson: params.evaluation,
    })
    .returning();

  await logAuditEvent({
    userId: rows[0].userId,
    eventType: 'hypothesis_evaluated',
    targetRef: params.scanCode,
    detailJson: { evaluation: params.evaluation.evaluation },
  });

  return { ...params.evaluation, id: saved.id };
}

export async function updateScanRemarksForUser(params: {
  scanCode: string;
  uid: string;
  investigatorRemarks: string;
  reviewedBy: string;
}) {
  try {
    const rows = await db
      .select({ id: phishScans.id, userId: phishScans.userId })
      .from(phishScans)
      .innerJoin(users, eq(phishScans.userId, users.id))
      .where(and(eq(phishScans.scanCode, params.scanCode), eq(users.uid, params.uid)))
      .limit(1);

    if (rows.length === 0) return null;

    const [updated] = await db
      .update(phishScans)
      .set({
        investigatorRemarks: params.investigatorRemarks,
        reviewedBy: params.reviewedBy,
        reviewedAt: new Date(),
      })
      .where(eq(phishScans.id, rows[0].id))
      .returning();

    await logAuditEvent({
      userId: rows[0].userId,
      eventType: 'remarks_updated',
      targetRef: params.scanCode,
    });

    return updated;
  } catch (error) {
    console.error('Database error in updateScanRemarksForUser:', error);
    throw new Error('Failed to save investigator remarks.', { cause: error });
  }
}

export async function recordReportApproval(params: {
  reportCode: string;
  scanCode: string;
  uid: string;
  approvedBy: string;
  summary: Record<string, unknown>;
}) {
  const rows = await db
    .select({ id: phishScans.id, userId: phishScans.userId })
    .from(phishScans)
    .innerJoin(users, eq(phishScans.userId, users.id))
    .where(and(eq(phishScans.scanCode, params.scanCode), eq(users.uid, params.uid)))
    .limit(1);

  if (rows.length === 0) return null;

  const [report] = await db
    .insert(phishReports)
    .values({
      reportCode: params.reportCode,
      scanId: rows[0].id,
      userId: rows[0].userId,
      approvedBy: params.approvedBy,
      approvedAt: new Date(),
      reportSummaryJson: params.summary,
    })
    .returning();

  await logAuditEvent({
    userId: rows[0].userId,
    eventType: 'report_approved',
    targetRef: params.reportCode,
    detailJson: { scanCode: params.scanCode },
  });

  return report;
}

export async function deleteScanForUser(scanCode: string, uid: string) {
  try {
    const rows = await db
      .select({ id: phishScans.id, userId: phishScans.userId })
      .from(phishScans)
      .innerJoin(users, eq(phishScans.userId, users.id))
      .where(and(eq(phishScans.scanCode, scanCode), eq(users.uid, uid)))
      .limit(1);

    if (rows.length === 0) return false;

    await db.delete(phishScans).where(eq(phishScans.id, rows[0].id));
    await logAuditEvent({
      userId: rows[0].userId,
      eventType: 'scan_deleted',
      targetRef: scanCode,
    });
    return true;
  } catch (error) {
    console.error('Database error in deleteScanForUser:', error);
    throw new Error('Failed to delete scan record.', { cause: error });
  }
}
