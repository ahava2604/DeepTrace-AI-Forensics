import crypto from 'crypto';
import 'dotenv/config';
import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  createInvestigationForUser,
  deleteScanForUser,
  getScanByCodeForUser,
  listInvestigationsForUser,
  listScansForUser,
  recordReportApproval,
  resolveInvestigationIdForUser,
  saveHypothesisForScan,
  savePhishScan,
  updateInvestigationForUser,
  updateScanRemarksForUser,
} from './src/db/phishRepo.ts';
import { getOrCreateUser } from './src/db/users.ts';
import { evaluateInvestigatorHypothesis } from './src/lib/hypothesisEvaluator.ts';
import { computeRiskAndConclusion } from './src/lib/riskScoring.ts';
import { analyzeUrlLexically, normalizeAndValidateUrl } from './src/lib/urlAnalyzer.ts';
import { AuthRequest, requireAuth } from './src/middleware/auth.ts';
import { gatherDomainIntelligence } from './src/server/domainIntel.ts';
import {
  answerInvestigatorQuestion,
  generateAiPhishingInterpretation,
} from './src/server/geminiPhish.ts';
import {
  getProviderDiagnostics,
  queryThreatIntelligence,
  testProviderConnections,
} from './src/server/threatIntel.ts';
import { inspectWebsiteSafely } from './src/server/webInspector.ts';

// Sliding-window rate limiter
const rateBuckets = new Map<string, number[]>();
function checkRateLimit(key: string, maxRequests = 20, windowMs = 60_000): {
  allowed: boolean;
  retryAfterSec: number;
} {
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) ?? []).filter((t) => now - t < windowMs);
  if (timestamps.length >= maxRequests) {
    const oldest = timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
    rateBuckets.set(key, timestamps);
    return { allowed: false, retryAfterSec };
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return { allowed: true, retryAfterSec: 0 };
}

function makeCode(prefix: string): string {
  const year = new Date().getUTCFullYear();
  const hex = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `${prefix}-${year}-${hex}`;
}

async function performFullUrlScan(rawUrl: string, submitToVirusTotal = false) {
  const urlAnalysis = analyzeUrlLexically(rawUrl);
  const urlSha256 = crypto
    .createHash('sha256')
    .update(urlAnalysis.submittedUrl, 'utf8')
    .digest('hex');

  const [domainIntelBase, inspection] = await Promise.all([
    gatherDomainIntelligence(
      urlAnalysis.normalizedUrl,
      urlAnalysis.hostname,
      urlAnalysis.registrableDomain
    ),
    inspectWebsiteSafely(urlAnalysis.normalizedUrl),
  ]);

  const { threatIntel, abuseIpDb } = await queryThreatIntelligence({
    normalizedUrl: urlAnalysis.normalizedUrl,
    registrableDomain: urlAnalysis.registrableDomain,
    resolvedPublicIp: domainIntelBase.resolvedPublicIp,
    submitToVirusTotal,
    hasSensitiveParams: urlAnalysis.hasSensitiveQueryParams,
  });

  const domainIntel = {
    ...domainIntelBase,
    abuseIpDb,
  };

  const initialScoring = computeRiskAndConclusion({
    urlAnalysis,
    domainIntel,
    threatIntel,
    inspection,
  });

  const aiSummary = await generateAiPhishingInterpretation({
    urlAnalysis,
    domainIntel,
    threatIntel,
    inspection,
    riskBreakdown: initialScoring.riskBreakdown,
  });

  const finalSynthesis = computeRiskAndConclusion({
    urlAnalysis,
    domainIntel,
    threatIntel,
    inspection,
    aiSummary,
  });

  return {
    urlAnalysis,
    urlSha256,
    domainIntel,
    threatIntel,
    inspection,
    aiSummary,
    riskBreakdown: finalSynthesis.riskBreakdown,
    conclusion: finalSynthesis.conclusion,
  };
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: '4mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'PhishGuard AI 2.0' });
  });

  // Live Threat Intelligence Provider Diagnostics (never exposes secrets)
  app.get('/api/providers', async (_req, res) => {
    try {
      const providers = await getProviderDiagnostics();
      res.json({
        providers,
        summary: {
          totalAvailableProviders: providers.length,
          configuredProviders: providers.filter((p) => p.configured).length,
          healthyProviders: providers.filter(
            (p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE'
          ).length,
        },
      });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to load provider diagnostics.',
      });
    }
  });

  app.post('/api/providers/test', async (req, res) => {
    const clientIp = req.ip || 'preview';
    const rate = checkRateLimit(`prov-test:${clientIp}`, 6, 60_000);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.` });
      return;
    }
    try {
      const providers = await testProviderConnections();
      res.json({
        providers,
        summary: {
          totalAvailableProviders: providers.length,
          configuredProviders: providers.filter((p) => p.configured).length,
          healthyProviders: providers.filter(
            (p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE'
          ).length,
        },
      });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Provider connectivity test failed.',
      });
    }
  });

  // Curated benchmark & QA validation suite
  app.get('/api/test-dataset', (_req, res) => {
    res.json({
      samples: [
        {
          id: 'legit-github',
          label: 'Legitimate Domain (GitHub)',
          expectedCategory: 'LOW OBSERVED RISK',
          url: 'https://github.com/login',
          description: 'Official domain with valid DNS/TLS and clean lexical structure.',
        },
        {
          id: 'lookalike-paypal',
          label: 'Brand Subdomain Lookalike + External Redirect',
          expectedCategory: 'HIGH-RISK / STRONGLY SUSPICIOUS',
          url: 'https://paypal.com.account-verify-alert.example/signin?redirect=https://evil.example/steal',
          description: 'Protected brand stuffed in subdomain paired with credential path and external redirect query.',
        },
        {
          id: 'typosquat-microsoft',
          label: 'Typosquatting Domain Pattern',
          expectedCategory: 'SUSPICIOUS',
          url: 'https://rnicrosoft-support.example/auth/reset',
          description: 'Leet homoglyph ("rn" for "m") impersonating Microsoft with reset path.',
        },
        {
          id: 'ip-literal-login',
          label: 'IP-Address Credential URL',
          expectedCategory: 'HIGH-RISK / STRONGLY SUSPICIOUS',
          url: 'http://192.0.2.44/webmail/login.php?session=verify',
          description: 'Plain HTTP raw IP host paired with webmail credential path.',
        },
        {
          id: 'idn-encoded',
          label: 'Punycode IDN + Double Percent-Encoding',
          expectedCategory: 'HIGH-RISK / STRONGLY SUSPICIOUS',
          url: 'https://xn--pple-43d.example/account%2Fverify%2520login?next=https://login.example',
          description: 'Punycode internationalized domain paired with nested %2520 encoding.',
        },
        {
          id: 'ssrf-blocked-test',
          label: 'SSRF Internal Loopback Protection Test',
          expectedCategory: 'SUSPICIOUS (Blocked by SSRF Guard)',
          url: 'http://127.0.0.1:8080/admin',
          description: 'Confirms backend SSRF guard blocks loopback inspection cleanly.',
        },
      ],
    });
  });

  // Stateless preview scan (for immediate live testing before Sign-In, rate-limited, zero DB writes, zero secrets leaked)
  app.post('/api/scan/preview', async (req, res) => {
    const clientIp = req.ip || 'preview';
    const rate = checkRateLimit(`preview:${clientIp}`, 12, 60_000);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.` });
      return;
    }

    try {
      const { url, submitToVirusTotal } = req.body as {
        url?: string;
        submitToVirusTotal?: boolean;
      };
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'Missing URL parameter.' });
        return;
      }
      const validated = normalizeAndValidateUrl(url);
      if (!validated.valid) {
        res.status(400).json({ error: validated.error || 'Invalid URL.' });
        return;
      }

      const result = await performFullUrlScan(url, Boolean(submitToVirusTotal));
      const providers = await getProviderDiagnostics();
      const now = new Date().toISOString();

      res.json({
        providers,
        scan: {
          id: Date.now(),
          scanCode: makeCode('PRV'),
          investigationId: null,
          userId: 0,
          submittedUrl: result.urlAnalysis.submittedUrl,
          normalizedUrl: result.urlAnalysis.normalizedUrl,
          domain: result.urlAnalysis.registrableDomain,
          urlSha256: result.urlSha256,
          riskScore: result.riskBreakdown.overallScore,
          riskCategory: result.riskBreakdown.riskCategory,
          verdict: result.conclusion.verdict,
          confidencePercent: result.riskBreakdown.confidencePercent,
          urlAnalysisJson: result.urlAnalysis,
          domainIntelJson: result.domainIntel,
          threatIntelJson: result.threatIntel,
          inspectionJson: result.inspection,
          riskBreakdownJson: result.riskBreakdown,
          aiSummaryJson: result.aiSummary,
          conclusionJson: result.conclusion,
          hypotheses: [],
          investigatorRemarks: null,
          reviewedBy: null,
          reviewedAt: null,
          createdAt: now,
        },
      });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Preview scan failed.',
      });
    }
  });

  // Authenticated Single URL Scan (persists across Cloud SQL normalized tables)
  app.post('/api/scan', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      const email = req.user?.email ?? 'analyst@phishguard.local';
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      const rate = checkRateLimit(uid, 20, 60_000);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.`,
        });
        return;
      }

      const { url, investigationCode, submitToVirusTotal } = req.body as {
        url?: string;
        investigationCode?: string;
        submitToVirusTotal?: boolean;
      };
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'Missing URL parameter.' });
        return;
      }

      const validated = normalizeAndValidateUrl(url);
      if (!validated.valid) {
        res.status(400).json({ error: validated.error || 'Invalid URL.' });
        return;
      }

      const result = await performFullUrlScan(url, Boolean(submitToVirusTotal));
      const userRecord = await getOrCreateUser(uid, email, req.user?.name ?? null);
      const invId = investigationCode
        ? await resolveInvestigationIdForUser(investigationCode, uid)
        : null;

      const saved = await savePhishScan({
        scanCode: makeCode('SCN'),
        investigationId: invId,
        userId: userRecord.id,
        submittedUrl: result.urlAnalysis.submittedUrl,
        normalizedUrl: result.urlAnalysis.normalizedUrl,
        domain: result.urlAnalysis.registrableDomain,
        urlSha256: result.urlSha256,
        riskScore: result.riskBreakdown.overallScore,
        riskCategory: result.riskBreakdown.riskCategory,
        verdict: result.conclusion.verdict,
        confidencePercent: result.riskBreakdown.confidencePercent,
        urlAnalysisJson: result.urlAnalysis,
        domainIntelJson: result.domainIntel,
        threatIntelJson: result.threatIntel,
        inspectionJson: result.inspection,
        riskBreakdownJson: result.riskBreakdown,
        aiSummaryJson: result.aiSummary,
        conclusionJson: result.conclusion,
      });

      const providers = await getProviderDiagnostics();
      res.status(201).json({ scan: saved, providers });
    } catch (err: unknown) {
      console.error('Scan error:', err);
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Scan execution failed.',
      });
    }
  });

  // Batch URL scan (authenticated, up to 15 URLs)
  app.post('/api/scan/batch', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      const email = req.user?.email ?? 'analyst@phishguard.local';
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      const rate = checkRateLimit(`batch:${uid}`, 5, 60_000);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: `Batch scan rate limit exceeded. Retry in ${rate.retryAfterSec}s.`,
        });
        return;
      }

      const { urls, investigationCode } = req.body as {
        urls?: string[];
        investigationCode?: string;
      };
      if (!Array.isArray(urls) || urls.length === 0) {
        res.status(400).json({ error: 'Provide an array of URLs to scan.' });
        return;
      }

      const uniqueUrls = Array.from(new Set(urls.map((u) => String(u).trim()).filter(Boolean))).slice(
        0,
        15
      );
      const userRecord = await getOrCreateUser(uid, email, req.user?.name ?? null);
      const invId = investigationCode
        ? await resolveInvestigationIdForUser(investigationCode, uid)
        : null;

      const scans = [];
      const errors: Array<{ url: string; error: string }> = [];

      for (const rawUrl of uniqueUrls) {
        const validated = normalizeAndValidateUrl(rawUrl);
        if (!validated.valid) {
          errors.push({ url: rawUrl, error: validated.error || 'Invalid URL' });
          continue;
        }
        try {
          const result = await performFullUrlScan(rawUrl, false);
          const saved = await savePhishScan({
            scanCode: makeCode('SCN'),
            investigationId: invId,
            userId: userRecord.id,
            submittedUrl: result.urlAnalysis.submittedUrl,
            normalizedUrl: result.urlAnalysis.normalizedUrl,
            domain: result.urlAnalysis.registrableDomain,
            urlSha256: result.urlSha256,
            riskScore: result.riskBreakdown.overallScore,
            riskCategory: result.riskBreakdown.riskCategory,
            verdict: result.conclusion.verdict,
            confidencePercent: result.riskBreakdown.confidencePercent,
            urlAnalysisJson: result.urlAnalysis,
            domainIntelJson: result.domainIntel,
            threatIntelJson: result.threatIntel,
            inspectionJson: result.inspection,
            riskBreakdownJson: result.riskBreakdown,
            aiSummaryJson: result.aiSummary,
            conclusionJson: result.conclusion,
          });
          scans.push(saved);
        } catch (err: unknown) {
          errors.push({
            url: rawUrl,
            error: err instanceof Error ? err.message : 'Scan failed',
          });
        }
      }

      res.status(201).json({ scans, errors });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Batch scan failed.',
      });
    }
  });

  // Module 6: Evaluate Investigator Hypothesis
  app.post('/api/investigator/evaluate-hypothesis', async (req, res) => {
    const clientIp = req.ip || 'preview';
    const rate = checkRateLimit(`hyp:${clientIp}`, 30, 60_000);
    if (!rate.allowed) {
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.` });
      return;
    }

    try {
      const { hypothesis, scanCode, scanSnapshot } = req.body as {
        hypothesis?: string;
        scanCode?: string;
        scanSnapshot?: {
          urlAnalysisJson: ReturnType<typeof analyzeUrlLexically>;
          domainIntelJson: Parameters<typeof evaluateInvestigatorHypothesis>[0]['domainIntel'];
          threatIntelJson: Parameters<typeof evaluateInvestigatorHypothesis>[0]['threatIntel'];
          inspectionJson: Parameters<typeof evaluateInvestigatorHypothesis>[0]['inspection'];
          riskBreakdownJson: Parameters<typeof evaluateInvestigatorHypothesis>[0]['riskBreakdown'];
          conclusionJson: Parameters<typeof evaluateInvestigatorHypothesis>[0]['conclusion'];
        };
      };

      if (!hypothesis || hypothesis.trim().length < 5) {
        res.status(400).json({ error: 'Enter an investigation hypothesis (at least 5 characters).' });
        return;
      }

      if (!scanSnapshot) {
        res.status(400).json({ error: 'Scan telemetry snapshot is required for hypothesis evaluation.' });
        return;
      }

      const evaluation = evaluateInvestigatorHypothesis({
        hypothesis: hypothesis.trim().slice(0, 500),
        urlAnalysis: scanSnapshot.urlAnalysisJson,
        domainIntel: scanSnapshot.domainIntelJson,
        threatIntel: scanSnapshot.threatIntelJson,
        inspection: scanSnapshot.inspectionJson,
        riskBreakdown: scanSnapshot.riskBreakdownJson,
        conclusion: scanSnapshot.conclusionJson,
      });

      // Optionally persist to DB if Bearer token is valid and scanCode is stored
      const authHeader = req.headers.authorization;
      if (authHeader?.startsWith('Bearer ') && scanCode && !scanCode.startsWith('PRV-') && !scanCode.startsWith('LOC-')) {
        try {
          const { adminAuth } = await import('./src/lib/firebase-admin.ts');
          const decoded = await adminAuth.verifyIdToken(authHeader.split('Bearer ')[1]);
          const saved = await saveHypothesisForScan({
            scanCode,
            uid: decoded.uid,
            evaluation,
          });
          if (saved) {
            res.json({ evaluation: saved });
            return;
          }
        } catch {
          // Non-fatal fallback to transient evaluation
        }
      }

      res.json({ evaluation });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Hypothesis evaluation failed.',
      });
    }
  });

  // Module 6D: Investigator Reasoning Assistant Q&A
  app.post('/api/investigator/ask', async (req, res) => {
    const clientIp = req.ip || 'preview';
    const rate = checkRateLimit(`ask:${clientIp}`, 20, 60_000);
    if (!rate.allowed) {
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.` });
      return;
    }

    try {
      const { question, scanSnapshot } = req.body as {
        question?: string;
        scanSnapshot?: {
          normalizedUrl: string;
          domain: string;
          domainIntelJson: Parameters<typeof answerInvestigatorQuestion>[0]['domainIntel'];
          threatIntelJson: Parameters<typeof answerInvestigatorQuestion>[0]['threatIntel'];
          inspectionJson: Parameters<typeof answerInvestigatorQuestion>[0]['inspection'];
          riskBreakdownJson: Parameters<typeof answerInvestigatorQuestion>[0]['riskBreakdown'];
          conclusionJson: Parameters<typeof answerInvestigatorQuestion>[0]['conclusion'];
          hypotheses?: Parameters<typeof answerInvestigatorQuestion>[0]['hypotheses'];
        };
      };

      if (!question || question.trim().length < 3 || !scanSnapshot) {
        res.status(400).json({ error: 'Question and active scan telemetry are required.' });
        return;
      }

      const reply = await answerInvestigatorQuestion({
        question: question.trim().slice(0, 800),
        normalizedUrl: scanSnapshot.normalizedUrl,
        domain: scanSnapshot.domain,
        domainIntel: scanSnapshot.domainIntelJson,
        threatIntel: scanSnapshot.threatIntelJson,
        inspection: scanSnapshot.inspectionJson,
        riskBreakdown: scanSnapshot.riskBreakdownJson,
        conclusion: scanSnapshot.conclusionJson,
        hypotheses: scanSnapshot.hypotheses ?? [],
      });

      res.json(reply);
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Investigator assistant failed.',
      });
    }
  });

  // Investigation Workspace CRUD
  app.get('/api/investigations', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const investigations = await listInvestigationsForUser(uid);
      res.json({ investigations });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to load investigations.',
      });
    }
  });

  app.post('/api/investigations', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      const email = req.user?.email ?? 'analyst@phishguard.local';
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const { title, notes } = req.body as { title?: string; notes?: string };
      if (!title || title.trim().length < 2) {
        res.status(400).json({ error: 'Investigation title is required.' });
        return;
      }
      const userRecord = await getOrCreateUser(uid, email, req.user?.name ?? null);
      const created = await createInvestigationForUser({
        userId: userRecord.id,
        investigationCode: makeCode('PG'),
        title: title.trim().slice(0, 140),
        notes: typeof notes === 'string' ? notes.slice(0, 4000) : undefined,
      });
      res.status(201).json({ investigation: created });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to create investigation.',
      });
    }
  });

  app.patch('/api/investigations/:code', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const code = Array.isArray(req.params.code) ? req.params.code[0] : req.params.code;
      const { title, status, notes } = req.body as {
        title?: string;
        status?: string;
        notes?: string;
      };

      const validStatuses = new Set(['open', 'in_review', 'closed']);
      if (status !== undefined && !validStatuses.has(status)) {
        res.status(400).json({ error: 'Invalid investigation status.' });
        return;
      }

      const updated = await updateInvestigationForUser({
        investigationCode: code,
        uid,
        title: typeof title === 'string' ? title.trim().slice(0, 140) : undefined,
        status,
        notes: typeof notes === 'string' ? notes.slice(0, 4000) : undefined,
      });
      if (!updated) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ investigation: updated });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to update investigation.',
      });
    }
  });

  // Scan History, Remarks, Report Approval
  app.get('/api/scans', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const search = typeof req.query.search === 'string' ? req.query.search : undefined;
      const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : undefined;
      const investigationCode =
        typeof req.query.investigationCode === 'string'
          ? req.query.investigationCode
          : undefined;

      const scans = await listScansForUser(uid, { search, verdict, investigationCode });
      res.json({ scans });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to fetch scan history.',
      });
    }
  });

  app.get('/api/scans/:scanCode', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const scanCode = Array.isArray(req.params.scanCode)
        ? req.params.scanCode[0]
        : req.params.scanCode;
      const scan = await getScanByCodeForUser(scanCode, uid);
      if (!scan) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      res.json({ scan });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to load scan record.',
      });
    }
  });

  app.patch('/api/scans/:scanCode/remarks', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const scanCode = Array.isArray(req.params.scanCode)
        ? req.params.scanCode[0]
        : req.params.scanCode;
      const { investigatorRemarks } = req.body as { investigatorRemarks?: string };
      const cleanRemarks =
        typeof investigatorRemarks === 'string' ? investigatorRemarks.slice(0, 4000) : '';

      const updated = await updateScanRemarksForUser({
        scanCode,
        uid,
        investigatorRemarks: cleanRemarks,
        reviewedBy: req.user?.email ?? req.user?.name ?? uid,
      });
      if (!updated) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      res.json({ scan: updated });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to save remarks.',
      });
    }
  });

  app.post('/api/reports/approve', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const { scanCode, summary } = req.body as {
        scanCode?: string;
        summary?: Record<string, unknown>;
      };
      if (!scanCode) {
        res.status(400).json({ error: 'scanCode is required.' });
        return;
      }
      const report = await recordReportApproval({
        reportCode: makeCode('RPT'),
        scanCode,
        uid,
        approvedBy: req.user?.email ?? req.user?.name ?? uid,
        summary: summary ?? {},
      });
      if (!report) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      res.status(201).json({ report });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to record report approval.',
      });
    }
  });

  app.delete('/api/scans/:scanCode', requireAuth, async (req: AuthRequest, res) => {
    try {
      const uid = req.user?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      const scanCode = Array.isArray(req.params.scanCode)
        ? req.params.scanCode[0]
        : req.params.scanCode;
      const deleted = await deleteScanForUser(scanCode, uid);
      if (!deleted) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      res.json({ deleted: true });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to delete scan.',
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard AI 2.0 server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
