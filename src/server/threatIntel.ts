import crypto from 'node:crypto';
import { and, desc, eq, gt } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { apiHealthChecks, intelligenceResults, threatIntelProviders } from '../db/schema.ts';
import type {
  AbuseIpDbResult,
  ProviderStatusLabel,
  ThreatIntelReport,
  ThreatIntelSourceResult,
  ThreatProviderDiagnostic,
} from '../types/phishing.ts';
import { isBlockedIpAddress } from './ssrfGuard.ts';

interface ProviderMeta {
  providerKey: string;
  displayName: string;
  envVarName: string;
  quotaInfo: string;
  configurationInstructions: string;
  getKey: () => string | undefined;
}

const PROVIDER_REGISTRY: ProviderMeta[] = [
  {
    providerKey: 'virustotal',
    displayName: 'VirusTotal API v3',
    envVarName: 'VIRUSTOTAL_API_KEY',
    quotaInfo: 'Public tier: 4 req/min · 500 req/day',
    configurationInstructions:
      'Set VIRUSTOTAL_API_KEY in AI Studio Secrets, local .env, or Netlify Environment Variables (obtain from virustotal.com -> Profile -> API Key).',
    getKey: () => process.env.VIRUSTOTAL_API_KEY?.trim() || undefined,
  },
  {
    providerKey: 'google_safe_browsing',
    displayName: 'Google Safe Browsing / Web Risk',
    envVarName: 'GOOGLE_SAFE_BROWSING_API_KEY / GOOGLE_WEB_RISK_API_KEY',
    quotaInfo: 'Safe Browsing v4: up to 10,000 req/day · Web Risk for commercial SLA',
    configurationInstructions:
      'Enable Safe Browsing API (or Web Risk API for commercial use) in Google Cloud Console and set GOOGLE_SAFE_BROWSING_API_KEY (or GOOGLE_WEB_RISK_API_KEY) on the server.',
    getKey: () =>
      process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim() ||
      process.env.GOOGLE_WEB_RISK_API_KEY?.trim() ||
      undefined,
  },
  {
    providerKey: 'urlhaus',
    displayName: 'URLhaus Malware Intel (abuse.ch)',
    envVarName: 'URLHAUS_AUTH_KEY',
    quotaInfo: 'Malware-distribution feed · Free Auth-Key via auth.abuse.ch',
    configurationInstructions:
      'Register an Auth-Key at auth.abuse.ch and set URLHAUS_AUTH_KEY in server environment variables.',
    getKey: () => process.env.URLHAUS_AUTH_KEY?.trim() || undefined,
  },
  {
    providerKey: 'phishtank',
    displayName: 'PhishTank Verification API',
    envVarName: 'PHISHTANK_APP_KEY',
    quotaInfo: 'Community phishing database · App Key increases rate threshold',
    configurationInstructions:
      'Create a PhishTank application key at phishtank.com and configure PHISHTANK_APP_KEY (or PHISHTANK_API_KEY) in server secrets.',
    getKey: () =>
      process.env.PHISHTANK_APP_KEY?.trim() ||
      process.env.PHISHTANK_API_KEY?.trim() ||
      undefined,
  },
  {
    providerKey: 'abuseipdb',
    displayName: 'AbuseIPDB API v2',
    envVarName: 'ABUSEIPDB_API_KEY',
    quotaInfo: 'Free tier: 1,000 public IP checks/day',
    configurationInstructions:
      'Generate an APIv2 key at abuseipdb.com/account/api and set ABUSEIPDB_API_KEY in server environment variables.',
    getKey: () => process.env.ABUSEIPDB_API_KEY?.trim() || undefined,
  },
];

// In-memory TTL cache (15 min) + runtime telemetry stats
const memCache = new Map<string, { expiresAt: number; value: unknown }>();
const runtimeHealth = new Map<
  string,
  {
    status: ProviderStatusLabel;
    lastSuccessfulCheck: string | null;
    lastError: string | null;
    requestsPerformed: number;
    lastResponseTimeMs: number | null;
  }
>();

function cacheHash(prefix: string, target: string): string {
  return `${prefix}:${crypto.createHash('sha256').update(target).digest('hex')}`;
}

async function getCached<T>(key: string): Promise<T | null> {
  const mem = memCache.get(key);
  if (mem && mem.expiresAt > Date.now()) {
    return mem.value as T;
  }
  try {
    const [row] = await db
      .select()
      .from(intelligenceResults)
      .where(
        and(
          eq(intelligenceResults.cacheKey, key),
          gt(intelligenceResults.expiresAt, new Date())
        )
      )
      .orderBy(desc(intelligenceResults.createdAt))
      .limit(1);
    if (row?.rawPayloadJson) {
      memCache.set(key, {
        expiresAt: new Date(row.expiresAt).getTime(),
        value: row.rawPayloadJson,
      });
      return row.rawPayloadJson as T;
    }
  } catch {
    // Non-fatal cache fallback
  }
  return null;
}

async function setCached(
  key: string,
  providerKey: string,
  lookupStatus: string,
  classification: string,
  detectionsCount: number | null,
  responseTimeMs: number | null,
  payload: unknown
): Promise<void> {
  const ttlMs = 15 * 60 * 1000;
  const expiresAt = new Date(Date.now() + ttlMs);
  memCache.set(key, { expiresAt: expiresAt.getTime(), value: payload });
  try {
    await db.insert(intelligenceResults).values({
      scanId: null,
      cacheKey: key,
      providerKey,
      lookupStatus,
      classification,
      detectionsCount,
      responseTimeMs,
      rawPayloadJson: payload as Record<string, unknown>,
      expiresAt,
    });
  } catch {
    // Non-fatal DB cache write
  }
}

async function recordProviderOutcome(
  providerKey: string,
  status: ProviderStatusLabel,
  responseTimeMs: number | null,
  errorMessage: string | null
): Promise<void> {
  const meta = PROVIDER_REGISTRY.find((p) => p.providerKey === providerKey);
  if (!meta) return;
  const prev = runtimeHealth.get(providerKey);
  const nextReqCount = (prev?.requestsPerformed ?? 0) + 1;
  const nowIso = new Date().toISOString();
  const lastSuccessfulCheck =
    status === 'CONNECTED' || status === 'AVAILABLE'
      ? nowIso
      : prev?.lastSuccessfulCheck ?? null;

  runtimeHealth.set(providerKey, {
    status,
    lastSuccessfulCheck,
    lastError: errorMessage,
    requestsPerformed: nextReqCount,
    lastResponseTimeMs: responseTimeMs,
  });

  try {
    await db
      .insert(threatIntelProviders)
      .values({
        providerKey: meta.providerKey,
        displayName: meta.displayName,
        envVarName: meta.envVarName,
        status,
        isConfigured: Boolean(meta.getKey()),
        requestsPerformed: 1,
        lastSuccessfulCheck: status === 'CONNECTED' ? new Date() : null,
        lastError: errorMessage,
        lastResponseTimeMs: responseTimeMs,
        quotaInfo: meta.quotaInfo,
      })
      .onConflictDoUpdate({
        target: threatIntelProviders.providerKey,
        set: {
          status,
          isConfigured: Boolean(meta.getKey()),
          requestsPerformed: nextReqCount,
          ...(status === 'CONNECTED' ? { lastSuccessfulCheck: new Date() } : {}),
          lastError: errorMessage,
          lastResponseTimeMs: responseTimeMs,
          updatedAt: new Date(),
        },
      });

    await db.insert(apiHealthChecks).values({
      providerKey,
      status,
      responseTimeMs,
      errorMessage,
    });
  } catch {
    // Non-fatal telemetry logging
  }
}

async function checkVirusTotal(params: {
  url: string;
  domain: string;
  publicIp: string | null;
  submitForAnalysis: boolean;
  hasSensitiveParams: boolean;
}): Promise<ThreatIntelSourceResult> {
  const now = new Date().toISOString();
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    await recordProviderOutcome('virustotal', 'NOT CONFIGURED', null, 'VIRUSTOTAL_API_KEY missing');
    return {
      providerKey: 'virustotal',
      source: 'VirusTotal API v3',
      scope: 'phishing_and_malware',
      providerStatus: 'NOT CONFIGURED',
      lookupStatus: 'not_configured',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs: null,
      quotaInfo: 'Public tier: 4 req/min · 500 req/day',
      lastCheckedAt: now,
      detail: 'CONFIGURATION REQUIRED: Set VIRUSTOTAL_API_KEY in server secrets.',
      cached: false,
    };
  }

  const cKey = cacheHash('vt-v3', `${params.url}|${params.domain}|${params.publicIp ?? ''}`);
  const cached = await getCached<ThreatIntelSourceResult>(cKey);
  if (cached) {
    return { ...cached, cached: true, lastCheckedAt: now };
  }

  const startMs = Date.now();
  try {
    const urlId = Buffer.from(params.url)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

    const headers = { 'x-apikey': apiKey, Accept: 'application/json' };
    const fetchWithTimeout = async (endpoint: string, init?: RequestInit) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5500);
      try {
        return await fetch(endpoint, { ...init, signal: controller.signal, headers });
      } finally {
        clearTimeout(timer);
      }
    };

    const [urlRes, domainRes, ipRes] = await Promise.all([
      fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${urlId}`),
      params.domain && !isBlockedIpAddress(params.domain)
        ? fetchWithTimeout(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(params.domain)}`)
        : Promise.resolve(null),
      params.publicIp && !isBlockedIpAddress(params.publicIp)
        ? fetchWithTimeout(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(params.publicIp)}`)
        : Promise.resolve(null),
    ]);

    const responseTimeMs = Date.now() - startMs;

    if (urlRes.status === 429) {
      await recordProviderOutcome('virustotal', 'RATE LIMITED', responseTimeMs, 'HTTP 429 Quota reached');
      return {
        providerKey: 'virustotal',
        source: 'VirusTotal API v3',
        scope: 'phishing_and_malware',
        providerStatus: 'RATE LIMITED',
        lookupStatus: 'rate_limited',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Rate limit exceeded (HTTP 429)',
        lastCheckedAt: now,
        detail: 'VirusTotal API quota temporarily reached (HTTP 429). Retry shortly.',
        cached: false,
      };
    }

    let submittedNotice = '';
    if (urlRes.status === 404 && params.submitForAnalysis && !params.hasSensitiveParams) {
      try {
        const subRes = await fetchWithTimeout('https://www.virustotal.com/api/v3/urls', {
          method: 'POST',
          headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ url: params.url }).toString(),
        });
        if (subRes.ok) {
          submittedNotice = ' Submitted URL for asynchronous VirusTotal analysis.';
        }
      } catch {
        // Ignore optional submission failure
      }
    }

    let domainReportSummary: string | null = null;
    let domainReputation: number | null = null;
    let domainMalicious = 0;
    if (domainRes && domainRes.ok) {
      const domJson = (await domainRes.json()) as {
        data?: {
          attributes?: {
            reputation?: number;
            last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number };
            categories?: Record<string, string>;
          };
        };
      };
      const attr = domJson.data?.attributes;
      domainReputation = attr?.reputation ?? null;
      domainMalicious = attr?.last_analysis_stats?.malicious ?? 0;
      const cats = Object.values(attr?.categories ?? {}).slice(0, 3).join(', ');
      domainReportSummary = `Domain rep: ${domainReputation ?? 0}, ${domainMalicious} malicious flags${cats ? ` (${cats})` : ''}`;
    }

    let ipReportSummary: string | null = null;
    if (ipRes && ipRes.ok) {
      const ipJson = (await ipRes.json()) as {
        data?: {
          attributes?: {
            reputation?: number;
            as_owner?: string;
            last_analysis_stats?: { malicious?: number; suspicious?: number };
          };
        };
      };
      const attr = ipJson.data?.attributes;
      ipReportSummary = `IP ${params.publicIp} (${attr?.as_owner ?? 'Unknown ASN'}): ${attr?.last_analysis_stats?.malicious ?? 0} malicious flags`;
    }

    if (urlRes.status === 404) {
      await recordProviderOutcome('virustotal', 'CONNECTED', responseTimeMs, null);
      const resObj: ThreatIntelSourceResult = {
        providerKey: 'virustotal',
        source: 'VirusTotal API v3',
        scope: 'phishing_and_malware',
        providerStatus: 'CONNECTED',
        lookupStatus: 'checked',
        classification:
          domainMalicious >= 2 ? 'Suspicious reputation indicator' : 'No known threat match',
        threatCategory: domainMalicious >= 2 ? 'Domain Reputation Flag' : null,
        detectionsCount: domainMalicious,
        harmlessCount: null,
        suspiciousCount: 0,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: domainReputation,
        domainReportSummary,
        ipReportSummary,
        tags: [],
        referenceUrl: `https://www.virustotal.com/gui/url/${urlId}`,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Public tier: 4 req/min · 500 req/day',
        lastCheckedAt: now,
        detail: `URL not previously indexed in VirusTotal.${submittedNotice}${domainReportSummary ? ` ${domainReportSummary}.` : ''}`,
        cached: false,
      };
      await setCached(cKey, 'virustotal', 'checked', resObj.classification, resObj.detectionsCount, responseTimeMs, resObj);
      return resObj;
    }

    if (!urlRes.ok) {
      await recordProviderOutcome('virustotal', 'ERROR', responseTimeMs, `HTTP ${urlRes.status}`);
      return {
        providerKey: 'virustotal',
        source: 'VirusTotal API v3',
        scope: 'phishing_and_malware',
        providerStatus: 'ERROR',
        lookupStatus: 'error',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: domainReputation,
        domainReportSummary,
        ipReportSummary,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Public tier: 4 req/min · 500 req/day',
        lastCheckedAt: now,
        detail: `VirusTotal API v3 returned HTTP ${urlRes.status}.`,
        cached: false,
      };
    }

    const data = (await urlRes.json()) as {
      data?: {
        attributes?: {
          reputation?: number;
          last_analysis_date?: number;
          tags?: string[];
          categories?: Record<string, string>;
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            harmless?: number;
            undetected?: number;
          };
          last_analysis_results?: Record<
            string,
            { category?: string; engine_name?: string; result?: string }
          >;
        };
      };
    };

    const attr = data.data?.attributes;
    const stats = attr?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;
    const harmless = stats?.harmless ?? 0;
    const undetected = stats?.undetected ?? 0;
    const total = malicious + suspicious + harmless + undetected;

    const detectedEngineNames = Object.values(attr?.last_analysis_results ?? {})
      .filter((r) => r.category === 'malicious' || r.category === 'suspicious')
      .map((r) => `${r.engine_name ?? 'Engine'}${r.result ? ` (${r.result})` : ''}`)
      .slice(0, 10);

    const isPhishCategory = detectedEngineNames.some((e) => /phish/i.test(e));
    const classification: ThreatIntelSourceResult['classification'] =
      malicious >= 2
        ? isPhishCategory
          ? 'Confirmed phishing match'
          : 'Known malware distribution'
        : malicious === 1 || suspicious >= 1 || domainMalicious >= 2
          ? 'Suspicious reputation indicator'
          : 'No known threat match';

    await recordProviderOutcome('virustotal', 'CONNECTED', responseTimeMs, null);
    const result: ThreatIntelSourceResult = {
      providerKey: 'virustotal',
      source: 'VirusTotal API v3',
      scope: 'phishing_and_malware',
      providerStatus: 'CONNECTED',
      lookupStatus: 'checked',
      classification,
      threatCategory:
        malicious > 0
          ? Object.values(attr?.categories ?? {}).slice(0, 3).join(', ') || 'Multi-engine security flag'
          : null,
      detectionsCount: malicious + suspicious,
      harmlessCount: harmless,
      suspiciousCount: suspicious,
      undetectedCount: undetected,
      totalEngines: total,
      detectedEngineNames,
      reputationScore: attr?.reputation ?? domainReputation,
      domainReportSummary,
      ipReportSummary,
      tags: attr?.tags ?? [],
      referenceUrl: `https://www.virustotal.com/gui/url/${urlId}`,
      dateAdded: attr?.last_analysis_date
        ? new Date(attr.last_analysis_date * 1000).toISOString()
        : null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: 'Public tier: 4 req/min · 500 req/day',
      lastCheckedAt: now,
      detail: `${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless across ${total} engines.`,
      cached: false,
    };
    await setCached(cKey, 'virustotal', 'checked', result.classification, result.detectionsCount, responseTimeMs, result);
    return result;
  } catch (err: unknown) {
    const responseTimeMs = Date.now() - startMs;
    const msg = err instanceof Error ? err.message : 'VirusTotal lookup failed.';
    await recordProviderOutcome('virustotal', 'ERROR', responseTimeMs, msg);
    return {
      providerKey: 'virustotal',
      source: 'VirusTotal API v3',
      scope: 'phishing_and_malware',
      providerStatus: 'ERROR',
      lookupStatus: 'error',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: 'Public tier: 4 req/min · 500 req/day',
      lastCheckedAt: now,
      detail: msg,
      cached: false,
    };
  }
}

async function checkGoogleSafeBrowsingOrWebRisk(url: string): Promise<ThreatIntelSourceResult> {
  const now = new Date().toISOString();
  const webRiskKey = process.env.GOOGLE_WEB_RISK_API_KEY?.trim();
  const gsbKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  const usingWebRisk = Boolean(webRiskKey);
  const apiKey = webRiskKey || gsbKey;

  if (!apiKey) {
    await recordProviderOutcome('google_safe_browsing', 'NOT CONFIGURED', null, 'API key missing');
    return {
      providerKey: 'google_safe_browsing',
      source: 'Google Safe Browsing / Web Risk',
      scope: 'phishing_and_malware',
      providerStatus: 'NOT CONFIGURED',
      lookupStatus: 'not_configured',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs: null,
      quotaInfo: 'Safe Browsing v4 / Web Risk API',
      lastCheckedAt: now,
      detail: 'CONFIGURATION REQUIRED: Set GOOGLE_SAFE_BROWSING_API_KEY (or GOOGLE_WEB_RISK_API_KEY).',
      cached: false,
    };
  }

  const cKey = cacheHash(usingWebRisk ? 'webrisk' : 'gsb-v4', url);
  const cached = await getCached<ThreatIntelSourceResult>(cKey);
  if (cached) return { ...cached, cached: true, lastCheckedAt: now };

  const startMs = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);

    let res: Response;
    let threatTypes: string[] = [];

    if (usingWebRisk) {
      const qs = new URLSearchParams({ uri: url, key: apiKey });
      ['SOCIAL_ENGINEERING', 'MALWARE', 'UNWANTED_SOFTWARE'].forEach((t) =>
        qs.append('threatTypes', t)
      );
      res = await fetch(`https://webrisk.googleapis.com/v1/uris:search?${qs.toString()}`, {
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (res.ok) {
        const json = (await res.json()) as { threat?: { threatTypes?: string[] } };
        threatTypes = json.threat?.threatTypes ?? [];
      }
    } else {
      res = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
        {
          method: 'POST',
          signal: controller.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: { clientId: 'phishguard-ai', clientVersion: '2.0.0' },
            threatInfo: {
              threatTypes: [
                'SOCIAL_ENGINEERING',
                'MALWARE',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION',
              ],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url }],
            },
          }),
        }
      );
      clearTimeout(timer);
      if (res.ok) {
        const json = (await res.json()) as {
          matches?: Array<{ threatType?: string; threat?: { url?: string } }>;
        };
        threatTypes = (json.matches ?? [])
          .map((m) => m.threatType)
          .filter((t): t is string => Boolean(t));
      }
    }

    const responseTimeMs = Date.now() - startMs;

    if (res.status === 429) {
      await recordProviderOutcome('google_safe_browsing', 'RATE LIMITED', responseTimeMs, 'HTTP 429');
      return {
        providerKey: 'google_safe_browsing',
        source: usingWebRisk ? 'Google Web Risk API' : 'Google Safe Browsing v4',
        scope: 'phishing_and_malware',
        providerStatus: 'RATE LIMITED',
        lookupStatus: 'rate_limited',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Quota reached (HTTP 429)',
        lastCheckedAt: now,
        detail: 'Google threat lookup quota exceeded (HTTP 429).',
        cached: false,
      };
    }

    if (!res.ok) {
      await recordProviderOutcome('google_safe_browsing', 'ERROR', responseTimeMs, `HTTP ${res.status}`);
      return {
        providerKey: 'google_safe_browsing',
        source: usingWebRisk ? 'Google Web Risk API' : 'Google Safe Browsing v4',
        scope: 'phishing_and_malware',
        providerStatus: 'ERROR',
        lookupStatus: 'error',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: usingWebRisk ? 'Google Web Risk v1' : 'Google Safe Browsing v4',
        lastCheckedAt: now,
        detail: `API returned HTTP ${res.status} — unsuccessful lookup is NOT treated as clean.`,
        cached: false,
      };
    }

    await recordProviderOutcome('google_safe_browsing', 'CONNECTED', responseTimeMs, null);
    const hasMatch = threatTypes.length > 0;
    const isPhishing = threatTypes.includes('SOCIAL_ENGINEERING');
    const classification: ThreatIntelSourceResult['classification'] = hasMatch
      ? isPhishing
        ? 'Confirmed phishing match'
        : 'Known malware distribution'
      : 'No known threat match';

    const result: ThreatIntelSourceResult = {
      providerKey: 'google_safe_browsing',
      source: usingWebRisk ? 'Google Web Risk API' : 'Google Safe Browsing v4',
      scope: 'phishing_and_malware',
      providerStatus: 'CONNECTED',
      lookupStatus: 'checked',
      classification,
      threatCategory: hasMatch ? threatTypes.join(', ') : null,
      detectionsCount: threatTypes.length,
      harmlessCount: hasMatch ? 0 : 1,
      suspiciousCount: 0,
      undetectedCount: 0,
      totalEngines: 1,
      detectedEngineNames: threatTypes,
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: threatTypes,
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: hasMatch ? 'verified' : null,
      responseTimeMs,
      quotaInfo: usingWebRisk ? 'Google Web Risk v1' : 'Google Safe Browsing v4',
      lastCheckedAt: now,
      detail: hasMatch
        ? `Matched Google threat list category: ${threatTypes.join(', ')}.`
        : 'Connected and verified: 0 matches in Safe Browsing / Web Risk lists.',
      cached: false,
    };
    await setCached(cKey, 'google_safe_browsing', 'checked', result.classification, result.detectionsCount, responseTimeMs, result);
    return result;
  } catch (err: unknown) {
    const responseTimeMs = Date.now() - startMs;
    const msg = err instanceof Error ? err.message : 'Google lookup failed.';
    await recordProviderOutcome('google_safe_browsing', 'ERROR', responseTimeMs, msg);
    return {
      providerKey: 'google_safe_browsing',
      source: usingWebRisk ? 'Google Web Risk API' : 'Google Safe Browsing v4',
      scope: 'phishing_and_malware',
      providerStatus: 'ERROR',
      lookupStatus: 'error',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: usingWebRisk ? 'Google Web Risk v1' : 'Google Safe Browsing v4',
      lastCheckedAt: now,
      detail: msg,
      cached: false,
    };
  }
}

async function checkUrlhaus(url: string): Promise<ThreatIntelSourceResult> {
  const now = new Date().toISOString();
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
  if (!authKey) {
    await recordProviderOutcome('urlhaus', 'NOT CONFIGURED', null, 'URLHAUS_AUTH_KEY missing');
    return {
      providerKey: 'urlhaus',
      source: 'URLhaus Malware Intel (abuse.ch)',
      scope: 'malware_distribution',
      providerStatus: 'NOT CONFIGURED',
      lookupStatus: 'not_configured',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs: null,
      quotaInfo: 'Malware distribution feed (Auth-Key required)',
      lastCheckedAt: now,
      detail: 'CONFIGURATION REQUIRED: Set URLHAUS_AUTH_KEY in server secrets.',
      cached: false,
    };
  }

  const cKey = cacheHash('urlhaus', url);
  const cached = await getCached<ThreatIntelSourceResult>(cKey);
  if (cached) return { ...cached, cached: true, lastCheckedAt: now };

  const startMs = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Auth-Key': authKey,
      },
      body: new URLSearchParams({ url }).toString(),
    });
    clearTimeout(timer);
    const responseTimeMs = Date.now() - startMs;

    if (!res.ok) {
      const statusLabel: ProviderStatusLabel = res.status === 429 ? 'RATE LIMITED' : 'ERROR';
      await recordProviderOutcome('urlhaus', statusLabel, responseTimeMs, `HTTP ${res.status}`);
      return {
        providerKey: 'urlhaus',
        source: 'URLhaus Malware Intel (abuse.ch)',
        scope: 'malware_distribution',
        providerStatus: statusLabel,
        lookupStatus: res.status === 429 ? 'rate_limited' : 'error',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Malware distribution feed',
        lastCheckedAt: now,
        detail: `URLhaus API returned HTTP ${res.status}.`,
        cached: false,
      };
    }

    const data = (await res.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
      host?: string;
      date_added?: string;
      tags?: string[];
      urlhaus_reference?: string;
    };

    await recordProviderOutcome('urlhaus', 'CONNECTED', responseTimeMs, null);
    if (data.query_status === 'ok') {
      const result: ThreatIntelSourceResult = {
        providerKey: 'urlhaus',
        source: 'URLhaus Malware Intel (abuse.ch)',
        scope: 'malware_distribution',
        providerStatus: 'CONNECTED',
        lookupStatus: 'checked',
        classification: 'Known malware distribution',
        threatCategory: data.threat || 'malware_download',
        detectionsCount: 1,
        harmlessCount: 0,
        suspiciousCount: 0,
        undetectedCount: 0,
        totalEngines: 1,
        detectedEngineNames: data.tags ?? ['URLhaus'],
        reputationScore: null,
        domainReportSummary: data.host ? `Associated host: ${data.host} (status: ${data.url_status ?? 'unknown'})` : null,
        ipReportSummary: null,
        tags: Array.isArray(data.tags) ? data.tags : [],
        referenceUrl: data.urlhaus_reference ?? null,
        dateAdded: data.date_added ?? null,
        verifiedStatus: 'verified',
        responseTimeMs,
        quotaInfo: 'Malware distribution feed',
        lastCheckedAt: now,
        detail: `Known malware-distribution URL (status: ${data.url_status ?? 'online'}, threat: ${data.threat ?? 'malware'}).`,
        cached: false,
      };
      await setCached(cKey, 'urlhaus', 'checked', result.classification, 1, responseTimeMs, result);
      return result;
    }

    const cleanRes: ThreatIntelSourceResult = {
      providerKey: 'urlhaus',
      source: 'URLhaus Malware Intel (abuse.ch)',
      scope: 'malware_distribution',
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
      responseTimeMs,
      quotaInfo: 'Malware distribution feed',
      lastCheckedAt: now,
      detail: 'Connected: URL not listed in URLhaus malware distribution feed (note: URLhaus tracks malware payloads, not general phishing).',
      cached: false,
    };
    await setCached(cKey, 'urlhaus', 'checked', cleanRes.classification, 0, responseTimeMs, cleanRes);
    return cleanRes;
  } catch (err: unknown) {
    const responseTimeMs = Date.now() - startMs;
    const msg = err instanceof Error ? err.message : 'URLhaus request failed.';
    await recordProviderOutcome('urlhaus', 'ERROR', responseTimeMs, msg);
    return {
      providerKey: 'urlhaus',
      source: 'URLhaus Malware Intel (abuse.ch)',
      scope: 'malware_distribution',
      providerStatus: 'ERROR',
      lookupStatus: 'error',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: 'Malware distribution feed',
      lastCheckedAt: now,
      detail: msg,
      cached: false,
    };
  }
}

async function checkPhishTank(url: string): Promise<ThreatIntelSourceResult> {
  const now = new Date().toISOString();
  const appKey =
    process.env.PHISHTANK_APP_KEY?.trim() || process.env.PHISHTANK_API_KEY?.trim();

  if (!appKey) {
    await recordProviderOutcome('phishtank', 'NOT CONFIGURED', null, 'PHISHTANK_APP_KEY missing');
    return {
      providerKey: 'phishtank',
      source: 'PhishTank Verification API',
      scope: 'phishing_verification',
      providerStatus: 'NOT CONFIGURED',
      lookupStatus: 'not_configured',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs: null,
      quotaInfo: 'Community phishing verification database',
      lastCheckedAt: now,
      detail: 'CONFIGURATION REQUIRED: Set PHISHTANK_APP_KEY in server secrets.',
      cached: false,
    };
  }

  const cKey = cacheHash('phishtank', url);
  const cached = await getCached<ThreatIntelSourceResult>(cKey);
  if (cached) return { ...cached, cached: true, lastCheckedAt: now };

  const startMs = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetch('https://checkurl.phishtank.com/checkurl/', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'phishtank/phishguard-ai-2',
      },
      body: new URLSearchParams({
        url,
        format: 'json',
        app_key: appKey,
      }).toString(),
    });
    clearTimeout(timer);
    const responseTimeMs = Date.now() - startMs;

    if (!res.ok) {
      const statusLabel: ProviderStatusLabel = res.status === 429 ? 'RATE LIMITED' : 'ERROR';
      await recordProviderOutcome('phishtank', statusLabel, responseTimeMs, `HTTP ${res.status}`);
      return {
        providerKey: 'phishtank',
        source: 'PhishTank Verification API',
        scope: 'phishing_verification',
        providerStatus: statusLabel,
        lookupStatus: res.status === 429 ? 'rate_limited' : 'error',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: 'Community phishing verification database',
        lastCheckedAt: now,
        detail: `PhishTank API returned HTTP ${res.status}.`,
        cached: false,
      };
    }

    const data = (await res.json()) as {
      results?: {
        in_database?: boolean;
        phish_id?: string | number;
        phish_detail_page?: string;
        verified?: boolean;
        verified_at?: string;
        valid?: boolean;
      };
    };

    await recordProviderOutcome('phishtank', 'CONNECTED', responseTimeMs, null);
    const r = data.results;
    if (r?.in_database && r?.valid && r?.verified !== false) {
      const verifiedRes: ThreatIntelSourceResult = {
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
        domainReportSummary: r.phish_id ? `PhishTank ID #${r.phish_id}` : null,
        ipReportSummary: null,
        tags: ['verified_phishing'],
        referenceUrl: r.phish_detail_page ?? null,
        dateAdded: r.verified_at ?? null,
        verifiedStatus: 'verified',
        responseTimeMs,
        quotaInfo: 'Community phishing verification database',
        lastCheckedAt: now,
        detail: `Verified phishing entry in PhishTank (ID #${r.phish_id ?? 'N/A'}).`,
        cached: false,
      };
      await setCached(cKey, 'phishtank', 'checked', verifiedRes.classification, 1, responseTimeMs, verifiedRes);
      return verifiedRes;
    }

    if (r?.in_database) {
      const unverifiedRes: ThreatIntelSourceResult = {
        providerKey: 'phishtank',
        source: 'PhishTank Verification API',
        scope: 'phishing_verification',
        providerStatus: 'CONNECTED',
        lookupStatus: 'checked',
        classification: 'Unverified community report',
        threatCategory: 'Unverified Phishing Report',
        detectionsCount: 1,
        harmlessCount: 0,
        suspiciousCount: 1,
        undetectedCount: 0,
        totalEngines: 1,
        detectedEngineNames: ['PhishTank Unverified'],
        reputationScore: null,
        domainReportSummary: r.phish_id ? `Unverified Submission #${r.phish_id}` : null,
        ipReportSummary: null,
        tags: ['unverified_submission'],
        referenceUrl: r.phish_detail_page ?? null,
        dateAdded: r.verified_at ?? null,
        verifiedStatus: 'unverified',
        responseTimeMs,
        quotaInfo: 'Community phishing verification database',
        lastCheckedAt: now,
        detail: `Present in PhishTank database as an UNVERIFIED report (ID #${r.phish_id ?? 'N/A'}) — not a confirmed phishing verdict.`,
        cached: false,
      };
      await setCached(cKey, 'phishtank', 'checked', unverifiedRes.classification, 1, responseTimeMs, unverifiedRes);
      return unverifiedRes;
    }

    const cleanRes: ThreatIntelSourceResult = {
      providerKey: 'phishtank',
      source: 'PhishTank Verification API',
      scope: 'phishing_verification',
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
      verifiedStatus: 'not_in_database',
      responseTimeMs,
      quotaInfo: 'Community phishing verification database',
      lastCheckedAt: now,
      detail: 'Connected: URL not found in PhishTank phishing database.',
      cached: false,
    };
    await setCached(cKey, 'phishtank', 'checked', cleanRes.classification, 0, responseTimeMs, cleanRes);
    return cleanRes;
  } catch (err: unknown) {
    const responseTimeMs = Date.now() - startMs;
    const msg = err instanceof Error ? err.message : 'PhishTank request failed.';
    await recordProviderOutcome('phishtank', 'ERROR', responseTimeMs, msg);
    return {
      providerKey: 'phishtank',
      source: 'PhishTank Verification API',
      scope: 'phishing_verification',
      providerStatus: 'ERROR',
      lookupStatus: 'error',
      classification: 'Not checked or unavailable',
      threatCategory: null,
      detectionsCount: null,
      harmlessCount: null,
      suspiciousCount: null,
      undetectedCount: null,
      totalEngines: null,
      detectedEngineNames: [],
      reputationScore: null,
      domainReportSummary: null,
      ipReportSummary: null,
      tags: [],
      referenceUrl: null,
      dateAdded: null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: 'Community phishing verification database',
      lastCheckedAt: now,
      detail: msg,
      cached: false,
    };
  }
}

export async function checkAbuseIpDbPublicIp(
  publicIp: string | null
): Promise<{
  abuseIpDb: AbuseIpDbResult;
  sourceResult: ThreatIntelSourceResult;
}> {
  const now = new Date().toISOString();
  const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();

  if (!apiKey) {
    await recordProviderOutcome('abuseipdb', 'NOT CONFIGURED', null, 'ABUSEIPDB_API_KEY missing');
    return {
      abuseIpDb: {
        lookupStatus: 'unavailable',
        ipAddress: publicIp,
        abuseConfidenceScore: null,
        totalReports: null,
        isp: null,
        usageType: null,
        countryCode: null,
        lastReportedAt: null,
        detail: 'CONFIGURATION REQUIRED: Set ABUSEIPDB_API_KEY in server secrets.',
      },
      sourceResult: {
        providerKey: 'abuseipdb',
        source: 'AbuseIPDB API v2',
        scope: 'ip_reputation',
        providerStatus: 'NOT CONFIGURED',
        lookupStatus: 'not_configured',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs: null,
        quotaInfo: '1,000 public IP checks/day',
        lastCheckedAt: now,
        detail: 'CONFIGURATION REQUIRED: Set ABUSEIPDB_API_KEY in server secrets.',
        cached: false,
      },
    };
  }

  if (!publicIp || isBlockedIpAddress(publicIp)) {
    return {
      abuseIpDb: {
        lookupStatus: 'skipped_private_ip',
        ipAddress: publicIp,
        abuseConfidenceScore: null,
        totalReports: null,
        isp: null,
        usageType: null,
        countryCode: null,
        lastReportedAt: null,
        detail: publicIp
          ? `Excluded non-public/reserved IP (${publicIp}) from external AbuseIPDB lookup.`
          : 'No public IP address resolved for this hostname.',
      },
      sourceResult: {
        providerKey: 'abuseipdb',
        source: 'AbuseIPDB API v2',
        scope: 'ip_reputation',
        providerStatus: 'AVAILABLE',
        lookupStatus: 'not_checked',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs: null,
        quotaInfo: '1,000 public IP checks/day',
        lastCheckedAt: now,
        detail: publicIp
          ? `Skipped external lookup for non-public IP ${publicIp}.`
          : 'No resolved public IP available for AbuseIPDB lookup.',
        cached: false,
      },
    };
  }

  const cKey = cacheHash('abuseipdb', publicIp);
  const cached = await getCached<{
    abuseIpDb: AbuseIpDbResult;
    sourceResult: ThreatIntelSourceResult;
  }>(cKey);
  if (cached) {
    return {
      abuseIpDb: cached.abuseIpDb,
      sourceResult: { ...cached.sourceResult, cached: true, lastCheckedAt: now },
    };
  }

  const startMs = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const qs = new URLSearchParams({ ipAddress: publicIp, maxAgeInDays: '90' });
    const res = await fetch(`https://api.abuseipdb.com/api/v2/check?${qs.toString()}`, {
      signal: controller.signal,
      headers: { Key: apiKey, Accept: 'application/json' },
    });
    clearTimeout(timer);
    const responseTimeMs = Date.now() - startMs;

    if (!res.ok) {
      const statusLabel: ProviderStatusLabel = res.status === 429 ? 'RATE LIMITED' : 'ERROR';
      await recordProviderOutcome('abuseipdb', statusLabel, responseTimeMs, `HTTP ${res.status}`);
      return {
        abuseIpDb: {
          lookupStatus: res.status === 429 ? 'rate_limited' : 'error',
          ipAddress: publicIp,
          abuseConfidenceScore: null,
          totalReports: null,
          isp: null,
          usageType: null,
          countryCode: null,
          lastReportedAt: null,
          detail: `AbuseIPDB API returned HTTP ${res.status}.`,
        },
        sourceResult: {
          providerKey: 'abuseipdb',
          source: 'AbuseIPDB API v2',
          scope: 'ip_reputation',
          providerStatus: statusLabel,
          lookupStatus: res.status === 429 ? 'rate_limited' : 'error',
          classification: 'Not checked or unavailable',
          threatCategory: null,
          detectionsCount: null,
          harmlessCount: null,
          suspiciousCount: null,
          undetectedCount: null,
          totalEngines: null,
          detectedEngineNames: [],
          reputationScore: null,
          domainReportSummary: null,
          ipReportSummary: null,
          tags: [],
          referenceUrl: null,
          dateAdded: null,
          verifiedStatus: null,
          responseTimeMs,
          quotaInfo: '1,000 public IP checks/day',
          lastCheckedAt: now,
          detail: `AbuseIPDB returned HTTP ${res.status}.`,
          cached: false,
        },
      };
    }

    const json = (await res.json()) as {
      data?: {
        abuseConfidenceScore?: number;
        totalReports?: number;
        isp?: string;
        usageType?: string;
        countryCode?: string;
        lastReportedAt?: string | null;
      };
    };

    const d = json.data;
    const confidence = d?.abuseConfidenceScore ?? 0;
    const totalReports = d?.totalReports ?? 0;
    await recordProviderOutcome('abuseipdb', 'CONNECTED', responseTimeMs, null);

    const abuseIpDb: AbuseIpDbResult = {
      lookupStatus: 'checked',
      ipAddress: publicIp,
      abuseConfidenceScore: confidence,
      totalReports,
      isp: d?.isp ?? null,
      usageType: d?.usageType ?? null,
      countryCode: d?.countryCode ?? null,
      lastReportedAt: d?.lastReportedAt ?? null,
      detail: `Abuse confidence ${confidence}% (${totalReports} report(s)) on ${d?.isp ?? 'ISP unknown'} (${d?.countryCode ?? 'N/A'}). Note: shared hosting IP reputation alone does not prove site malice.`,
    };

    const classification: ThreatIntelSourceResult['classification'] =
      confidence >= 50
        ? 'Suspicious reputation indicator'
        : 'No known threat match';

    const sourceResult: ThreatIntelSourceResult = {
      providerKey: 'abuseipdb',
      source: 'AbuseIPDB API v2',
      scope: 'ip_reputation',
      providerStatus: 'CONNECTED',
      lookupStatus: 'checked',
      classification,
      threatCategory: confidence >= 50 ? 'High IP Abuse Score (Supporting Signal)' : null,
      detectionsCount: totalReports,
      harmlessCount: confidence < 25 ? 1 : 0,
      suspiciousCount: confidence >= 50 ? 1 : 0,
      undetectedCount: 0,
      totalEngines: 1,
      detectedEngineNames: confidence >= 50 ? ['AbuseIPDB IP Reputation'] : [],
      reputationScore: confidence,
      domainReportSummary: null,
      ipReportSummary: `${publicIp} · ${d?.isp ?? 'Unknown ISP'} · ${d?.usageType ?? 'Unknown usage'} · ${d?.countryCode ?? 'N/A'}`,
      tags: d?.usageType ? [d.usageType] : [],
      referenceUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(publicIp)}`,
      dateAdded: d?.lastReportedAt ?? null,
      verifiedStatus: null,
      responseTimeMs,
      quotaInfo: '1,000 public IP checks/day',
      lastCheckedAt: now,
      detail: abuseIpDb.detail,
      cached: false,
    };

    await setCached(
      cKey,
      'abuseipdb',
      'checked',
      sourceResult.classification,
      totalReports,
      responseTimeMs,
      { abuseIpDb, sourceResult }
    );
    return { abuseIpDb, sourceResult };
  } catch (err: unknown) {
    const responseTimeMs = Date.now() - startMs;
    const msg = err instanceof Error ? err.message : 'AbuseIPDB lookup failed.';
    await recordProviderOutcome('abuseipdb', 'ERROR', responseTimeMs, msg);
    return {
      abuseIpDb: {
        lookupStatus: 'error',
        ipAddress: publicIp,
        abuseConfidenceScore: null,
        totalReports: null,
        isp: null,
        usageType: null,
        countryCode: null,
        lastReportedAt: null,
        detail: msg,
      },
      sourceResult: {
        providerKey: 'abuseipdb',
        source: 'AbuseIPDB API v2',
        scope: 'ip_reputation',
        providerStatus: 'ERROR',
        lookupStatus: 'error',
        classification: 'Not checked or unavailable',
        threatCategory: null,
        detectionsCount: null,
        harmlessCount: null,
        suspiciousCount: null,
        undetectedCount: null,
        totalEngines: null,
        detectedEngineNames: [],
        reputationScore: null,
        domainReportSummary: null,
        ipReportSummary: null,
        tags: [],
        referenceUrl: null,
        dateAdded: null,
        verifiedStatus: null,
        responseTimeMs,
        quotaInfo: '1,000 public IP checks/day',
        lastCheckedAt: now,
        detail: msg,
        cached: false,
      },
    };
  }
}

export async function queryThreatIntelligence(params: {
  normalizedUrl: string;
  registrableDomain: string;
  resolvedPublicIp: string | null;
  submitToVirusTotal?: boolean;
  hasSensitiveParams?: boolean;
}): Promise<{
  threatIntel: ThreatIntelReport;
  abuseIpDb: AbuseIpDbResult;
}> {
  const [vt, gsb, urlhaus, phishtank, abuse] = await Promise.all([
    checkVirusTotal({
      url: params.normalizedUrl,
      domain: params.registrableDomain,
      publicIp: params.resolvedPublicIp,
      submitForAnalysis: Boolean(params.submitToVirusTotal),
      hasSensitiveParams: Boolean(params.hasSensitiveParams),
    }),
    checkGoogleSafeBrowsingOrWebRisk(params.normalizedUrl),
    checkUrlhaus(params.normalizedUrl),
    checkPhishTank(params.normalizedUrl),
    checkAbuseIpDbPublicIp(params.resolvedPublicIp),
  ]);

  const sources = [vt, gsb, urlhaus, phishtank, abuse.sourceResult];
  const configuredProviders = sources.filter((s) => s.providerStatus !== 'NOT CONFIGURED').length;
  const healthyProviders = sources.filter(
    (s) => s.providerStatus === 'CONNECTED' || s.providerStatus === 'AVAILABLE'
  ).length;
  const queriedInCurrentScan = sources.filter((s) => s.lookupStatus === 'checked').length;

  const confirmedPhishingMatches = sources.filter(
    (s) => s.classification === 'Confirmed phishing match'
  ).length;
  const knownMalwareMatches = sources.filter(
    (s) => s.classification === 'Known malware distribution'
  ).length;
  const threatMatchesReported = sources.filter(
    (s) =>
      s.classification === 'Confirmed phishing match' ||
      s.classification === 'Known malware distribution' ||
      s.classification === 'Suspicious reputation indicator'
  ).length;

  const conflictingSignals: string[] = [];
  const hasPositive = confirmedPhishingMatches > 0 || knownMalwareMatches > 0;
  const cleanChecked = sources.filter((s) => s.classification === 'No known threat match');
  if (hasPositive && cleanChecked.length > 0) {
    conflictingSignals.push(
      `Threat feeds disagree: match reported while ${cleanChecked.map((s) => s.source).join(', ')} returned no known match.`
    );
  }

  return {
    abuseIpDb: abuse.abuseIpDb,
    threatIntel: {
      totalProviders: PROVIDER_REGISTRY.length,
      configuredProviders,
      healthyProviders,
      queriedInCurrentScan,
      threatMatchesReported,
      confirmedPhishingMatches,
      knownMalwareMatches,
      conflictingSignals,
      sources,
    },
  };
}

export async function getProviderDiagnostics(): Promise<ThreatProviderDiagnostic[]> {
  let dbRows: Array<typeof threatIntelProviders.$inferSelect> = [];
  try {
    dbRows = await db.select().from(threatIntelProviders);
  } catch {
    dbRows = [];
  }

  return PROVIDER_REGISTRY.map((meta) => {
    const configured = Boolean(meta.getKey());
    const rt = runtimeHealth.get(meta.providerKey);
    const dbRow = dbRows.find((r) => r.providerKey === meta.providerKey);

    let status: ProviderStatusLabel;
    if (!configured) {
      status = 'NOT CONFIGURED';
    } else if (rt?.status) {
      status = rt.status;
    } else if (dbRow?.status && dbRow.status !== 'NOT CONFIGURED') {
      status = dbRow.status;
    } else {
      status = 'AVAILABLE';
    }

    return {
      providerKey: meta.providerKey,
      displayName: meta.displayName,
      envVarName: meta.envVarName,
      configured,
      status,
      lastSuccessfulCheck:
        rt?.lastSuccessfulCheck ??
        (dbRow?.lastSuccessfulCheck ? dbRow.lastSuccessfulCheck.toISOString() : null),
      lastError: configured ? rt?.lastError ?? dbRow?.lastError ?? null : `${meta.envVarName} not set`,
      requestsPerformed: rt?.requestsPerformed ?? dbRow?.requestsPerformed ?? 0,
      quotaInfo: meta.quotaInfo,
      lastResponseTimeMs: rt?.lastResponseTimeMs ?? dbRow?.lastResponseTimeMs ?? null,
      configurationInstructions: meta.configurationInstructions,
    };
  });
}

export async function testProviderConnections(): Promise<ThreatProviderDiagnostic[]> {
  // Run safe connectivity probe against https://example.com / 93.184.216.34 only for configured feeds
  await queryThreatIntelligence({
    normalizedUrl: 'https://example.com',
    registrableDomain: 'example.com',
    resolvedPublicIp: '93.184.216.34',
    submitToVirusTotal: false,
    hasSensitiveParams: false,
  });
  return getProviderDiagnostics();
}
