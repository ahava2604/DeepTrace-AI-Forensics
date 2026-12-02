import crypto from 'node:crypto';
import { computeRiskAndConclusion } from '../../src/lib/riskScoring.ts';
import { analyzeUrlLexically, normalizeAndValidateUrl } from '../../src/lib/urlAnalyzer.ts';
import { gatherDomainIntelligence } from '../../src/server/domainIntel.ts';
import { generateAiPhishingInterpretation } from '../../src/server/geminiPhish.ts';
import { queryThreatIntelligence } from '../../src/server/threatIntel.ts';
import { inspectWebsiteSafely } from '../../src/server/webInspector.ts';

export default async (req: Request): Promise<Response> => {
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const body = (await req.json()) as { url?: string; submitToVirusTotal?: boolean };
    if (!body?.url || typeof body.url !== 'string') {
      return new Response(JSON.stringify({ error: 'Missing URL parameter.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const validated = normalizeAndValidateUrl(body.url);
    if (!validated.valid) {
      return new Response(JSON.stringify({ error: validated.error || 'Invalid URL.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const urlAnalysis = analyzeUrlLexically(body.url);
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
      submitToVirusTotal: Boolean(body.submitToVirusTotal),
      hasSensitiveParams: urlAnalysis.hasSensitiveQueryParams,
    });

    const domainIntel = { ...domainIntelBase, abuseIpDb };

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

    return new Response(
      JSON.stringify({
        urlAnalysis,
        urlSha256,
        domainIntel,
        threatIntel,
        inspection,
        aiSummary,
        riskBreakdown: finalSynthesis.riskBreakdown,
        conclusion: finalSynthesis.conclusion,
      }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }
    );
  } catch (err: unknown) {
    return new Response(
      JSON.stringify({
        error: err instanceof Error ? err.message : 'Serverless URL inspection failed.',
      }),
      {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      }
    );
  }
};
