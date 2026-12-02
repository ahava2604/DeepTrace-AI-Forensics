import type { RedirectHop, WebsiteInspectionReport } from '../types/phishing.ts';
import { resolveAndValidatePublicHost } from './ssrfGuard.ts';

const BRAND_KEYWORDS = [
  { brand: 'PayPal', domains: ['paypal.com'] },
  { brand: 'Microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'] },
  { brand: 'Google', domains: ['google.com', 'accounts.google.com'] },
  { brand: 'Apple', domains: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', domains: ['amazon.com', 'amazon.co.uk'] },
  { brand: 'Coinbase', domains: ['coinbase.com'] },
  { brand: 'Binance', domains: ['binance.com'] },
  { brand: 'DocuSign', domains: ['docusign.com', 'docusign.net'] },
  { brand: 'GitHub', domains: ['github.com'] },
  { brand: 'Chase', domains: ['chase.com'] },
  { brand: 'Netflix', domains: ['netflix.com'] },
];

export async function inspectWebsiteSafely(
  normalizedUrl: string
): Promise<WebsiteInspectionReport> {
  const redirectChain: RedirectHop[] = [];
  let currentUrl = normalizedUrl;
  const initialDomain = new URL(normalizedUrl).hostname.toLowerCase();
  let lastDomain = initialDomain;
  let finalResponse: Response | null = null;

  for (let step = 1; step <= 5; step++) {
    const ssrf = await resolveAndValidatePublicHost(currentUrl);
    if (!ssrf.allowed) {
      return {
        status: 'blocked_ssrf',
        reasonIfUnavailable: ssrf.reason ?? 'Target blocked by SSRF protection.',
        httpStatusCode: null,
        finalUrl: null,
        finalDomain: null,
        redirectChain,
        domainChangedDuringRedirect: redirectChain.some((r) => r.domainChanged),
        pageTitle: null,
        hasPasswordField: false,
        externalFormActionDomain: null,
        impersonatedBrandSignals: [],
        missingSecurityHeaders: [],
        suspiciousScriptIndicators: [],
      };
    }

    const currentHost = new URL(currentUrl).hostname.toLowerCase();
    const startMs = Date.now();

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4500);
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'PhishGuard-Security-Inspector/2.0 (Read-Only)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
        },
      });
      clearTimeout(timer);

      const latencyMs = Date.now() - startMs;
      const domainChanged = currentHost !== lastDomain;
      redirectChain.push({
        step,
        url: currentUrl,
        domain: currentHost,
        statusCode: res.status,
        domainChanged,
        latencyMs,
      });
      lastDomain = currentHost;

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) {
          finalResponse = res;
          break;
        }
        try {
          currentUrl = new URL(location, currentUrl).toString();
        } catch {
          return {
            status: 'unavailable',
            reasonIfUnavailable: `Malformed redirect Location header at step ${step}.`,
            httpStatusCode: res.status,
            finalUrl: currentUrl,
            finalDomain: currentHost,
            redirectChain,
            domainChangedDuringRedirect: redirectChain.some((r) => r.domainChanged),
            pageTitle: null,
            hasPasswordField: false,
            externalFormActionDomain: null,
            impersonatedBrandSignals: [],
            missingSecurityHeaders: [],
            suspiciousScriptIndicators: [],
          };
        }
        continue;
      }

      finalResponse = res;
      break;
    } catch (err: unknown) {
      return {
        status: 'unavailable',
        reasonIfUnavailable:
          err instanceof Error
            ? `HTTP inspection unavailable: ${err.message}`
            : 'Target host did not respond to safe GET inspection.',
        httpStatusCode: null,
        finalUrl: null,
        finalDomain: null,
        redirectChain,
        domainChangedDuringRedirect: redirectChain.some((r) => r.domainChanged),
        pageTitle: null,
        hasPasswordField: false,
        externalFormActionDomain: null,
        impersonatedBrandSignals: [],
        missingSecurityHeaders: [],
        suspiciousScriptIndicators: [],
      };
    }
  }

  if (!finalResponse) {
    return {
      status: 'unavailable',
      reasonIfUnavailable: 'Redirect chain exceeded maximum 5 hops.',
      httpStatusCode: null,
      finalUrl: currentUrl,
      finalDomain: lastDomain,
      redirectChain,
      domainChangedDuringRedirect: redirectChain.some((r) => r.domainChanged),
      pageTitle: null,
      hasPasswordField: false,
      externalFormActionDomain: null,
      impersonatedBrandSignals: [],
      missingSecurityHeaders: [],
      suspiciousScriptIndicators: [],
    };
  }

  // Read bounded body (<= 256 KB) without executing scripts or submitting any data
  let html = '';
  try {
    const contentType = finalResponse.headers.get('content-type') || '';
    if (contentType.includes('text/html') || contentType.includes('application/xhtml')) {
      const buf = await finalResponse.arrayBuffer();
      html = Buffer.from(buf.slice(0, 262144)).toString('utf8');
    }
  } catch {
    html = '';
  }

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const pageTitle = titleMatch
    ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 140)
    : null;

  const hasPasswordField = /<input[^>]+type\s*=\s*["']?password["']?/i.test(html);

  let externalFormActionDomain: string | null = null;
  const formMatches = html.matchAll(/<form[^>]+action\s*=\s*["']([^"']+)["']/gi);
  for (const m of formMatches) {
    const actionRaw = m[1];
    try {
      const actionUrl = new URL(actionRaw, currentUrl);
      const actionHost = actionUrl.hostname.toLowerCase();
      if (actionHost && actionHost !== lastDomain && !actionHost.endsWith(`.${lastDomain}`)) {
        externalFormActionDomain = actionHost;
        break;
      }
    } catch {
      // Ignore relative/invalid action
    }
  }

  const lowerPageText = `${pageTitle ?? ''} ${html.slice(0, 32000)}`.toLowerCase();
  const impersonatedBrandSignals: string[] = [];
  for (const item of BRAND_KEYWORDS) {
    const mentionsBrand = lowerPageText.includes(item.brand.toLowerCase());
    const isOfficialHost = item.domains.some(
      (d) => lastDomain === d || lastDomain.endsWith(`.${d}`)
    );
    if (mentionsBrand && !isOfficialHost) {
      impersonatedBrandSignals.push(item.brand);
    }
  }

  const missingSecurityHeaders: string[] = [];
  if (!finalResponse.headers.get('strict-transport-security')) {
    missingSecurityHeaders.push('Strict-Transport-Security');
  }
  if (!finalResponse.headers.get('content-security-policy')) {
    missingSecurityHeaders.push('Content-Security-Policy');
  }
  if (!finalResponse.headers.get('x-frame-options')) {
    missingSecurityHeaders.push('X-Frame-Options');
  }

  const suspiciousScriptIndicators: string[] = [];
  if (/eval\s*\(\s*atob\s*\(/i.test(html)) {
    suspiciousScriptIndicators.push('Obfuscated eval(atob(...)) loader');
  }
  if (/oncontextmenu\s*=\s*["']?return false/i.test(html)) {
    suspiciousScriptIndicators.push('Right-click inspection disabled');
  }
  if (/<iframe[^>]+(display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0)/i.test(html)) {
    suspiciousScriptIndicators.push('Hidden zero-size iframe element');
  }

  return {
    status: 'inspected',
    reasonIfUnavailable: null,
    httpStatusCode: finalResponse.status,
    finalUrl: currentUrl,
    finalDomain: lastDomain,
    redirectChain,
    domainChangedDuringRedirect: redirectChain.some((r) => r.domainChanged),
    pageTitle,
    hasPasswordField,
    externalFormActionDomain,
    impersonatedBrandSignals,
    missingSecurityHeaders,
    suspiciousScriptIndicators,
  };
}
