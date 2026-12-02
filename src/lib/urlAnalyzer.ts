import type { UrlIndicatorItem, UrlLexicalAnalysis } from '../types/phishing.ts';

export const PROTECTED_BRANDS = [
  'paypal',
  'microsoft',
  'google',
  'apple',
  'amazon',
  'netflix',
  'facebook',
  'instagram',
  'meta',
  'whatsapp',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'citibank',
  'hsbc',
  'barclays',
  'coinbase',
  'binance',
  'kraken',
  'github',
  'dropbox',
  'adobe',
  'linkedin',
  'docusign',
  'dhl',
  'fedex',
  'usps',
  'ups',
  'stripe',
  'okta',
  'cloudflare',
  'salesforce',
  'office365',
  'outlook',
  'icloud',
  'steam',
  'discord',
];

const OFFICIAL_BRAND_DOMAINS = new Set([
  'paypal.com',
  'microsoft.com',
  'live.com',
  'office.com',
  'outlook.com',
  'microsoftonline.com',
  'google.com',
  'apple.com',
  'icloud.com',
  'amazon.com',
  'netflix.com',
  'facebook.com',
  'instagram.com',
  'meta.com',
  'whatsapp.com',
  'chase.com',
  'bankofamerica.com',
  'wellsfargo.com',
  'citibank.com',
  'hsbc.com',
  'barclays.co.uk',
  'coinbase.com',
  'binance.com',
  'kraken.com',
  'github.com',
  'dropbox.com',
  'adobe.com',
  'linkedin.com',
  'docusign.com',
  'docusign.net',
  'dhl.com',
  'fedex.com',
  'usps.com',
  'ups.com',
  'stripe.com',
  'okta.com',
  'cloudflare.com',
  'salesforce.com',
  'steampowered.com',
  'discord.com',
]);

const RISKY_TLDS = new Set([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'cfd',
  'cyou',
  'icu',
  'buzz',
  'click',
  'loan',
  'work',
  'support',
]);

const CREDENTIAL_PATH_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'account',
  'update',
  'billing',
  'wallet',
  'secure',
  'auth',
  'password',
  'reset',
  'sso',
  'confirm',
];

const SUSPICIOUS_QUERY_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'next',
  'url',
  'target',
  'dest',
  'return',
  'return_to',
  'continue',
  'token',
  'session',
  'auth',
  'login',
  'verify',
  'password',
  'email',
]);

const SENSITIVE_PARAM_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'auth',
  'session',
  'sessionid',
  'sid',
  'password',
  'passwd',
  'secret',
  'api_key',
  'apikey',
  'key',
  'code',
  'otp',
]);

const MULTIPART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'co.jp',
  'co.in',
  'com.br',
  'com.sg',
  'co.za',
]);

export function extractRegistrableDomain(hostname: string): {
  registrableDomain: string;
  tld: string;
  subdomainCount: number;
} {
  const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = cleanHost.split('.').filter(Boolean);
  if (parts.length <= 2) {
    return {
      registrableDomain: cleanHost,
      tld: parts[parts.length - 1] ?? '',
      subdomainCount: 0,
    };
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTIPART_TLDS.has(lastTwo) && parts.length >= 3) {
    return {
      registrableDomain: `${parts[parts.length - 3]}.${lastTwo}`,
      tld: lastTwo,
      subdomainCount: parts.length - 3,
    };
  }
  return {
    registrableDomain: lastTwo,
    tld: parts[parts.length - 1] ?? '',
    subdomainCount: parts.length - 2,
  };
}

function isIpLiteralHostname(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (/^(0x[0-9a-f]+|\d{7,10})$/i.test(clean)) return true;
  if (clean.includes(':')) return true;
  return false;
}

function normalizeLeetLookalikes(label: string): string {
  return label
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function normalizeAndValidateUrl(rawInput: string): {
  valid: boolean;
  submittedUrl: string;
  normalizedUrl?: string;
  parsed?: URL;
  error?: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, submittedUrl: rawInput, error: 'URL cannot be empty.' };
  }
  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      submittedUrl: rawInput,
      error: 'URL contains whitespace characters.',
    };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:')
  ) {
    return {
      valid: false,
      submittedUrl: rawInput,
      error: `Unsupported or unsafe URL scheme (${lower.split(':')[0]}:). Only HTTP and HTTPS URLs are accepted.`,
    };
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      submittedUrl: rawInput,
      error: 'Invalid URL syntax. Provide a valid domain or HTTP/HTTPS URL.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      submittedUrl: rawInput,
      error: `Protocol "${parsed.protocol}" is not supported. Use http:// or https://.`,
    };
  }

  const host = parsed.hostname;
  if (!host || (!isIpLiteralHostname(host) && !host.includes('.'))) {
    return {
      valid: false,
      submittedUrl: rawInput,
      error: 'URL does not contain a valid public domain name or IP literal.',
    };
  }

  return {
    valid: true,
    submittedUrl: trimmed,
    normalizedUrl: parsed.toString(),
    parsed,
  };
}

export function analyzeUrlLexically(rawInput: string): UrlLexicalAnalysis {
  const validated = normalizeAndValidateUrl(rawInput);
  if (!validated.valid || !validated.parsed || !validated.normalizedUrl) {
    throw new Error(validated.error || 'Invalid URL submitted.');
  }

  const parsed = validated.parsed;
  const hostname = parsed.hostname.toLowerCase();
  const isIpAddress = isIpLiteralHostname(hostname);
  const { registrableDomain, tld, subdomainCount } = isIpAddress
    ? { registrableDomain: hostname, tld: '', subdomainCount: 0 }
    : extractRegistrableDomain(hostname);

  const indicators: UrlIndicatorItem[] = [];
  const fullUrl = validated.normalizedUrl;
  const fullPath = `${parsed.pathname}${parsed.search}`;

  // Official brand baseline negative evidence
  if (!isIpAddress && OFFICIAL_BRAND_DOMAINS.has(registrableDomain)) {
    indicators.push({
      id: 'url-official-brand-domain',
      title: 'Matches Recognized Official Brand Domain',
      layer: 'Layer 1: URL Structure',
      severity: 'info',
      polarity: 'negative_evidence',
      description: `Registrable domain "${registrableDomain}" corresponds to a recognized canonical domain (still inspect path/redirects for abuse).`,
      matchedValue: registrableDomain,
      source: 'URL Structural Analyzer',
      evidenceGroup: 'domain_identity',
    });
  }

  // 1. URL Length
  if (fullUrl.length >= 160) {
    indicators.push({
      id: 'url-very-long',
      title: 'Extremely Long URL Structure',
      layer: 'Layer 1: URL Structure',
      severity: 'medium',
      polarity: 'suspicious',
      description: `URL length is ${fullUrl.length} characters, which can obscure the destination host in browser bars or email clients.`,
      matchedValue: `${fullUrl.length} chars`,
      source: 'URL Structural Analyzer',
      evidenceGroup: 'url_obfuscation',
    });
  } else if (fullUrl.length >= 100) {
    indicators.push({
      id: 'url-long',
      title: 'Elevated URL Length',
      layer: 'Layer 1: URL Structure',
      severity: 'low',
      polarity: 'suspicious',
      description: `URL length is ${fullUrl.length} characters (tracking/SSO links can also be long; evaluate alongside domain identity).`,
      matchedValue: `${fullUrl.length} chars`,
      source: 'URL Structural Analyzer',
      evidenceGroup: 'url_obfuscation',
    });
  }

  // 2. IP-Address-Based URL
  if (isIpAddress) {
    indicators.push({
      id: 'url-ip-host',
      title: 'IP-Address-Based URL Host',
      layer: 'Layer 5: Independent Heuristics',
      severity: 'high',
      polarity: 'suspicious',
      description:
        'The URL uses a raw IP literal instead of a domain name, bypassing domain-reputation and DNS ownership controls.',
      matchedValue: hostname,
      source: 'URL Lexical & IP Detector',
      evidenceGroup: 'ip_host_literal',
    });
  }

  // 3. Unencrypted HTTP
  if (parsed.protocol === 'http:') {
    indicators.push({
      id: 'url-plain-http',
      title: 'Unencrypted HTTP Transport',
      layer: 'Layer 1: URL Structure',
      severity: 'medium',
      polarity: 'suspicious',
      description:
        'URL uses plain HTTP without TLS encryption. Any credentials submitted are exposed in transit.',
      matchedValue: 'http://',
      source: 'URL Structural Analyzer',
      evidenceGroup: 'transport_security',
    });
  }

  // 4. Special Characters & Credential Confusion (@)
  const hasAtUserInfo = Boolean(parsed.username || parsed.password || validated.submittedUrl.includes('@'));
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  const hasDoubleSlashInPath = parsed.pathname.includes('//');
  const hasSuspiciousChars = hasAtUserInfo || hyphenCount >= 3 || hasDoubleSlashInPath;

  if (hasAtUserInfo) {
    indicators.push({
      id: 'url-at-userinfo',
      title: 'Embedded "@" Authority Obfuscation',
      layer: 'Layer 5: Independent Heuristics',
      severity: 'high',
      polarity: 'suspicious',
      description:
        'The "@" character in a URL authority instructs browsers to discard the prefix and navigate to the host after "@".',
      matchedValue: '@',
      source: 'URL Obfuscation Detector',
      evidenceGroup: 'url_obfuscation',
    });
  }
  if (hyphenCount >= 3) {
    indicators.push({
      id: 'url-excessive-hyphens',
      title: 'Excessive Hyphens in Hostname',
      layer: 'Layer 1: URL Structure',
      severity: 'low',
      polarity: 'suspicious',
      description: `Hostname contains ${hyphenCount} hyphens, a pattern often seen in synthetic lookalike domains.`,
      matchedValue: hostname,
      source: 'URL Structural Analyzer',
      evidenceGroup: 'hostname_structure',
    });
  }

  // 5. Percent-Encoding Obfuscation
  const percentMatches = fullPath.match(/%[0-9a-f]{2}/gi) ?? [];
  const hasDoubleEncoding = /%25[0-9a-f]{2}/i.test(fullPath);
  const hasUrlEncodingTricks = hasDoubleEncoding || percentMatches.length >= 6;
  if (hasUrlEncodingTricks) {
    indicators.push({
      id: 'url-encoding-obfuscation',
      title: 'Heavy or Nested Percent-Encoding',
      layer: 'Layer 5: Independent Heuristics',
      severity: hasDoubleEncoding ? 'high' : 'medium',
      polarity: 'suspicious',
      description: hasDoubleEncoding
        ? 'Nested double percent-encoding (%25XX) detected, frequently used to evade URL filters.'
        : `Detected ${percentMatches.length} percent-encoded sequences in the URL path or query.`,
      matchedValue: `${percentMatches.length} encoded tokens`,
      source: 'URL Obfuscation Detector',
      evidenceGroup: 'url_obfuscation',
    });
  }

  // 6. Punycode / IDN / Unicode Homograph Indicators
  const rawHostBeforePunycode = validated.submittedUrl
    .replace(/^https?:\/\//i, '')
    .split(/[/?#]/)[0]
    .toLowerCase();
  const hasNonAsciiHost = /[^\x00-\x7f]/.test(rawHostBeforePunycode);
  const hasPunycode = hostname.split('.').some((lbl) => lbl.startsWith('xn--'));
  const hasPunycodeOrUnicode = hasNonAsciiHost || hasPunycode;

  if (hasPunycodeOrUnicode) {
    indicators.push({
      id: 'url-idn-homograph',
      title: 'Punycode / Internationalized Domain Homograph Indicator',
      layer: 'Layer 5: Independent Heuristics',
      severity: 'high',
      polarity: 'suspicious',
      description:
        'Hostname uses Punycode ("xn--") or non-ASCII characters that may imitate Latin brand glyphs (IDN homograph attack).',
      matchedValue: hostname,
      source: 'Homograph Detector',
      evidenceGroup: 'brand_impersonation',
    });
  }

  // 7. Unusual Subdomain Structures & Brand Stuffing
  const subdomainPart = hostname.slice(0, Math.max(0, hostname.length - registrableDomain.length));
  const brandInSubdomain = PROTECTED_BRANDS.find((b) => subdomainPart.includes(b));
  if (subdomainCount >= 3 || brandInSubdomain) {
    indicators.push({
      id: 'url-subdomain-anomaly',
      title: brandInSubdomain
        ? `Brand Impersonation in Subdomain ("${brandInSubdomain}")`
        : 'Deep Subdomain Nesting',
      layer: 'Layer 5: Independent Heuristics',
      severity: brandInSubdomain ? 'high' : 'medium',
      polarity: 'suspicious',
      description: brandInSubdomain
        ? `Subdomain embeds "${brandInSubdomain}" while actual registrable domain is "${registrableDomain}".`
        : `Hostname has ${subdomainCount} nested subdomain levels above "${registrableDomain}".`,
      matchedValue: hostname,
      source: 'Domain Impersonation Analyzer',
      evidenceGroup: brandInSubdomain ? 'brand_impersonation' : 'hostname_structure',
    });
  }

  // 8. Typosquatting Check
  let typosquattingTarget: string | null = null;
  let typosquattingDistance: number | null = null;

  if (!isIpAddress) {
    const primaryLabel = registrableDomain.split('.')[0] ?? '';
    const cleanLabel = primaryLabel.replace(/-/g, '');
    const normalizedLabel = normalizeLeetLookalikes(cleanLabel);

    for (const brand of PROTECTED_BRANDS) {
      if (cleanLabel === brand && !hasPunycodeOrUnicode) continue;
      if (OFFICIAL_BRAND_DOMAINS.has(registrableDomain)) continue;

      const distRaw = levenshtein(cleanLabel, brand);
      const distNorm = levenshtein(normalizedLabel, brand);
      const bestDist = Math.min(distRaw, distNorm);

      if (
        (bestDist >= 1 && bestDist <= 2 && brand.length >= 5) ||
        (normalizedLabel !== brand && normalizedLabel.includes(brand))
      ) {
        typosquattingTarget = brand;
        typosquattingDistance = bestDist === 0 ? 1 : bestDist;
        indicators.push({
          id: 'url-typosquatting',
          title: `Typosquatting / Brand Similarity ("${brand}")`,
          layer: 'Layer 5: Independent Heuristics',
          severity: 'high',
          polarity: 'suspicious',
          description: `Registrable domain "${registrableDomain}" closely resembles "${brand}" (normalized edit distance ${typosquattingDistance}).`,
          matchedValue: registrableDomain,
          source: 'Typosquatting Detector',
          evidenceGroup: 'brand_impersonation',
        });
        break;
      }
    }
  }

  // 9. Suspicious Query Parameters & Privacy Check
  const suspiciousQueryParams: string[] = [];
  let hasSensitiveQueryParams = false;
  parsed.searchParams.forEach((value, key) => {
    const lk = key.toLowerCase();
    if (SENSITIVE_PARAM_KEYS.has(lk) || value.length > 40) {
      hasSensitiveQueryParams = true;
    }
    if (SUSPICIOUS_QUERY_KEYS.has(lk) || /https?:\/\//i.test(value)) {
      suspiciousQueryParams.push(`${key}=${value.slice(0, 32)}`);
    }
  });
  if (suspiciousQueryParams.length > 0) {
    indicators.push({
      id: 'url-suspicious-query',
      title: 'Redirect or Credential-State Query Parameters',
      layer: 'Layer 1: URL Structure',
      severity: suspiciousQueryParams.some((q) => /https?:\/\//i.test(q)) ? 'medium' : 'low',
      polarity: 'suspicious',
      description: `Query parameters reference redirects or authentication flows (${suspiciousQueryParams.join(', ')}).`,
      matchedValue: suspiciousQueryParams.join(', '),
      source: 'URL Structural Analyzer',
      evidenceGroup: 'redirect_or_lure',
    });
  }

  // 10. Risky TLD / Lookalike + Credential Path Combination
  const lowerPath = parsed.pathname.toLowerCase();
  const matchedCredentialPaths = CREDENTIAL_PATH_KEYWORDS.filter((kw) =>
    lowerPath.includes(kw)
  );
  if ((RISKY_TLDS.has(tld) || typosquattingTarget || isIpAddress || brandInSubdomain) && matchedCredentialPaths.length > 0) {
    indicators.push({
      id: 'url-domain-path-combo',
      title: 'Suspicious Host Paired with Credential Action Path',
      layer: 'Layer 5: Independent Heuristics',
      severity: 'high',
      polarity: 'suspicious',
      description: `Non-official or high-risk host combined with credential-harvesting path keywords (${matchedCredentialPaths.join(', ')}).`,
      matchedValue: parsed.pathname,
      source: 'URL Heuristic Rules',
      evidenceGroup: 'credential_lure_path',
    });
  }

  return {
    submittedUrl: validated.submittedUrl,
    normalizedUrl: fullUrl,
    protocol: parsed.protocol.replace(':', ''),
    hostname,
    registrableDomain,
    tld,
    path: parsed.pathname,
    queryString: parsed.search,
    urlLength: fullUrl.length,
    subdomainCount,
    isIpAddress,
    hasPunycodeOrUnicode,
    hasUrlEncodingTricks,
    hasSuspiciousChars,
    hasSensitiveQueryParams,
    typosquattingTarget,
    typosquattingDistance,
    suspiciousQueryParams,
    indicators,
  };
}
