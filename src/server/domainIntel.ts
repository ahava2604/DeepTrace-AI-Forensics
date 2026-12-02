import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { DomainIntelligenceReport } from '../types/phishing.ts';
import { isBlockedIpAddress, resolveAndValidatePublicHost } from './ssrfGuard.ts';

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return Promise.race([
    promise,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error(`${label} timed out`)), ms)
    ),
  ]);
}

async function queryRdap(registrableDomain: string): Promise<{
  status: 'available' | 'unavailable';
  registrar: string | null;
  registeredAt: string | null;
  expiresAt: string | null;
  domainAgeDays: number | null;
  note?: string;
}> {
  if (!registrableDomain || /^\d{1,3}(\.\d{1,3}){3}$/.test(registrableDomain)) {
    return {
      status: 'unavailable',
      registrar: null,
      registeredAt: null,
      expiresAt: null,
      domainAgeDays: null,
      note: 'RDAP registration records do not apply to raw IP hosts.',
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        status: 'unavailable',
        registrar: null,
        registeredAt: null,
        expiresAt: null,
        domainAgeDays: null,
        note: `RDAP lookup returned HTTP ${res.status} for ${registrableDomain}.`,
      };
    }

    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
      }>;
    };

    const events = data.events ?? [];
    const regEvent = events.find((e) => e.eventAction === 'registration');
    const expEvent = events.find((e) => e.eventAction === 'expiration');

    let registrar: string | null = null;
    for (const ent of data.entities ?? []) {
      if (ent.roles?.includes('registrar') && ent.vcardArray?.[1]) {
        const fnField = ent.vcardArray[1].find((f) => f[0] === 'fn');
        if (fnField && typeof fnField[3] === 'string') {
          registrar = fnField[3];
          break;
        }
      }
    }

    const registeredAt = regEvent?.eventDate ?? null;
    const expiresAt = expEvent?.eventDate ?? null;
    let domainAgeDays: number | null = null;
    if (registeredAt) {
      const regMs = Date.parse(registeredAt);
      if (!Number.isNaN(regMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)));
      }
    }

    return {
      status: registeredAt || registrar ? 'available' : 'unavailable',
      registrar,
      registeredAt,
      expiresAt,
      domainAgeDays,
    };
  } catch {
    return {
      status: 'unavailable',
      registrar: null,
      registeredAt: null,
      expiresAt: null,
      domainAgeDays: null,
      note: 'RDAP registration service unreachable or timed out.',
    };
  }
}

async function inspectTlsCertificate(
  hostname: string,
  resolvedIp: string
): Promise<{
  tlsStatus: 'valid' | 'invalid' | 'unavailable';
  tlsIssuer: string | null;
  tlsSubject: string | null;
  tlsValidFrom: string | null;
  tlsValidTo: string | null;
  tlsDaysRemaining: number | null;
  tlsError: string | null;
}> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result: {
      tlsStatus: 'valid' | 'invalid' | 'unavailable';
      tlsIssuer: string | null;
      tlsSubject: string | null;
      tlsValidFrom: string | null;
      tlsValidTo: string | null;
      tlsDaysRemaining: number | null;
      tlsError: string | null;
    }) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: resolvedIp,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 4000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            done({
              tlsStatus: 'unavailable',
              tlsIssuer: null,
              tlsSubject: null,
              tlsValidFrom: null,
              tlsValidTo: null,
              tlsDaysRemaining: null,
              tlsError: 'No peer TLS certificate presented.',
            });
            return;
          }

          const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
          const tlsDaysRemaining = !Number.isNaN(validToMs)
            ? Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24))
            : null;

          const issuerStr =
            (typeof cert.issuer?.O === 'string' && cert.issuer.O) ||
            (typeof cert.issuer?.CN === 'string' && cert.issuer.CN) ||
            null;
          const subjectStr =
            (typeof cert.subject?.CN === 'string' && cert.subject.CN) || null;

          const isValid =
            Boolean(socket.authorized) &&
            (tlsDaysRemaining === null || tlsDaysRemaining >= 0);

          socket.destroy();
          done({
            tlsStatus: isValid ? 'valid' : 'invalid',
            tlsIssuer: issuerStr,
            tlsSubject: subjectStr,
            tlsValidFrom: cert.valid_from ?? null,
            tlsValidTo: cert.valid_to ?? null,
            tlsDaysRemaining,
            tlsError: isValid
              ? null
              : String(socket.authorizationError || 'Certificate validation failed'),
          });
        } catch {
          socket.destroy();
          done({
            tlsStatus: 'unavailable',
            tlsIssuer: null,
            tlsSubject: null,
            tlsValidFrom: null,
            tlsValidTo: null,
            tlsDaysRemaining: null,
            tlsError: 'Unable to parse TLS certificate.',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      done({
        tlsStatus: 'unavailable',
        tlsIssuer: null,
        tlsSubject: null,
        tlsValidFrom: null,
        tlsValidTo: null,
        tlsDaysRemaining: null,
        tlsError: 'TLS handshake timed out.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      done({
        tlsStatus: 'unavailable',
        tlsIssuer: null,
        tlsSubject: null,
        tlsValidFrom: null,
        tlsValidTo: null,
        tlsDaysRemaining: null,
        tlsError: err.message || 'TLS connection failed.',
      });
    });
  });
}

export async function gatherDomainIntelligence(
  normalizedUrl: string,
  hostname: string,
  registrableDomain: string
): Promise<DomainIntelligenceReport> {
  const notes: string[] = [
    'Domain registration date (RDAP) and TLS certificate issuance date are evaluated separately; HTTPS proves encrypted transport only.',
  ];

  const [dnsRes, rdapRes, ssrfCheck] = await Promise.all([
    (async () => {
      try {
        const [a, aaaa, ns, mx, txt] = await Promise.allSettled([
          withTimeout(dns.resolve4(hostname), 3500, 'A lookup'),
          withTimeout(dns.resolve6(hostname), 3500, 'AAAA lookup'),
          withTimeout(dns.resolveNs(registrableDomain), 3500, 'NS lookup'),
          withTimeout(dns.resolveMx(registrableDomain), 3500, 'MX lookup'),
          withTimeout(dns.resolveTxt(registrableDomain), 3500, 'TXT lookup'),
        ]);
        const aRecords = a.status === 'fulfilled' ? a.value : [];
        const aaaaRecords = aaaa.status === 'fulfilled' ? aaaa.value : [];
        const nameservers = ns.status === 'fulfilled' ? ns.value : [];
        const mxRecords =
          mx.status === 'fulfilled' ? mx.value.map((m) => `${m.exchange} (${m.priority})`) : [];
        const txtFlat =
          txt.status === 'fulfilled' ? txt.value.map((chunks) => chunks.join('')) : [];
        const txtHasSpf = txtFlat.some((line) => line.toLowerCase().includes('v=spf1'));
        const hasAny =
          aRecords.length > 0 ||
          aaaaRecords.length > 0 ||
          nameservers.length > 0 ||
          mxRecords.length > 0;
        return {
          status: hasAny ? ('available' as const) : ('unavailable' as const),
          aRecords,
          aaaaRecords,
          nameservers,
          mxRecords,
          txtHasSpf,
        };
      } catch {
        return {
          status: 'unavailable' as const,
          aRecords: [],
          aaaaRecords: [],
          nameservers: [],
          mxRecords: [],
          txtHasSpf: false,
        };
      }
    })(),
    queryRdap(registrableDomain),
    resolveAndValidatePublicHost(normalizedUrl),
  ]);

  if (rdapRes.note) {
    notes.push(rdapRes.note);
  }

  const candidatePublicIp =
    (ssrfCheck.allowed && ssrfCheck.resolvedIp ? ssrfCheck.resolvedIp : null) ??
    dnsRes.aRecords.find((ip) => !isBlockedIpAddress(ip)) ??
    null;

  let tlsInfo: {
    tlsStatus: 'valid' | 'invalid' | 'unavailable';
    tlsIssuer: string | null;
    tlsSubject: string | null;
    tlsValidFrom: string | null;
    tlsValidTo: string | null;
    tlsDaysRemaining: number | null;
    tlsError: string | null;
  } = {
    tlsStatus: 'unavailable',
    tlsIssuer: null,
    tlsSubject: null,
    tlsValidFrom: null,
    tlsValidTo: null,
    tlsDaysRemaining: null,
    tlsError: ssrfCheck.allowed ? 'No resolved IP for TLS.' : ssrfCheck.reason ?? 'SSRF policy blocked.',
  };

  if (ssrfCheck.allowed && ssrfCheck.resolvedIp) {
    tlsInfo = await inspectTlsCertificate(hostname, ssrfCheck.resolvedIp);
  }

  return {
    domain: hostname,
    registrableDomain,
    rdapStatus: rdapRes.status,
    registrar: rdapRes.registrar,
    registeredAt: rdapRes.registeredAt,
    expiresAt: rdapRes.expiresAt,
    domainAgeDays: rdapRes.domainAgeDays,
    dnsStatus: dnsRes.status,
    aRecords: dnsRes.aRecords,
    aaaaRecords: dnsRes.aaaaRecords,
    nameservers: dnsRes.nameservers,
    mxRecords: dnsRes.mxRecords,
    txtHasSpf: dnsRes.txtHasSpf,
    resolvedPublicIp: candidatePublicIp,
    abuseIpDb: {
      lookupStatus: 'unavailable',
      ipAddress: candidatePublicIp,
      abuseConfidenceScore: null,
      totalReports: null,
      isp: null,
      usageType: null,
      countryCode: null,
      lastReportedAt: null,
      detail: 'Pending AbuseIPDB lookup.',
    },
    tlsStatus: tlsInfo.tlsStatus,
    tlsIssuer: tlsInfo.tlsIssuer,
    tlsSubject: tlsInfo.tlsSubject,
    tlsValidFrom: tlsInfo.tlsValidFrom,
    tlsValidTo: tlsInfo.tlsValidTo,
    tlsDaysRemaining: tlsInfo.tlsDaysRemaining,
    tlsError: tlsInfo.tlsError,
    notes,
  };
}
