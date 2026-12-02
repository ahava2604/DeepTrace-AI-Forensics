import dns from 'node:dns/promises';
import net from 'node:net';

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (
    (((parts[0] ?? 0) << 24) |
      ((parts[1] ?? 0) << 16) |
      ((parts[2] ?? 0) << 8) |
      (parts[3] ?? 0)) >>>
    0
  );
}

function inCidr4(ip: string, base: string, prefix: number): boolean {
  const ipInt = ipv4ToInt(ip);
  const baseInt = ipv4ToInt(base);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isBlockedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) {
      return isBlockedIpAddress(mapped);
    }
  }

  if (net.isIPv4(ip)) {
    const blockedRanges4: Array<[string, number]> = [
      ['0.0.0.0', 8], // Current network
      ['10.0.0.0', 8], // RFC 1918 private
      ['100.64.0.0', 10], // CGNAT
      ['127.0.0.0', 8], // Loopback
      ['169.254.0.0', 16], // Link-local / Cloud metadata 169.254.169.254
      ['172.16.0.0', 12], // RFC 1918 private
      ['192.0.0.0', 24], // IETF protocol assignments
      ['192.168.0.0', 16], // RFC 1918 private
      ['198.18.0.0', 15], // Benchmarking
      ['224.0.0.0', 4], // Multicast
      ['240.0.0.0', 4], // Reserved
    ];
    return blockedRanges4.some(([base, prefix]) => inCidr4(ip, base, prefix));
  }

  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // Unique local fc00::/7
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (ip.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

export async function resolveAndValidatePublicHost(targetUrl: string): Promise<{
  allowed: boolean;
  resolvedIp?: string;
  family?: 4 | 6;
  reason?: string;
}> {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return { allowed: false, reason: 'Malformed URL.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `Blocked non-HTTP(S) scheme: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.home.arpa')
  ) {
    return {
      allowed: false,
      reason: `Blocked internal or local hostname "${hostname}" by SSRF policy.`,
    };
  }

  // Literal IP check
  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname)) {
      return {
        allowed: false,
        reason: `Blocked private, loopback, or reserved IP literal "${hostname}" by SSRF policy.`,
      };
    }
    return {
      allowed: true,
      resolvedIp: hostname,
      family: net.isIPv6(hostname) ? 6 : 4,
    };
  }

  // DNS lookup before connecting to prevent DNS rebinding / private DNS resolution
  try {
    const records = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('DNS resolution timed out')), 4000)
      ),
    ]);

    if (!records || records.length === 0) {
      return { allowed: false, reason: `DNS lookup returned no addresses for "${hostname}".` };
    }

    for (const rec of records) {
      if (isBlockedIpAddress(rec.address)) {
        return {
          allowed: false,
          reason: `Hostname "${hostname}" resolved to restricted address ${rec.address} and was blocked by SSRF protection.`,
        };
      }
    }

    return {
      allowed: true,
      resolvedIp: records[0].address,
      family: records[0].family === 6 ? 6 : 4,
    };
  } catch (err: unknown) {
    return {
      allowed: false,
      reason:
        err instanceof Error
          ? `DNS resolution unavailable for "${hostname}": ${err.message}`
          : `DNS resolution failed for "${hostname}".`,
    };
  }
}
