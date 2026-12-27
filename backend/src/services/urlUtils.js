import net from 'net';

/**
 * Safely parse and normalize a user-supplied URL or domain.
 * Blocks loopback / private / link-local targets to uphold passive safety & prevent SSRF.
 */
export function normalizeTarget(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    throw new Error('Please provide a valid URL or domain name.');
  }

  let trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please provide a valid URL or domain name.');
  }

  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = `https://${trimmed}`;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid URL format. Example: https://example.com or example.com');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only http:// and https:// protocols are supported for passive analysis.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname.length > 253) {
    throw new Error('Invalid hostname.');
  }

  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('Local or internal hostnames are blocked by passive safety policy.');
  }

  if (isPrivateOrReservedIp(hostname)) {
    throw new Error('Private, loopback, or link-local IP addresses are blocked by passive safety policy.');
  }

  // Compute registrable domain heuristic (handles common 2-part ccTLDs like .co.in, .gov.in, .co.uk)
  const parts = hostname.split('.');
  let registrableDomain = hostname;
  if (parts.length > 2 && !net.isIP(hostname)) {
    const secondLevel = new Set(['co', 'org', 'gov', 'nic', 'ac', 'edu', 'net', 'com']);
    const lastTwo = parts.slice(-2);
    if (lastTwo[1].length === 2 && secondLevel.has(lastTwo[0]) && parts.length >= 3) {
      registrableDomain = parts.slice(-3).join('.');
    } else {
      registrableDomain = parts.slice(-2).join('.');
    }
  }

  return {
    submittedUrl: parsed.href,
    protocol: parsed.protocol,
    hostname,
    registrableDomain,
    isIpLiteral: net.isIP(hostname) !== 0,
  };
}

export function isPrivateOrReservedIp(ip) {
  const version = net.isIP(ip);
  if (!version) return false;
  if (version === 6) {
    const lower = ip.toLowerCase();
    return lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd');
  }
  const octets = ip.split('.').map(Number);
  if (octets.length !== 4) return true;
  const [a, b] = octets;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}
