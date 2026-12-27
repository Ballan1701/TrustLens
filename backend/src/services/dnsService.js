import dns from 'dns/promises';
import net from 'net';
import { isPrivateOrReservedIp } from './urlUtils.js';

async function safeResolve(fn) {
  try {
    return await fn();
  } catch {
    return [];
  }
}

export async function lookupDnsAndIp(hostname) {
  const start = Date.now();
  try {
    let aRecords = [];
    let aaaaRecords = [];
    let mxRecords = [];
    let txtRecords = [];
    let nsRecords = [];
    let cnameRecords = [];

    if (net.isIP(hostname)) {
      if (net.isIPv4(hostname)) aRecords = [hostname];
      else aaaaRecords = [hostname];
    } else {
      const [a, aaaa, mx, txt, ns, cname] = await Promise.all([
        safeResolve(() => dns.resolve4(hostname)),
        safeResolve(() => dns.resolve6(hostname)),
        safeResolve(() => dns.resolveMx(hostname)),
        safeResolve(() => dns.resolveTxt(hostname)),
        safeResolve(() => dns.resolveNs(hostname)),
        safeResolve(() => dns.resolveCname(hostname)),
      ]);
      aRecords = a;
      aaaaRecords = aaaa;
      mxRecords = mx.map((m) => `${m.exchange} (prio ${m.priority})`);
      txtRecords = txt.map((t) => (Array.isArray(t) ? t.join('') : String(t)));
      nsRecords = ns;
      cnameRecords = cname;
    }

    const publicIps = [...aRecords, ...aaaaRecords].filter((ip) => !isPrivateOrReservedIp(ip));
    const primaryIp = publicIps[0] || null;

    let reverseDns = [];
    if (primaryIp) {
      reverseDns = await safeResolve(() => dns.reverse(primaryIp));
    }

    let hostingInfo = {
      status: 'unavailable',
      ip: primaryIp || 'Data unavailable',
      asn: 'Data unavailable',
      org: 'Data unavailable',
      country: 'Data unavailable',
      reason: primaryIp ? 'Passive IP metadata lookup pending' : 'No public IP resolved via DNS',
    };

    if (primaryIp) {
      hostingInfo = await lookupIpMetadata(primaryIp);
    }

    const hasAnyRecord =
      aRecords.length > 0 ||
      aaaaRecords.length > 0 ||
      mxRecords.length > 0 ||
      nsRecords.length > 0 ||
      cnameRecords.length > 0;

    return {
      status: hasAnyRecord ? 'live' : 'unavailable',
      reason: hasAnyRecord ? 'Resolved via live DNS query' : 'No DNS records found (NXDOMAIN or DNS unreachable)',
      durationMs: Date.now() - start,
      ipAddresses: [...aRecords, ...aaaaRecords],
      primaryIp,
      reverseDns,
      records: {
        A: aRecords,
        AAAA: aaaaRecords,
        MX: mxRecords,
        TXT: txtRecords,
        NS: nsRecords,
        CNAME: cnameRecords,
      },
      hostingInfo,
    };
  } catch (err) {
    return {
      status: 'unavailable',
      reason: `DNS lookup failed: ${err.message}`,
      durationMs: Date.now() - start,
      ipAddresses: [],
      primaryIp: null,
      reverseDns: [],
      records: { A: [], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
      hostingInfo: {
        status: 'unavailable',
        ip: 'Data unavailable',
        asn: 'Data unavailable',
        org: 'Data unavailable',
        country: 'Data unavailable',
        reason: 'DNS resolution failed',
      },
    };
  }
}

async function lookupIpMetadata(ip) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'TrustLens-AI-Passive-Scanner/1.0' },
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    if (data.success === false) {
      throw new Error(data.message || 'IP metadata unavailable');
    }

    return {
      status: 'live',
      ip,
      asn: data.connection?.asn ? `AS${data.connection.asn}` : 'Data unavailable',
      org: data.connection?.org || data.connection?.isp || 'Data unavailable',
      country: data.country_code || data.country || 'Data unavailable',
      city: data.city || '',
      reason: 'Retrieved via passive IP metadata API (ipwho.is)',
    };
  } catch (err) {
    return {
      status: 'unavailable',
      ip,
      asn: 'Data unavailable',
      org: 'Data unavailable',
      country: 'Data unavailable',
      reason: `Passive IP geolocation/ASN API unavailable (${err.name === 'AbortError' ? 'timeout' : err.message})`,
    };
  }
}
