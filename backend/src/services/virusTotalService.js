import { env } from '../config/env.js';

/**
 * Passive VirusTotal API v3 domain reputation lookup.
 * Never fabricates results when key is missing or API is unreachable.
 */
export async function lookupVirusTotal(domain) {
  if (!env.virusTotalApiKey) {
    return {
      status: 'unavailable',
      configured: false,
      reason: 'VIRUSTOTAL_API_KEY is not configured in backend environment variables.',
      malicious: null,
      suspicious: null,
      harmless: null,
      undetected: null,
      reputation: null,
      categories: {},
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);

    const res = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: {
        'x-apikey': env.virusTotalApiKey,
        Accept: 'application/json',
      },
    });
    clearTimeout(timer);

    if (res.status === 404) {
      return {
        status: 'unavailable',
        configured: true,
        reason: 'Domain has no historical analysis record in VirusTotal.',
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
        reputation: null,
        categories: {},
      };
    }

    if (!res.ok) {
      return {
        status: 'unavailable',
        configured: true,
        reason: `VirusTotal API returned HTTP ${res.status}`,
        malicious: null,
        suspicious: null,
        harmless: null,
        undetected: null,
        reputation: null,
        categories: {},
      };
    }

    const payload = await res.json();
    const attrs = payload.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};

    return {
      status: 'live',
      configured: true,
      reason: 'Retrieved live from VirusTotal API v3',
      malicious: Number(stats.malicious || 0),
      suspicious: Number(stats.suspicious || 0),
      harmless: Number(stats.harmless || 0),
      undetected: Number(stats.undetected || 0),
      reputation: attrs.reputation ?? 0,
      categories: attrs.categories || {},
      lastAnalysisDate: attrs.last_analysis_date
        ? new Date(attrs.last_analysis_date * 1000).toISOString()
        : null,
    };
  } catch (err) {
    return {
      status: 'unavailable',
      configured: true,
      reason: `VirusTotal request failed (${err.name === 'AbortError' ? 'timeout' : err.message})`,
      malicious: null,
      suspicious: null,
      harmless: null,
      undetected: null,
      reputation: null,
      categories: {},
    };
  }
}
