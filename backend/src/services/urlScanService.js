import { env } from '../config/env.js';

/**
 * Passive URLScan.io integration:
 * 1) Searches existing public URLScan results for the domain (works without submitting private URLs).
 * 2) If URLSCAN_API_KEY is configured and no recent scan exists, optionally queries scan metadata.
 * Never fabricates screenshots or verdicts.
 */
export async function lookupUrlScan(domain) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);

    const headers = {
      Accept: 'application/json',
      'User-Agent': 'TrustLens-AI-Passive-Scanner/1.0',
    };
    if (env.urlScanApiKey) {
      headers['API-Key'] = env.urlScanApiKey;
    }

    const res = await fetch(
      `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=3`,
      { signal: controller.signal, headers }
    );
    clearTimeout(timer);

    if (!res.ok) {
      return {
        status: 'unavailable',
        configured: Boolean(env.urlScanApiKey),
        reason: `URLScan.io search returned HTTP ${res.status}${!env.urlScanApiKey ? ' (URLSCAN_API_KEY not configured)' : ''}`,
        verdictScore: null,
        screenshotUrl: null,
        reportUrl: null,
        totalMatches: 0,
      };
    }

    const data = await res.json();
    const latest = Array.isArray(data.results) && data.results.length > 0 ? data.results[0] : null;

    if (!latest) {
      return {
        status: 'unavailable',
        configured: Boolean(env.urlScanApiKey),
        reason: env.urlScanApiKey
          ? 'No existing URLScan.io scan records found for this domain.'
          : 'No public URLScan.io records found and URLSCAN_API_KEY is not configured for live scan submission.',
        verdictScore: null,
        screenshotUrl: null,
        reportUrl: null,
        totalMatches: 0,
      };
    }

    const taskId = latest.task?.uuid;
    return {
      status: 'live',
      configured: Boolean(env.urlScanApiKey),
      reason: 'Retrieved live historical scan telemetry from URLScan.io Search API',
      totalMatches: data.total || data.results.length,
      scanTime: latest.task?.time || null,
      reportUrl: latest.result || (taskId ? `https://urlscan.io/result/${taskId}/` : null),
      screenshotUrl: latest.screenshot || (taskId ? `https://urlscan.io/screenshots/${taskId}.png` : null),
      pageIp: latest.page?.ip || null,
      pageCountry: latest.page?.country || null,
      pageServer: latest.page?.server || null,
      verdictScore: latest.verdicts?.overall?.score ?? null,
      verdictMalicious: Boolean(latest.verdicts?.overall?.malicious),
    };
  } catch (err) {
    return {
      status: 'unavailable',
      configured: Boolean(env.urlScanApiKey),
      reason: `URLScan.io API unavailable (${err.name === 'AbortError' ? 'timeout' : err.message})`,
      verdictScore: null,
      screenshotUrl: null,
      reportUrl: null,
      totalMatches: 0,
    };
  }
}
