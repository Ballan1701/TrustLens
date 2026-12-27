import * as cheerio from 'cheerio';
import { isPrivateOrReservedIp } from './urlUtils.js';

const MAX_HOPS = 6;
const MAX_BODY_BYTES = 512 * 1024;

/**
 * Passive, read-only HTTP inspection:
 * - Follows redirects manually to record full hop chain
 * - Never submits forms, never executes JS, never attempts authentication
 * - Observes security headers and static HTML risk cues safely
 */
export async function inspectPassiveHttp(targetUrl) {
  const start = Date.now();
  const redirects = [];
  let currentUrl = targetUrl;
  let finalResponse = null;

  try {
    for (let hop = 0; hop <= MAX_HOPS; hop++) {
      const parsedCurrent = new URL(currentUrl);
      if (isPrivateOrReservedIp(parsedCurrent.hostname)) {
        throw new Error('Redirect pointed to private/reserved IP address (blocked by safety policy).');
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6500);

      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'TrustLens-AI-Passive-Inspector/1.0 (Read-Only Cyber Patrolling)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      });
      clearTimeout(timer);

      redirects.push({ url: currentUrl, status: res.status });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) {
          finalResponse = res;
          break;
        }
        currentUrl = new URL(location, currentUrl).href;
        continue;
      }

      finalResponse = res;
      break;
    }

    if (!finalResponse) {
      throw new Error('Maximum redirect hops exceeded without final response');
    }

    const headers = finalResponse.headers;
    const securityHeaders = {
      hsts: Boolean(headers.get('strict-transport-security')),
      csp: Boolean(headers.get('content-security-policy')),
      xFrameOptions: Boolean(headers.get('x-frame-options')),
      xContentTypeOptions: Boolean(headers.get('x-content-type-options')),
      server: headers.get('server') || 'Not disclosed',
    };

    const contentType = headers.get('content-type') || '';
    let htmlSnippet = '';
    if (contentType.includes('text/html') || contentType.includes('text/plain') || contentType === '') {
      const reader = finalResponse.body?.getReader();
      if (reader) {
        const chunks = [];
        let total = 0;
        while (total < MAX_BODY_BYTES) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.byteLength;
        }
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        htmlSnippet = Buffer.concat(chunks).toString('utf8');
      }
    }

    const pageObservations = analyzeStaticHtml(htmlSnippet, currentUrl);

    const initialHost = new URL(targetUrl).hostname.toLowerCase();
    const finalHost = new URL(currentUrl).hostname.toLowerCase();
    const crossDomainRedirect =
      initialHost !== finalHost && !finalHost.endsWith(`.${initialHost}`) && !initialHost.endsWith(`.${finalHost}`);

    return {
      status: 'live',
      reason: 'Collected via read-only passive HTTP inspection',
      durationMs: Date.now() - start,
      finalUrl: currentUrl,
      httpStatus: finalResponse.status,
      redirects,
      crossDomainRedirect,
      securityHeaders,
      pageTitle: pageObservations.title,
      externalScripts: pageObservations.externalScripts,
      suspiciousScripts: pageObservations.suspiciousSignals,
      extractedContactIndicators: pageObservations.extractedIndicators,
      _rawHtml: htmlSnippet,
    };
  } catch (err) {
    return {
      status: 'unavailable',
      reason: `Passive HTTP fetch unavailable (${err.name === 'AbortError' ? 'timeout' : err.message})`,
      durationMs: Date.now() - start,
      finalUrl: currentUrl,
      httpStatus: null,
      redirects,
      crossDomainRedirect: false,
      securityHeaders: {
        hsts: false,
        csp: false,
        xFrameOptions: false,
        xContentTypeOptions: false,
        server: 'Data unavailable',
      },
      pageTitle: 'Data unavailable',
      externalScripts: [],
      suspiciousScripts: [],
      extractedContactIndicators: [],
    };
  }
}

function analyzeStaticHtml(html, finalUrl) {
  if (!html) {
    return { title: 'Not HTML / Empty', externalScripts: [], suspiciousSignals: [], extractedIndicators: [] };
  }

  const $ = cheerio.load(html);
  const title = $('title').first().text().trim().slice(0, 140) || 'No title';
  const suspiciousSignals = [];
  const externalScripts = [];

  const finalHost = new URL(finalUrl).hostname.toLowerCase();

  $('script').each((_, el) => {
    const src = $(el).attr('src');
    if (src) {
      try {
        const scriptHost = new URL(src, finalUrl).hostname.toLowerCase();
        if (scriptHost !== finalHost) {
          externalScripts.push(src.slice(0, 180));
        }
      } catch {
        // ignore invalid src
      }
    } else {
      const code = $(el).html() || '';
      if (/\beval\s*\(|atob\s*\(|String\.fromCharCode\s*\(/i.test(code)) {
        suspiciousSignals.push('Inline script contains dynamic decoding/eval patterns (eval/atob/fromCharCode)');
      }
    }
  });

  // Check hidden iframes
  $('iframe').each((_, el) => {
    const style = ($(el).attr('style') || '').toLowerCase();
    const width = $(el).attr('width');
    const height = $(el).attr('height');
    if (style.includes('display:none') || style.includes('visibility:hidden') || width === '0' || height === '0') {
      suspiciousSignals.push('Hidden <iframe> detected in static HTML');
    }
  });

  // Check forms & sensitive credential keywords (read-only observation only)
  const formCount = $('form').length;
  const passwordInputs = $('input[type="password"]').length;
  const bodyText = $('body').text().replace(/\s+/g, ' ').trim();
  const lowerText = `${title} ${bodyText}`.toLowerCase();

  if (passwordInputs > 0 && /kyc|otp|cvv|atm pin|cif|netbanking|verify account|suspended/i.test(lowerText)) {
    suspiciousSignals.push('Password/credential form combined with urgent KYC/OTP/banking verification wording');
  } else if (formCount > 0 && /upi|kyc|aadhaar|pan card|account blocked/i.test(lowerText)) {
    suspiciousSignals.push('Static HTML form requests KYC/UPI/identity verification cues');
  }

  // Extract passive contact/UPI indicators visible on page
  const extractedIndicators = [];
  const upiMatches = bodyText.match(/\b[a-zA-Z0-9._-]{3,}@(?:okaxis|oksbi|okicici|okhdfcbank|ybl|paytm|ibl|axl|sbi|upi)\b/gi) || [];
  upiMatches.slice(0, 5).forEach((u) => extractedIndicators.push({ type: 'upi', value: u }));

  return {
    title,
    externalScripts: [...new Set(externalScripts)].slice(0, 10),
    suspiciousSignals: [...new Set(suspiciousSignals)],
    extractedIndicators,
  };
}
