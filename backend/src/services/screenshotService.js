import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { chromium } from 'playwright-core';
import { normalizeTarget, isPrivateOrReservedIp } from './urlUtils.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const SCREENSHOT_DIR = path.resolve(__dirname, '../../evidence/screenshots');
const CAPTURE_TIMEOUT_MS = 18000;

function ensureScreenshotDir() {
  if (!fs.existsSync(SCREENSHOT_DIR)) {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  }
}

function findBrowserExecutable() {
  const candidates = [
    process.env.PLAYWRIGHT_EXECUTABLE_PATH,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, 'Google\\Chrome\\Application\\chrome.exe')
      : null,
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);

  return candidates.find((p) => fs.existsSync(p)) || undefined;
}

function classifyNavigationError(err) {
  const msg = String(err?.message || err || '');
  if (/ERR_NAME_NOT_RESOLVED|ENOTFOUND|ERR_NAME_RESOLUTION_FAILED/i.test(msg)) {
    return { category: 'DNS resolution failure', reason: 'Domain name could not be resolved via DNS.' };
  }
  if (/Timeout|ERR_TIMED_OUT|ERR_CONNECTION_TIMED_OUT/i.test(msg)) {
    return { category: 'Timeout', reason: `Navigation exceeded safe ${CAPTURE_TIMEOUT_MS / 1000}s timeout.` };
  }
  if (/ERR_CONNECTION_REFUSED|ERR_CONNECTION_RESET|ERR_ADDRESS_UNREACHABLE|ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED/i.test(msg)) {
    return { category: 'Unreachable host', reason: `Target refused or dropped the connection (${msg.split('\n')[0]}).` };
  }
  if (/ERR_SSL_|ERR_CERT_/i.test(msg)) {
    return { category: 'TLS/SSL error', reason: `TLS handshake failed during capture (${msg.split('\n')[0]}).` };
  }
  if (/private|loopback|blocked by safety/i.test(msg)) {
    return { category: 'Blocked by safety policy', reason: msg };
  }
  return { category: 'Capture failed', reason: msg.split('\n')[0].slice(0, 240) || 'Unknown headless browser error.' };
}

function detectPageGate({ finalUrl, httpStatus, title, bodyText, hasPasswordInput }) {
  const lowerTitle = String(title || '').toLowerCase();
  const lowerBody = String(bodyText || '').toLowerCase();
  const lowerUrl = String(finalUrl || '').toLowerCase();

  // CAPTCHA / bot protection signals
  if (
    /just a moment|attention required|checking your browser|ddos-guard|verify you are human|security check/i.test(
      lowerTitle
    ) ||
    /cf-turnstile|cloudflare ray id|verify you are human|g-recaptcha|hcaptcha|bot protection|enable javascript and cookies to continue/i.test(
      lowerBody
    )
  ) {
    return {
      category: 'CAPTCHA/bot protection',
      reason: 'Anti-bot or CAPTCHA challenge page detected; no bypass attempted per safety policy.',
    };
  }

  // Access denied / rate limited
  if (httpStatus === 403 || /\b403 forbidden\b|\baccess denied\b/i.test(lowerTitle)) {
    return {
      category: 'Access denied',
      reason: `Server denied access (HTTP ${httpStatus || 403}).`,
    };
  }
  if (httpStatus === 429) {
    return {
      category: 'Rate limited',
      reason: 'Target returned HTTP 429 Too Many Requests.',
    };
  }

  // Login required
  if (
    httpStatus === 401 ||
    (hasPasswordInput && /\/(login|signin|sign-in|auth|sso|account\/login)/i.test(lowerUrl)) ||
    /sign in to continue|please log in|authentication required/i.test(lowerTitle)
  ) {
    return {
      category: 'Login required',
      reason: 'Page requires authentication; no credentials entered or forms submitted per safety policy.',
    };
  }

  // Not found / server error
  if (httpStatus && httpStatus >= 500) {
    return {
      category: 'Server error',
      reason: `Target returned HTTP ${httpStatus} server error.`,
    };
  }
  if (httpStatus === 404) {
    return {
      category: 'Not found (404)',
      reason: 'Target URL returned HTTP 404 Not Found.',
    };
  }

  return { category: '', reason: '' };
}

/**
 * Performs a controlled, read-only headless browser screenshot capture.
 * - Blocks all non-GET/HEAD requests (no form submission / credential POSTs).
 * - Blocks downloads & private/loopback IP redirects.
 * - Saves PNG under backend/evidence/screenshots/ and computes SHA-256 hash.
 */
export async function captureForensicScreenshot(investigationId, rawUrl) {
  ensureScreenshotDir();
  const startedAt = Date.now();
  const capturedAt = new Date().toISOString();
  const captureId = `CAP-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

  const baseRecord = {
    id: captureId,
    investigation_id: investigationId,
    submitted_url: rawUrl,
    status: 'failed',
    final_url: '',
    http_status: null,
    page_title: '',
    redirect_chain: [],
    screenshot_filename: '',
    screenshot_path: '',
    screenshot_sha256: '',
    screenshot_size_bytes: 0,
    failure_category: '',
    failure_reason: '',
    capture_duration_ms: 0,
    browser_engine: 'playwright-core',
    safety_notes: 'Read-only headless capture; POST/PUT/DELETE/PATCH blocked; no form submission or credential entry.',
    captured_at: capturedAt,
  };

  let target;
  try {
    target = normalizeTarget(rawUrl);
  } catch (err) {
    return {
      ...baseRecord,
      failure_category: 'Blocked by safety policy',
      failure_reason: err.message,
      capture_duration_ms: Date.now() - startedAt,
    };
  }

  let browser;
  const redirectChain = [];

  try {
    const executablePath = findBrowserExecutable();
    const launchOptions = {
      headless: true,
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
      ],
    };
    if (executablePath) {
      launchOptions.executablePath = executablePath;
      baseRecord.browser_engine = `playwright-core (${path.basename(executablePath)})`;
    }

    browser = await chromium.launch(launchOptions);
    const context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      ignoreHTTPSErrors: true,
      acceptDownloads: false,
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 TrustLensAI-PassiveCapture/1.0',
    });

    const page = await context.newPage();
    page.setDefaultTimeout(CAPTURE_TIMEOUT_MS);

    // Dismiss any alert/confirm/prompt dialogs automatically
    page.on('dialog', async (dialog) => {
      try {
        await dialog.dismiss();
      } catch {
        // ignore
      }
    });

    // Strict passive safety: block mutations/form submissions & private IP requests
    await page.route('**/*', async (route) => {
      const req = route.request();
      const method = req.method().toUpperCase();
      if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        return route.abort('blockedbyclient');
      }
      try {
        const reqUrl = new URL(req.url());
        if (['http:', 'https:'].includes(reqUrl.protocol) && isPrivateOrReservedIp(reqUrl.hostname)) {
          return route.abort('blockedbyclient');
        }
      } catch {
        // allow data:/about:
      }
      return route.continue();
    });

    // Capture main-frame redirect chain accurately
    page.on('response', (response) => {
      try {
        const req = response.request();
        if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
          const status = response.status();
          redirectChain.push({
            url: response.url(),
            status,
            method: req.method(),
            is_redirect: status >= 300 && status < 400,
            timestamp: new Date().toISOString(),
          });
        }
      } catch {
        // ignore listener errors
      }
    });

    const navResponse = await page.goto(target.submittedUrl, {
      waitUntil: 'domcontentloaded',
      timeout: CAPTURE_TIMEOUT_MS,
    });

    // Allow brief paint settle for dynamic layouts (without triggering interactions)
    await page.waitForTimeout(1200);

    const finalUrl = page.url();
    const httpStatus =
      navResponse?.status() ??
      (redirectChain.length > 0 ? redirectChain[redirectChain.length - 1].status : null);

    let pageTitle = '';
    let bodyTextSample = '';
    let hasPasswordInput = false;

    try {
      const meta = await page.evaluate(() => ({
        title: document.title || '',
        text: (document.body?.innerText || '').slice(0, 1500),
        hasPassword: Boolean(document.querySelector('input[type="password"]')),
      }));
      pageTitle = meta.title.slice(0, 200);
      bodyTextSample = meta.text;
      hasPasswordInput = meta.hasPassword;
    } catch {
      // page may have navigated or blocked script eval
    }

    const safeInvId = String(investigationId).replace(/[^a-zA-Z0-9_-]/g, '');
    const fileName = `${safeInvId}_${Date.now()}.png`;
    const fullPath = path.join(SCREENSHOT_DIR, fileName);

    const pngBuffer = await page.screenshot({
      path: fullPath,
      type: 'png',
      fullPage: false,
      timeout: 10000,
    });

    const sha256 = crypto.createHash('sha256').update(pngBuffer).digest('hex');
    const gate = detectPageGate({
      finalUrl,
      httpStatus,
      title: pageTitle,
      bodyText: bodyTextSample,
      hasPasswordInput,
    });

    await context.close();
    await browser.close();

    return {
      ...baseRecord,
      status: gate.category ? 'partial' : 'captured',
      final_url: finalUrl,
      http_status: httpStatus,
      page_title: pageTitle,
      redirect_chain: redirectChain,
      screenshot_filename: fileName,
      screenshot_path: `backend/evidence/screenshots/${fileName}`,
      screenshot_sha256: sha256,
      screenshot_size_bytes: pngBuffer.byteLength,
      failure_category: gate.category,
      failure_reason: gate.reason,
      capture_duration_ms: Date.now() - startedAt,
    };
  } catch (err) {
    if (browser) {
      try {
        await browser.close();
      } catch {
        // ignore
      }
    }
    const classified = classifyNavigationError(err);
    return {
      ...baseRecord,
      status: 'failed',
      redirect_chain: redirectChain,
      final_url: redirectChain.length ? redirectChain[redirectChain.length - 1].url : '',
      http_status: redirectChain.length ? redirectChain[redirectChain.length - 1].status : null,
      failure_category: classified.category,
      failure_reason: classified.reason,
      capture_duration_ms: Date.now() - startedAt,
    };
  }
}
