import * as cheerio from 'cheerio';

/**
 * Configurable weights for the 16 Payment Red-Flag checks.
 * Total risk is capped at 0–100%.
 */
export const DEFAULT_PAYMENT_RED_FLAG_WEIGHTS = {
  RF01_ANONYMOUS_TRANSFER: 15,
  RF02_PERSONAL_UNRELATED_UPI: 16,
  RF03_MULTIPLE_UNRELATED_UPIS: 14,
  RF04_UNIDENTIFIED_GATEWAY: 16,
  RF05_PAYMENT_DOMAIN_MISMATCH: 18,
  RF06_CRYPTO_ONLY: 20,
  RF07_GIFT_CARD_REQUEST: 18,
  RF08_EMBEDDED_IMAGE_TEXT_PAYMENT: 12,
  RF09_BENEFICIARY_NOT_VISIBLE: 10,
  RF10_DIRECT_CARD_CVV_FORM: 18,
  RF11_MISSING_REFUND_POLICY: 6,
  RF12_URGENCY_PRESSURE_LANGUAGE: 10,
  RF13_OFF_PLATFORM_MESSAGING: 12,
  RF14_SHORTENED_PAYMENT_LINK: 12,
  RF15_INSECURE_HTTP_PAYMENT: 12,
  RF16_CROSS_DOMAIN_OR_NEW_HOST: 14,
};

const KNOWN_GATEWAYS = [
  { name: 'Razorpay', domains: ['razorpay.com', 'rzp.io', 'razorpay.me'] },
  { name: 'PayU', domains: ['payu.in', 'payubiz.in', 'payu.com'] },
  { name: 'Cashfree', domains: ['cashfree.com', 'cf.io'] },
  { name: 'CCAvenue', domains: ['ccavenue.com'] },
  { name: 'BillDesk', domains: ['billdesk.com'] },
  { name: 'Instamojo', domains: ['instamojo.com'] },
  { name: 'Paytm PG', domains: ['paytm.in', 'paytm.me', 'securegw.paytm.in', 'securegw-stage.paytm.in'] },
  { name: 'PhonePe PG', domains: ['phonepe.com', 'mercury-t2.phonepe.com'] },
  { name: 'Stripe', domains: ['stripe.com', 'checkout.stripe.com', 'js.stripe.com'] },
  { name: 'PayPal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
  { name: 'Juspay', domains: ['juspay.in'] },
  { name: 'Easebuzz', domains: ['easebuzz.in'] },
  { name: 'Square', domains: ['squareup.com', 'square.site'] },
  { name: 'Adyen', domains: ['adyen.com'] },
  { name: 'Authorize.Net', domains: ['authorize.net'] },
];

const SHORTENER_DOMAINS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at', 'goo.gl'];

const UPI_HANDLES =
  'okaxis|oksbi|okicici|okhdfcbank|ybl|paytm|ibl|axl|sbi|upi|icici|hdfcbank|kotak|indus|federal|barodampay|airtel|jio|apl|rapl|waaxis|wasbi|wahdfcbank|waicici';

function getDomainToken(hostname) {
  const clean = String(hostname || '').toLowerCase().replace(/^www\./, '');
  return clean.split('.')[0] || clean;
}

function hostMatches(host, candidateDomain) {
  const h = String(host || '').toLowerCase();
  const c = String(candidateDomain || '').toLowerCase();
  return h === c || h.endsWith(`.${c}`);
}

/**
 * Passively inspects extracted page HTML/text (via Cheerio) for payment modes
 * and evaluates 16 weighted payment red flags.
 * Never submits forms or executes scripts.
 */
export function analyzePaymentIntelligence({
  html = '',
  url = '',
  domain = '',
  httpsAvailable = true,
  crossDomainRedirect = false,
  domainAgeDays = null,
  customWeights = {},
} = {}) {
  const weights = { ...DEFAULT_PAYMENT_RED_FLAG_WEIGHTS, ...(customWeights || {}) };
  const scannedAt = new Date().toISOString();
  const targetHost = String(domain || '').toLowerCase() || (() => {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return '';
    }
  })();
  const brandToken = getDomainToken(targetHost);

  const $ = cheerio.load(String(html || ''));
  const title = $('title').first().text().replace(/\s+/g, ' ').trim();
  const bodyText = $('body').text().replace(/\s+/g, ' ').trim();
  const fullText = `${title} ${bodyText}`;
  const lowerText = fullText.toLowerCase();

  // Collect links, form actions, script srcs, iframe srcs
  const allUrls = [];
  $('a[href]').each((_, el) => {
    const href = $(el).attr('href');
    if (href) allUrls.push({ kind: 'link', raw: href.trim(), text: $(el).text().trim() });
  });
  $('form[action]').each((_, el) => {
    const action = $(el).attr('action');
    if (action) allUrls.push({ kind: 'form', raw: action.trim(), text: '' });
  });
  $('script[src]').each((_, el) => {
    const src = $(el).attr('src');
    if (src) allUrls.push({ kind: 'script', raw: src.trim(), text: '' });
  });
  $('iframe[src]').each((_, el) => {
    const src = $(el).attr('src');
    if (src) allUrls.push({ kind: 'iframe', raw: src.trim(), text: '' });
  });

  // 1. UPI IDs & upi:// deep links
  const upiRegex = new RegExp(`\\b[a-zA-Z0-9._-]{2,64}@(?:${UPI_HANDLES})\\b`, 'gi');
  const upiIds = [...new Set((fullText.match(upiRegex) || []).map((u) => u.toLowerCase()))];
  const upiDeepLinks = allUrls
    .filter((u) => /^upi:\/\/pay/i.test(u.raw))
    .map((u) => u.raw.slice(0, 180));
  upiDeepLinks.forEach((dl) => {
    const m = dl.match(/[?&]pa=([^&]+)/i);
    if (m && m[1]) {
      const decoded = decodeURIComponent(m[1]).toLowerCase();
      if (!upiIds.includes(decoded)) upiIds.push(decoded);
    }
  });

  // 2. QR Code References
  const qrReferences = [];
  $('img, canvas, svg').each((_, el) => {
    const attrs = `${$(el).attr('alt') || ''} ${$(el).attr('src') || ''} ${$(el).attr('class') || ''} ${$(el).attr('id') || ''}`.toLowerCase();
    if (/\bqr\b|qrcode|qr-code|qr_code|scan[\s_-]*to[\s_-]*pay|pay[\s_-]*qr/.test(attrs)) {
      qrReferences.push(($(el).attr('alt') || $(el).attr('src') || el.tagName).slice(0, 120));
    }
  });
  if (/scan\s+(?:the\s+)?qr|pay\s+via\s+qr|upi\s+qr/i.test(lowerText) && qrReferences.length === 0) {
    qrReferences.push('Text reference to QR code payment');
  }

  // 3. Bank Transfer / IMPS / NEFT / RTGS / IFSC
  const ifscCodes = [...new Set((fullText.match(/\b[A-Z]{4}0[A-Z0-9]{6}\b/g) || []).map((c) => c.toUpperCase()))];
  const bankTransferTerms = [];
  for (const kw of ['imps', 'neft', 'rtgs', 'bank transfer', 'account number', 'a/c no', 'ifsc']) {
    if (lowerText.includes(kw)) bankTransferTerms.push(kw.toUpperCase());
  }
  if (ifscCodes.length > 0 && !bankTransferTerms.includes('IFSC')) bankTransferTerms.push('IFSC');

  // 4. Debit / Credit Card
  const cardKeywords = /\b(credit\s*card|debit\s*card|visa|mastercard|rupay|card\s*number|cvv|cvc)\b/i.test(lowerText);
  const cardInputs = [];
  $('input').each((_, el) => {
    const sig = `${$(el).attr('name') || ''} ${$(el).attr('id') || ''} ${$(el).attr('placeholder') || ''} ${$(el).attr('autocomplete') || ''}`.toLowerCase();
    if (/card[\s_-]?num|cc[\s_-]?num|\bcvv\b|\bcvc\b|card[\s_-]?exp|cc-exp|cc-csc/.test(sig)) {
      cardInputs.push(sig.trim().slice(0, 80));
    }
  });
  const hasCardPayment = cardKeywords || cardInputs.length > 0;

  // 5. Net Banking
  const hasNetBanking = /\b(net\s*banking|internet\s*banking|online\s*banking|e-banking|cif\s*number|mpin)\b/i.test(lowerText);

  // 6. Payment Gateways
  const matchedGateways = [];
  const gatewayDomains = [];
  for (const gw of KNOWN_GATEWAYS) {
    const matchedUrl = allUrls.find((u) => {
      try {
        const h = new URL(u.raw, url || 'https://example.invalid').hostname.toLowerCase();
        return gw.domains.some((d) => hostMatches(h, d));
      } catch {
        return false;
      }
    });
    const keywordHit = new RegExp(`\\b${gw.name.split(' ')[0].replace('.', '\\.')}\\b`, 'i').test(lowerText);
    if (matchedUrl || keywordHit) {
      matchedGateways.push(gw.name);
      if (matchedUrl) {
        try {
          gatewayDomains.push(new URL(matchedUrl.raw, url || 'https://example.invalid').hostname.toLowerCase());
        } catch {
          gatewayDomains.push(gw.domains[0]);
        }
      } else {
        gatewayDomains.push(`${gw.domains[0]} (text mention)`);
      }
    }
  }
  const uniqueGateways = [...new Set(matchedGateways)];
  const uniqueGatewayDomains = [...new Set(gatewayDomains)];

  // 7. Wallets
  const wallets = [];
  for (const w of ['paytm', 'phonepe', 'mobikwik', 'freecharge', 'amazon pay', 'airtel money', 'jiomoney', 'google pay', 'gpay']) {
    if (lowerText.includes(w)) wallets.push(w);
  }

  // 8. Crypto Addresses & Keywords
  const btcMatches = fullText.match(/\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g) || [];
  const ethMatches = fullText.match(/\b0x[a-fA-F0-9]{40}\b/g) || [];
  const trcMatches = fullText.match(/\bT[A-Za-z1-9]{33}\b/g) || [];
  const cryptoAddresses = [...new Set([...btcMatches, ...ethMatches, ...trcMatches])].slice(0, 10);
  const cryptoKeywords = /\b(bitcoin|\bbtc\b|ethereum|\beth\b|usdt|trc20|erc20|crypto(?:currency)?|binance\s*pay|metamask|wallet\s*address)\b/i.test(lowerText);

  // 9. Gift Cards
  const giftCardMatches = [];
  for (const gc of ['gift card', 'google play code', 'google play gift', 'amazon voucher', 'itunes card', 'apple gift card', 'steam wallet', 'redeem code', 'voucher pin']) {
    if (lowerText.includes(gc)) giftCardMatches.push(gc);
  }

  // 10. Payment Links & Shorteners & Off-Platform Messaging
  const paymentLinks = [];
  const externalPaymentMismatches = [];
  const shortenedLinks = [];
  const offPlatformLinks = [];

  for (const u of allUrls) {
    if (/^upi:\/\/pay/i.test(u.raw)) {
      paymentLinks.push(u.raw.slice(0, 180));
      continue;
    }
    let parsed;
    try {
      parsed = new URL(u.raw, url || 'https://example.invalid');
    } catch {
      continue;
    }
    const h = parsed.hostname.toLowerCase();
    const isSameSite = targetHost && (h === targetHost || h.endsWith(`.${targetHost}`) || targetHost.endsWith(`.${h}`));
    const isKnownGw = KNOWN_GATEWAYS.some((gw) => gw.domains.some((d) => hostMatches(h, d)));
    const isShortener = SHORTENER_DOMAINS.some((s) => hostMatches(h, s));
    const isOffPlatform = /^(?:t\.me|telegram\.me|wa\.me|api\.whatsapp\.com)$/i.test(h);

    const payCue = /\b(pay|checkout|donate|fee|invoice|billing|deposit|transfer|recharge|payment|buy)\b/i.test(
      `${u.raw} ${u.text}`
    );

    if (isKnownGw && payCue) {
      paymentLinks.push(parsed.href.slice(0, 180));
    } else if (u.kind === 'form' && !isSameSite && !isKnownGw && payCue) {
      externalPaymentMismatches.push(parsed.href.slice(0, 180));
      paymentLinks.push(parsed.href.slice(0, 180));
    } else if (payCue && !isSameSite && !isKnownGw && (u.kind === 'link' || u.kind === 'iframe')) {
      externalPaymentMismatches.push(parsed.href.slice(0, 180));
      paymentLinks.push(parsed.href.slice(0, 180));
    }

    if (isShortener) shortenedLinks.push(parsed.href.slice(0, 180));
    if (isOffPlatform) offPlatformLinks.push(parsed.href.slice(0, 180));
  }

  // Detected Payment Modes list
  const detectedModes = [];
  if (upiIds.length > 0 || upiDeepLinks.length > 0 || /\bupi\b/i.test(lowerText)) detectedModes.push('UPI');
  if (qrReferences.length > 0) detectedModes.push('QR Code');
  if (bankTransferTerms.length > 0) detectedModes.push('Bank Transfer (IMPS/NEFT/RTGS)');
  if (hasCardPayment) detectedModes.push('Debit/Credit Card');
  if (hasNetBanking) detectedModes.push('Net Banking');
  if (uniqueGateways.length > 0) detectedModes.push(`Payment Gateway (${uniqueGateways.join(', ')})`);
  if (wallets.length > 0) detectedModes.push('Digital Wallet');
  if (cryptoAddresses.length > 0 || cryptoKeywords) detectedModes.push('Cryptocurrency');
  if (giftCardMatches.length > 0) detectedModes.push('Gift Card / Voucher');
  if (paymentLinks.length > 0) detectedModes.push('Payment Link');

  const hasAnyPaymentSignal = detectedModes.length > 0;
  const hasCrypto = cryptoAddresses.length > 0 || cryptoKeywords;
  const hasRegulatedMethod =
    hasCardPayment || hasNetBanking || uniqueGateways.length > 0 || bankTransferTerms.length > 0;

  // Beneficiary & Policy Visibility
  const beneficiaryVisible =
    /\b(pvt\.?\s*ltd|private\s+limited|limited|llp|inc\.?|incorporated|corp\.?|foundation|beneficiary|account\s*name|merchant\s*name|gstin|cin\s*:)\b/i.test(
      fullText
    );
  const hasRefundPolicy =
    /\b(refund\s*policy|return\s*policy|cancellation\s*policy|terms\s*(?:and|&)\s*conditions|privacy\s*policy)\b/i.test(
      lowerText
    );
  const hasUrgencyLanguage =
    /\b(pay\s*immediately|urgent\s*payment|within\s*\d+\s*(?:min|minute|hour)|account\s*(?:will\s*be|is)\s*(?:blocked|suspended)|processing\s*fee|registration\s*fee|verification\s*fee|limited\s*slot|last\s*chance|disconnection)\b/i.test(
      lowerText
    );
  const hasOffPlatformPaymentCue =
    offPlatformLinks.length > 0 ||
    /\b(send\s+(?:payment\s+)?screenshot|share\s+utr|whatsapp|telegram)\b/i.test(lowerText);

  // Unrelated UPI check
  const unrelatedUpis = upiIds.filter(
    (u) => brandToken && brandToken.length >= 3 && !u.split('@')[0].includes(brandToken)
  );

  // Evaluate ALL 16 Payment Red Flags
  const flags = [
    {
      id: 'RF01',
      key: 'RF01_ANONYMOUS_TRANSFER',
      label: 'Anonymous / Unverifiable Transfer Mode',
      weight: weights.RF01_ANONYMOUS_TRANSFER,
      severity: 'high',
      triggered: hasCrypto || giftCardMatches.length > 0,
      evidence:
        hasCrypto || giftCardMatches.length > 0
          ? `Detected non-reversible/anonymous payment cues (${[
              hasCrypto ? 'crypto' : null,
              giftCardMatches.length ? 'gift cards' : null,
            ]
              .filter(Boolean)
              .join(', ')}).`
          : 'No anonymous transfer mode detected.',
    },
    {
      id: 'RF02',
      key: 'RF02_PERSONAL_UNRELATED_UPI',
      label: 'Personal or Unrelated UPI ID',
      weight: weights.RF02_PERSONAL_UNRELATED_UPI,
      severity: 'high',
      triggered: unrelatedUpis.length > 0,
      evidence:
        unrelatedUpis.length > 0
          ? `UPI handle(s) do not match domain keyword "${brandToken}": ${unrelatedUpis.slice(0, 3).join(', ')}.`
          : 'No unrelated UPI handle detected.',
    },
    {
      id: 'RF03',
      key: 'RF03_MULTIPLE_UNRELATED_UPIS',
      label: 'Multiple Distinct UPI IDs on Page',
      weight: weights.RF03_MULTIPLE_UNRELATED_UPIS,
      severity: 'high',
      triggered: upiIds.length >= 2,
      evidence:
        upiIds.length >= 2
          ? `Found ${upiIds.length} distinct UPI IDs (${upiIds.slice(0, 4).join(', ')}).`
          : `Found ${upiIds.length} UPI ID(s).`,
    },
    {
      id: 'RF04',
      key: 'RF04_UNIDENTIFIED_GATEWAY',
      label: 'Payment Collection Without Identified Gateway',
      weight: weights.RF04_UNIDENTIFIED_GATEWAY,
      severity: 'high',
      triggered: hasAnyPaymentSignal && uniqueGateways.length === 0,
      evidence:
        hasAnyPaymentSignal && uniqueGateways.length === 0
          ? `Payment cues present (${detectedModes.join(', ')}) without a known regulated payment gateway.`
          : uniqueGateways.length > 0
          ? `Identified gateway(s): ${uniqueGateways.join(', ')}.`
          : 'No payment collection observed.',
    },
    {
      id: 'RF05',
      key: 'RF05_PAYMENT_DOMAIN_MISMATCH',
      label: 'Payment-Domain Mismatch',
      weight: weights.RF05_PAYMENT_DOMAIN_MISMATCH,
      severity: 'high',
      triggered: externalPaymentMismatches.length > 0,
      evidence:
        externalPaymentMismatches.length > 0
          ? `Payment action/link points to unrelated domain(s): ${externalPaymentMismatches.slice(0, 2).join(', ')}.`
          : 'No mismatched external payment action detected.',
    },
    {
      id: 'RF06',
      key: 'RF06_CRYPTO_ONLY',
      label: 'Crypto-Only Payment Model',
      weight: weights.RF06_CRYPTO_ONLY,
      severity: 'high',
      triggered: hasCrypto && !hasRegulatedMethod && upiIds.length === 0,
      evidence:
        hasCrypto && !hasRegulatedMethod && upiIds.length === 0
          ? `Cryptocurrency payment detected (${cryptoAddresses.length} address(es)) with no regulated fiat method.`
          : 'Not crypto-only.',
    },
    {
      id: 'RF07',
      key: 'RF07_GIFT_CARD_REQUEST',
      label: 'Gift Card / Voucher Payment Request',
      weight: weights.RF07_GIFT_CARD_REQUEST,
      severity: 'high',
      triggered: giftCardMatches.length > 0,
      evidence:
        giftCardMatches.length > 0
          ? `Detected gift card/voucher cues: ${giftCardMatches.join(', ')}.`
          : 'No gift card requests found.',
    },
    {
      id: 'RF08',
      key: 'RF08_EMBEDDED_IMAGE_TEXT_PAYMENT',
      label: 'Embedded Image / Static Text Payment Details',
      weight: weights.RF08_EMBEDDED_IMAGE_TEXT_PAYMENT,
      severity: 'medium',
      triggered: qrReferences.length > 0 || ifscCodes.length > 0 || (upiIds.length > 0 && uniqueGateways.length === 0),
      evidence:
        qrReferences.length > 0 || ifscCodes.length > 0 || (upiIds.length > 0 && uniqueGateways.length === 0)
          ? `Static payment details embedded directly (QR: ${qrReferences.length}, IFSC: ${ifscCodes.length}, raw UPI: ${upiIds.length}).`
          : 'No embedded static payment details found.',
    },
    {
      id: 'RF09',
      key: 'RF09_BENEFICIARY_NOT_VISIBLE',
      label: 'Beneficiary / Legal Merchant Name Missing',
      weight: weights.RF09_BENEFICIARY_NOT_VISIBLE,
      severity: 'medium',
      triggered: hasAnyPaymentSignal && !beneficiaryVisible,
      evidence:
        hasAnyPaymentSignal && !beneficiaryVisible
          ? 'Payment indicators observed without visible registered entity name, GSTIN, or CIN.'
          : beneficiaryVisible
          ? 'Entity/beneficiary wording detected.'
          : 'No payment cues present.',
    },
    {
      id: 'RF10',
      key: 'RF10_DIRECT_CARD_CVV_FORM',
      label: 'Direct Card / CVV Input on Non-Gateway Page',
      weight: weights.RF10_DIRECT_CARD_CVV_FORM,
      severity: 'high',
      triggered: cardInputs.length > 0 && uniqueGateways.length === 0,
      evidence:
        cardInputs.length > 0 && uniqueGateways.length === 0
          ? `Detected ${cardInputs.length} raw card/CVV input field(s) without an embedded regulated gateway.`
          : 'No unverified raw card/CVV form detected.',
    },
    {
      id: 'RF11',
      key: 'RF11_MISSING_REFUND_POLICY',
      label: 'Missing Refund / Terms Policy on Payment Page',
      weight: weights.RF11_MISSING_REFUND_POLICY,
      severity: 'low',
      triggered: hasAnyPaymentSignal && !hasRefundPolicy,
      evidence:
        hasAnyPaymentSignal && !hasRefundPolicy
          ? 'No refund, cancellation, or terms policy wording found alongside payment cues.'
          : hasRefundPolicy
          ? 'Policy wording detected.'
          : 'No payment cues present.',
    },
    {
      id: 'RF12',
      key: 'RF12_URGENCY_PRESSURE_LANGUAGE',
      label: 'Urgency / Coercive Payment Pressure Wording',
      weight: weights.RF12_URGENCY_PRESSURE_LANGUAGE,
      severity: 'medium',
      triggered: hasAnyPaymentSignal && hasUrgencyLanguage,
      evidence:
        hasAnyPaymentSignal && hasUrgencyLanguage
          ? 'Urgent payment wording observed (e.g., fee/disconnection/blocked account/limited time).'
          : 'No coercive payment urgency phrasing detected.',
    },
    {
      id: 'RF13',
      key: 'RF13_OFF_PLATFORM_MESSAGING',
      label: 'Off-Platform Messaging Payment / UTR Flow',
      weight: weights.RF13_OFF_PLATFORM_MESSAGING,
      severity: 'medium',
      triggered: hasAnyPaymentSignal && hasOffPlatformPaymentCue,
      evidence:
        hasAnyPaymentSignal && hasOffPlatformPaymentCue
          ? 'References Telegram/WhatsApp or off-platform payment screenshot/UTR sharing.'
          : 'No off-platform payment redirection observed.',
    },
    {
      id: 'RF14',
      key: 'RF14_SHORTENED_PAYMENT_LINK',
      label: 'Shortened / Obfuscated Payment Link',
      weight: weights.RF14_SHORTENED_PAYMENT_LINK,
      severity: 'medium',
      triggered: hasAnyPaymentSignal && shortenedLinks.length > 0,
      evidence:
        hasAnyPaymentSignal && shortenedLinks.length > 0
          ? `URL shortener(s) found on page with payment cues: ${shortenedLinks.slice(0, 2).join(', ')}.`
          : 'No shortened links found near payment cues.',
    },
    {
      id: 'RF15',
      key: 'RF15_INSECURE_HTTP_PAYMENT',
      label: 'Insecure / Missing HTTPS on Payment Page',
      weight: weights.RF15_INSECURE_HTTP_PAYMENT,
      severity: 'high',
      triggered: hasAnyPaymentSignal && !httpsAvailable,
      evidence:
        hasAnyPaymentSignal && !httpsAvailable
          ? 'Payment indicators detected on a site without valid HTTPS availability.'
          : 'HTTPS check did not trigger on payment cues.',
    },
    {
      id: 'RF16',
      key: 'RF16_CROSS_DOMAIN_OR_NEW_HOST',
      label: 'Payment Flow on Cross-Domain Redirect or New Host',
      weight: weights.RF16_CROSS_DOMAIN_OR_NEW_HOST,
      severity: 'high',
      triggered: hasAnyPaymentSignal && (crossDomainRedirect || (domainAgeDays !== null && domainAgeDays < 30)),
      evidence:
        hasAnyPaymentSignal && (crossDomainRedirect || (domainAgeDays !== null && domainAgeDays < 30))
          ? `Payment cues appear with ${crossDomainRedirect ? 'cross-domain redirect' : ''}${
              crossDomainRedirect && domainAgeDays !== null && domainAgeDays < 30 ? ' and ' : ''
            }${domainAgeDays !== null && domainAgeDays < 30 ? `newly registered domain (${domainAgeDays} days)` : ''}.`
          : 'No cross-domain redirect or <30d host combined with payment cues.',
    },
  ];

  const triggeredFlags = flags.filter((f) => f.triggered);
  const rawRisk = triggeredFlags.reduce((sum, f) => sum + f.weight, 0);
  const paymentRiskPercent = hasAnyPaymentSignal ? Math.min(100, Math.round(rawRisk)) : 0;

  const gatewayIdentified = uniqueGateways.length > 0 ? 'Yes' : 'No';
  const beneficiaryStatus = beneficiaryVisible ? 'Yes' : 'No';
  const anonymousIndicator = hasCrypto || giftCardMatches.length > 0 ? 'Yes' : 'No';
  const suspiciousIndicator = paymentRiskPercent >= 35 || triggeredFlags.length >= 3 ? 'Yes' : 'No';

  let illegalGatewayIndicator = 'No';
  if (hasAnyPaymentSignal && uniqueGateways.length === 0 && (cardInputs.length > 0 || externalPaymentMismatches.length > 0)) {
    illegalGatewayIndicator = 'Yes';
  } else if (hasAnyPaymentSignal && (uniqueGateways.length === 0 || paymentRiskPercent >= 35)) {
    illegalGatewayIndicator = 'Requires Verification';
  }

  let aiExplanation = '';
  if (!hasAnyPaymentSignal) {
    aiExplanation =
      'No passive payment modes, UPI handles, QR references, gateways, crypto addresses, or gift card requests were detected in the inspected HTML/text.';
  } else {
    const topFlags = triggeredFlags
      .slice(0, 4)
      .map((f) => `${f.label} (+${f.weight})`)
      .join(', ');
    aiExplanation = `Detected payment mode(s): ${detectedModes.join(', ')}. Evaluated ${
      triggeredFlags.length
    }/16 red flags with a weighted Payment Risk of ${paymentRiskPercent}%${
      topFlags ? ` (primary signals: ${topFlags})` : ''
    }. Gateway identified: ${gatewayIdentified}. Beneficiary visible: ${beneficiaryStatus}. Human investigator verification is required before any enforcement or financial blocking.`;
  }

  return {
    payment_mode: hasAnyPaymentSignal ? detectedModes.join(', ') : 'None Detected',
    detected_modes: detectedModes,
    artifacts: {
      upiIds,
      upiDeepLinks,
      qrReferences,
      bankTransferTerms,
      ifscCodes,
      cardInputs,
      gateways: uniqueGateways,
      wallets,
      cryptoAddresses,
      giftCards: giftCardMatches,
      paymentLinks: [...new Set(paymentLinks)].slice(0, 12),
      shortenedLinks: [...new Set(shortenedLinks)].slice(0, 8),
      offPlatformLinks: [...new Set(offPlatformLinks)].slice(0, 8),
    },
    gateway_identified: gatewayIdentified,
    gateway_domain: uniqueGatewayDomains.length > 0 ? uniqueGatewayDomains.join(', ') : 'None / Unidentified',
    beneficiary_visible: beneficiaryStatus,
    anonymous_payment_indicator: anonymousIndicator,
    suspicious_payment_indicator: suspiciousIndicator,
    illegal_unauthorised_gateway_indicator: illegalGatewayIndicator,
    flags_count: triggeredFlags.length,
    total_flags_evaluated: flags.length,
    triggered_flags: flags,
    payment_risk_percent: paymentRiskPercent,
    ai_explanation: aiExplanation,
    human_verification_status: hasAnyPaymentSignal ? 'Pending Human Verification' : 'No Payment Signals',
    weights_used: weights,
    scanned_at: scannedAt,
  };
}
