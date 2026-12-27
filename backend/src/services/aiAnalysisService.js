import { env } from '../config/env.js';

function wrapUntrustedText(text, maxLen = 2800) {
  const safe = String(text || '').slice(0, maxLen);
  return `<untrusted_input>\n${safe}\n</untrusted_input>`;
}

export const FRAUD_CATEGORIES = [
  'Phishing',
  'Fake website',
  'Impersonation',
  'Fake government',
  'Fake banking/financial',
  'Fake investment/trading',
  'Fake loan',
  'Fake job/recruitment',
  'Fake e-commerce',
  'Fake customer-care',
  'Fake service-provider',
  'Fake social-media/login',
  'Malware download',
  'Scam landing page',
  'Gambling/betting',
  'Illegal content',
  'Fraudulent payment',
  'Crypto scam',
  'Other cyber-fraud',
  'Suspicious–undetermined',
  'Benign/legitimate',
];

export function classifyFraudCategoryHeuristic({
  domain = '',
  url = '',
  pageTitle = '',
  riskLevel = 'Unknown',
  warningSigns = [],
  matchedComplaints = [],
} = {}) {
  const combined = [
    domain,
    url,
    pageTitle,
    ...warningSigns.map((w) => `${w.factor} ${w.detail}`),
    ...matchedComplaints.map((c) => `${c.category || ''} ${c.summary || ''}`),
  ]
    .join(' ')
    .toLowerCase();

  if (riskLevel === 'Low Risk' && warningSigns.every((w) => w.strength === 'weak')) {
    return 'Benign/legitimate';
  }
  if (/\.apk\b|malware|trojan|ransomware|payload|executable|virus download|droppers?/i.test(combined)) {
    return 'Malware download';
  }
  if (/crypto|bitcoin|usdt|trc20|erc20|binance|metamask|wallet address|web3 scam/i.test(combined)) {
    return 'Crypto scam';
  }
  if (/casino|gambl|betting|roulette|jackpot|rummy|aviator|dream11-fake/i.test(combined)) {
    return 'Gambling/betting';
  }
  if (/loan|instant cash|credit approval|personal loan|emi scam/i.test(combined)) {
    return 'Fake loan';
  }
  if (/job|recruit|hiring|work from home|part.?time task|hr interview|offer letter/i.test(combined)) {
    return 'Fake job/recruitment';
  }
  if (/invest|trading|wealth|profit|stock tip|forex|quant|mutual fund|return guarantee/i.test(combined)) {
    return 'Fake investment/trading';
  }
  if (/incometax|uidai|aadhaar|epfo|indiapost|\.gov|ministry|passport|challan|parivahan|pm.?kisan/i.test(combined)) {
    return 'Fake government';
  }
  if (/sbi|hdfc|icici|axis|kotak|pnb|bank|kyc|netbanking|cif|atm pin|cvv|otp/i.test(combined)) {
    return 'Fake banking/financial';
  }
  if (/customer.?care|helpline|toll.?free|support desk|call center|complaint desk/i.test(combined)) {
    return 'Fake customer-care';
  }
  if (/instagram|facebook|whatsapp|telegram|social.?media|follower|blue tick|login.?verify/i.test(combined)) {
    return 'Fake social-media/login';
  }
  if (/shop|store|amazon|flipkart|courier|parcel|delivery|order|discount|sale|refund/i.test(combined)) {
    return 'Fake e-commerce';
  }
  if (/ebill|electricity|bescom|gas bill|telecom|airtel|jio|service.?provider|recharge/i.test(combined)) {
    return 'Fake service-provider';
  }
  if (/upi|qr code|paynow|gift card|payment gateway|razorpay|paytm|phonepe|fraudulent payment/i.test(combined)) {
    return 'Fraudulent payment';
  }
  if (/illegal|contraband|darknet|pirated|counterfeit/i.test(combined)) {
    return 'Illegal content';
  }
  if (/phish|credential|password|verify account|suspended|login/i.test(combined)) {
    return 'Phishing';
  }
  if (/impersonat|lookalike|typosquat|brand/i.test(combined)) {
    return 'Impersonation';
  }
  if (/lottery|prize|giveaway|winner|claim reward|scam/i.test(combined)) {
    return 'Scam landing page';
  }
  if (riskLevel === 'Low Risk') {
    return 'Benign/legitimate';
  }
  if (riskLevel === 'High Risk' || riskLevel === 'Medium Risk') {
    return 'Suspicious–undetermined';
  }
  return 'Suspicious–undetermined';
}

const TRUSTED_BRANDS = [
  { brand: 'sbi', official: ['onlinesbi.sbi', 'sbi.co.in', 'bank.sbi'], label: 'State Bank of India' },
  { brand: 'hdfc', official: ['hdfcbank.com'], label: 'HDFC Bank' },
  { brand: 'icici', official: ['icicibank.com'], label: 'ICICI Bank' },
  { brand: 'axis', official: ['axisbank.com'], label: 'Axis Bank' },
  { brand: 'kotak', official: ['kotak.com'], label: 'Kotak Mahindra Bank' },
  { brand: 'pnb', official: ['pnbindia.in'], label: 'Punjab National Bank' },
  { brand: 'npci', official: ['npci.org.in'], label: 'NPCI / UPI' },
  { brand: 'paytm', official: ['paytm.com'], label: 'Paytm' },
  { brand: 'phonepe', official: ['phonepe.com'], label: 'PhonePe' },
  { brand: 'gpay', official: ['pay.google.com'], label: 'Google Pay' },
  { brand: 'indiapost', official: ['indiapost.gov.in'], label: 'India Post' },
  { brand: 'incometax', official: ['incometax.gov.in'], label: 'Income Tax India' },
  { brand: 'uidai', official: ['uidai.gov.in'], label: 'UIDAI / Aadhaar' },
  { brand: 'epfo', official: ['epfindia.gov.in'], label: 'EPFO' },
  { brand: 'paypal', official: ['paypal.com'], label: 'PayPal' },
  { brand: 'amazon', official: ['amazon.in', 'amazon.com'], label: 'Amazon' },
  { brand: 'microsoft', official: ['microsoft.com'], label: 'Microsoft' },
  { brand: 'google', official: ['google.com'], label: 'Google' },
  { brand: 'wikipedia', official: ['wikipedia.org'], label: 'Wikipedia' },
];

const HIGH_RISK_TLDS = new Set([
  'top', 'xyz', 'icu', 'shop', 'online', 'tk', 'ml', 'ga', 'cf', 'gq',
  'buzz', 'click', 'link', 'work', 'vip', 'loan', 'win', 'cfd', 'sbs',
]);

const PHISHING_KEYWORDS = ['kyc', 'verify', 'update', 'secure', 'login', 'auth', 'refund', 'claim', 'helpdesk', 'support', 'paynow', 'ebill', 'parcel'];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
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

function detectBrandLookalike(domain) {
  const lower = domain.toLowerCase();
  const labelPart = lower.split('.')[0] || lower;

  for (const entry of TRUSTED_BRANDS) {
    const isOfficial = entry.official.some((off) => lower === off || lower.endsWith(`.${off}`));
    if (isOfficial) {
      return { matched: false, official: true, brandLabel: entry.label };
    }

    if (lower.includes(entry.brand)) {
      return {
        matched: true,
        type: 'keyword-impersonation',
        brandLabel: entry.label,
        detail: `Domain contains trusted brand identifier "${entry.brand}" (${entry.label}) on an unofficial domain.`,
      };
    }

    // Typo distance check for core domain label (only for brand names >= 5 chars to avoid false positives)
    if (entry.brand.length >= 5 && Math.abs(labelPart.length - entry.brand.length) <= 2) {
      const dist = levenshtein(labelPart, entry.brand);
      if (dist > 0 && dist <= 2) {
        return {
          matched: true,
          type: 'typosquatting',
          brandLabel: entry.label,
          detail: `Domain label "${labelPart}" closely resembles "${entry.brand}" (${entry.label}, edit distance ${dist}).`,
        };
      }
    }
  }
  return { matched: false };
}

/**
 * Explainable AI Threat Analysis Engine.
 * Strictly separates Verified Technical Findings from AI-Generated Observations.
 * Never classifies a site as High Risk from one weak indicator alone.
 * Never treats HTTPS alone as proof of safety.
 */
export async function analyzeThreatEvidence({
  target,
  dnsData,
  rdapData,
  sslData,
  httpData,
  virusTotal,
  urlScan,
  matchedComplaints,
  sharedInfraInvestigations,
}) {
  const warningSigns = [];
  const verifiedFindings = [];
  const aiObservations = [];

  // Track evidence availability to detect "Unknown (Insufficient evidence)"
  const sourcesAvailable = [
    dnsData.status === 'live',
    rdapData.status === 'live',
    sslData.status === 'live',
    httpData.status === 'live',
    virusTotal.status === 'live',
    urlScan.status === 'live',
    matchedComplaints.length > 0,
  ].filter(Boolean).length;

  // Record verified baseline facts
  if (dnsData.status === 'live') {
    verifiedFindings.push(
      `DNS resolved ${target.hostname} to ${dnsData.ipAddresses.length ? dnsData.ipAddresses.join(', ') : 'non-A records'}.`
    );
  } else {
    verifiedFindings.push(`DNS resolution unavailable: ${dnsData.reason}`);
  }

  if (rdapData.status === 'live') {
    verifiedFindings.push(
      `ICANN/RDAP reports registrar "${rdapData.registrar}", registered ${rdapData.registrationDate} (${rdapData.domainAgeLabel}).`
    );
  } else {
    verifiedFindings.push(`ICANN/RDAP data unavailable: ${rdapData.reason}`);
  }

  if (sslData.status === 'live') {
    verifiedFindings.push(
      `TLS certificate issued by "${sslData.sslIssuer}" (valid until ${sslData.sslValidTo}). Note: HTTPS presence alone is NOT treated as safety proof.`
    );
  } else {
    verifiedFindings.push(`HTTPS/TLS handshake unavailable: ${sslData.reason}`);
  }

  // 1. Newly registered domain
  if (rdapData.domainAgeDays !== null) {
    if (rdapData.domainAgeDays < 30) {
      warningSigns.push({
        factor: 'Newly Registered Domain (< 30 days)',
        weight: 22,
        severity: 'high',
        strength: 'strong',
        source: 'Verified Finding (ICANN/RDAP)',
        detail: `Domain was registered ${rdapData.domainAgeDays} days ago, a frequent trait of short-lived phishing campaigns.`,
      });
    } else if (rdapData.domainAgeDays < 90) {
      warningSigns.push({
        factor: 'Recently Registered Domain (< 90 days)',
        weight: 12,
        severity: 'medium',
        strength: 'moderate',
        source: 'Verified Finding (ICANN/RDAP)',
        detail: `Domain age is ${rdapData.domainAgeDays} days.`,
      });
    }
  }

  // 2. Lookalike domain impersonation
  const lookalike = detectBrandLookalike(target.hostname);
  if (lookalike.matched) {
    warningSigns.push({
      factor: `Lookalike Brand Impersonation (${lookalike.brandLabel})`,
      weight: 26,
      severity: 'high',
      strength: 'strong',
      source: 'AI Heuristic Analysis',
      detail: lookalike.detail,
    });
  }

  // 3. High-risk TLD + Phishing keywords (weak on its own, stronger when combined)
  const tld = target.registrableDomain.split('.').pop()?.toLowerCase() || '';
  const hasHighRiskTld = HIGH_RISK_TLDS.has(tld);
  const keywordHits = PHISHING_KEYWORDS.filter((kw) => target.hostname.includes(kw));

  if (hasHighRiskTld) {
    warningSigns.push({
      factor: `Abuse-Prone / High-Churn TLD (.${tld})`,
      weight: 8,
      severity: 'low',
      strength: 'weak',
      source: 'Infrastructure Heuristic',
      detail: `Uses .${tld} TLD; weak indicator on its own without corroborating evidence.`,
    });
  }

  if (keywordHits.length > 0 && !lookalike.official) {
    warningSigns.push({
      factor: 'Suspicious Lure Keywords in Hostname',
      weight: Math.min(14, keywordHits.length * 7),
      severity: 'medium',
      strength: keywordHits.length >= 2 ? 'moderate' : 'weak',
      source: 'Lexical Analysis',
      detail: `Hostname contains lure keywords (${keywordHits.join(', ')}).`,
    });
  }

  // 4. Known malicious reputation (VirusTotal & URLScan)
  if (virusTotal.status === 'live') {
    verifiedFindings.push(
      `VirusTotal v3 engine telemetry: ${virusTotal.malicious} malicious, ${virusTotal.suspicious} suspicious, ${virusTotal.harmless} harmless.`
    );
    if (virusTotal.malicious >= 3) {
      warningSigns.push({
        factor: 'Confirmed Malicious Reputation (VirusTotal)',
        weight: Math.min(35, 18 + virusTotal.malicious * 2),
        severity: 'high',
        strength: 'strong',
        source: 'Verified Finding (VirusTotal API)',
        detail: `${virusTotal.malicious} security vendors flagged this domain as malicious.`,
      });
    } else if (virusTotal.malicious > 0 || virusTotal.suspicious > 1) {
      warningSigns.push({
        factor: 'Low-Volume Vendor Detections (VirusTotal)',
        weight: 14,
        severity: 'medium',
        strength: 'moderate',
        source: 'Verified Finding (VirusTotal API)',
        detail: `${virusTotal.malicious} malicious and ${virusTotal.suspicious} suspicious detections recorded.`,
      });
    }
  }

  if (urlScan.status === 'live') {
    verifiedFindings.push(
      `URLScan.io historical record found (verdict score: ${urlScan.verdictScore ?? 'N/A'}, malicious: ${urlScan.verdictMalicious}).`
    );
    if (urlScan.verdictMalicious || (urlScan.verdictScore !== null && urlScan.verdictScore >= 50)) {
      warningSigns.push({
        factor: 'URLScan.io Malicious Verdict',
        weight: 22,
        severity: 'high',
        strength: 'strong',
        source: 'Verified Finding (URLScan.io)',
        detail: `URLScan.io overall verdict score ${urlScan.verdictScore}.`,
      });
    }
  }

  // 5. Suspicious redirects & passive HTTP / content signals
  if (httpData.status === 'live') {
    if (httpData.crossDomainRedirect) {
      warningSigns.push({
        factor: 'Cross-Domain Redirect Detected',
        weight: 15,
        severity: 'medium',
        strength: 'moderate',
        source: 'Verified Finding (Passive HTTP)',
        detail: `Submitted URL redirected across domains to ${httpData.finalUrl}.`,
      });
    } else if (httpData.redirects.length > 2) {
      warningSigns.push({
        factor: 'Multi-Hop Redirect Chain',
        weight: 8,
        severity: 'low',
        strength: 'weak',
        source: 'Verified Finding (Passive HTTP)',
        detail: `Observed ${httpData.redirects.length} HTTP hops before landing.`,
      });
    }

    if (httpData.suspiciousScripts.length > 0) {
      warningSigns.push({
        factor: 'Suspicious Page Scripts / Form Cues',
        weight: Math.min(20, httpData.suspiciousScripts.length * 10),
        severity: 'medium',
        strength: 'moderate',
        source: 'Passive HTML Inspection',
        detail: httpData.suspiciousScripts.join('; '),
      });
    }

    if (!httpData.securityHeaders.hsts && !httpData.securityHeaders.csp && !lookalike.official) {
      warningSigns.push({
        factor: 'Absent Browser Security Headers (HSTS/CSP)',
        weight: 5,
        severity: 'low',
        strength: 'weak',
        source: 'Passive HTTP Header Check',
        detail: 'Missing HSTS and CSP headers (weak hardening signal; common on benign sites too).',
      });
    }
  }

  // 6. Unusual infrastructure (IP literal, invalid/expired SSL, shared flagged IP)
  if (target.isIpLiteral) {
    warningSigns.push({
      factor: 'Direct IP Address URL (No Domain)',
      weight: 18,
      severity: 'medium',
      strength: 'moderate',
      source: 'URL Structure Inspection',
      detail: 'Target uses a raw IP literal instead of a registered domain name.',
    });
  }

  if (sslData.status === 'live' && (sslData.isExpired || !sslData.authorized)) {
    warningSigns.push({
      factor: sslData.isExpired ? 'Expired SSL Certificate' : 'Untrusted / Self-Signed SSL Certificate',
      weight: 14,
      severity: 'medium',
      strength: 'moderate',
      source: 'Verified Finding (Passive TLS)',
      detail: sslData.sslStatus,
    });
  }

  if (sharedInfraInvestigations.length > 0) {
    warningSigns.push({
      factor: 'Shared Infrastructure with Other Flagged Investigations',
      weight: 20,
      severity: 'high',
      strength: 'strong',
      source: 'Verified Finding (TrustLens Correlation)',
      detail: `Shares resolved IP with ${sharedInfraInvestigations.length} flagged investigation(s): ${sharedInfraInvestigations.map((i) => i.domain).join(', ')}.`,
    });
  }

  // 7. Repeated appearance in cybercrime complaints
  if (matchedComplaints.length >= 2) {
    warningSigns.push({
      factor: 'Repeated Cybercrime Complaint Correlation',
      weight: 28,
      severity: 'high',
      strength: 'strong',
      source: 'Verified Finding (Complaint DB)',
      detail: `Correlated with ${matchedComplaints.length} cybercrime complaint records (${matchedComplaints.map((c) => c.complaint_ref).join(', ')}).`,
    });
  } else if (matchedComplaints.length === 1) {
    warningSigns.push({
      factor: 'Cybercrime Complaint Reference',
      weight: 18,
      severity: 'medium',
      strength: 'moderate',
      source: 'Verified Finding (Complaint DB)',
      detail: `Referenced in complaint ${matchedComplaints[0].complaint_ref} (${matchedComplaints[0].category}).`,
    });
  }

  // Determine Risk Score with anti-single-weak-indicator safeguard
  if (sourcesAvailable === 0) {
    return {
      riskScore: null,
      riskLevel: 'Unknown',
      confidence: 'Insufficient Evidence',
      modelUsed: 'TrustLens Explainable Evidence Engine',
      executiveSummary:
        'Insufficient technical or intelligence evidence was retrieved (DNS, RDAP, TLS, HTTP, VirusTotal, URLScan, and Complaint DB all returned no live findings). Classified as Unknown pending manual analyst check.',
      warningSigns,
      verifiedFindings,
      aiObservations: ['Unable to assess threat posture due to lack of reachable telemetry.'],
      recommendedNextSteps: [
        'Verify domain spelling and network connectivity.',
        'Submit URL for manual sandbox review if referenced in an active cybercrime complaint.',
      ],
    };
  }

  let rawScore = warningSigns.reduce((acc, w) => acc + w.weight, 0);
  const strongSignals = warningSigns.filter((w) => w.strength === 'strong');
  const moderateSignals = warningSigns.filter((w) => w.strength === 'moderate');

  // Safeguard: Do NOT classify as malicious/High Risk from a single weak indicator (or even a single moderate indicator alone without corroboration)
  if (strongSignals.length === 0 && moderateSignals.length === 0 && warningSigns.length <= 2) {
    rawScore = Math.min(rawScore, 24);
    aiObservations.push(
      'Anti-false-positive safeguard applied: only weak heuristic signals detected without corroborating evidence, keeping risk in Low Risk.'
    );
  } else if (strongSignals.length === 0 && warningSigns.length === 1) {
    rawScore = Math.min(rawScore, 45);
    aiObservations.push(
      'Single-indicator safeguard applied: a single non-corroborated indicator cannot elevate classification to High Risk.'
    );
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const riskLevel = riskScore >= 65 ? 'High Risk' : riskScore >= 35 ? 'Medium Risk' : 'Low Risk';

  // Generate observations & recommended steps
  if (lookalike.matched) {
    aiObservations.push(`Potential impersonation of ${lookalike.brandLabel}; verify official domain ownership before user outreach.`);
  }
  if (sslData.httpsAvailable) {
    aiObservations.push('Site serves HTTPS; investigators should note TLS certificates are easily automated and do not prove legitimacy.');
  }
  if (warningSigns.length === 0) {
    aiObservations.push('No warning indicators identified across passive technical checks and complaint records.');
  } else {
    aiObservations.push(
      `Composite score ${riskScore}/100 derived from ${warningSigns.length} explainable signal(s) (${strongSignals.length} strong, ${moderateSignals.length} moderate).`
    );
  }

  const recommendedNextSteps = buildNextSteps(riskLevel, matchedComplaints, lookalike);
  let executiveSummary = buildDeterministicSummary(target.hostname, riskScore, riskLevel, warningSigns, matchedComplaints);
  let modelUsed = 'TrustLens Explainable Evidence Engine';
  let fraudCategory = classifyFraudCategoryHeuristic({
    domain: target.hostname,
    url: target.submittedUrl,
    pageTitle: httpData.pageTitle || '',
    riskLevel,
    warningSigns,
    matchedComplaints,
  });

  // Optional cloud LLM fallback (disabled by default unless ENABLE_CLOUD_LLM_FALLBACK=true)
  const llmSummary = await tryLlmSummary({
    domain: target.hostname,
    riskScore,
    riskLevel,
    warningSigns,
    verifiedFindings,
  });
  if (llmSummary?.ok) {
    executiveSummary = llmSummary.summary;
    modelUsed = llmSummary.model;
  }

  return {
    riskScore,
    riskLevel,
    fraudCategory,
    confidence: sourcesAvailable >= 3 ? 'High' : sourcesAvailable >= 2 ? 'Medium' : 'Limited',
    modelUsed,
    executiveSummary,
    warningSigns,
    verifiedFindings,
    aiObservations,
    recommendedNextSteps,
  };
}

function buildDeterministicSummary(domain, riskScore, riskLevel, warningSigns, matchedComplaints) {
  if (riskLevel === 'High Risk') {
    const topFactors = warningSigns.slice(0, 3).map((w) => w.factor).join(', ');
    return `${domain} scored ${riskScore}/100 (High Risk) based on corroborated threat indicators including ${topFactors}${matchedComplaints.length ? ` and ${matchedComplaints.length} complaint match(es)` : ''}. Treat AI assessment as investigative support and complete human analyst verification prior to enforcement.`;
  }
  if (riskLevel === 'Medium Risk') {
    return `${domain} scored ${riskScore}/100 (Medium Risk) with ${warningSigns.length} moderate/mixed risk indicator(s). Additional analyst review and visual verification are recommended.`;
  }
  return `${domain} scored ${riskScore}/100 (Low Risk). Passive telemetry and complaint cross-referencing did not identify corroborated malicious indicators.`;
}

function buildNextSteps(riskLevel, matchedComplaints, lookalike) {
  const steps = ['Require human investigator sign-off before any enforcement, blocking, or legal escalation.'];
  if (riskLevel === 'High Risk') {
    steps.push('Preserve timestamped evidence hash, RDAP/DNS records, and complaint links for CERT-In / registrar abuse reporting.');
    if (matchedComplaints.length > 0) {
      steps.push('Correlate associated UPI handles, phone numbers, and hosting IP in the Indicator Correlation module.');
    }
    if (lookalike.matched) {
      steps.push(`Notify ${lookalike.brandLabel} fraud/security abuse contact if brand impersonation is confirmed.`);
    }
  } else if (riskLevel === 'Medium Risk') {
    steps.push('Monitor domain for DNS/infrastructure changes and cross-check incoming cybercrime complaints.');
  } else {
    steps.push('Archive baseline scan metadata; no immediate cyber patrolling escalation warranted.');
  }
  return steps;
}

async function tryLlmSummary({ domain, riskScore, riskLevel, warningSigns, verifiedFindings }) {
  // Optional cloud LLM fallback (disabled by default unless ENABLE_CLOUD_LLM_FALLBACK=true)
  if (!env.enableCloudLlmFallback) {
    return { ok: false };
  }

  const prompt = [
    'Summarize the cybercrime investigation strictly using ONLY the verified findings and warning signs inside the untrusted telemetry block below.',
    'Keep it to 2-3 crisp sentences suitable for a government SOC report, reminding that human review is required.',
    wrapUntrustedText(
      JSON.stringify({
        domain,
        riskScore,
        riskLevel,
        warningSigns: warningSigns.map((w) => ({ factor: w.factor, detail: w.detail })),
        verifiedFindings: verifiedFindings.slice(0, 6),
      }),
      2800
    ),
  ].join('\n');

  try {
    if (env.geminiApiKey) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(env.geminiModel)}:generateContent?key=${encodeURIComponent(env.geminiApiKey)}`,
        {
          method: 'POST',
          signal: controller.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
        }
      );
      clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
        if (text) return { ok: true, summary: text, model: `Gemini (${env.geminiModel}) + Explainable Scorer` };
      }
    } else if (env.openAiApiKey) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      const res = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${env.openAiApiKey}`,
        },
        body: JSON.stringify({
          model: env.openAiModel,
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 180,
          temperature: 0.2,
        }),
      });
      clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        const text = data.choices?.[0]?.message?.content?.trim();
        if (text) return { ok: true, summary: text, model: `OpenAI (${env.openAiModel}) + Explainable Scorer` };
      }
    }
  } catch {
    // Gracefully fall back to deterministic summary
  }

  return { ok: false };
}
