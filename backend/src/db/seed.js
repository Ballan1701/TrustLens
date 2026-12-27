import crypto from 'crypto';
import { getDb } from './database.js';

function hashEvidence(payload) {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export function seedIllustrativeData({ force = false } = {}) {
  const db = getDb();
  const existingInv = db.prepare('SELECT COUNT(*) as c FROM investigations').get().c;
  const existingComp = db.prepare('SELECT COUNT(*) as c FROM complaints').get().c;

  if (!force && (existingInv > 0 || existingComp > 0)) {
    return { seeded: false, reason: 'Database already contains records' };
  }

  if (force) {
    db.exec('DELETE FROM indicators; DELETE FROM complaints; DELETE FROM investigations; DELETE FROM activity_logs;');
  }

  const now = Date.now();
  const hoursAgo = (h) => new Date(now - h * 3600 * 1000).toISOString();

  // 1. Illustrative Cybercrime Complaints (clearly marked is_sample = 1)
  const sampleComplaints = [
    {
      id: 'CMP-2026-1041',
      complaint_ref: 'NCRP-DEL-2026-88412',
      category: 'Banking KYC Phishing',
      complainant_region: 'New Delhi',
      reported_at: hoursAgo(72),
      amount_inr: 48500,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Victim received SMS claiming account suspension and clicked https://sbi-kyc-verify-portal.top/login. Fraudster called from +91-9820411892 and instructed UPI verification transfer to sbi.kyc.helpdesk@okaxis and backup ID verifydesk88@ybl. Support email listed as support@sbi-kyc-verify-portal.top.',
      indicators: [
        { type: 'url', value: 'https://sbi-kyc-verify-portal.top/login', risk: 'Suspicious' },
        { type: 'domain', value: 'sbi-kyc-verify-portal.top', risk: 'High Risk' },
        { type: 'phone', value: '+919820411892', risk: 'Repeated' },
        { type: 'upi', value: 'sbi.kyc.helpdesk@okaxis', risk: 'Malicious' },
        { type: 'upi', value: 'verifydesk88@ybl', risk: 'Malicious' },
        { type: 'email', value: 'support@sbi-kyc-verify-portal.top', risk: 'Suspicious' },
      ],
    },
    {
      id: 'CMP-2026-1042',
      complaint_ref: 'NCRP-MUM-2026-88459',
      category: 'Banking KYC Phishing',
      complainant_region: 'Mumbai, Maharashtra',
      reported_at: hoursAgo(58),
      amount_inr: 92000,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Complainant tricked via WhatsApp message from +91-9820411892 directing to https://hdfc-fastupdate-kyc.xyz/auth. Payment mule requested funds to verifydesk88@ybl. Telegram channel @fast_kyc_assist shared APK link hosted on 185.220.101.44.',
      indicators: [
        { type: 'url', value: 'https://hdfc-fastupdate-kyc.xyz/auth', risk: 'Suspicious' },
        { type: 'domain', value: 'hdfc-fastupdate-kyc.xyz', risk: 'High Risk' },
        { type: 'phone', value: '+919820411892', risk: 'Repeated' },
        { type: 'upi', value: 'verifydesk88@ybl', risk: 'Malicious' },
        { type: 'social', value: '@fast_kyc_assist', risk: 'Suspicious' },
        { type: 'ip', value: '185.220.101.44', risk: 'High Risk' },
      ],
    },
    {
      id: 'CMP-2026-1043',
      complaint_ref: 'NCRP-BLR-2026-88510',
      category: 'Fake Investment / Task Scam',
      complainant_region: 'Bengaluru, Karnataka',
      reported_at: hoursAgo(44),
      amount_inr: 165000,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Telegram handler @quant_profit_vip lured victim to https://apex-wealth-trade.icu/register. Deposits collected via UPI quantpay.desk@oksbi and helpline +91-9711509321. Admin contact finance@apex-wealth-trade.icu; portal resolved to 185.220.101.44.',
      indicators: [
        { type: 'url', value: 'https://apex-wealth-trade.icu/register', risk: 'Suspicious' },
        { type: 'domain', value: 'apex-wealth-trade.icu', risk: 'High Risk' },
        { type: 'upi', value: 'quantpay.desk@oksbi', risk: 'Malicious' },
        { type: 'phone', value: '+919711509321', risk: 'Suspicious' },
        { type: 'email', value: 'finance@apex-wealth-trade.icu', risk: 'Suspicious' },
        { type: 'social', value: '@quant_profit_vip', risk: 'Suspicious' },
        { type: 'ip', value: '185.220.101.44', risk: 'High Risk' },
      ],
    },
    {
      id: 'CMP-2026-1044',
      complaint_ref: 'NCRP-HYD-2026-88602',
      category: 'Utility Bill Disconnection Fraud',
      complainant_region: 'Hyderabad, Telangana',
      reported_at: hoursAgo(30),
      amount_inr: 18400,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Fake electricity disconnection alert pointing to http://ebill-bescom-paynow.online/pay. Operator on +91-9820411892 asked for quick fee to quantpay.desk@oksbi and sbi.kyc.helpdesk@okaxis.',
      indicators: [
        { type: 'url', value: 'http://ebill-bescom-paynow.online/pay', risk: 'Suspicious' },
        { type: 'domain', value: 'ebill-bescom-paynow.online', risk: 'High Risk' },
        { type: 'phone', value: '+919820411892', risk: 'Repeated' },
        { type: 'upi', value: 'quantpay.desk@oksbi', risk: 'Malicious' },
        { type: 'upi', value: 'sbi.kyc.helpdesk@okaxis', risk: 'Malicious' },
      ],
    },
    {
      id: 'CMP-2026-1045',
      complaint_ref: 'NCRP-CHN-2026-88695',
      category: 'Fake Investment / Task Scam',
      complainant_region: 'Chennai, Tamil Nadu',
      reported_at: hoursAgo(16),
      amount_inr: 74000,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Victim contacted by @quant_profit_vip on Telegram and directed to https://apex-wealth-trade.icu/vip and mirror https://sbi-kyc-verify-portal.top/refund. Calls came from +91-9711509321.',
      indicators: [
        { type: 'social', value: '@quant_profit_vip', risk: 'Suspicious' },
        { type: 'domain', value: 'apex-wealth-trade.icu', risk: 'High Risk' },
        { type: 'domain', value: 'sbi-kyc-verify-portal.top', risk: 'High Risk' },
        { type: 'phone', value: '+919711509321', risk: 'Suspicious' },
      ],
    },
    {
      id: 'CMP-2026-1046',
      complaint_ref: 'NCRP-PUN-2026-88740',
      category: 'E-Commerce / Courier Spoof',
      complainant_region: 'Pune, Maharashtra',
      reported_at: hoursAgo(8),
      amount_inr: 12900,
      source_filename: 'illustrative_ncrp_batch_01.csv',
      summary:
        'Customs clearance phishing link https://indiapost-track-parcel.shop/fee with support email care@indiapost-track-parcel.shop and payment handle parcel.clear@paytm.',
      indicators: [
        { type: 'url', value: 'https://indiapost-track-parcel.shop/fee', risk: 'Suspicious' },
        { type: 'domain', value: 'indiapost-track-parcel.shop', risk: 'Medium Risk' },
        { type: 'email', value: 'care@indiapost-track-parcel.shop', risk: 'Suspicious' },
        { type: 'upi', value: 'parcel.clear@paytm', risk: 'Suspicious' },
      ],
    },
  ];

  const insertComplaint = db.prepare(`
    INSERT INTO complaints (id, complaint_ref, category, complainant_region, reported_at, amount_inr, summary, source_filename, is_sample, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  const insertIndicator = db.prepare(`
    INSERT INTO indicators (id, indicator_type, value, normalized_value, source_type, source_id, risk_tag, context, is_sample, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  for (const c of sampleComplaints) {
    insertComplaint.run(
      c.id,
      c.complaint_ref,
      c.category,
      c.complainant_region,
      c.reported_at,
      c.amount_inr,
      c.summary,
      c.source_filename,
      c.reported_at
    );
    c.indicators.forEach((ind, idx) => {
      insertIndicator.run(
        `IND-${c.id}-${idx + 1}`,
        ind.type,
        ind.value,
        ind.value.toLowerCase().trim(),
        'complaint',
        c.id,
        ind.risk,
        `${c.category} (${c.complaint_ref})`,
        c.reported_at
      );
    });
  }

  // 2. Illustrative Sample Investigations (clearly marked is_sample = 1)
  const sampleInvestigations = [
    {
      id: 'INV-2026-0091',
      submitted_url: 'https://sbi-kyc-verify-portal.top/login',
      domain: 'sbi-kyc-verify-portal.top',
      risk_score: 89,
      risk_level: 'High Risk',
      review_status: 'Pending Human Review',
      created_at: hoursAgo(22),
      domain_info: {
        domain: 'sbi-kyc-verify-portal.top',
        registrationDate: '2026-11-18T09:14:22Z',
        expiryDate: '2027-11-18T09:14:22Z',
        registrar: 'NiceNic International Group Co., Limited (Illustrative)',
        nameservers: ['ns1.bulletproof-dns.example', 'ns2.bulletproof-dns.example'],
        ipAddresses: ['185.220.101.44'],
        dnsRecords: {
          A: ['185.220.101.44'],
          AAAA: [],
          MX: ['mail.sbi-kyc-verify-portal.top'],
          TXT: [],
          NS: ['ns1.bulletproof-dns.example', 'ns2.bulletproof-dns.example'],
        },
        domainAgeDays: 14,
        domainAgeLabel: '14 days (Newly Registered)',
        dataSource: 'Illustrative Sample Data (Non-Live)',
      },
      security_analysis: {
        httpsAvailable: true,
        sslStatus: 'Valid DV Certificate (Let\'s Encrypt) — HTTPS alone does NOT confirm legitimacy',
        sslIssuer: 'R11 / Let\'s Encrypt',
        sslValidTo: '2027-02-16T09:14:22Z',
        domainReputation: 'Flagged across 14/92 security vendors (Illustrative)',
        blacklistDetections: 14,
        hostingInfo: { ip: '185.220.101.44', asn: 'AS205100', org: 'Example Offshore Hosting Ltd', country: 'NL' },
        redirects: [
          { url: 'https://sbi-kyc-verify-portal.top/login', status: 302 },
          { url: 'https://sbi-kyc-verify-portal.top/kyc/otp-verify.html', status: 200 },
        ],
        suspiciousScripts: [
          'Obfuscated Base64 payload inside inline <script> tag',
          'Credential/OTP form keyword indicators ("cif", "atm_pin", "otp") on non-bank domain',
        ],
        securityHeaders: { hsts: false, csp: false, xFrameOptions: false },
      },
      external_apis: {
        rdap: { status: 'sample', message: 'Illustrative sample RDAP record' },
        dns: { status: 'sample', message: 'Illustrative sample DNS snapshot' },
        virusTotal: { status: 'sample', malicious: 14, suspicious: 4, harmless: 61, undetected: 13, message: 'Illustrative sample VirusTotal telemetry' },
        urlScan: { status: 'sample', verdictScore: 85, screenshotUrl: null, reportUrl: null, message: 'Illustrative sample URLScan verdict' },
      },
      ai_analysis: {
        riskScore: 89,
        riskLevel: 'High Risk',
        confidence: 'High (Corroborated Multi-Signal)',
        modelUsed: 'TrustLens Explainable Evidence Engine (Sample)',
        executiveSummary:
          'Domain impersonates State Bank of India (SBI) KYC workflows using a newly registered .top domain (14 days old), obfuscated client-side scripting, and shares infrastructure (185.220.101.44) with multiple cybercrime complaints.',
        warningSigns: [
          { factor: 'Lookalike Brand Impersonation', weight: 25, severity: 'high', source: 'Heuristic / AI', detail: 'Contains trusted financial brand keyword "sbi" combined with "kyc-verify" on unrelated .top TLD.' },
          { factor: 'Newly Registered Domain', weight: 20, severity: 'high', source: 'Verified Finding (Sample RDAP)', detail: 'Domain age is 14 days (< 30 days threshold).' },
          { factor: 'Repeated Cybercrime Complaint Matches', weight: 22, severity: 'high', source: 'Verified Finding (Complaint DB)', detail: 'Linked to 2 NCRP complaints (CMP-2026-1041, CMP-2026-1045) and shared IP 185.220.101.44.' },
          { factor: 'External Reputation Detections', weight: 14, severity: 'high', source: 'Illustrative Threat Telemetry', detail: '14 vendor detections flagging phishing activity.' },
          { factor: 'Suspicious Page Behaviour', weight: 8, severity: 'medium', source: 'Passive HTML Inspection', detail: 'Detected credential/OTP harvesting fields and obfuscated script patterns.' },
        ],
        verifiedFindings: [
          'Domain age recorded as 14 days in illustrative RDAP snapshot.',
          'Resolved IP 185.220.101.44 appears in complaints CMP-2026-1042 and CMP-2026-1043.',
          'SSL certificate is a free 90-day DV certificate; HTTPS presence does not validate ownership.',
          'Exact domain matched in CMP-2026-1041 and CMP-2026-1045.',
        ],
        aiObservations: [
          'High likelihood of credential-harvesting phishing campaign targeting Indian banking customers.',
          'Shared IP and recurring phone/UPI mules indicate an organized multi-brand fraud ring.',
        ],
        recommendedNextSteps: [
          'Human investigator review required before issuing takedown or blocking requests.',
          'Preserve WHOIS/RDAP, DNS, and complaint correlation evidence package for CERT-In / registrar abuse reporting.',
          'Flag linked UPI handles (sbi.kyc.helpdesk@okaxis, verifydesk88@ybl) for NPCI/bank fraud desk review.',
        ],
      },
      matched_complaints: ['CMP-2026-1041', 'CMP-2026-1045'],
    },
    {
      id: 'INV-2026-0092',
      submitted_url: 'https://hdfc-fastupdate-kyc.xyz/auth',
      domain: 'hdfc-fastupdate-kyc.xyz',
      risk_score: 84,
      risk_level: 'High Risk',
      review_status: 'Pending Human Review',
      created_at: hoursAgo(18),
      domain_info: {
        domain: 'hdfc-fastupdate-kyc.xyz',
        registrationDate: '2026-11-23T14:02:00Z',
        expiryDate: '2027-11-23T14:02:00Z',
        registrar: 'NameSilo, LLC (Illustrative)',
        nameservers: ['ns1.bulletproof-dns.example', 'ns2.bulletproof-dns.example'],
        ipAddresses: ['185.220.101.44'],
        dnsRecords: { A: ['185.220.101.44'], AAAA: [], MX: [], TXT: [], NS: ['ns1.bulletproof-dns.example'] },
        domainAgeDays: 9,
        domainAgeLabel: '9 days (Newly Registered)',
        dataSource: 'Illustrative Sample Data (Non-Live)',
      },
      security_analysis: {
        httpsAvailable: true,
        sslStatus: 'Valid DV Certificate — HTTPS alone does NOT confirm legitimacy',
        sslIssuer: 'ZeroSSL RSA Domain Secure Site CA',
        sslValidTo: '2027-02-21T14:02:00Z',
        domainReputation: 'Flagged across 11/92 security vendors (Illustrative)',
        blacklistDetections: 11,
        hostingInfo: { ip: '185.220.101.44', asn: 'AS205100', org: 'Example Offshore Hosting Ltd', country: 'NL' },
        redirects: [{ url: 'https://hdfc-fastupdate-kyc.xyz/auth', status: 200 }],
        suspiciousScripts: ['External script hosted on unverified IP endpoint', 'Hidden iframe element detected'],
        securityHeaders: { hsts: false, csp: false, xFrameOptions: false },
      },
      external_apis: {
        rdap: { status: 'sample', message: 'Illustrative sample RDAP record' },
        dns: { status: 'sample', message: 'Illustrative sample DNS snapshot' },
        virusTotal: { status: 'sample', malicious: 11, suspicious: 3, harmless: 64, undetected: 14, message: 'Illustrative sample VirusTotal telemetry' },
        urlScan: { status: 'sample', verdictScore: 78, screenshotUrl: null, reportUrl: null, message: 'Illustrative sample URLScan verdict' },
      },
      ai_analysis: {
        riskScore: 84,
        riskLevel: 'High Risk',
        confidence: 'High (Corroborated Multi-Signal)',
        modelUsed: 'TrustLens Explainable Evidence Engine (Sample)',
        executiveSummary:
          'Brand-impersonating .xyz domain registered 9 days ago, co-hosted on 185.220.101.44 alongside sbi-kyc-verify-portal.top and apex-wealth-trade.icu.',
        warningSigns: [
          { factor: 'Lookalike Brand Impersonation', weight: 25, severity: 'high', source: 'Heuristic / AI', detail: 'Impersonates HDFC Bank using "hdfc-fastupdate-kyc" on .xyz TLD.' },
          { factor: 'Newly Registered Domain', weight: 20, severity: 'high', source: 'Verified Finding (Sample RDAP)', detail: 'Registered 9 days ago.' },
          { factor: 'Shared Malicious Infrastructure', weight: 22, severity: 'high', source: 'Verified Finding (Correlation)', detail: 'Shares IP 185.220.101.44 and nameserver with other flagged fraud domains.' },
          { factor: 'Complaint Correlation', weight: 17, severity: 'high', source: 'Verified Finding (Complaint DB)', detail: 'Appears in CMP-2026-1042 linked to repeated phone +919820411892.' },
        ],
        verifiedFindings: [
          'Domain age is 9 days in illustrative RDAP data.',
          'Co-located on 185.220.101.44 with two other flagged domains.',
          'Linked directly to complaint CMP-2026-1042.',
        ],
        aiObservations: [
          'Likely operated by the same threat actor group behind sbi-kyc-verify-portal.top.',
        ],
        recommendedNextSteps: [
          'Correlate all domains hosted on 185.220.101.44 during analyst review.',
          'Submit human-reviewed abuse notice to registrar and hosting ASN.',
        ],
      },
      matched_complaints: ['CMP-2026-1042'],
    },
    {
      id: 'INV-2026-0093',
      submitted_url: 'https://apex-wealth-trade.icu/register',
      domain: 'apex-wealth-trade.icu',
      risk_score: 76,
      risk_level: 'High Risk',
      review_status: 'Reviewed',
      created_at: hoursAgo(12),
      domain_info: {
        domain: 'apex-wealth-trade.icu',
        registrationDate: '2026-10-29T06:40:00Z',
        expiryDate: '2027-10-29T06:40:00Z',
        registrar: 'Gname.com Pte. Ltd. (Illustrative)',
        nameservers: ['ns1.bulletproof-dns.example', 'ns2.bulletproof-dns.example'],
        ipAddresses: ['185.220.101.44'],
        dnsRecords: { A: ['185.220.101.44'], AAAA: [], MX: ['mx.apex-wealth-trade.icu'], TXT: [], NS: ['ns1.bulletproof-dns.example'] },
        domainAgeDays: 34,
        domainAgeLabel: '34 days (Recent)',
        dataSource: 'Illustrative Sample Data (Non-Live)',
      },
      security_analysis: {
        httpsAvailable: true,
        sslStatus: 'Valid DV Certificate — HTTPS alone does NOT confirm legitimacy',
        sslIssuer: 'Let\'s Encrypt',
        sslValidTo: '2027-01-27T06:40:00Z',
        domainReputation: 'Flagged across 7/92 security vendors (Illustrative)',
        blacklistDetections: 7,
        hostingInfo: { ip: '185.220.101.44', asn: 'AS205100', org: 'Example Offshore Hosting Ltd', country: 'NL' },
        redirects: [
          { url: 'https://apex-wealth-trade.icu/register', status: 301 },
          { url: 'https://apex-wealth-trade.icu/app/trade', status: 200 },
        ],
        suspiciousScripts: ['Aggressive countdown timer script urging immediate deposit'],
        securityHeaders: { hsts: false, csp: false, xFrameOptions: true },
      },
      external_apis: {
        rdap: { status: 'sample', message: 'Illustrative sample RDAP record' },
        dns: { status: 'sample', message: 'Illustrative sample DNS snapshot' },
        virusTotal: { status: 'sample', malicious: 7, suspicious: 2, harmless: 70, undetected: 13, message: 'Illustrative sample VirusTotal telemetry' },
        urlScan: { status: 'sample', verdictScore: 68, screenshotUrl: null, reportUrl: null, message: 'Illustrative sample URLScan verdict' },
      },
      ai_analysis: {
        riskScore: 76,
        riskLevel: 'High Risk',
        confidence: 'High',
        modelUsed: 'TrustLens Explainable Evidence Engine (Sample)',
        executiveSummary:
          'Investment scam portal linked to multiple NCRP complaints (CMP-2026-1043, CMP-2026-1045) sharing infrastructure with known banking phishing domains.',
        warningSigns: [
          { factor: 'Repeated Cybercrime Complaints', weight: 28, severity: 'high', source: 'Verified Finding (Complaint DB)', detail: 'Referenced in 2 investment fraud complaints totaling INR 2,39,000.' },
          { factor: 'Shared Infrastructure', weight: 22, severity: 'high', source: 'Verified Finding (DNS/Correlation)', detail: 'Shares IP 185.220.101.44 with phishing domains.' },
          { factor: 'Suspicious TLD & Recent Registration', weight: 14, severity: 'medium', source: 'Verified Finding (Sample RDAP)', detail: '.icu TLD registered 34 days ago.' },
          { factor: 'External Vendor Flags', weight: 12, severity: 'medium', source: 'Illustrative Threat Telemetry', detail: '7 vendor detections.' },
        ],
        verifiedFindings: [
          'Appears in CMP-2026-1043 and CMP-2026-1045.',
          'Resolves to 185.220.101.44.',
        ],
        aiObservations: [
          'High financial loss pattern consistent with pig-butchering / task-based investment fraud.',
        ],
        recommendedNextSteps: [
          'Verify financial mule accounts (quantpay.desk@oksbi) with law enforcement nodal officer.',
        ],
      },
      matched_complaints: ['CMP-2026-1043', 'CMP-2026-1045'],
    },
    {
      id: 'INV-2026-0094',
      submitted_url: 'https://indiapost-track-parcel.shop/fee',
      domain: 'indiapost-track-parcel.shop',
      risk_score: 54,
      risk_level: 'Medium Risk',
      review_status: 'Pending Human Review',
      created_at: hoursAgo(6),
      domain_info: {
        domain: 'indiapost-track-parcel.shop',
        registrationDate: '2026-11-05T11:20:00Z',
        expiryDate: '2027-11-05T11:20:00Z',
        registrar: 'Hostinger Operations, UAB (Illustrative)',
        nameservers: ['ns1.dns-parking.example', 'ns2.dns-parking.example'],
        ipAddresses: ['91.215.85.19'],
        dnsRecords: { A: ['91.215.85.19'], AAAA: [], MX: [], TXT: [], NS: ['ns1.dns-parking.example'] },
        domainAgeDays: 27,
        domainAgeLabel: '27 days (Newly Registered)',
        dataSource: 'Illustrative Sample Data (Non-Live)',
      },
      security_analysis: {
        httpsAvailable: true,
        sslStatus: 'Valid DV Certificate — HTTPS alone does NOT confirm legitimacy',
        sslIssuer: 'Let\'s Encrypt',
        sslValidTo: '2027-02-03T11:20:00Z',
        domainReputation: 'Flagged across 2/92 security vendors (Illustrative)',
        blacklistDetections: 2,
        hostingInfo: { ip: '91.215.85.19', asn: 'AS47583', org: 'Example Cloud VPS', country: 'LT' },
        redirects: [{ url: 'https://indiapost-track-parcel.shop/fee', status: 200 }],
        suspiciousScripts: ['Card/UPI payment prompt on unofficial .shop domain'],
        securityHeaders: { hsts: false, csp: false, xFrameOptions: false },
      },
      external_apis: {
        rdap: { status: 'sample', message: 'Illustrative sample RDAP record' },
        dns: { status: 'sample', message: 'Illustrative sample DNS snapshot' },
        virusTotal: { status: 'sample', malicious: 2, suspicious: 1, harmless: 74, undetected: 15, message: 'Illustrative sample VirusTotal telemetry' },
        urlScan: { status: 'sample', verdictScore: 48, screenshotUrl: null, reportUrl: null, message: 'Illustrative sample URLScan verdict' },
      },
      ai_analysis: {
        riskScore: 54,
        riskLevel: 'Medium Risk',
        confidence: 'Medium',
        modelUsed: 'TrustLens Explainable Evidence Engine (Sample)',
        executiveSummary:
          'Recent .shop domain using India Post naming cues and referenced in one courier clearance complaint. Requires investigator verification.',
        warningSigns: [
          { factor: 'Brand / Government Agency Lookalike', weight: 22, severity: 'high', source: 'Heuristic / AI', detail: 'Uses "indiapost" keyword on commercial .shop TLD rather than official .gov.in.' },
          { factor: 'Newly Registered Domain', weight: 18, severity: 'medium', source: 'Verified Finding (Sample RDAP)', detail: 'Registered 27 days ago.' },
          { factor: 'Single Complaint Reference', weight: 14, severity: 'medium', source: 'Verified Finding (Complaint DB)', detail: 'Referenced in CMP-2026-1046.' },
        ],
        verifiedFindings: [
          'Domain age is 27 days in illustrative snapshot.',
          'Referenced in complaint CMP-2026-1046.',
        ],
        aiObservations: [
          'Pattern matches SMS courier-redelivery phishing lures.',
        ],
        recommendedNextSteps: [
          'Inspect live page visually in isolated sandbox before escalation.',
        ],
      },
      matched_complaints: ['CMP-2026-1046'],
    },
    {
      id: 'INV-2026-0095',
      submitted_url: 'https://www.wikipedia.org',
      domain: 'wikipedia.org',
      risk_score: 4,
      risk_level: 'Low Risk',
      review_status: 'Reviewed',
      created_at: hoursAgo(3),
      domain_info: {
        domain: 'wikipedia.org',
        registrationDate: '2001-01-13T00:12:14Z',
        expiryDate: '2028-01-13T00:12:14Z',
        registrar: 'MarkMonitor Inc. (Illustrative)',
        nameservers: ['ns0.wikimedia.org', 'ns1.wikimedia.org', 'ns2.wikimedia.org'],
        ipAddresses: ['198.35.26.96'],
        dnsRecords: { A: ['198.35.26.96'], AAAA: ['2620:0:863:ed1a::1'], MX: ['mx-in1001.wikimedia.org'], TXT: ['v=spf1 ...'], NS: ['ns0.wikimedia.org'] },
        domainAgeDays: 9455,
        domainAgeLabel: '25.9 years (Established)',
        dataSource: 'Illustrative Sample Data (Non-Live)',
      },
      security_analysis: {
        httpsAvailable: true,
        sslStatus: 'Valid TLS 1.3 Certificate',
        sslIssuer: 'DigiCert Global G2 TLS RSA SHA256 2020 CA1',
        sslValidTo: '2027-04-10T23:59:59Z',
        domainReputation: 'Clean (0/92 malicious detections)',
        blacklistDetections: 0,
        hostingInfo: { ip: '198.35.26.96', asn: 'AS14907', org: 'Wikimedia Foundation Inc.', country: 'US' },
        redirects: [{ url: 'https://www.wikipedia.org', status: 200 }],
        suspiciousScripts: [],
        securityHeaders: { hsts: true, csp: true, xFrameOptions: false },
      },
      external_apis: {
        rdap: { status: 'sample', message: 'Illustrative baseline record' },
        dns: { status: 'sample', message: 'Illustrative baseline record' },
        virusTotal: { status: 'sample', malicious: 0, suspicious: 0, harmless: 90, undetected: 2, message: 'Illustrative baseline record' },
        urlScan: { status: 'sample', verdictScore: 0, screenshotUrl: null, reportUrl: null, message: 'Illustrative baseline record' },
      },
      ai_analysis: {
        riskScore: 4,
        riskLevel: 'Low Risk',
        confidence: 'High',
        modelUsed: 'TrustLens Explainable Evidence Engine (Sample)',
        executiveSummary: 'Long-established domain (>25 years) with institutional registrar, clean reputation, and zero complaint matches.',
        warningSigns: [
          { factor: 'Missing X-Frame-Options Header', weight: 4, severity: 'low', source: 'Passive HTTP Header Check', detail: 'Minor hardening note only; single weak indicator does not imply malicious intent.' },
        ],
        verifiedFindings: [
          'Registered since 2001 under MarkMonitor Inc.',
          'Zero matches in cybercrime complaint database.',
        ],
        aiObservations: ['No threat indicators observed.'],
        recommendedNextSteps: ['No enforcement action required.'],
      },
      matched_complaints: [],
    },
  ];

  const insertInv = db.prepare(`
    INSERT INTO investigations (
      id, submitted_url, domain, status, is_sample, risk_score, risk_level,
      review_status, reviewer_notes, evidence_hash, domain_info_json,
      security_analysis_json, external_apis_json, ai_analysis_json,
      matched_complaints_json, created_at
    ) VALUES (?, ?, ?, 'completed', 1, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const inv of sampleInvestigations) {
    const hash = hashEvidence({
      submitted_url: inv.submitted_url,
      domain_info: inv.domain_info,
      security_analysis: inv.security_analysis,
      created_at: inv.created_at,
    });
    insertInv.run(
      inv.id,
      inv.submitted_url,
      inv.domain,
      inv.risk_score,
      inv.risk_level,
      inv.review_status,
      hash,
      JSON.stringify(inv.domain_info),
      JSON.stringify(inv.security_analysis),
      JSON.stringify(inv.external_apis),
      JSON.stringify(inv.ai_analysis),
      JSON.stringify(inv.matched_complaints),
      inv.created_at
    );

    // Also link investigation IPs/domains into indicators table for correlation
    insertIndicator.run(
      `IND-${inv.id}-DOM`,
      'domain',
      inv.domain,
      inv.domain.toLowerCase(),
      'investigation',
      inv.id,
      inv.risk_level,
      `Investigation ${inv.id} (${inv.risk_score}/100)`,
      inv.created_at
    );
    (inv.domain_info.ipAddresses || []).forEach((ip, idx) => {
      insertIndicator.run(
        `IND-${inv.id}-IP-${idx}`,
        'ip',
        ip,
        ip,
        'investigation',
        inv.id,
        inv.risk_level,
        `Resolved IP for ${inv.domain}`,
        inv.created_at
      );
    });
  }

  // 3. Initial Activity Logs
  const insertLog = db.prepare(`
    INSERT INTO activity_logs (action_type, target, summary, severity, created_at)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertLog.run('complaint_import', 'illustrative_ncrp_batch_01.csv', 'Imported 6 illustrative cybercrime complaints and extracted 28 indicators.', 'info', hoursAgo(24));
  insertLog.run('investigation', 'sbi-kyc-verify-portal.top', 'Completed sample investigation INV-2026-0091 — Risk Score 89/100 (High Risk).', 'high', hoursAgo(22));
  insertLog.run('correlation', '185.220.101.44', 'Correlated shared IP 185.220.101.44 across 3 suspicious domains and 2 NCRP complaints.', 'high', hoursAgo(17));
  insertLog.run('investigation', 'indiapost-track-parcel.shop', 'Completed sample investigation INV-2026-0094 — Risk Score 54/100 (Medium Risk).', 'medium', hoursAgo(6));

  return { seeded: true, investigations: sampleInvestigations.length, complaints: sampleComplaints.length };
}
