import { parse } from 'csv-parse/sync';
import XLSX from 'xlsx';
import { getDb, logActivity } from '../db/database.js';

const UPI_HANDLES = new Set([
  'okaxis', 'oksbi', 'okicici', 'okhdfcbank', 'ybl', 'paytm', 'ibl', 'axl',
  'sbi', 'upi', 'icici', 'hdfcbank', 'kotak', 'indus', 'federal', 'barodampay',
  'airtel', 'jio', 'apl', 'rapl', 'waaxis', 'wasbi', 'wahdfcbank', 'waicici',
]);

/**
 * Extract URLs, Domains, Phones, Emails, UPI IDs, IPv4 addresses, and Social Handles from arbitrary text.
 */
export function extractIndicatorsFromText(text) {
  if (!text || typeof text !== 'string') return [];
  const results = [];
  const seen = new Set();

  const add = (type, raw) => {
    const cleaned = raw.trim().replace(/[),.;:]+$/, '');
    if (!cleaned) return;
    const normalized = type === 'phone' ? cleaned.replace(/[\s-]/g, '') : cleaned.toLowerCase();
    const key = `${type}:${normalized}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ type, value: type === 'phone' ? normalized : cleaned, normalized });
  };

  // 1. URLs
  const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
  for (const m of text.match(urlRegex) || []) {
    add('url', m);
    try {
      const host = new URL(m).hostname.toLowerCase();
      if (host && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
        add('domain', host);
      }
    } catch {
      // ignore invalid URL
    }
  }

  // 2. IPv4 addresses
  const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  for (const m of text.match(ipRegex) || []) {
    add('ip', m);
  }

  // 3. Email-like & UPI IDs
  const handleAtDomainRegex = /\b([a-zA-Z0-9._+-]{2,64})@([a-zA-Z0-9.-]{2,120})\b/g;
  let match;
  while ((match = handleAtDomainRegex.exec(text)) !== null) {
    const full = match[0];
    const domainPart = match[2].toLowerCase();
    if (!domainPart.includes('.') && UPI_HANDLES.has(domainPart)) {
      add('upi', full.toLowerCase());
    } else if (domainPart.includes('.')) {
      add('email', full.toLowerCase());
    }
  }

  // 4. Phone numbers (Indian +91 / 10-digit mobile and international formats)
  const phoneRegex = /(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){10,12}\b/g;
  for (const m of text.match(phoneRegex) || []) {
    const digits = m.replace(/\D/g, '');
    if (digits.length >= 10 && digits.length <= 13) {
      // Avoid matching IP fragments or complaint IDs
      if (digits.length === 10 && /^[6-9]/.test(digits)) {
        add('phone', `+91${digits}`);
      } else if (m.trim().startsWith('+') || digits.length >= 11) {
        add('phone', `+${digits}`);
      }
    }
  }

  // 5. Social media handles (Telegram / Instagram / X links and standalone @handles)
  const socialLinkRegex = /(?:t\.me|telegram\.me|instagram\.com|twitter\.com|x\.com)\/([a-zA-Z0-9_]{3,40})/gi;
  while ((match = socialLinkRegex.exec(text)) !== null) {
    add('social', `@${match[1]}`);
  }

  const atHandleRegex = /(?:^|[\s(])@([a-zA-Z0-9_]{4,32})\b/g;
  while ((match = atHandleRegex.exec(text)) !== null) {
    add('social', `@${match[1]}`);
  }

  // 6. Standalone domains (e.g., suspicious-site.xyz) not already captured
  const domainRegex = /\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|in|org|net|top|xyz|icu|shop|online|info|biz|co|gov|io|app|club|vip|click|link)\b/gi;
  for (const m of text.match(domainRegex) || []) {
    const lower = m.toLowerCase();
    if (!seen.has(`domain:${lower}`) && !text.toLowerCase().includes(`@${lower}`)) {
      add('domain', lower);
    }
  }

  return results;
}

/**
 * Extracts threat indicators deterministically using fast regex patterns (including defanged [.] links).
 */
export async function extractIndicatorsWithAiFallback(text) {
  const normalizedInput = String(text || '').replace(/\[\.\]/g, '.');
  const regexIndicators = extractIndicatorsFromText(normalizedInput).map((ind) => ({
    ...ind,
    source: 'regex',
  }));

  return {
    indicators: regexIndicators,
    extractionMethod: 'regex',
    scamPattern: null,
  };
}

export function parseComplaintFile(buffer, originalName) {
  const lower = (originalName || '').toLowerCase();
  let rows = [];

  if (lower.endsWith('.csv') || lower.endsWith('.txt')) {
    const content = buffer.toString('utf8');
    rows = parse(content, {
      columns: true,
      skip_empty_lines: true,
      trim: true,
    });
  } else if (lower.endsWith('.xlsx') || lower.endsWith('.xls')) {
    const workbook = XLSX.read(buffer, { type: 'buffer' });
    const firstSheet = workbook.SheetNames[0];
    if (!firstSheet) throw new Error('Uploaded Excel workbook contains no sheets.');
    rows = XLSX.utils.sheet_to_json(workbook.Sheets[firstSheet], { defval: '' });
  } else {
    throw new Error('Unsupported file format. Please upload a .csv, .xlsx, or .xls file.');
  }

  if (!Array.isArray(rows) || rows.length === 0) {
    throw new Error('No complaint rows found in uploaded file.');
  }

  return rows;
}

export async function ingestComplaintRows(rows, filename = 'uploaded_complaints.csv', { useLlm = false } = {}) {
  const db = getDb();
  const now = new Date().toISOString();

  const insertComplaint = db.prepare(`
    INSERT OR REPLACE INTO complaints (
      id, complaint_ref, category, complainant_region, reported_at, amount_inr, summary, source_filename, is_sample, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `);

  const insertIndicator = db.prepare(`
    INSERT OR REPLACE INTO indicators (
      id, indicator_type, value, normalized_value, source_type, source_id, risk_tag, context, extraction_source, is_sample, created_at
    ) VALUES (?, ?, ?, ?, 'complaint', ?, ?, ?, ?, 0, ?)
  `);

  const imported = [];
  let totalIndicators = 0;
  let extractionMethod = 'regex';

  for (let index = 0; index < rows.length; index++) {
    const row = rows[index];
    const normalizedKeys = {};
    for (const [k, v] of Object.entries(row)) {
      normalizedKeys[k.toLowerCase().trim()] = String(v ?? '').trim();
    }

    const complaintRef =
      normalizedKeys.complaint_ref ||
      normalizedKeys.complaint_id ||
      normalizedKeys['acknowledgement no'] ||
      normalizedKeys.ref ||
      normalizedKeys.id ||
      `CMP-UPL-${Date.now().toString().slice(-4)}-${index + 1}`;

    const category =
      normalizedKeys.category ||
      normalizedKeys['sub category'] ||
      normalizedKeys.crime_type ||
      normalizedKeys.type ||
      'Cybercrime Complaint';

    const region =
      normalizedKeys.region ||
      normalizedKeys.city ||
      normalizedKeys.state ||
      normalizedKeys['state/ut'] ||
      normalizedKeys.location ||
      'Unspecified';

    const reportedAt = normalizedKeys.reported_at || normalizedKeys['incident date/time'] || normalizedKeys.date || now;
    const amountRaw = Number(String(normalizedKeys.amount_inr || normalizedKeys['lost amount'] || normalizedKeys.amount || '0').replace(/[^\d.]/g, ''));
    const amountInr = Number.isFinite(amountRaw) ? amountRaw : 0;

    // Prioritize NCRP "Crime Additional Information" field alongside generic summary/description columns
    const additionalInfo =
      normalizedKeys['crime additional information'] ||
      normalizedKeys.crime_additional_information ||
      normalizedKeys['additional information'] ||
      normalizedKeys.additional_information ||
      '';

    const summaryText =
      additionalInfo ||
      normalizedKeys.summary ||
      normalizedKeys.description ||
      normalizedKeys.narrative ||
      normalizedKeys.details ||
      Object.values(normalizedKeys).join(' | ');

    const combinedForExtraction = [
      additionalInfo,
      summaryText !== additionalInfo ? summaryText : '',
      normalizedKeys.url || '',
      normalizedKeys.domain || '',
      normalizedKeys.phone || '',
      normalizedKeys.email || '',
      normalizedKeys.upi || normalizedKeys.upi_id || '',
      normalizedKeys.ip || '',
      normalizedKeys.social || '',
    ]
      .filter(Boolean)
      .join(' ');

    const extracted = extractIndicatorsFromText(combinedForExtraction.replace(/\[\.\]/g, '.')).map((ind) => ({
      ...ind,
      source: 'regex',
    }));
    extractionMethod = 'regex-fast-batch';
    const id = `CMP-${Date.now().toString().slice(-5)}-${index + 1}`;

    insertComplaint.run(id, complaintRef, category, region, reportedAt, amountInr, summaryText, filename, now);

    extracted.forEach((ind, idx) => {
      insertIndicator.run(
        `IND-${id}-${idx + 1}`,
        ind.type,
        ind.value,
        ind.normalized,
        id,
        'Reported',
        `${category} (${complaintRef})`,
        ind.source || 'regex',
        now
      );
      totalIndicators++;
    });

    imported.push({
      id,
      complaintRef,
      category,
      indicatorCount: extracted.length,
    });
  }

  logActivity(
    'complaint_import',
    filename,
    `Uploaded ${imported.length} complaint record(s) from ${filename} and extracted ${totalIndicators} indicator(s) via ${extractionMethod}.`,
    'info'
  );

  return {
    importedCount: imported.length,
    extractedIndicatorCount: totalIndicators,
    extractionMethod,
    imported,
  };
}

export function getSampleCsvTemplate() {
  return [
    'complaint_ref,category,region,reported_at,amount_inr,summary',
    'NCRP-DEL-2026-90112,Banking KYC Phishing,New Delhi,2026-12-01T10:15:00Z,55000,"SMS directed victim to https://sbi-kyc-verify-portal.top/update and caller +91-9820411892 requested transfer to sbi.kyc.helpdesk@okaxis"',
    'NCRP-BLR-2026-90145,Investment Scam,Bengaluru,2026-12-01T14:30:00Z,120000,"Telegram @quant_profit_vip promoted https://apex-wealth-trade.icu/join hosted on 185.220.101.44 with UPI quantpay.desk@oksbi and support@apex-wealth-trade.icu"',
  ].join('\n');
}
