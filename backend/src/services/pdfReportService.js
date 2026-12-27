import PDFDocument from 'pdfkit';

/**
 * Generates a structured, government/SOC-grade PDF Investigation Report
 * clearly separating Verified Technical Findings from AI-Generated Observations.
 */
export function buildInvestigationPdfBuffer(inv) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 45, bufferPages: true });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const navy = '#0B1528';
    const blue = '#2563EB';
    const slate = '#475569';
    const lightBg = '#F1F5F9';

    // Top Header Banner
    doc.rect(0, 0, doc.page.width, 92).fill(navy);
    doc.fillColor('#FFFFFF').fontSize(20).font('Helvetica-Bold').text('TRUSTLENS AI', 45, 22);
    doc.fillColor('#93C5FD').fontSize(9.5).font('Helvetica').text('AI-Powered Cyber Patrolling & Digital Threat Intelligence Platform', 45, 46);
    doc.fillColor('#CBD5E1').fontSize(8.5).text('See the Risk. Verify the Trust.', 45, 60);

    doc.fillColor('#E2E8F0').fontSize(9).font('Helvetica-Bold').text(`REPORT ID: ${inv.id}`, 350, 26, { align: 'right', width: 200 });
    doc.fillColor('#94A3B8').fontSize(8).font('Helvetica').text(`Generated: ${new Date().toISOString()}`, 350, 42, { align: 'right', width: 200 });
    doc.text(`Review Status: ${inv.review_status}`, 350, 56, { align: 'right', width: 200 });

    doc.y = 110;

    // Sample Notice if applicable
    if (inv.is_sample) {
      doc.roundedRect(45, doc.y, 505, 24, 4).fill('#FEF3C7');
      doc.fillColor('#92400E').fontSize(8.5).font('Helvetica-Bold').text(
        'ILLUSTRATIVE SAMPLE RECORD — Non-live prototype dataset for demonstration purposes.',
        55,
        doc.y + 7
      );
      doc.y += 34;
    }

    // Risk Overview Box
    const riskColor =
      inv.risk_level === 'High Risk' ? '#DC2626' : inv.risk_level === 'Medium Risk' ? '#D97706' : inv.risk_level === 'Low Risk' ? '#059669' : '#64748B';

    const boxTop = doc.y;
    doc.roundedRect(45, boxTop, 505, 68, 6).fillAndStroke(lightBg, '#CBD5E1');
    doc.fillColor(navy).fontSize(10).font('Helvetica-Bold').text('TARGET URL / DOMAIN', 58, boxTop + 10);
    doc.fillColor('#0F172A').fontSize(11).font('Helvetica-Bold').text(inv.submitted_url, 58, boxTop + 24, { width: 340 });
    doc.fillColor(slate).fontSize(8.5).font('Helvetica').text(`Domain: ${inv.domain}   |   Evidence SHA-256: ${inv.evidence_hash.slice(0, 20)}...`, 58, boxTop + 46);

    // Risk Score Pill
    doc.roundedRect(425, boxTop + 10, 112, 48, 6).fill(riskColor);
    doc.fillColor('#FFFFFF').fontSize(16).font('Helvetica-Bold').text(
      inv.risk_score !== null && inv.risk_score !== undefined ? `${inv.risk_score}/100` : 'N/A',
      425,
      boxTop + 17,
      { width: 112, align: 'center' }
    );
    doc.fontSize(9).font('Helvetica-Bold').text(inv.risk_level.toUpperCase(), 425, boxTop + 39, { width: 112, align: 'center' });

    doc.y = boxTop + 82;

    const sectionTitle = (title) => {
      if (doc.y > 720) doc.addPage();
      doc.moveDown(0.5);
      doc.fillColor(blue).fontSize(11.5).font('Helvetica-Bold').text(title, 45);
      doc.moveTo(45, doc.y + 2).lineTo(550, doc.y + 2).strokeColor('#CBD5E1').lineWidth(0.8).stroke();
      doc.moveDown(0.5);
    };

    const kvRow = (label, value) => {
      if (doc.y > 755) doc.addPage();
      const y = doc.y;
      doc.fillColor(slate).fontSize(9).font('Helvetica-Bold').text(label, 45, y, { width: 155 });
      doc.fillColor('#0F172A').fontSize(9).font('Helvetica').text(String(value ?? 'Data unavailable'), 205, y, { width: 345 });
      doc.moveDown(0.35);
    };

    const bulletList = (items, emptyMsg = 'None recorded.') => {
      if (!items || items.length === 0) {
        doc.fillColor(slate).fontSize(9).font('Helvetica-Oblique').text(emptyMsg, 52);
        doc.moveDown(0.3);
        return;
      }
      for (const item of items) {
        if (doc.y > 750) doc.addPage();
        doc.fillColor('#0F172A').fontSize(9).font('Helvetica').text(`•  ${item}`, 52, doc.y, { width: 495 });
        doc.moveDown(0.25);
      }
    };

    // 1. Domain Registration Information
    const di = inv.domain_info || {};
    sectionTitle('1. Domain Registration & DNS Information (Verified Technical Data)');
    kvRow('Domain Name', di.domain || inv.domain);
    kvRow('Registration Date', di.registrationDate);
    kvRow('Expiry Date', di.expiryDate);
    kvRow('Domain Age', di.domainAgeLabel);
    kvRow('Registrar', di.registrar);
    kvRow('Nameservers', (di.nameservers || []).join(', ') || 'Data unavailable');
    kvRow('Resolved IPs', (di.ipAddresses || []).join(', ') || 'Data unavailable');
    kvRow('MX / TXT Records', `MX: ${(di.dnsRecords?.MX || []).join(', ') || 'None'} | TXT: ${(di.dnsRecords?.TXT || []).length} record(s)`);

    // 2. SSL & Security Analysis
    const sec = inv.security_analysis || {};
    sectionTitle('2. SSL/TLS & Security Posture');
    kvRow('HTTPS Available', sec.httpsAvailable ? 'Yes (HTTPS alone does not verify legitimacy)' : 'No');
    kvRow('SSL Certificate Status', sec.sslStatus);
    kvRow('SSL Issuer', sec.sslIssuer);
    kvRow('SSL Expiry', sec.sslValidTo);
    kvRow('Hosting / ASN', sec.hostingInfo ? `${sec.hostingInfo.ip} (${sec.hostingInfo.asn} - ${sec.hostingInfo.org}, ${sec.hostingInfo.country})` : 'Data unavailable');
    kvRow('Redirect Chain', (sec.redirects || []).map((r) => `[${r.status}] ${r.url}`).join(' -> ') || 'None');
    kvRow('Suspicious Scripts / Page', (sec.suspiciousScripts || []).join('; ') || 'None observed');

    // 3. External Reputation Results
    const ext = inv.external_apis || {};
    sectionTitle('3. External Threat Intelligence Reputation');
    const vt = ext.virusTotal || {};
    kvRow(
      'VirusTotal API v3',
      vt.malicious !== null && vt.malicious !== undefined
        ? `Malicious: ${vt.malicious}, Suspicious: ${vt.suspicious}, Harmless: ${vt.harmless}, Undetected: ${vt.undetected} (${vt.message || vt.reason || ''})`
        : `Data unavailable — ${vt.reason || vt.message || 'Not configured'}`
    );
    const us = ext.urlScan || {};
    kvRow(
      'URLScan.io API',
      us.verdictScore !== null && us.verdictScore !== undefined
        ? `Verdict Score: ${us.verdictScore} (Malicious: ${Boolean(us.verdictMalicious)}) ${us.reportUrl ? `| ${us.reportUrl}` : ''}`
        : `Data unavailable — ${us.reason || us.message || 'Not configured'}`
    );

    // 4. Verified Findings vs AI Observations
    const ai = inv.ai_analysis || {};
    sectionTitle('4. Verified Findings vs. AI-Generated Observations');
    doc.fillColor(navy).fontSize(9.5).font('Helvetica-Bold').text('A. Verified Technical & Complaint Findings:', 45);
    doc.moveDown(0.25);
    bulletList(ai.verifiedFindings);

    doc.moveDown(0.3);
    doc.fillColor(navy).fontSize(9.5).font('Helvetica-Bold').text(`B. AI-Generated Observations & Score Breakdown (${ai.modelUsed || 'TrustLens AI'}):`, 45);
    doc.moveDown(0.25);
    doc.fillColor('#0F172A').fontSize(9).font('Helvetica').text(ai.executiveSummary || '', 52, doc.y, { width: 495 });
    doc.moveDown(0.4);
    const factorLines = (ai.warningSigns || []).map(
      (w) => `[+${w.weight} pts | ${w.source}] ${w.factor}: ${w.detail}`
    );
    bulletList(factorLines, 'No warning indicators identified.');
    if (ai.aiObservations?.length) {
      bulletList(ai.aiObservations);
    }

    // 5. Recommended Next Steps & Governance Disclaimer
    sectionTitle('5. Recommended Next Steps & Governance Notice');
    bulletList(ai.recommendedNextSteps);

    doc.moveDown(0.5);
    if (doc.y > 730) doc.addPage();
    doc.roundedRect(45, doc.y, 505, 44, 4).fill('#EFF6FF');
    doc.fillColor('#1E3A8A').fontSize(8).font('Helvetica-Bold').text('PASSIVE INVESTIGATION & HUMAN REVIEW NOTICE:', 54, doc.y + 7);
    doc.fillColor('#1E40AF').fontSize(7.8).font('Helvetica').text(
      'This report was compiled strictly through passive, read-only technical observation. AI risk assessments serve solely as investigation assistance and do not constitute final proof. Human investigator verification is mandatory prior to any blocking, takedown, or legal action.',
      54,
      doc.y + 18,
      { width: 486 }
    );

    doc.end();
  });
}
