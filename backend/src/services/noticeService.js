import PDFDocument from 'pdfkit';
import {
  Document,
  Packer,
  Paragraph,
  TextRun,
  Table,
  TableRow,
  TableCell,
  WidthType,
  AlignmentType,
  BorderStyle,
  ShadingType,
} from 'docx';

function buildNoticeData(inv) {
  const di = inv.domain_info || {};
  const sec = inv.security_analysis || {};
  const cap = inv.forensic_capture || null;
  const pay = inv.payment_intelligence || null;
  const uploads = Array.isArray(inv.evidence_uploads) ? inv.evidence_uploads : [];
  const confirmedFlags = Array.isArray(inv.confirmed_flags) ? inv.confirmed_flags : [];

  const isHumanVerified =
    inv.verification_decision &&
    ['Accepted', 'Modified', 'Benign/False Positive'].includes(inv.verification_decision);

  const verifiedCategory = isHumanVerified
    ? inv.verified_category || inv.fraud_category || 'Pending Verification'
    : `PENDING HUMAN VERIFICATION (AI Suggestion: ${inv.fraud_category || 'Suspicious–undetermined'})`;

  const finalUrl = cap?.final_url || sec.finalUrl || inv.submitted_url;
  const httpStatus = cap?.http_status ?? sec.httpStatus ?? 'Data unavailable';
  const captureTimestamp = cap?.captured_at || inv.created_at || 'Data unavailable';
  const screenshotSha256 = cap?.screenshot_sha256 || 'No forensic screenshot captured yet';
  const screenshotFile = cap?.screenshot_filename || 'None';

  const paymentSummary = pay
    ? {
        mode: pay.payment_mode || 'None Detected',
        gatewayIdentified: `${pay.gateway_identified || 'No'} (${pay.gateway_domain || 'None / Unidentified'})`,
        beneficiaryVisible: pay.beneficiary_visible || 'No',
        illegalGateway: pay.illegal_unauthorised_gateway_indicator || 'No',
        riskPercent: `${pay.payment_risk_percent ?? 0}% (${pay.flags_count ?? 0}/${pay.total_flags_evaluated ?? 16} flags)`,
        verificationStatus: pay.human_verification_status || 'Pending Human Verification',
        triggeredLabels: (pay.triggered_flags || [])
          .filter((f) => f.triggered)
          .map((f) => `${f.id}: ${f.label} (+${f.weight})`),
      }
    : null;

  const evidenceRefs = [
    ...(inv.matched_complaints || []).map((id) => `Cybercrime Complaint Ref: ${id}`),
    ...(cap?.screenshot_filename ? [`Forensic Screenshot: ${cap.screenshot_filename} (SHA-256: ${cap.screenshot_sha256})`] : []),
    ...uploads.map((u) => `Attached Evidence: ${u.original_filename} (SHA-256: ${u.sha256_hash})`),
    `Dossier Record Hash (SHA-256): ${inv.evidence_hash}`,
  ];

  return {
    noticeRef: `DRAFT-SEC79(3)(b)-${inv.id}`,
    generatedAt: new Date().toISOString(),
    investigationId: inv.id,
    submittedUrl: inv.submitted_url,
    finalUrl,
    httpStatus: String(httpStatus),
    domain: inv.domain,
    isHumanVerified,
    verificationDecision: inv.verification_decision || 'Pending',
    verifiedCategory,
    reviewStatus: inv.review_status || 'Pending Human Review',
    reviewerNotes: inv.reviewer_notes || 'No reviewer remarks recorded.',
    reviewedAt: inv.reviewed_at || 'Not yet reviewed',
    confirmedFlags,
    whois: {
      registrar: di.registrar || 'Data unavailable',
      registrationDate: di.registrationDate || 'Data unavailable',
      expiryDate: di.expiryDate || 'Data unavailable',
      domainAge: di.domainAgeLabel || 'Data unavailable',
      nameservers: (di.nameservers || []).join(', ') || 'Data unavailable',
      ipAddresses: (di.ipAddresses || []).join(', ') || 'Data unavailable',
      hosting: sec.hostingInfo
        ? `${sec.hostingInfo.ip} | ${sec.hostingInfo.asn} | ${sec.hostingInfo.org} (${sec.hostingInfo.country})`
        : 'Data unavailable',
    },
    captureTimestamp,
    screenshotFile,
    screenshotSha256,
    captureFailure: cap?.failure_category ? `${cap.failure_category}: ${cap.failure_reason}` : 'None',
    paymentSummary,
    evidenceRefs,
  };
}

/**
 * Generates a formatted Draft Section 79(3)(b) IT Act, 2000 Notice in PDF format.
 */
export function buildSec79NoticePdf(inv) {
  const d = buildNoticeData(inv);
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 45, bufferPages: true });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const navy = '#0B1528';
    const red = '#991B1B';
    const amberBg = '#FEF3C7';
    const amberBorder = '#D97706';
    const slate = '#475569';

    // Mandatory DRAFT Banner
    doc.rect(0, 0, doc.page.width, 38).fill(amberBg);
    doc.moveTo(0, 38).lineTo(doc.page.width, 38).strokeColor(amberBorder).lineWidth(1.5).stroke();
    doc.fillColor(red).fontSize(9.5).font('Helvetica-Bold').text(
      'DRAFT NOTICE — PENDING AUTHORISED OFFICER SIGN-OFF | NOT FOR DIRECT ISSUANCE',
      25,
      13,
      { width: doc.page.width - 50, align: 'center' }
    );

    // Header
    doc.y = 54;
    doc.fillColor(navy).fontSize(14).font('Helvetica-Bold').text(
      'NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000',
      45,
      doc.y,
      { width: 505, align: 'center' }
    );
    doc.moveDown(0.25);
    doc.fillColor(slate).fontSize(9).font('Helvetica').text(
      'Read with Rule 3(1)(d) of the Information Technology (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021',
      { width: 505, align: 'center' }
    );
    doc.moveDown(0.6);
    doc.moveTo(45, doc.y).lineTo(550, doc.y).strokeColor('#CBD5E1').lineWidth(0.8).stroke();
    doc.moveDown(0.5);

    const section = (title) => {
      if (doc.y > 720) doc.addPage();
      doc.moveDown(0.45);
      doc.fillColor(navy).fontSize(10.5).font('Helvetica-Bold').text(title, 45);
      doc.moveTo(45, doc.y + 1).lineTo(550, doc.y + 1).strokeColor('#94A3B8').lineWidth(0.6).stroke();
      doc.moveDown(0.35);
    };

    const row = (label, value) => {
      if (doc.y > 755) doc.addPage();
      const y = doc.y;
      doc.fillColor(slate).fontSize(8.8).font('Helvetica-Bold').text(label, 45, y, { width: 165 });
      doc.fillColor('#0F172A').fontSize(8.8).font('Helvetica').text(String(value ?? 'Data unavailable'), 215, y, { width: 335 });
      doc.moveDown(0.32);
    };

    row('Draft Reference No.', d.noticeRef);
    row('Investigation Case ID', d.investigationId);
    row('Generated (UTC)', d.generatedAt);
    row('To (Intermediary)', '[Name & Email of Grievance / Nodal Officer — To be completed by Authorised Officer]');

    section('1. Human-Verified Classification & Review Status');
    row('Verified Category', d.verifiedCategory);
    row('Verification Decision', d.verificationDecision);
    row('Review Disposition', d.reviewStatus);
    row('Reviewed At (UTC)', d.reviewedAt);
    row('Confirmed Red Flags', d.confirmedFlags.length ? d.confirmedFlags.join('; ') : 'None confirmed by analyst yet');
    row('Reviewer Remarks', d.reviewerNotes);

    section('2. Identified Unlawful URL / Domain & Network Details');
    row('Submitted URL', d.submittedUrl);
    row('Final Redirected URL', d.finalUrl);
    row('HTTP Status', d.httpStatus);
    row('Domain Name', d.domain);
    row('Registrar (WHOIS/RDAP)', d.whois.registrar);
    row('Registration / Expiry', `${d.whois.registrationDate}  |  Expiry: ${d.whois.expiryDate}`);
    row('Domain Age', d.whois.domainAge);
    row('Nameservers', d.whois.nameservers);
    row('Resolved IP Address(es)', d.whois.ipAddresses);
    row('Hosting / ASN / Country', d.whois.hosting);

    section('3. Forensic Capture & Cryptographic Evidence Integrity');
    row('Capture Timestamp (UTC)', d.captureTimestamp);
    row('Screenshot File', d.screenshotFile);
    row('Screenshot SHA-256 Hash', d.screenshotSha256);
    if (d.captureFailure !== 'None') {
      row('Capture Gate / Failure', d.captureFailure);
    }

    section('4. Payment Intelligence & Red Flags Summary');
    if (d.paymentSummary) {
      row('Payment Mode', d.paymentSummary.mode);
      row('Gateway Identified', d.paymentSummary.gatewayIdentified);
      row('Beneficiary Visible', d.paymentSummary.beneficiaryVisible);
      row('Unauthorised Gateway', d.paymentSummary.illegalGateway);
      row('Payment Risk Score', d.paymentSummary.riskPercent);
      row('Payment Verification', d.paymentSummary.verificationStatus);
      row('Triggered Flags', d.paymentSummary.triggeredLabels.join('; ') || 'None');
    } else {
      doc.fillColor(slate).fontSize(8.8).font('Helvetica-Oblique').text('No payment intelligence scan recorded for this case.', 45);
      doc.moveDown(0.3);
    }

    section('5. Evidence References');
    for (const ref of d.evidenceRefs) {
      if (doc.y > 750) doc.addPage();
      doc.fillColor('#0F172A').fontSize(8.5).font('Helvetica').text(`•  ${ref}`, 50, doc.y, { width: 500 });
      doc.moveDown(0.2);
    }

    section('6. Operative Statutory Direction (Upon Officer Sign-Off)');
    doc.fillColor('#0F172A').fontSize(8.8).font('Helvetica').text(
      `Whereas information and electronic evidence referenced above indicate that the URL/domain "${d.finalUrl}" is associated with suspected unlawful activity categorized as "${d.verifiedCategory}", the intermediary is hereby notified under Section 79(3)(b) of the Information Technology Act, 2000 to expeditiously remove or disable access to the specified unlawful information/resource and preserve associated logs/subscriber metadata in accordance with applicable law. Note: Failure to act after receiving actual knowledge may impact safe-harbour protection under Section 79(1).`,
      45,
      doc.y,
      { width: 505, align: 'justify' }
    );

    doc.moveDown(1.4);
    if (doc.y > 700) doc.addPage();
    doc.roundedRect(45, doc.y, 505, 76, 4).strokeColor('#94A3B8').lineWidth(0.8).stroke();
    const sy = doc.y + 10;
    doc.fillColor(navy).fontSize(9).font('Helvetica-Bold').text('AUTHORISED OFFICER SIGN-OFF (DRAFT PLACEHOLDER)', 58, sy);
    doc.fillColor(slate).fontSize(8.5).font('Helvetica').text('Name & Designation: __________________________________________   Date: ____________', 58, sy + 22);
    doc.text('Agency / Cyber Crime Unit: ____________________________________   Signature / Seal: ____________', 58, sy + 42);

    doc.end();
  });
}

/**
 * Generates a formatted Draft Section 79(3)(b) IT Act, 2000 Notice in DOCX format.
 */
export async function buildSec79NoticeDocx(inv) {
  const d = buildNoticeData(inv);

  const cellBorder = {
    top: { style: BorderStyle.SINGLE, size: 4, color: 'CBD5E1' },
    bottom: { style: BorderStyle.SINGLE, size: 4, color: 'CBD5E1' },
    left: { style: BorderStyle.SINGLE, size: 4, color: 'CBD5E1' },
    right: { style: BorderStyle.SINGLE, size: 4, color: 'CBD5E1' },
  };

  const kvTable = (pairs) =>
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: pairs.map(
        ([k, v]) =>
          new TableRow({
            children: [
              new TableCell({
                width: { size: 34, type: WidthType.PERCENTAGE },
                borders: cellBorder,
                shading: { type: ShadingType.CLEAR, color: 'auto', fill: 'F1F5F9' },
                children: [
                  new Paragraph({
                    children: [new TextRun({ text: k, bold: true, size: 18, color: '334155' })],
                  }),
                ],
              }),
              new TableCell({
                width: { size: 66, type: WidthType.PERCENTAGE },
                borders: cellBorder,
                children: [
                  new Paragraph({
                    children: [new TextRun({ text: String(v ?? 'Data unavailable'), size: 18, color: '0F172A' })],
                  }),
                ],
              }),
            ],
          })
      ),
    });

  const heading = (text) =>
    new Paragraph({
      spacing: { before: 220, after: 80 },
      border: { bottom: { color: '2563EB', space: 4, style: BorderStyle.SINGLE, size: 6 } },
      children: [new TextRun({ text, bold: true, size: 22, color: '0B1528' })],
    });

  const children = [
    // Mandatory DRAFT Banner
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        new TableRow({
          children: [
            new TableCell({
              shading: { type: ShadingType.CLEAR, color: 'auto', fill: 'FEF3C7' },
              borders: {
                top: { style: BorderStyle.SINGLE, size: 12, color: 'D97706' },
                bottom: { style: BorderStyle.SINGLE, size: 12, color: 'D97706' },
                left: { style: BorderStyle.SINGLE, size: 12, color: 'D97706' },
                right: { style: BorderStyle.SINGLE, size: 12, color: 'D97706' },
              },
              children: [
                new Paragraph({
                  alignment: AlignmentType.CENTER,
                  children: [
                    new TextRun({
                      text: 'DRAFT NOTICE — PENDING AUTHORISED OFFICER SIGN-OFF | NOT FOR DIRECT ISSUANCE',
                      bold: true,
                      size: 19,
                      color: '991B1B',
                    }),
                  ],
                }),
              ],
            }),
          ],
        }),
      ],
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { before: 220, after: 60 },
      children: [
        new TextRun({
          text: 'NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000',
          bold: true,
          size: 26,
          color: '0B1528',
        }),
      ],
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 180 },
      children: [
        new TextRun({
          text: 'Read with Rule 3(1)(d) of the IT (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021',
          italics: true,
          size: 17,
          color: '475569',
        }),
      ],
    }),

    kvTable([
      ['Draft Reference No.', d.noticeRef],
      ['Investigation Case ID', d.investigationId],
      ['Generated (UTC)', d.generatedAt],
      ['To (Intermediary)', '[Name & Email of Grievance / Nodal Officer — To be completed]'],
    ]),

    heading('1. Human-Verified Classification & Review Status'),
    kvTable([
      ['Verified Category', d.verifiedCategory],
      ['Verification Decision', d.verificationDecision],
      ['Review Disposition', d.reviewStatus],
      ['Reviewed At (UTC)', d.reviewedAt],
      ['Confirmed Red Flags', d.confirmedFlags.length ? d.confirmedFlags.join('; ') : 'None confirmed yet'],
      ['Reviewer Remarks', d.reviewerNotes],
    ]),

    heading('2. Identified Unlawful URL / Domain & Network Details'),
    kvTable([
      ['Submitted URL', d.submittedUrl],
      ['Final Redirected URL', d.finalUrl],
      ['HTTP Status', d.httpStatus],
      ['Domain Name', d.domain],
      ['Registrar (WHOIS/RDAP)', d.whois.registrar],
      ['Registration / Expiry', `${d.whois.registrationDate} | Expiry: ${d.whois.expiryDate}`],
      ['Domain Age', d.whois.domainAge],
      ['Nameservers', d.whois.nameservers],
      ['Resolved IP(s)', d.whois.ipAddresses],
      ['Hosting / ASN / Country', d.whois.hosting],
    ]),

    heading('3. Forensic Capture & Cryptographic Evidence Integrity'),
    kvTable([
      ['Capture Timestamp (UTC)', d.captureTimestamp],
      ['Screenshot File', d.screenshotFile],
      ['Screenshot SHA-256 Hash', d.screenshotSha256],
      ['Capture Gate / Failure', d.captureFailure],
    ]),

    heading('4. Payment Intelligence & Red Flags Summary'),
    d.paymentSummary
      ? kvTable([
          ['Payment Mode', d.paymentSummary.mode],
          ['Gateway Identified', d.paymentSummary.gatewayIdentified],
          ['Beneficiary Visible', d.paymentSummary.beneficiaryVisible],
          ['Unauthorised Gateway', d.paymentSummary.illegalGateway],
          ['Payment Risk Score', d.paymentSummary.riskPercent],
          ['Verification Status', d.paymentSummary.verificationStatus],
          ['Triggered Flags', d.paymentSummary.triggeredLabels.join('; ') || 'None'],
        ])
      : new Paragraph({
          children: [new TextRun({ text: 'No payment intelligence scan recorded.', italics: true, size: 18 })],
        }),

    heading('5. Evidence References'),
    ...d.evidenceRefs.map(
      (ref) =>
        new Paragraph({
          bullet: { level: 0 },
          spacing: { after: 40 },
          children: [new TextRun({ text: ref, size: 18 })],
        })
    ),

    heading('6. Operative Statutory Direction (Upon Officer Sign-Off)'),
    new Paragraph({
      spacing: { after: 200 },
      children: [
        new TextRun({
          text: `Whereas information and electronic evidence referenced above indicate that the URL/domain "${d.finalUrl}" is associated with suspected unlawful activity categorized as "${d.verifiedCategory}", the intermediary is hereby notified under Section 79(3)(b) of the Information Technology Act, 2000 to expeditiously remove or disable access to the specified unlawful information/resource and preserve associated logs/subscriber metadata in accordance with applicable law.`,
          size: 18,
          color: '0F172A',
        }),
      ],
    }),

    heading('Authorised Officer Sign-Off (Draft Placeholder)'),
    new Paragraph({
      spacing: { before: 80, after: 60 },
      children: [new TextRun({ text: 'Name & Designation: _____________________________________   Date: _______________', size: 18 })],
    }),
    new Paragraph({
      children: [new TextRun({ text: 'Agency / Cyber Crime Unit: _______________________________   Signature / Seal: _______________', size: 18 })],
    }),
  ];

  const doc = new Document({
    sections: [{ children }],
  });

  return Packer.toBuffer(doc);
}
