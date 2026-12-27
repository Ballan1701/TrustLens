const API_BASE = '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  const contentType = res.headers.get('content-type') || '';
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    if (contentType.includes('application/json')) {
      const errData = await res.json();
      message = errData.error || message;
    }
    throw new Error(message);
  }
  return res.json();
}

export const api = {
  getDashboardSummary: (days = 7) => request(`/dashboard/summary?days=${encodeURIComponent(days)}`),
  getInvestigations: () => request('/investigations'),
  getInvestigationById: (id) => request(`/investigations/${encodeURIComponent(id)}`),
  analyzeWebsite: (url) =>
    request('/investigations/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    }),
  batchAnalyzeWebsites: (urls) =>
    request('/investigations/batch-analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ urls }),
    }),
  runLookalikeRadar: (brand) =>
    request('/investigations/lookalike-radar', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ brand }),
    }),
  updateReviewStatus: (id, payloadOrStatus, reviewer_notes) => {
    const body =
      typeof payloadOrStatus === 'string'
        ? { review_status: payloadOrStatus, reviewer_notes }
        : payloadOrStatus;
    return request(`/investigations/${encodeURIComponent(id)}/review`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  },
  getFraudCategories: () => request('/investigations/meta/categories'),
  getPdfDownloadUrl: (id) => `${API_BASE}/investigations/${encodeURIComponent(id)}/pdf`,
  getNoticeDownloadUrl: (id, format = 'pdf') =>
    `${API_BASE}/investigations/${encodeURIComponent(id)}/notice?format=${encodeURIComponent(format)}`,
  getInvestigationsExportUrl: (format = 'xlsx') =>
    `${API_BASE}/investigations/export?format=${encodeURIComponent(format)}`,
  rescanInvestigation: (id) =>
    request(`/investigations/${encodeURIComponent(id)}/rescan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    }),
  captureForensicScreenshot: (id) =>
    request(`/investigations/${encodeURIComponent(id)}/capture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    }),
  getForensicScreenshotUrl: (id, cacheBust = '') =>
    `${API_BASE}/investigations/${encodeURIComponent(id)}/screenshot${cacheBust ? `?t=${encodeURIComponent(cacheBust)}` : ''}`,
  scanPaymentIntelligence: (id, payload = {}) =>
    request(`/investigations/${encodeURIComponent(id)}/scan-payments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updatePaymentVerification: (id, human_verification_status) =>
    request(`/investigations/${encodeURIComponent(id)}/payment-verification`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ human_verification_status }),
    }),
  uploadInvestigationEvidence: async (id, file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request(`/investigations/${encodeURIComponent(id)}/evidence/upload`, {
      method: 'POST',
      body: formData,
    });
  },
  getEvidenceFileUrl: (investigationId, evidenceId) =>
    `${API_BASE}/investigations/${encodeURIComponent(investigationId)}/evidence/${encodeURIComponent(evidenceId)}/file`,
  getComplaints: ({ search = '', type = 'all' } = {}) =>
    request(`/complaints?search=${encodeURIComponent(search)}&type=${encodeURIComponent(type)}`),
  uploadComplaintsFile: async (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request('/complaints/upload', { method: 'POST', body: formData });
  },
  extractComplaintText: (text) =>
    request('/complaints/extract-text', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    }),
  getSampleCsvUrl: () => `${API_BASE}/complaints/sample-csv`,
  getThreatIocs: ({ search = '', type = 'all' } = {}) =>
    request(`/intelligence/iocs?search=${encodeURIComponent(search)}&type=${encodeURIComponent(type)}`),
  getIocExportUrl: (format = 'csv') => `${API_BASE}/intelligence/export?format=${encodeURIComponent(format)}`,
  getCorrelationGraph: ({ onlyRepeated = false, type = 'all' } = {}) =>
    request(`/intelligence/correlation?onlyRepeated=${onlyRepeated}&type=${encodeURIComponent(type)}`),
  getSettings: () => request('/settings'),
  getScoringRules: () => request('/settings/rules'),
  saveScoringRules: (payload) =>
    request('/settings/rules', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  recalculateRiskScores: () =>
    request('/settings/rules/recalculate', {
      method: 'POST',
    }),
  resetSampleData: () => request('/settings/reset-sample-data', { method: 'POST' }),
};
