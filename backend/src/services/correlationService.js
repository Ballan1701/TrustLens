import { getDb } from '../db/database.js';

/**
 * Builds an interactive correlation graph linking:
 * - Cybercrime Complaints
 * - Website Investigations
 * - Extracted Indicators (domain, url, phone, upi, email, ip, social)
 * Highlights repeated indicators (connected to >= 2 distinct cases/sources) and computes clusters.
 */
export function buildCorrelationNetwork({ onlyRepeated = false, indicatorType = 'all' } = {}) {
  const db = getDb();

  const complaints = db.prepare('SELECT id, complaint_ref, category, complainant_region, amount_inr, is_sample, reported_at FROM complaints').all();
  const investigations = db.prepare('SELECT id, domain, submitted_url, risk_score, risk_level, is_sample, created_at FROM investigations').all();
  const indicators = db.prepare('SELECT * FROM indicators').all();

  const complaintMap = new Map(complaints.map((c) => [c.id, c]));
  const invMap = new Map(investigations.map((i) => [i.id, i]));

  // Group indicators by normalized_value + indicator_type
  const indicatorGroups = new Map();
  for (const row of indicators) {
    // Skip raw URL nodes when domain node exists to keep graph clear unless filtered specifically to url
    if (indicatorType === 'all' && row.indicator_type === 'url') continue;
    if (indicatorType !== 'all' && row.indicator_type !== indicatorType) continue;

    const key = `${row.indicator_type}:${row.normalized_value}`;
    if (!indicatorGroups.has(key)) {
      indicatorGroups.set(key, {
        key,
        type: row.indicator_type,
        label: row.value,
        normalized: row.normalized_value,
        sources: new Map(), // sourceKey -> { sourceType, sourceId }
        riskTags: new Set(),
        isSample: Boolean(row.is_sample),
      });
    }
    const group = indicatorGroups.get(key);
    group.sources.set(`${row.source_type}:${row.source_id}`, {
      sourceType: row.source_type,
      sourceId: row.source_id,
    });
    group.riskTags.add(row.risk_tag);
    if (!row.is_sample) group.isSample = false;
  }

  const nodesMap = new Map();
  const edges = [];
  const repeatedIndicators = [];

  for (const group of indicatorGroups.values()) {
    const sourceList = Array.from(group.sources.values());
    const isRepeated = sourceList.length >= 2;

    if (onlyRepeated && !isRepeated) continue;

    const indNodeId = `ind:${group.key}`;
    nodesMap.set(indNodeId, {
      id: indNodeId,
      nodeKind: 'indicator',
      entityType: group.type,
      label: group.label,
      degree: sourceList.length,
      repeated: isRepeated,
      riskTags: Array.from(group.riskTags),
      isSample: group.isSample,
      linkedSources: sourceList.map((s) => s.sourceId),
    });

    if (isRepeated) {
      repeatedIndicators.push({
        id: indNodeId,
        type: group.type,
        value: group.label,
        occurrences: sourceList.length,
        linkedCases: sourceList.map((s) => {
          if (s.sourceType === 'complaint') {
            const c = complaintMap.get(s.sourceId);
            return c ? { id: c.id, label: c.complaint_ref, kind: 'Complaint', detail: c.category } : { id: s.sourceId, label: s.sourceId, kind: 'Complaint' };
          }
          const inv = invMap.get(s.sourceId);
          return inv ? { id: inv.id, label: inv.domain, kind: 'Investigation', detail: `${inv.risk_level} (${inv.risk_score ?? 'N/A'})` } : { id: s.sourceId, label: s.sourceId, kind: 'Investigation' };
        }),
      });
    }

    for (const src of sourceList) {
      const srcNodeId = `${src.sourceType}:${src.sourceId}`;
      if (!nodesMap.has(srcNodeId)) {
        if (src.sourceType === 'complaint') {
          const c = complaintMap.get(src.sourceId);
          nodesMap.set(srcNodeId, {
            id: srcNodeId,
            nodeKind: 'case',
            entityType: 'complaint',
            label: c?.complaint_ref || src.sourceId,
            subtitle: c?.category || 'Complaint',
            region: c?.complainant_region || '',
            amountInr: c?.amount_inr || 0,
            isSample: Boolean(c?.is_sample),
            degree: 0,
            repeated: false,
          });
        } else {
          const inv = invMap.get(src.sourceId);
          nodesMap.set(srcNodeId, {
            id: srcNodeId,
            nodeKind: 'case',
            entityType: 'investigation',
            label: inv?.id || src.sourceId,
            subtitle: inv?.domain || '',
            riskLevel: inv?.risk_level || 'Unknown',
            riskScore: inv?.risk_score,
            isSample: Boolean(inv?.is_sample),
            degree: 0,
            repeated: false,
          });
        }
      }
      const srcNode = nodesMap.get(srcNodeId);
      srcNode.degree += 1;

      edges.push({
        id: `${srcNodeId}->${indNodeId}`,
        source: srcNodeId,
        target: indNodeId,
        relation: src.sourceType === 'complaint' ? 'reported_in' : 'observed_in',
      });
    }
  }

  repeatedIndicators.sort((a, b) => b.occurrences - a.occurrences);

  // Connected components for Threat Clusters
  const adj = new Map();
  for (const id of nodesMap.keys()) adj.set(id, []);
  for (const e of edges) {
    adj.get(e.source)?.push(e.target);
    adj.get(e.target)?.push(e.source);
  }

  const visited = new Set();
  const clusters = [];
  for (const startId of nodesMap.keys()) {
    if (visited.has(startId)) continue;
    const queue = [startId];
    const members = [];
    visited.add(startId);
    while (queue.length > 0) {
      const cur = queue.shift();
      members.push(nodesMap.get(cur));
      for (const nxt of adj.get(cur) || []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    const repeatedCount = members.filter((m) => m.repeated).length;
    const caseCount = members.filter((m) => m.nodeKind === 'case').length;
    if (caseCount >= 2 || repeatedCount >= 1) {
      clusters.push({
        clusterId: `CLUSTER-${clusters.length + 1}`,
        nodeCount: members.length,
        caseCount,
        repeatedIndicatorCount: repeatedCount,
        highlights: members.filter((m) => m.repeated).map((m) => `${m.entityType.toUpperCase()}: ${m.label}`),
        cases: members.filter((m) => m.nodeKind === 'case').map((m) => m.label),
      });
    }
  }

  return {
    nodes: Array.from(nodesMap.values()),
    edges,
    repeatedIndicators,
    clusters: clusters.sort((a, b) => b.caseCount - a.caseCount),
    stats: {
      totalNodes: nodesMap.size,
      totalEdges: edges.length,
      repeatedCount: repeatedIndicators.length,
      clusterCount: clusters.length,
    },
  };
}
