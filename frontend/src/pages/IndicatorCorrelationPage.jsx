import React, { useEffect, useState } from 'react';
import { Network, Repeat, Layers, Loader2, ArrowUpRight } from 'lucide-react';
import { api } from '../api/client';
import CorrelationGraph from '../components/CorrelationGraph';
import StatusPill from '../components/StatusPill';

export default function IndicatorCorrelationPage({ onInspectDomain }) {
  const [graph, setGraph] = useState(null);
  const [onlyRepeated, setOnlyRepeated] = useState(false);
  const [type, setType] = useState('all');
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadGraph = async () => {
    setLoading(true);
    try {
      const res = await api.getCorrelationGraph({ onlyRepeated, type });
      setGraph(res);
      setSelectedNode(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadGraph();
  }, [onlyRepeated, type]);

  return (
    <div className="space-y-6">
      {/* Controls & Stats */}
      <div className="soc-card p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Network className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
              Cross-Case Indicator Correlation Network
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Visualizes shared domains, IPs, UPI handles, phone numbers, emails, and social accounts across complaints and investigations.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="soc-input inline-flex items-center gap-2 text-xs px-3 py-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={onlyRepeated}
                onChange={(e) => setOnlyRepeated(e.target.checked)}
                className="accent-blue-600"
              />
              <span>Repeated Indicators Only</span>
            </label>

            <select
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="soc-input px-3 py-1.5 text-xs"
            >
              <option value="all">All Correlated Entities</option>
              <option value="domain">Domains</option>
              <option value="ip">IP Addresses</option>
              <option value="upi">UPI IDs</option>
              <option value="phone">Phone Numbers</option>
              <option value="email">Emails</option>
              <option value="social">Social Handles</option>
            </select>
          </div>
        </div>

        {graph && (
          <div className="mt-4 grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="soc-subcard p-3">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Graph Nodes</div>
              <div className="text-lg font-bold font-mono text-slate-900 dark:text-white">{graph.stats.totalNodes}</div>
            </div>
            <div className="soc-subcard p-3">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Entity Links</div>
              <div className="text-lg font-bold font-mono text-slate-900 dark:text-white">{graph.stats.totalEdges}</div>
            </div>
            <div className="soc-subcard p-3 border-amber-300 dark:border-amber-500/30">
              <div className="text-[11px] text-amber-700 dark:text-amber-300">Repeated Indicators</div>
              <div className="text-lg font-bold font-mono text-amber-600 dark:text-amber-400">
                {graph.stats.repeatedCount}
              </div>
            </div>
            <div className="soc-subcard p-3 border-blue-300 dark:border-cyan-500/30">
              <div className="text-[11px] text-blue-700 dark:text-cyan-300">Correlated Clusters</div>
              <div className="text-lg font-bold font-mono text-blue-600 dark:text-cyan-400">
                {graph.stats.clusterCount}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Graph + Inspector Split */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 soc-card p-4">
          {loading ? (
            <div className="h-[500px] flex items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin text-blue-500" />
              Building entity correlation graph...
            </div>
          ) : (
            <CorrelationGraph
              nodes={graph?.nodes || []}
              edges={graph?.edges || []}
              selectedNodeId={selectedNode?.id}
              onSelectNode={setSelectedNode}
            />
          )}
        </div>

        {/* Node Inspector + Repeated Indicators */}
        <div className="space-y-5">
          <div className="soc-card p-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-2">Selected Entity Details</h3>
            {selectedNode ? (
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30 uppercase font-mono text-[10px]">
                    {selectedNode.entityType}
                  </span>
                  <StatusPill status={selectedNode.isSample ? 'sample' : 'live'} />
                </div>
                <div className="font-mono text-sm font-bold text-slate-900 dark:text-white break-all">
                  {selectedNode.label}
                </div>
                {selectedNode.subtitle && (
                  <div className="text-slate-500 dark:text-slate-400">{selectedNode.subtitle}</div>
                )}
                <div className="text-slate-700 dark:text-slate-300">
                  Connected Links: <strong className="font-mono text-blue-600 dark:text-cyan-300">{selectedNode.degree}</strong>
                </div>
                {selectedNode.repeated && (
                  <div className="p-2 rounded bg-amber-50 dark:bg-amber-500/15 border border-amber-200 dark:border-amber-500/30 text-amber-800 dark:text-amber-300 text-[11px]">
                    Repeated Indicator: Appears across multiple independent cases or investigations.
                  </div>
                )}
                {selectedNode.entityType === 'investigation' && onInspectDomain && (
                  <button
                    onClick={() => onInspectDomain(selectedNode.label)}
                    className="mt-1 inline-flex items-center gap-1 text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
                  >
                    Open Investigation Dossier <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Click any node in the interactive graph to isolate its connected complaints, domains, and infrastructure.
              </p>
            )}
          </div>

          <div className="soc-card p-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-3">
              <Repeat className="w-4 h-4 text-amber-500" />
              Highlighted Repeated Indicators
            </h3>
            <div className="space-y-2.5 max-h-[300px] overflow-y-auto pr-1">
              {(graph?.repeatedIndicators || []).map((rep) => (
                <button
                  key={rep.id}
                  onClick={() => {
                    const node = graph.nodes.find((n) => n.id === rep.id);
                    if (node) setSelectedNode(node);
                  }}
                  className="soc-subcard w-full text-left p-2.5 hover:border-blue-400 dark:hover:border-blue-500/50 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-100 dark:bg-amber-500/15 text-amber-800 dark:text-amber-300">
                      {rep.type}
                    </span>
                    <span className="font-mono text-[11px] text-amber-700 dark:text-amber-300 font-semibold">
                      {rep.occurrences} linked cases
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-xs text-slate-900 dark:text-white truncate">{rep.value}</div>
                  <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    Cases: {rep.linkedCases.map((c) => c.label).join(', ')}
                  </div>
                </button>
              ))}
              {(!graph?.repeatedIndicators || graph.repeatedIndicators.length === 0) && (
                <p className="text-xs text-slate-500 dark:text-slate-400">No repeated indicators found.</p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Correlated Infrastructure / Fraud Ring Clusters */}
      {graph?.clusters?.length > 0 && (
        <div className="soc-card p-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-3">
            <Layers className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            Identified Multi-Case Clusters
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {graph.clusters.map((cl) => (
              <div key={cl.clusterId} className="soc-subcard p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-blue-700 dark:text-cyan-300">{cl.clusterId}</span>
                  <span className="text-[11px] text-amber-700 dark:text-amber-300 font-mono">
                    {cl.caseCount} cases • {cl.repeatedIndicatorCount} repeated IOCs
                  </span>
                </div>
                <div className="text-xs text-slate-700 dark:text-slate-300">
                  <strong>Linked Cases:</strong> {cl.cases.join(', ')}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  <strong>Shared Anchors:</strong> {cl.highlights.join(' | ') || 'Direct indicator bridge'}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
