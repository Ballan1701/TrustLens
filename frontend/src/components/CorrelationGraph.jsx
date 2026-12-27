import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw, Search } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

const TYPE_STYLE = {
  complaint: { fill: '#EF4444', stroke: '#FCA5A5', label: 'Complaint' },
  investigation: { fill: '#3B82F6', stroke: '#93C5FD', label: 'Investigation' },
  domain: { fill: '#06B6D4', stroke: '#67E8F9', label: 'Domain' },
  ip: { fill: '#8B5CF6', stroke: '#C4B5FD', label: 'IP Address' },
  phone: { fill: '#F59E0B', stroke: '#FCD34D', label: 'Phone' },
  upi: { fill: '#EC4899', stroke: '#F9A8D4', label: 'UPI ID' },
  email: { fill: '#10B981', stroke: '#6EE7B7', label: 'Email' },
  social: { fill: '#6366F1', stroke: '#A5B4FC', label: 'Social' },
  url: { fill: '#64748B', stroke: '#CBD5E1', label: 'URL' },
};

function computeLayout(nodes, edges, width, height) {
  if (!nodes.length) return [];
  const cx = width / 2;
  const cy = height / 2;

  const pos = nodes.map((n, i) => {
    const angle = (i / nodes.length) * 2 * Math.PI;
    const radius = n.nodeKind === 'case' ? Math.min(width, height) * 0.34 : Math.min(width, height) * 0.2;
    return {
      ...n,
      x: cx + Math.cos(angle) * radius,
      y: cy + Math.sin(angle) * radius,
      vx: 0,
      vy: 0,
    };
  });

  const indexMap = new Map(pos.map((n, idx) => [n.id, idx]));

  for (let iter = 0; iter < 140; iter++) {
    for (let i = 0; i < pos.length; i++) {
      for (let j = i + 1; j < pos.length; j++) {
        const dx = pos[j].x - pos[i].x;
        const dy = pos[j].y - pos[i].y;
        const distSq = dx * dx + dy * dy + 0.01;
        const dist = Math.sqrt(distSq);
        const repulse = 3800 / distSq;
        const fx = (dx / dist) * repulse;
        const fy = (dy / dist) * repulse;
        pos[i].vx -= fx;
        pos[i].vy -= fy;
        pos[j].vx += fx;
        pos[j].vy += fy;
      }
    }

    for (const e of edges) {
      const aIdx = indexMap.get(e.source);
      const bIdx = indexMap.get(e.target);
      if (aIdx === undefined || bIdx === undefined) continue;
      const a = pos[aIdx];
      const b = pos[bIdx];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const targetLen = 115;
      const force = (dist - targetLen) * 0.035;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.vx += fx;
      a.vy += fy;
      b.vx -= fx;
      b.vy -= fy;
    }

    for (const n of pos) {
      n.vx = (n.vx + (cx - n.x) * 0.012) * 0.82;
      n.vy = (n.vy + (cy - n.y) * 0.012) * 0.82;
      n.x = Math.max(60, Math.min(width - 60, n.x + n.vx));
      n.y = Math.max(50, Math.min(height - 50, n.y + n.vy));
    }
  }

  return pos;
}

export default function CorrelationGraph({ nodes = [], edges = [], selectedNodeId, onSelectNode }) {
  const width = 920;
  const height = 520;
  const { theme } = useTheme();
  const isDark = theme === 'dark';

  const [zoom, setZoom] = useState(1);
  const [searchTerm, setSearchTerm] = useState('');
  const [customPositions, setCustomPositions] = useState({});
  const [draggingId, setDraggingId] = useState(null);
  const svgRef = useRef(null);

  const initialNodes = useMemo(() => computeLayout(nodes, edges, width, height), [nodes, edges]);

  useEffect(() => {
    setCustomPositions({});
  }, [nodes, edges]);

  const laidOutNodes = useMemo(
    () =>
      initialNodes.map((n) => ({
        ...n,
        x: customPositions[n.id]?.x ?? n.x,
        y: customPositions[n.id]?.y ?? n.y,
      })),
    [initialNodes, customPositions]
  );

  const nodeMap = useMemo(() => new Map(laidOutNodes.map((n) => [n.id, n])), [laidOutNodes]);

  const connectedIds = useMemo(() => {
    if (!selectedNodeId) return new Set();
    const set = new Set([selectedNodeId]);
    edges.forEach((e) => {
      if (e.source === selectedNodeId) set.add(e.target);
      if (e.target === selectedNodeId) set.add(e.source);
    });
    return set;
  }, [selectedNodeId, edges]);

  const matchedIds = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return new Set();
    return new Set(laidOutNodes.filter((n) => n.label.toLowerCase().includes(q)).map((n) => n.id));
  }, [searchTerm, laidOutNodes]);

  const handlePointerMove = (e) => {
    if (!draggingId || !svgRef.current) return;
    const rect = svgRef.current.getBoundingClientRect();
    const rawX = ((e.clientX - rect.left) / rect.width) * width;
    const rawY = ((e.clientY - rect.top) / rect.height) * height;
    const x = Math.max(40, Math.min(width - 40, (rawX - width / 2) / zoom + width / 2));
    const y = Math.max(40, Math.min(height - 40, (rawY - height / 2) / zoom + height / 2));
    setCustomPositions((prev) => ({ ...prev, [draggingId]: { x, y } }));
  };

  if (!nodes.length) {
    return (
      <div className="h-[420px] flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        No correlated entities match the current filter.
      </div>
    );
  }

  return (
    <div className="relative rounded-xl bg-slate-50 dark:bg-[#071020] border border-slate-200 dark:border-[#1A2D4D] overflow-hidden soc-grid-bg">
      {/* Node Search */}
      <div className="absolute top-3 left-3 z-10 flex items-center gap-2">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Find node..."
            className="pl-7 pr-2.5 py-1 rounded-lg bg-white/95 dark:bg-[#0B1528]/90 border border-slate-200 dark:border-[#1E3252] text-[11px] text-slate-800 dark:text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-500 w-40"
          />
        </div>
        <span className="hidden sm:inline text-[10px] px-2 py-1 rounded bg-white/90 dark:bg-[#0B1528]/90 border border-slate-200 dark:border-[#1E3252] text-slate-500 dark:text-slate-400">
          Drag nodes to rearrange
        </span>
      </div>

      {/* Zoom Controls */}
      <div className="absolute top-3 right-3 z-10 flex items-center gap-1.5 bg-white/95 dark:bg-[#0B1528]/90 border border-slate-200 dark:border-[#1E3252] rounded-lg p-1">
        <button
          onClick={() => setZoom((z) => Math.min(1.8, +(z + 0.15).toFixed(2)))}
          className="p-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#132442] rounded"
          title="Zoom in"
        >
          <ZoomIn className="w-4 h-4" />
        </button>
        <button
          onClick={() => setZoom((z) => Math.max(0.65, +(z - 0.15).toFixed(2)))}
          className="p-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#132442] rounded"
          title="Zoom out"
        >
          <ZoomOut className="w-4 h-4" />
        </button>
        <button
          onClick={() => {
            setZoom(1);
            setCustomPositions({});
            if (onSelectNode) onSelectNode(null);
          }}
          className="p-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#132442] rounded"
          title="Reset view"
        >
          <RotateCcw className="w-4 h-4" />
        </button>
      </div>

      {/* Legend */}
      <div className="absolute bottom-3 left-3 z-10 flex flex-wrap items-center gap-2.5 bg-white/95 dark:bg-[#0B1528]/90 border border-slate-200 dark:border-[#1E3252] rounded-lg px-3 py-2 text-[11px]">
        {['complaint', 'investigation', 'domain', 'ip', 'phone', 'upi', 'social'].map((t) => (
          <div key={t} className="flex items-center gap-1.5 text-slate-700 dark:text-slate-300">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: TYPE_STYLE[t].fill }} />
            <span>{TYPE_STYLE[t].label}</span>
          </div>
        ))}
        <div className="flex items-center gap-1.5 text-amber-600 dark:text-amber-300 pl-2 border-l border-slate-200 dark:border-[#1E3252]">
          <span className="w-3 h-3 rounded-full border-2 border-amber-500 dark:border-amber-400" />
          <span>Repeated Indicator</span>
        </div>
      </div>

      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-[500px] select-none"
        onPointerMove={handlePointerMove}
        onPointerUp={() => setDraggingId(null)}
        onPointerLeave={() => setDraggingId(null)}
      >
        <g transform={`translate(${width / 2}, ${height / 2}) scale(${zoom}) translate(${-width / 2}, ${-height / 2})`}>
          {/* Edges */}
          {edges.map((e) => {
            const s = nodeMap.get(e.source);
            const t = nodeMap.get(e.target);
            if (!s || !t) return null;
            const highlighted = selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId);
            const dimmed = selectedNodeId && !highlighted;
            return (
              <line
                key={e.id}
                x1={s.x}
                y1={s.y}
                x2={t.x}
                y2={t.y}
                stroke={
                  highlighted
                    ? isDark
                      ? '#38BDF8'
                      : '#2563EB'
                    : t.repeated
                    ? '#F59E0B'
                    : isDark
                    ? '#26416B'
                    : '#CBD5E1'
                }
                strokeWidth={highlighted ? 2.2 : t.repeated ? 1.6 : 1.1}
                strokeOpacity={dimmed ? 0.15 : highlighted ? 0.95 : 0.7}
              />
            );
          })}

          {/* Nodes */}
          {laidOutNodes.map((n) => {
            const style = TYPE_STYLE[n.entityType] || TYPE_STYLE.domain;
            const isSelected = n.id === selectedNodeId;
            const isSearchMatch = matchedIds.has(n.id);
            const dimmed =
              (selectedNodeId && !connectedIds.has(n.id)) ||
              (matchedIds.size > 0 && !isSearchMatch);
            const r = n.nodeKind === 'case' ? 15 : n.repeated ? 14 : 10;

            return (
              <g
                key={n.id}
                transform={`translate(${n.x}, ${n.y})`}
                onPointerDown={(ev) => {
                  ev.stopPropagation();
                  setDraggingId(n.id);
                }}
                onClick={() => onSelectNode && onSelectNode(n)}
                className="cursor-grab active:cursor-grabbing"
                opacity={dimmed ? 0.22 : 1}
              >
                {n.repeated && (
                  <circle
                    r={r + 5}
                    fill="none"
                    stroke="#F59E0B"
                    strokeWidth="2"
                    strokeDasharray="3 2"
                  />
                )}
                {(isSelected || isSearchMatch) && (
                  <circle r={r + 8} fill="none" stroke={isDark ? '#38BDF8' : '#2563EB'} strokeWidth="2.2" />
                )}
                <circle
                  r={r}
                  fill={style.fill}
                  stroke={isDark ? style.stroke : '#FFFFFF'}
                  strokeWidth={isSelected ? 2.5 : 1.8}
                />
                <text
                  y={r + 13}
                  textAnchor="middle"
                  fill={isDark ? '#E2E8F0' : '#0F172A'}
                  fontSize="10"
                  fontFamily="Inter, sans-serif"
                  fontWeight={n.repeated || n.nodeKind === 'case' ? '600' : '500'}
                >
                  {n.label.length > 24 ? `${n.label.slice(0, 22)}…` : n.label}
                </text>
              </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
}
