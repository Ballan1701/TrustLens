import React from 'react';

export function getRiskColors(level) {
  switch (level) {
    case 'High Risk':
      return {
        badge: 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-500/40',
        ring: 'stroke-rose-500',
        text: 'text-rose-600 dark:text-rose-400',
        dot: 'bg-rose-500',
      };
    case 'Medium Risk':
      return {
        badge: 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/40',
        ring: 'stroke-amber-500 dark:stroke-amber-400',
        text: 'text-amber-600 dark:text-amber-400',
        dot: 'bg-amber-500 dark:bg-amber-400',
      };
    case 'Low Risk':
      return {
        badge: 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/40',
        ring: 'stroke-emerald-500 dark:stroke-emerald-400',
        text: 'text-emerald-600 dark:text-emerald-400',
        dot: 'bg-emerald-500 dark:bg-emerald-400',
      };
    default:
      return {
        badge: 'bg-slate-100 dark:bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-500/40',
        ring: 'stroke-slate-400 dark:stroke-slate-500',
        text: 'text-slate-600 dark:text-slate-400',
        dot: 'bg-slate-400',
      };
  }
}

export function RiskBadge({ level, score }) {
  const colors = getRiskColors(level);
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${colors.badge}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${colors.dot}`} />
      <span>{level || 'Unknown'}</span>
      {score !== null && score !== undefined && <span className="font-mono opacity-90">({score})</span>}
    </span>
  );
}

export function RiskScoreGauge({ score, level }) {
  const colors = getRiskColors(level);
  const numericScore = typeof score === 'number' ? score : 0;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const offset =
    score === null || score === undefined
      ? circumference
      : circumference - (numericScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative w-24 h-24 flex items-center justify-center">
        <svg className="w-24 h-24 -rotate-90" viewBox="0 0 96 96">
          <circle
            cx="48"
            cy="48"
            r={radius}
            fill="none"
            className="stroke-slate-200 dark:stroke-[#1E3252]"
            strokeWidth="8"
          />
          <circle
            cx="48"
            cy="48"
            r={radius}
            fill="none"
            className={colors.ring}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-xl font-bold font-mono ${colors.text}`}>
            {score !== null && score !== undefined ? score : '?'}
          </span>
          <span className="text-[10px] text-slate-400 uppercase tracking-wider">/ 100</span>
        </div>
      </div>
    </div>
  );
}
