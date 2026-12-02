import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  Columns2,
  Eye,
  FolderPlus,
  Search,
  Trash2,
} from 'lucide-react';
import type { PhishInvestigationRecord, PhishScanRecord } from '../types/phishing.ts';
import { verdictBadgeStyle } from './DashboardCharts.tsx';

interface InvestigationWorkspaceProps {
  mode: 'investigations' | 'history';
  investigations: PhishInvestigationRecord[];
  scans: PhishScanRecord[];
  isSignedIn: boolean;
  onCreateInvestigation: (title: string, notes: string) => Promise<void>;
  onUpdateInvestigationStatus: (code: string, status: 'open' | 'in_review' | 'closed') => Promise<void>;
  onSelectScan: (scan: PhishScanRecord) => void;
  onDeleteScan: (scanCode: string) => Promise<void>;
}

export function InvestigationWorkspace({
  mode,
  investigations,
  scans,
  isSignedIn,
  onCreateInvestigation,
  onUpdateInvestigationStatus,
  onSelectScan,
  onDeleteScan,
}: InvestigationWorkspaceProps) {
  const [newTitle, setNewTitle] = useState('');
  const [newNotes, setNewNotes] = useState('');
  const [creating, setCreating] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('all');
  const [sortBy, setSortBy] = useState<'newest' | 'risk_desc'>('newest');
  const [compareCodes, setCompareCodes] = useState<string[]>([]);

  const filteredScans = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scans
      .filter((s) => {
        if (verdictFilter !== 'all' && s.verdict !== verdictFilter) return false;
        if (!q) return true;
        return (
          s.domain.toLowerCase().includes(q) ||
          s.submittedUrl.toLowerCase().includes(q) ||
          s.scanCode.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === 'risk_desc') return b.riskScore - a.riskScore;
        return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
      });
  }, [scans, searchQuery, verdictFilter, sortBy]);

  const comparedScans = useMemo(
    () => scans.filter((s) => compareCodes.includes(s.scanCode)),
    [scans, compareCodes]
  );

  const toggleCompare = (code: string) => {
    setCompareCodes((prev) => {
      if (prev.includes(code)) return prev.filter((c) => c !== code);
      if (prev.length >= 3) return [...prev.slice(1), code];
      return [...prev, code];
    });
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setCreating(true);
    try {
      await onCreateInvestigation(newTitle.trim(), newNotes.trim());
      setNewTitle('');
      setNewNotes('');
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      {mode === 'investigations' && (
        <div className="grid lg:grid-cols-12 gap-6">
          {/* Create Investigation Case */}
          <form
            onSubmit={handleCreateSubmit}
            className="lg:col-span-5 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4"
          >
            <div className="flex items-center gap-2 text-[#00A3CC] dark:text-[#00D4FF] text-xs font-mono uppercase">
              <FolderPlus className="w-4 h-4" />
              NEW INVESTIGATION CASE
            </div>
            <h3 className="font-display font-bold text-lg">Group Related URL Scans</h3>
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Case title (e.g. Payroll Spoof Campaign)"
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] px-3.5 py-2.5 text-sm focus:outline-none focus:border-[#00D4FF]"
            />
            <textarea
              rows={3}
              value={newNotes}
              onChange={(e) => setNewNotes(e.target.value)}
              placeholder="Initial triage context, targeted brand, or ticket reference..."
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] p-3.5 text-xs focus:outline-none focus:border-[#00D4FF]"
            />
            <button
              type="submit"
              disabled={creating || !newTitle.trim() || !isSignedIn}
              className="w-full py-2.5 rounded-xl bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] font-semibold text-xs cursor-pointer disabled:opacity-50"
            >
              {!isSignedIn
                ? 'Sign in with Google to persist Investigation Cases'
                : creating
                  ? 'Creating Case...'
                  : 'Create Investigation Case'}
            </button>
          </form>

          {/* Active Investigation Cases List */}
          <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-display font-bold text-lg">
                Investigation Cases ({investigations.length})
              </h3>
            </div>
            {investigations.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                No investigation cases created yet. Create a case to group multi-URL phishing campaigns.
              </div>
            ) : (
              <div className="space-y-3 max-h-72 overflow-y-auto pr-1">
                {investigations.map((inv) => (
                  <div
                    key={inv.investigationCode}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-[11px] text-[#00A3CC] dark:text-[#00D4FF]">
                        {inv.investigationCode}
                      </div>
                      <div className="font-semibold text-sm truncate">{inv.title}</div>
                      {inv.notes && (
                        <div className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-md">
                          {inv.notes}
                        </div>
                      )}
                    </div>
                    <select
                      value={inv.status}
                      onChange={(e) =>
                        onUpdateInvestigationStatus(
                          inv.investigationCode,
                          e.target.value as 'open' | 'in_review' | 'closed'
                        )
                      }
                      aria-label={`Status for ${inv.investigationCode}`}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111830] px-2.5 py-1.5 text-xs font-medium"
                    >
                      <option value="open">Open</option>
                      <option value="in_review">In Review</option>
                      <option value="closed">Closed</option>
                    </select>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Side-by-Side Domain Comparison Panel */}
      {comparedScans.length >= 2 && (
        <div className="rounded-2xl bg-white dark:bg-[#111830] border border-[#00D4FF]/40 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-display font-bold text-base">
              <Columns2 className="w-5 h-5 text-[#00D4FF]" />
              Side-by-Side Domain Comparison ({comparedScans.length})
            </div>
            <button
              type="button"
              onClick={() => setCompareCodes([])}
              className="text-xs text-slate-500 hover:text-[#FF4D6D] cursor-pointer"
            >
              Clear comparison
            </button>
          </div>
          <div className="grid md:grid-cols-3 gap-4 text-xs">
            {comparedScans.map((s) => (
              <div
                key={s.scanCode}
                className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2"
              >
                <div className="font-mono text-[#00D4FF]">{s.scanCode}</div>
                <div className="font-semibold break-all">{s.domain}</div>
                <div>
                  Risk: <strong className="font-mono">{s.riskScore}/100</strong> ({s.verdict})
                </div>
                <div>
                  Domain Age:{' '}
                  <strong className="font-mono">
                    {s.domainIntelJson.domainAgeDays !== null
                      ? `${s.domainIntelJson.domainAgeDays}d`
                      : 'Unavailable'}
                  </strong>
                </div>
                <div>TLS: {s.domainIntelJson.tlsStatus}</div>
                <div>Feed Matches: {s.threatIntelJson.threatMatchesReported}</div>
                <div>Redirects: {s.inspectionJson.redirectChain.length} hop(s)</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Searchable Scan History Table */}
      <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="font-display font-bold text-lg">
              Scan History &amp; Comparison ({filteredScans.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select 2–3 rows to compare domains side-by-side or inspect any historical scan.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search domain, URL, or ID..."
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] text-xs focus:outline-none focus:border-[#00D4FF]"
              />
            </div>

            <select
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
              aria-label="Filter by verdict"
              className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] text-xs"
            >
              <option value="all">All Verdicts</option>
              <option value="CONFIRMED PHISHING MATCH">CONFIRMED PHISHING MATCH</option>
              <option value="KNOWN MALWARE URL">KNOWN MALWARE URL</option>
              <option value="HIGH-RISK / STRONGLY SUSPICIOUS">HIGH-RISK / STRONGLY SUSPICIOUS</option>
              <option value="SUSPICIOUS">SUSPICIOUS</option>
              <option value="LOW OBSERVED RISK">LOW OBSERVED RISK</option>
              <option value="INCONCLUSIVE">INCONCLUSIVE</option>
            </select>

            <button
              type="button"
              onClick={() => setSortBy((s) => (s === 'newest' ? 'risk_desc' : 'newest'))}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium cursor-pointer"
            >
              <ArrowUpDown className="w-3.5 h-3.5" />
              {sortBy === 'newest' ? 'Newest' : 'Highest Risk'}
            </button>
          </div>
        </div>

        {filteredScans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No scans match your current filter. Run a URL scan to populate history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 font-mono uppercase text-[11px]">
                  <th className="py-2.5 pr-3">Compare</th>
                  <th className="py-2.5 pr-3">Scan ID</th>
                  <th className="py-2.5 pr-3">Domain &amp; URL</th>
                  <th className="py-2.5 pr-3">Risk</th>
                  <th className="py-2.5 pr-3">Verdict</th>
                  <th className="py-2.5 pr-3">Timestamp</th>
                  <th className="py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredScans.map((row) => (
                  <tr key={row.scanCode} className="hover:bg-slate-50 dark:hover:bg-[#0B1020]/60">
                    <td className="py-3 pr-3">
                      <input
                        type="checkbox"
                        checked={compareCodes.includes(row.scanCode)}
                        onChange={() => toggleCompare(row.scanCode)}
                        aria-label={`Compare ${row.scanCode}`}
                        className="accent-[#00D4FF] cursor-pointer"
                      />
                    </td>
                    <td className="py-3 pr-3 font-mono text-[#00A3CC] dark:text-[#00D4FF] whitespace-nowrap">
                      {row.scanCode}
                    </td>
                    <td className="py-3 pr-3 max-w-xs">
                      <div className="font-semibold truncate">{row.domain}</div>
                      <div className="font-mono text-[11px] text-slate-500 truncate">{row.submittedUrl}</div>
                    </td>
                    <td className="py-3 pr-3 font-mono font-bold whitespace-nowrap">
                      {row.riskScore}/100
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <span className={`px-2 py-1 rounded border text-[11px] font-semibold ${verdictBadgeStyle(row.verdict)}`}>
                        {row.verdict}
                      </span>
                    </td>
                    <td className="py-3 pr-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {new Date(row.createdAt).toLocaleDateString()}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-2">
                      <button
                        type="button"
                        onClick={() => onSelectScan(row)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#00D4FF]/15 text-[#007D99] dark:text-[#00D4FF] font-semibold cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Inspect
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteScan(row.scanCode)}
                        aria-label={`Delete ${row.scanCode}`}
                        className="inline-flex items-center p-1.5 rounded text-slate-400 hover:text-[#FF4D6D] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
