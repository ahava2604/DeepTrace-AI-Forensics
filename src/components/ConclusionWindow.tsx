import React, { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  FileText,
  Save,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { exportPhishInvestigationPdf } from '../lib/phishPdfReport.ts';
import type { PhishScanRecord } from '../types/phishing.ts';
import { scoreColorHex, verdictBadgeStyle } from './DashboardCharts.tsx';

interface ConclusionWindowProps {
  scan: PhishScanRecord;
  isOpen: boolean;
  onClose: () => void;
  canPersistRemarks: boolean;
  onSaveRemarks: (scanCode: string, remarks: string) => Promise<void>;
  onApproveReport?: (scanCode: string) => Promise<void>;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

export function ConclusionWindow({
  scan,
  isOpen,
  onClose,
  canPersistRemarks,
  onSaveRemarks,
  onApproveReport,
  onNotify,
}: ConclusionWindowProps) {
  const [remarks, setRemarks] = useState(scan.investigatorRemarks ?? '');
  const [saving, setSaving] = useState(false);
  const [reviewedConfirmed, setReviewedConfirmed] = useState(false);
  const [expandedEvidence, setExpandedEvidence] = useState<Record<string, boolean>>({});

  if (!isOpen) return null;

  const { conclusionJson, riskBreakdownJson } = scan;
  const ringColor = scoreColorHex(scan.riskScore);
  const hypotheses = scan.hypotheses ?? [];

  const handleSaveRemarksClick = async () => {
    setSaving(true);
    try {
      await onSaveRemarks(scan.scanCode, remarks);
      onNotify('Investigator remarks updated.', 'success');
    } catch (err: unknown) {
      onNotify(
        err instanceof Error ? err.message : 'Unable to save investigator remarks.',
        'error'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (reviewedConfirmed && canPersistRemarks && onApproveReport) {
      try {
        await onApproveReport(scan.scanCode);
      } catch {
        // Proceed with download
      }
    }
    exportPhishInvestigationPdf(scan, remarks);
    onNotify(`Downloaded forensic report PhishGuard-${scan.scanCode}.pdf`, 'success');
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 backdrop-blur-sm p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="conclusion-window-title"
    >
      <div className="w-full max-w-5xl my-6 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-700 shadow-2xl overflow-hidden flex flex-col max-h-[92vh]">
        {/* Header */}
        <div className="px-6 py-5 bg-[#0B1020] text-[#F5F7FF] border-b border-slate-800 flex items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="text-[11px] font-mono uppercase tracking-[0.18em] text-[#00D4FF]">
              FINAL SECURITY ASSESSMENT &amp; CONCLUSION WINDOW
            </div>
            <h2 id="conclusion-window-title" className="font-display text-xl font-bold">
              Investigation {scan.scanCode} · {scan.domain}
            </h2>
            <div className="font-mono text-xs text-slate-400 break-all">
              {scan.normalizedUrl}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Final Assessment Window"
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 overflow-y-auto space-y-6">
          {/* 1–7 Top Metadata & Verdict */}
          <div className="grid md:grid-cols-12 gap-5 items-stretch">
            <div className="md:col-span-5 p-5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-3">
              <div>
                <div className="text-[11px] font-mono uppercase text-slate-500">
                  FINAL VERDICT
                </div>
                <div
                  className={`mt-2 px-3 py-2 rounded-lg border text-sm font-bold inline-flex items-center gap-2 ${verdictBadgeStyle(
                    conclusionJson.verdict
                  )}`}
                >
                  {conclusionJson.verdict === 'LOW OBSERVED RISK' ? (
                    <ShieldCheck className="w-4 h-4" />
                  ) : (
                    <ShieldAlert className="w-4 h-4" />
                  )}
                  {conclusionJson.verdict}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs">
                <div>
                  <div className="text-slate-500">Risk Score ({scan.riskCategory})</div>
                  <div className="font-mono text-2xl font-bold" style={{ color: ringColor }}>
                    {scan.riskScore}/100
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">
                    Confidence ({riskBreakdownJson.confidenceBreakdown.level})
                  </div>
                  <div className="font-mono text-2xl font-bold text-[#00A3CC] dark:text-[#00D4FF]">
                    {scan.confidencePercent}%
                  </div>
                </div>
              </div>
            </div>

            {/* 15. Dynamic Narrative Conclusion */}
            <div className="md:col-span-7 p-5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2.5">
              <div className="text-[11px] font-mono uppercase text-slate-500">
                FINAL NARRATIVE CONCLUSION
              </div>
              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                {conclusionJson.narrativeConclusion}
              </p>
              <div className="grid sm:grid-cols-2 gap-2 pt-2 text-[11px] font-mono text-slate-500 border-t border-slate-200 dark:border-slate-800">
                <div>Completed: {new Date(scan.createdAt).toLocaleString()}</div>
                <div>
                  Feeds: {scan.threatIntelJson.threatMatchesReported} match /{' '}
                  {scan.threatIntelJson.queriedInCurrentScan} queried
                </div>
                <div>Redirects: {scan.inspectionJson.redirectChain.length} hop(s)</div>
                <div>URL SHA-256: {scan.urlSha256.slice(0, 14)}…</div>
              </div>
            </div>
          </div>

          {/* 8–11 Supporting & Contradictory Evidence */}
          <div className="grid md:grid-cols-2 gap-5">
            <div className="space-y-2.5">
              <div className="text-[11px] font-mono uppercase text-[#FF4D6D]">
                SUPPORTING INDICATORS &amp; EVIDENCE ({conclusionJson.supportingEvidence.length})
              </div>
              {conclusionJson.supportingEvidence.length === 0 ? (
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  No suspicious supporting indicators triggered.
                </div>
              ) : (
                conclusionJson.supportingEvidence.map((ev) => {
                  const isExp = !!expandedEvidence[ev.id];
                  return (
                    <div
                      key={ev.id}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1020]"
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedEvidence((prev) => ({ ...prev, [ev.id]: !prev[ev.id] }))
                        }
                        className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left cursor-pointer"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-xs truncate">
                            <span className="font-mono text-[#00D4FF] mr-1.5">[{ev.id}]</span>
                            {ev.title}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate">{ev.source}</div>
                        </div>
                        {isExp ? <ChevronUp className="w-4 h-4 shrink-0" /> : <ChevronDown className="w-4 h-4 shrink-0" />}
                      </button>
                      {isExp && (
                        <div className="px-3.5 pb-3 pt-1.5 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-400 space-y-1">
                          <p>{ev.description}</p>
                          <div className="font-mono whitespace-pre-wrap text-[10px] text-slate-500">
                            {ev.technicalDetails}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            <div className="space-y-2.5">
              <div className="text-[11px] font-mono uppercase text-emerald-500">
                CONTRADICTORY / MITIGATING INDICATORS ({conclusionJson.contradictoryEvidence.length})
              </div>
              {conclusionJson.contradictoryEvidence.length === 0 ? (
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  No contradictory clean indicators recorded.
                </div>
              ) : (
                conclusionJson.contradictoryEvidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs space-y-1"
                  >
                    <div className="font-semibold">
                      <span className="font-mono text-emerald-500 mr-1.5">[{ev.id}]</span>
                      {ev.title}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">{ev.description}</div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* 12. Investigator Hypothesis Evaluations */}
          {hypotheses.length > 0 && (
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
              <div className="text-[11px] font-mono uppercase text-[#7957FF]">
                INVESTIGATOR HYPOTHESIS EVALUATIONS ({hypotheses.length})
              </div>
              {hypotheses.map((h, i) => (
                <div key={i} className="flex flex-wrap items-center justify-between gap-2 py-1 border-b border-slate-200/60 dark:border-slate-800/60 last:border-0">
                  <span className="font-medium">{h.hypothesis}</span>
                  <span className="font-mono font-bold text-[#00A3CC] dark:text-[#00D4FF]">
                    {h.evaluation}
                  </span>
                </div>
              ))}
            </div>
          )}

          {/* 13–14 Recommendations & Limitations */}
          <div className="grid md:grid-cols-2 gap-5">
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-[11px] font-mono uppercase text-[#00A3CC] dark:text-[#00D4FF]">
                RECOMMENDED NEXT STEPS
              </div>
              <ul className="text-xs text-slate-700 dark:text-slate-300 space-y-1.5 list-disc pl-4">
                {conclusionJson.recommendations.map((rec, i) => (
                  <li key={i}>{rec}</li>
                ))}
              </ul>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-[11px] font-mono uppercase text-[#FFB020]">
                LIMITATIONS &amp; UNAVAILABLE CHECKS
              </div>
              <ul className="text-xs text-slate-600 dark:text-slate-400 space-y-1.5 list-disc pl-4">
                {conclusionJson.limitationsAndUnavailableChecks.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>

          {/* Investigator Remarks & Report Approval */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label
                htmlFor="investigator-remarks-input"
                className="text-[11px] font-mono uppercase text-slate-500"
              >
                INVESTIGATOR&apos;S REMARKS
              </label>
              {scan.reviewedAt && (
                <span className="text-[11px] font-mono text-emerald-500">
                  Saved {new Date(scan.reviewedAt).toLocaleString()}
                </span>
              )}
            </div>
            <textarea
              id="investigator-remarks-input"
              rows={3}
              value={remarks}
              onChange={(e) => setRemarks(e.target.value)}
              placeholder="Document escalation notes, email headers, user verification, or remediation actions..."
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] p-3 text-xs text-slate-900 dark:text-[#F5F7FF] focus:outline-none focus:border-[#00D4FF]"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reviewedConfirmed}
                  onChange={(e) => setReviewedConfirmed(e.target.checked)}
                  className="rounded border-slate-400 accent-[#00D4FF]"
                />
                <span>
                  I approve this Final Security Assessment and acknowledge all documented limitations.
                </span>
              </label>

              <button
                type="button"
                onClick={handleSaveRemarksClick}
                disabled={saving}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:border-[#00D4FF] text-xs font-semibold cursor-pointer disabled:opacity-50"
              >
                <Save className="w-3.5 h-3.5 text-[#00D4FF]" />
                {saving ? 'Saving...' : canPersistRemarks ? 'Save Remarks' : 'Attach Remarks'}
              </button>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-4 bg-slate-50 dark:bg-[#0B1020] border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <FileText className="w-4 h-4 text-[#7957FF]" />
            <span>
              Multi-page Forensic PDF includes Cover Page, Technical Layers, Evidence Analysis, Hypotheses &amp; Final Verdict.
            </span>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Return to Dashboard
            </button>
            <button
              type="button"
              onClick={handleDownloadPdf}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] text-xs font-bold cursor-pointer transition-colors"
            >
              {reviewedConfirmed ? (
                <CheckCircle2 className="w-4 h-4" />
              ) : (
                <Download className="w-4 h-4" />
              )}
              {reviewedConfirmed ? 'Approve & Download PDF Report' : 'Download PDF Report'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
