import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  ClipboardPaste,
  Copy,
  FileSpreadsheet,
  FolderOpen,
  Loader2,
  Play,
  ShieldAlert,
  Upload,
  XCircle,
} from 'lucide-react';
import { normalizeAndValidateUrl } from '../lib/urlAnalyzer.ts';

export interface BatchParsePreview {
  validUrls: string[];
  invalidLines: Array<{ line: string; error: string }>;
}

interface SmartUrlScannerProps {
  urlInput: string;
  onChangeUrl: (val: string) => void;
  selectedInvestigationCode: string;
  investigations: Array<{ investigationCode: string; title: string }>;
  onChangeInvestigationCode: (code: string) => void;
  isScanning: boolean;
  scanProgressLabel: string;
  scanProgressPercent: number;
  onScanSingle: (url: string) => void;
  onScanBatch: (urls: string[]) => void;
  onCancelScan: () => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

export function parseUrlsFromTextContent(content: string): BatchParsePreview {
  const tokens = content
    .split(/[\r\n,;]+/)
    .map((s) => s.trim().replace(/^["']|["']$/g, ''))
    .filter((s) => s.length > 0 && !s.startsWith('#') && s.toLowerCase() !== 'url');

  const seen = new Set<string>();
  const validUrls: string[] = [];
  const invalidLines: Array<{ line: string; error: string }> = [];

  for (const token of tokens) {
    if (seen.has(token)) continue;
    seen.add(token);
    const check = normalizeAndValidateUrl(token);
    if (check.valid && check.submittedUrl) {
      validUrls.push(check.submittedUrl);
    } else {
      invalidLines.push({ line: token, error: check.error || 'Invalid URL' });
    }
  }

  return { validUrls: validUrls.slice(0, 15), invalidLines };
}

export function SmartUrlScanner({
  urlInput,
  onChangeUrl,
  selectedInvestigationCode,
  investigations,
  onChangeInvestigationCode,
  isScanning,
  scanProgressLabel,
  scanProgressPercent,
  onScanSingle,
  onScanBatch,
  onCancelScan,
  onNotify,
}: SmartUrlScannerProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<'single' | 'batch'>('single');
  const [batchText, setBatchText] = useState('');
  const [batchPreview, setBatchPreview] = useState<BatchParsePreview | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text.trim()) {
        onNotify('Clipboard is empty.', 'error');
        return;
      }
      if (mode === 'single') {
        const firstLine = text.split(/[\r\n]+/)[0].trim();
        onChangeUrl(firstLine);
        setValidationError(null);
        onNotify('Pasted URL from clipboard.', 'info');
      } else {
        setBatchText(text);
        setBatchPreview(parseUrlsFromTextContent(text));
        onNotify('Pasted URL list from clipboard.', 'info');
      }
    } catch {
      onNotify('Clipboard permission denied—paste directly with Ctrl/Cmd+V.', 'error');
    }
  };

  const handleCopyUrl = async () => {
    if (!urlInput.trim()) return;
    try {
      await navigator.clipboard.writeText(urlInput.trim());
      onNotify('Submitted URL copied to clipboard.', 'success');
    } catch {
      onNotify('Could not access clipboard.', 'error');
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      onNotify('Batch file exceeds 1 MB size limit.', 'error');
      return;
    }
    const text = await file.text();
    setMode('batch');
    setBatchText(text);
    const parsed = parseUrlsFromTextContent(text);
    setBatchPreview(parsed);
    onNotify(
      `Loaded ${parsed.validUrls.length} valid URL(s) from ${file.name}.`,
      parsed.validUrls.length > 0 ? 'success' : 'error'
    );
    e.target.value = '';
  };

  const handleSingleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const check = normalizeAndValidateUrl(urlInput);
    if (!check.valid) {
      setValidationError(check.error || 'Enter a valid HTTP or HTTPS URL.');
      return;
    }
    setValidationError(null);
    onScanSingle(urlInput.trim());
  };

  const handleBatchSubmit = () => {
    const parsed = parseUrlsFromTextContent(batchText);
    setBatchPreview(parsed);
    if (parsed.validUrls.length === 0) {
      onNotify('No valid HTTP/HTTPS URLs detected in batch input.', 'error');
      return;
    }
    onScanBatch(parsed.validUrls);
  };

  return (
    <section className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 shadow-sm space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-xs font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF]">
            SMART URL SCANNER
          </div>
          <h2 className="font-display text-xl font-bold mt-1">
            Inspect URLs, Redirect Chains &amp; Live Domain Infrastructure
          </h2>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#0B1020] p-1 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setMode('single')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                mode === 'single'
                  ? 'bg-[#00D4FF] text-[#0B1020]'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Single URL
            </button>
            <button
              type="button"
              onClick={() => setMode('batch')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                mode === 'batch'
                  ? 'bg-[#00D4FF] text-[#0B1020]'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Batch TXT / CSV
            </button>
          </div>
        </div>
      </div>

      {/* Investigation Case Selector + Quick Tools */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2">
          <FolderOpen className="w-4 h-4 text-slate-400" />
          <label htmlFor="inv-select" className="text-slate-500 dark:text-slate-400 font-medium">
            Assign to Investigation:
          </label>
          <select
            id="inv-select"
            value={selectedInvestigationCode}
            onChange={(e) => onChangeInvestigationCode(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 focus:outline-none focus:border-[#00D4FF]"
          >
            <option value="">Standalone Scan (No Case)</option>
            {investigations.map((inv) => (
              <option key={inv.investigationCode} value={inv.investigationCode}>
                {inv.investigationCode} — {inv.title}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handlePasteClipboard}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-[#00D4FF]/60 text-xs font-medium cursor-pointer transition-colors"
            title="Paste URL from system clipboard"
          >
            <ClipboardPaste className="w-3.5 h-3.5 text-[#00A3CC] dark:text-[#00D4FF]" />
            Paste Clipboard
          </button>

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-[#7957FF]/60 text-xs font-medium cursor-pointer transition-colors"
            title="Upload a TXT or CSV list of URLs (max 15 per batch)"
          >
            <Upload className="w-3.5 h-3.5 text-[#7957FF]" />
            Upload TXT / CSV
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".txt,.csv,text/plain,text/csv"
            onChange={handleFileUpload}
            className="hidden"
          />
        </div>
      </div>

      {mode === 'single' ? (
        <form onSubmit={handleSingleSubmit} className="space-y-3">
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <input
                type="text"
                value={urlInput}
                onChange={(e) => {
                  onChangeUrl(e.target.value);
                  if (validationError) setValidationError(null);
                }}
                placeholder="Enter suspicious URL (e.g. https://paypal.com.verify-account.example/signin)"
                aria-label="Suspicious URL to inspect"
                className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] pl-4 pr-10 py-3.5 font-mono text-sm text-slate-900 dark:text-[#F5F7FF] placeholder:text-slate-400 focus:outline-none focus:border-[#00D4FF]"
              />
              {urlInput && (
                <button
                  type="button"
                  onClick={handleCopyUrl}
                  title="Copy URL"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-[#00D4FF] cursor-pointer"
                >
                  <Copy className="w-4 h-4" />
                </button>
              )}
            </div>

            {!isScanning ? (
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] font-semibold text-sm transition-colors cursor-pointer shrink-0"
              >
                <Play className="w-4 h-4" />
                Analyze URL
              </button>
            ) : (
              <button
                type="button"
                onClick={onCancelScan}
                className="inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl bg-[#FF4D6D] hover:bg-[#E13B5A] text-white font-semibold text-sm transition-colors cursor-pointer shrink-0"
              >
                <XCircle className="w-4 h-4" />
                Cancel Scan
              </button>
            )}
          </div>

          {validationError && (
            <div className="flex items-center gap-2 text-xs text-[#FF4D6D] bg-[#FF4D6D]/10 border border-[#FF4D6D]/30 rounded-lg px-3 py-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{validationError}</span>
            </div>
          )}
        </form>
      ) : (
        <div className="space-y-3">
          <textarea
            rows={5}
            value={batchText}
            onChange={(e) => {
              setBatchText(e.target.value);
              setBatchPreview(parseUrlsFromTextContent(e.target.value));
            }}
            placeholder={'Paste multiple URLs (one per line or comma-separated CSV, max 15 per scan):\nhttps://example.com\nhttps://paypal.com.account-verify-alert.example/signin'}
            className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] p-3.5 font-mono text-xs text-slate-900 dark:text-[#F5F7FF] focus:outline-none focus:border-[#00D4FF]"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
              <FileSpreadsheet className="w-4 h-4 text-[#7957FF]" />
              {batchPreview ? (
                <span>
                  <strong className="text-slate-900 dark:text-white font-mono">
                    {batchPreview.validUrls.length}
                  </strong>{' '}
                  valid URL(s) queued (cap 15) ·{' '}
                  <strong className="font-mono">{batchPreview.invalidLines.length}</strong> skipped
                </span>
              ) : (
                <span>Upload a .txt/.csv file or paste multiple URLs above.</span>
              )}
            </div>

            {!isScanning ? (
              <button
                type="button"
                onClick={handleBatchSubmit}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#7957FF] hover:bg-[#6743F0] text-white font-semibold text-xs transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                Run Batch Investigation
              </button>
            ) : (
              <button
                type="button"
                onClick={onCancelScan}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#FF4D6D] text-white font-semibold text-xs cursor-pointer"
              >
                <XCircle className="w-3.5 h-3.5" />
                Cancel Batch
              </button>
            )}
          </div>
        </div>
      )}

      {/* Progress Bar */}
      {isScanning && (
        <div className="rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-[#00D4FF]/30 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-2 font-medium text-[#00A3CC] dark:text-[#00D4FF]">
              <Loader2 className="w-4 h-4 animate-spin" />
              {scanProgressLabel}
            </span>
            <span className="font-mono font-semibold">{scanProgressPercent}%</span>
          </div>
          <div className="h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-[#00D4FF] to-[#7957FF] transition-all duration-300"
              style={{ width: `${scanProgressPercent}%` }}
            />
          </div>
        </div>
      )}

      {/* Quick Preset Examples */}
      <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-100 dark:border-slate-800/80 text-[11px]">
        <span className="text-slate-500 dark:text-slate-400 flex items-center gap-1">
          <ShieldAlert className="w-3.5 h-3.5 text-[#FFB020]" />
          Quick samples:
        </span>
        {[
          { label: 'PayPal Lookalike', url: 'https://paypal.com.account-verify-alert.example/signin?redirect=https://evil.example/steal' },
          { label: 'Raw IP HTTP Phish', url: 'http://192.0.2.44/webmail/login.php?session=verify' },
          { label: 'IDN Punycode', url: 'https://xn--pple-43d.example/account%2Fverify%2520login' },
          { label: 'SSRF Block Test', url: 'http://127.0.0.1:8080/admin' },
          { label: 'GitHub Login (Legit)', url: 'https://github.com/login' },
        ].map((preset) => (
          <button
            key={preset.label}
            type="button"
            onClick={() => {
              setMode('single');
              onChangeUrl(preset.url);
              setValidationError(null);
            }}
            className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-[#0B1020] hover:border-[#00D4FF]/50 border border-slate-200 dark:border-slate-800 font-medium text-slate-700 dark:text-slate-300 cursor-pointer transition-colors"
          >
            {preset.label}
          </button>
        ))}
      </div>
    </section>
  );
}
