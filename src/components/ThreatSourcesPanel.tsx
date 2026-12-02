import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  Globe,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  Wifi,
  XCircle,
} from 'lucide-react';
import type {
  ProviderStatusLabel,
  ThreatIntelReport,
  ThreatProviderDiagnostic,
} from '../types/phishing.ts';

interface ThreatSourcesPanelProps {
  providers: ThreatProviderDiagnostic[];
  currentScanIntel: ThreatIntelReport | null;
  loadingProviders: boolean;
  testingProviders: boolean;
  onRefresh: () => void;
  onTestConnections: () => void;
  showConfigDetails?: boolean;
}

function statusColors(status: ProviderStatusLabel): string {
  switch (status) {
    case 'CONNECTED':
      return 'text-emerald-500 bg-emerald-500/10 border-emerald-500/30';
    case 'AVAILABLE':
      return 'text-[#00A3CC] dark:text-[#00D4FF] bg-[#00D4FF]/10 border-[#00D4FF]/30';
    case 'NOT CONFIGURED':
      return 'text-[#FFB020] bg-[#FFB020]/10 border-[#FFB020]/30';
    case 'RATE LIMITED':
      return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
    case 'ERROR':
      return 'text-[#FF4D6D] bg-[#FF4D6D]/10 border-[#FF4D6D]/30';
    default:
      return 'text-slate-400 bg-slate-500/10 border-slate-500/30';
  }
}

function ProviderIcon({ providerKey }: { providerKey: string }) {
  switch (providerKey) {
    case 'virustotal':
      return <Shield className="w-4 h-4 text-[#00D4FF]" />;
    case 'google_safe_browsing':
      return <Globe className="w-4 h-4 text-emerald-500" />;
    case 'urlhaus':
      return <ShieldAlert className="w-4 h-4 text-[#FF4D6D]" />;
    case 'phishtank':
      return <Activity className="w-4 h-4 text-[#FFB020]" />;
    default:
      return <Database className="w-4 h-4 text-[#7957FF]" />;
  }
}

export function ThreatSourcesPanel({
  providers,
  currentScanIntel,
  loadingProviders,
  testingProviders,
  onRefresh,
  onTestConnections,
  showConfigDetails = false,
}: ThreatSourcesPanelProps) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [showErrorLogs, setShowErrorLogs] = useState(false);

  const totalProviders = providers.length;
  const configuredProviders = providers.filter((p) => p.configured).length;
  const healthyProviders = providers.filter(
    (p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE'
  ).length;
  const queriedInCurrent = currentScanIntel?.queriedInCurrentScan ?? 0;
  const matchesInCurrent = currentScanIntel?.threatMatchesReported ?? 0;

  const errorEntries = providers.filter((p) => p.lastError);

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF]">
              REAL THREAT INTELLIGENCE CONNECTIVITY
            </div>
            <h3 className="font-display text-lg font-bold mt-0.5">
              Provider Health, Quotas &amp; Current Scan Matches
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Zero threat matches on a connected provider indicates a clean check—not a missing source.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={onRefresh}
              disabled={loadingProviders}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:border-[#00D4FF] text-xs font-semibold cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingProviders ? 'animate-spin' : ''}`} />
              Refresh Sources
            </button>
            <button
              type="button"
              onClick={onTestConnections}
              disabled={testingProviders}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] text-xs font-bold cursor-pointer disabled:opacity-50"
            >
              <Wifi className="w-3.5 h-3.5" />
              {testingProviders ? 'Testing APIs...' : 'Test Connection'}
            </button>
          </div>
        </div>

        {/* 5 Separated Metrics (Module 3 Mandatory) */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Total Providers</div>
            <div className="font-mono text-2xl font-bold mt-1">{totalProviders}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Configured APIs</div>
            <div className="font-mono text-2xl font-bold mt-1 text-[#00A3CC] dark:text-[#00D4FF]">
              {configuredProviders}
            </div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Healthy Providers</div>
            <div className="font-mono text-2xl font-bold mt-1 text-emerald-500">
              {healthyProviders}
            </div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Queried This Scan</div>
            <div className="font-mono text-2xl font-bold mt-1 text-[#7957FF]">
              {queriedInCurrent}
            </div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Threat Matches</div>
            <div
              className={`font-mono text-2xl font-bold mt-1 ${
                matchesInCurrent > 0 ? 'text-[#FF4D6D]' : 'text-slate-700 dark:text-slate-200'
              }`}
            >
              {matchesInCurrent}
            </div>
          </div>
        </div>

        {/* Provider Rows */}
        <div className="space-y-3">
          {providers.map((prov) => {
            const scanSrc = currentScanIntel?.sources.find(
              (s) => s.providerKey === prov.providerKey
            );
            const effectiveStatus = scanSrc?.providerStatus ?? prov.status;
            const isExpanded = !!expanded[prov.providerKey];

            return (
              <div
                key={prov.providerKey}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1020] overflow-hidden"
              >
                <div className="p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="w-9 h-9 rounded-lg bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 flex items-center justify-center shrink-0">
                      <ProviderIcon providerKey={prov.providerKey} />
                    </div>
                    <div className="min-w-0">
                      <div className="font-semibold text-sm flex flex-wrap items-center gap-2">
                        <span>{prov.displayName}</span>
                        <span
                          className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold ${statusColors(
                            effectiveStatus
                          )}`}
                        >
                          {effectiveStatus}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                        {prov.configured ? 'Key Configured (Server-Side)' : 'CONFIGURATION REQUIRED'} ·{' '}
                        {prov.quotaInfo}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
                    <div className="text-right">
                      <div className="text-[10px] text-slate-500">Matches</div>
                      <div
                        className={
                          (scanSrc?.detectionsCount ?? 0) > 0
                            ? 'text-[#FF4D6D] font-bold'
                            : 'text-slate-700 dark:text-slate-300'
                        }
                      >
                        {scanSrc?.detectionsCount !== null && scanSrc?.detectionsCount !== undefined
                          ? `${scanSrc.detectionsCount}${
                              scanSrc.totalEngines ? `/${scanSrc.totalEngines}` : ''
                            }`
                          : scanSrc?.lookupStatus === 'checked'
                            ? '0'
                            : '—'}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-[10px] text-slate-500">Latency</div>
                      <div>
                        {scanSrc?.responseTimeMs ?? prov.lastResponseTimeMs ?? '—'}
                        {(scanSrc?.responseTimeMs ?? prov.lastResponseTimeMs) !== null ? 'ms' : ''}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-[10px] text-slate-500">Requests</div>
                      <div>{prov.requestsPerformed}</div>
                    </div>

                    <button
                      type="button"
                      onClick={() =>
                        setExpanded((prev) => ({
                          ...prev,
                          [prov.providerKey]: !prev[prov.providerKey],
                        }))
                      }
                      aria-label={`Toggle details for ${prov.displayName}`}
                      className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 cursor-pointer"
                    >
                      {isExpanded ? (
                        <ChevronUp className="w-4 h-4" />
                      ) : (
                        <ChevronDown className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="px-4 pb-4 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs space-y-2">
                    {scanSrc && (
                      <div className="p-3 rounded-lg bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 space-y-1">
                        <div className="font-semibold">
                          Current Investigation Classification: {scanSrc.classification}
                          {scanSrc.cached ? ' (Cached)' : ''}
                        </div>
                        <div className="text-slate-600 dark:text-slate-400">{scanSrc.detail}</div>
                        {scanSrc.domainReportSummary && (
                          <div className="font-mono text-[11px] text-[#00A3CC] dark:text-[#00D4FF]">
                            {scanSrc.domainReportSummary}
                          </div>
                        )}
                        {scanSrc.ipReportSummary && (
                          <div className="font-mono text-[11px] text-[#7957FF]">
                            {scanSrc.ipReportSummary}
                          </div>
                        )}
                        {scanSrc.detectedEngineNames.length > 0 && (
                          <div className="font-mono text-[11px] text-[#FF4D6D]">
                            Flagged Engines/Tags: {scanSrc.detectedEngineNames.join(', ')}
                          </div>
                        )}
                        {scanSrc.verifiedStatus && (
                          <div className="font-mono text-[11px]">
                            Verification Status: {scanSrc.verifiedStatus.toUpperCase()}
                          </div>
                        )}
                      </div>
                    )}
                    <div className="grid sm:grid-cols-2 gap-2 text-[11px] font-mono text-slate-500">
                      <div>
                        Last Successful Check:{' '}
                        {prov.lastSuccessfulCheck
                          ? new Date(prov.lastSuccessfulCheck).toLocaleString()
                          : 'Never'}
                      </div>
                      <div>Last Error: {prov.lastError ?? 'None'}</div>
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">
                      <strong>Setup:</strong> {prov.configurationInstructions}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Diagnostics / Error Log Drawer */}
        <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-xs">
          <button
            type="button"
            onClick={() => setShowErrorLogs((s) => !s)}
            className="text-slate-500 hover:text-[#00D4FF] font-mono cursor-pointer"
          >
            {showErrorLogs
              ? 'Hide Connection Diagnostics & Error Logs ▲'
              : `View Connection Diagnostics & Error Logs (${errorEntries.length}) ▼`}
          </button>
        </div>

        {showErrorLogs && (
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-1.5 font-mono text-[11px]">
            {errorEntries.length === 0 ? (
              <div className="text-emerald-500">No active provider errors logged.</div>
            ) : (
              errorEntries.map((errProv) => (
                <div key={errProv.providerKey} className="flex items-start gap-2 text-slate-600 dark:text-slate-300">
                  {errProv.status === 'NOT CONFIGURED' ? (
                    <AlertTriangle className="w-3.5 h-3.5 text-[#FFB020] shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 text-[#FF4D6D] shrink-0 mt-0.5" />
                  )}
                  <span>
                    <strong>[{errProv.providerKey}]</strong> ({errProv.status}): {errProv.lastError}
                  </span>
                </div>
              ))
            )}
          </div>
        )}
      </div>

      {/* Dedicated Administrator API Configuration Section */}
      {showConfigDetails && (
        <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center gap-2 text-xs font-mono uppercase text-[#7957FF]">
            <KeyRound className="w-4 h-4" />
            ADMINISTRATOR SERVER SECRET CONFIGURATION
          </div>
          <h3 className="font-display font-bold text-lg">
            Threat Intelligence Environment Variables
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            For security, threat intelligence credentials are stored strictly in server-side secrets
            (AI Studio Secrets, local <code className="font-mono">.env</code>, or Netlify Environment
            Variables) and are never sent to browser JavaScript or public database tables.
          </p>

          <div className="space-y-3">
            {providers.map((prov) => (
              <div
                key={`cfg-${prov.providerKey}`}
                className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1">
                  <div className="font-mono text-xs font-bold text-slate-900 dark:text-[#F5F7FF]">
                    {prov.envVarName}
                  </div>
                  <div className="text-xs text-slate-600 dark:text-slate-400">
                    {prov.configurationInstructions}
                  </div>
                </div>
                <div className="shrink-0">
                  {prov.configured ? (
                    <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-500 font-mono text-xs font-semibold">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      {prov.status}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#FFB020]/10 border border-[#FFB020]/30 text-[#FFB020] font-mono text-xs font-semibold">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      CONFIGURATION REQUIRED
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
