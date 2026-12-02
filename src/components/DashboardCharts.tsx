import React, { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe,
  HelpCircle,
  Lock,
  Route,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { PhishScanRecord, ThreatIntelSourceResult } from '../types/phishing.ts';

interface DashboardChartsProps {
  scan: PhishScanRecord;
  recentScans: PhishScanRecord[];
}

export function verdictBadgeStyle(verdict: string): string {
  switch (verdict) {
    case 'CONFIRMED PHISHING MATCH':
    case 'KNOWN MALWARE URL':
      return 'text-[#FF4D6D] bg-[#FF4D6D]/10 border-[#FF4D6D]/40';
    case 'HIGH-RISK / STRONGLY SUSPICIOUS':
      return 'text-orange-400 bg-orange-500/10 border-orange-500/40';
    case 'SUSPICIOUS':
      return 'text-[#FFB020] bg-[#FFB020]/10 border-[#FFB020]/40';
    case 'LOW OBSERVED RISK':
      return 'text-emerald-500 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/40';
    default:
      return 'text-slate-400 bg-slate-500/10 border-slate-500/40';
  }
}

export function scoreColorHex(score: number): string {
  if (score >= 80) return '#FF4D6D';
  if (score >= 60) return '#F97316';
  if (score >= 40) return '#FFB020';
  if (score >= 20) return '#00D4FF';
  return '#10B981';
}

function ThreatStatusLabel({ source }: { source: ThreatIntelSourceResult }) {
  const clsMap: Record<ThreatIntelSourceResult['classification'], string> = {
    'Confirmed phishing match': 'text-[#FF4D6D]',
    'Known malware distribution': 'text-[#FF4D6D]',
    'Suspicious reputation indicator': 'text-[#FFB020]',
    'Unverified community report': 'text-[#FFB020]',
    'No known threat match': 'text-emerald-500 dark:text-emerald-400',
    'Not checked or unavailable': 'text-slate-500 dark:text-slate-400',
  };
  return (
    <span className={`font-semibold text-xs ${clsMap[source.classification]}`}>
      {source.classification}
    </span>
  );
}

export function DashboardCharts({ scan, recentScans }: DashboardChartsProps) {
  const [expandedIndicatorIds, setExpandedIndicatorIds] = useState<Record<string, boolean>>({});

  const toggleIndicator = (id: string) => {
    setExpandedIndicatorIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const score = scan.riskScore;
  const ringColor = scoreColorHex(score);
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (score / 100) * circumference;

  const breakdownChartData = scan.riskBreakdownJson.contributions.map((c) => ({
    name: c.category,
    points: c.points,
    maxPoints: c.maxPoints,
    rule: c.rule,
    severity: c.severity,
  }));

  const historyChartData = [...recentScans]
    .slice(0, 12)
    .reverse()
    .map((s) => ({
      code: s.scanCode.replace(/^(SCN|PRV)-\d{4}-/, ''),
      domain: s.domain.slice(0, 18),
      riskScore: s.riskScore,
    }));

  const domainIntel = scan.domainIntelJson;
  const inspection = scan.inspectionJson;

  return (
    <div className="space-y-6">
      {/* Row 1: Risk Gauge + Weighted Contribution Chart + Risk History Trend */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-slate-500 dark:text-slate-400">
                RISK ASSESSMENT GAUGE
              </div>
              <h3 className="font-display font-bold text-lg mt-0.5">{scan.riskCategory}</h3>
            </div>
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
              Coverage: {scan.confidencePercent}%
            </span>
          </div>

          <div className="my-5 flex items-center justify-center">
            <div className="relative w-36 h-36 flex items-center justify-center">
              <svg className="w-36 h-36 -rotate-90" viewBox="0 0 140 140">
                <circle
                  cx="70"
                  cy="70"
                  r={radius}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="12"
                  className="text-slate-200 dark:text-slate-800"
                />
                <circle
                  cx="70"
                  cy="70"
                  r={radius}
                  fill="none"
                  stroke={ringColor}
                  strokeWidth="12"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="font-mono text-3xl font-bold" style={{ color: ringColor }}>
                  {score}
                </span>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">/ 100</span>
              </div>
            </div>
          </div>

          <div className="space-y-2 text-xs">
            <div className={`px-3 py-2 rounded-lg border font-bold text-center ${verdictBadgeStyle(scan.verdict)}`}>
              {scan.verdict}
            </div>
            <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
              {scan.riskBreakdownJson.recommendedAction}
            </p>
          </div>
        </div>

        <div className="lg:col-span-4 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 flex flex-col">
          <div className="mb-3">
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-slate-500 dark:text-slate-400">
              DEDUPLICATED EVIDENCE WEIGHTS
            </div>
            <h3 className="font-display font-bold text-lg mt-0.5">Scoring Breakdown</h3>
          </div>
          {breakdownChartData.length > 0 ? (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={breakdownChartData} layout="vertical" margin={{ left: 10, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis type="number" domain={[-20, 70]} tick={{ fontSize: 11, fill: '#94A3B8' }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={110}
                    tick={{ fontSize: 11, fill: '#94A3B8' }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1020',
                      border: '1px solid #1E293B',
                      borderRadius: '8px',
                      color: '#F5F7FF',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="points" radius={[0, 6, 6, 0]}>
                    {breakdownChartData.map((entry, idx) => (
                      <Cell
                        key={`bar-${idx}`}
                        fill={
                          entry.points < 0
                            ? '#10B981'
                            : entry.points >= 25
                              ? '#FF4D6D'
                              : entry.points >= 12
                                ? '#FFB020'
                                : '#00D4FF'
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
              Zero risk adjustments triggered across completed checks.
            </div>
          )}
          <div className="mt-2 space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
            {scan.riskBreakdownJson.contributions.map((c) => (
              <div key={c.id} className="flex items-center justify-between gap-2">
                <span className="truncate" title={c.deduplicatedFrom ?? c.explanation}>
                  {c.rule}
                </span>
                <span className="font-mono font-semibold shrink-0">
                  {c.points >= 0 ? `+${c.points}` : c.points}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-4 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 flex flex-col">
          <div className="mb-3">
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-slate-500 dark:text-slate-400">
              TELEMETRY TIMELINE
            </div>
            <h3 className="font-display font-bold text-lg mt-0.5">Recent Scan Risk Trend</h3>
          </div>
          {historyChartData.length >= 2 ? (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={historyChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="riskTrendGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00D4FF" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#7957FF" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="domain" tick={{ fontSize: 10, fill: '#94A3B8' }} />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: '#94A3B8' }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1020',
                      border: '1px solid #1E293B',
                      borderRadius: '8px',
                      color: '#F5F7FF',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="riskScore"
                    stroke="#00D4FF"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#riskTrendGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400 text-center px-4">
              Run 2 or more scans to plot historical risk score trends across your workspace.
            </div>
          )}
          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400 flex items-center justify-between">
            <span>URL SHA-256</span>
            <span title={scan.urlSha256}>{scan.urlSha256.slice(0, 18)}…</span>
          </div>
        </div>
      </div>

      {/* Row 2: Threat Intelligence Results + Domain & AbuseIPDB + Redirect Chain */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF]">
                THREAT INTELLIGENCE CORRELATION
              </div>
              <h3 className="font-display font-bold text-lg mt-0.5">
                {scan.threatIntelJson.queriedInCurrentScan}/{scan.threatIntelJson.totalProviders} Queried ·{' '}
                {scan.threatIntelJson.threatMatchesReported} Match(es)
              </h3>
            </div>
            <ShieldAlert className="w-5 h-5 text-[#7957FF]" />
          </div>

          {scan.threatIntelJson.conflictingSignals.length > 0 && (
            <div className="p-3 rounded-xl bg-[#FFB020]/10 border border-[#FFB020]/40 text-xs text-[#FFB020]">
              {scan.threatIntelJson.conflictingSignals.join(' ')}
            </div>
          )}

          <div className="space-y-2.5">
            {scan.threatIntelJson.sources.map((src) => (
              <div
                key={src.source}
                className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm">{src.source}</span>
                  <ThreatStatusLabel source={src} />
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400">{src.detail}</div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 pt-1">
                  <span>
                    Status: {src.providerStatus}
                    {src.detectionsCount !== null && src.totalEngines !== null
                      ? ` · ${src.detectionsCount}/${src.totalEngines}`
                      : ''}
                  </span>
                  <span>{src.responseTimeMs !== null ? `${src.responseTimeMs}ms` : 'N/A'}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-4 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF] dark:text-[#00D4FF]">
                DOMAIN, TLS &amp; IP REPUTATION
              </div>
              <h3 className="font-display font-bold text-lg mt-0.5 truncate max-w-[230px]">
                {domainIntel.registrableDomain}
              </h3>
            </div>
            <Globe className="w-5 h-5 text-[#00D4FF]" />
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">Registered Date (RDAP)</div>
              <div className="font-mono font-semibold mt-1">
                {domainIntel.registeredAt
                  ? `${domainIntel.registeredAt.slice(0, 10)} (${domainIntel.domainAgeDays ?? '?'}d)`
                  : 'Unavailable'}
              </div>
            </div>
            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">TLS Issued Date</div>
              <div className="font-mono font-semibold mt-1">
                {domainIntel.tlsValidFrom ? domainIntel.tlsValidFrom.slice(0, 16) : 'Unavailable'}
              </div>
            </div>
            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">TLS Status</div>
              <div className="font-mono font-semibold mt-1 flex items-center gap-1">
                <Lock className="w-3.5 h-3.5 text-[#00D4FF]" />
                {domainIntel.tlsStatus === 'valid'
                  ? `Valid (${domainIntel.tlsDaysRemaining ?? '?'}d)`
                  : domainIntel.tlsStatus === 'invalid'
                    ? 'Invalid'
                    : 'Unavailable'}
              </div>
            </div>
            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">AbuseIPDB ({domainIntel.resolvedPublicIp ?? 'No IP'})</div>
              <div className="font-mono font-semibold mt-1">
                {domainIntel.abuseIpDb.abuseConfidenceScore !== null
                  ? `${domainIntel.abuseIpDb.abuseConfidenceScore}% (${domainIntel.abuseIpDb.totalReports ?? 0} rpts)`
                  : domainIntel.abuseIpDb.lookupStatus === 'skipped_private_ip'
                    ? 'Private IP Excluded'
                    : 'Unavailable'}
              </div>
            </div>
          </div>

          <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
            <div>Registrar: {domainIntel.registrar ?? 'Unavailable'}</div>
            <div>A: {domainIntel.aRecords.join(', ') || 'None'}</div>
            <div>NS: {domainIntel.nameservers.slice(0, 2).join(', ') || 'Unavailable'}</div>
            <div>SPF TXT: {domainIntel.dnsStatus === 'available' ? (domainIntel.txtHasSpf ? 'Present' : 'Not detected') : 'Unavailable'}</div>
            {domainIntel.abuseIpDb.isp && (
              <div>
                ISP/Country: {domainIntel.abuseIpDb.isp} ({domainIntel.abuseIpDb.countryCode ?? 'N/A'})
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-3 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF]">
                BEHAVIOUR &amp; REDIRECTS
              </div>
              <h3 className="font-display font-bold text-lg mt-0.5">
                {inspection.redirectChain.length} Hop(s)
              </h3>
            </div>
            <Route className="w-5 h-5 text-[#00D4FF]" />
          </div>

          {inspection.status === 'inspected' && inspection.redirectChain.length > 0 ? (
            <div className="space-y-2.5 max-h-60 overflow-y-auto pr-1">
              {inspection.redirectChain.map((hop) => (
                <div
                  key={`${hop.step}-${hop.url}`}
                  className={`p-3 rounded-xl border text-xs ${
                    hop.domainChanged
                      ? 'border-[#FFB020]/50 bg-[#FFB020]/10'
                      : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1020]'
                  }`}
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span>Hop {hop.step} · HTTP {hop.statusCode}</span>
                    <span>{hop.latencyMs}ms</span>
                  </div>
                  <div className="font-semibold mt-1 truncate" title={hop.url}>
                    {hop.domain}
                  </div>
                  {hop.domainChanged && (
                    <div className="text-[11px] text-[#FFB020] font-medium mt-0.5">
                      Domain transition detected
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
              {inspection.status === 'blocked_ssrf'
                ? 'Blocked by SSRF policy: target resolved to private/loopback network space.'
                : inspection.reasonIfUnavailable || 'Live HTTP inspection unavailable.'}
            </div>
          )}

          {inspection.status === 'inspected' && (
            <div className="text-[11px] space-y-1 pt-2 border-t border-slate-100 dark:border-slate-800 text-slate-600 dark:text-slate-400">
              <div>
                Password field:{' '}
                <strong className={inspection.hasPasswordField ? 'text-[#FFB020]' : ''}>
                  {inspection.hasPasswordField ? 'Detected' : 'Not detected'}
                </strong>
              </div>
              {inspection.externalFormActionDomain && (
                <div className="text-[#FF4D6D] font-semibold">
                  External form target: {inspection.externalFormActionDomain}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Row 3: Supporting vs Contradictory Indicators & AI Synthesis */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF] dark:text-[#00D4FF]">
              MULTI-LAYER DETECTION FINDINGS
            </div>
            <h3 className="font-display font-bold text-lg mt-0.5">
              Technical Indicators ({scan.urlAnalysisJson.indicators.length})
            </h3>
          </div>

          {scan.urlAnalysisJson.indicators.length === 0 ? (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center gap-3 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <span>No lexical obfuscation, typosquatting, or homograph indicators detected.</span>
            </div>
          ) : (
            <div className="space-y-2.5">
              {scan.urlAnalysisJson.indicators.map((ind) => {
                const open = !!expandedIndicatorIds[ind.id];
                const sevColor =
                  ind.polarity === 'negative_evidence'
                    ? 'text-emerald-500'
                    : ind.severity === 'critical' || ind.severity === 'high'
                      ? 'text-[#FF4D6D]'
                      : ind.severity === 'medium'
                        ? 'text-[#FFB020]'
                        : 'text-[#00D4FF]';
                return (
                  <div
                    key={ind.id}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1020]"
                  >
                    <button
                      type="button"
                      onClick={() => toggleIndicator(ind.id)}
                      className="w-full px-4 py-3 flex items-center justify-between gap-3 text-left cursor-pointer"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        {ind.polarity === 'negative_evidence' ? (
                          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-500" />
                        ) : (
                          <AlertCircle className={`w-4 h-4 shrink-0 ${sevColor}`} />
                        )}
                        <span className="font-semibold text-sm truncate">{ind.title}</span>
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        <span className="font-mono text-[10px] text-slate-500 hidden sm:inline">
                          {ind.layer}
                        </span>
                        <span className={`font-mono text-[11px] uppercase ${sevColor}`}>
                          {ind.polarity === 'negative_evidence' ? 'mitigating' : ind.severity}
                        </span>
                        {open ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                      </div>
                    </button>
                    {open && (
                      <div className="px-4 pb-3 pt-1 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 space-y-1">
                        <p>{ind.description}</p>
                        <div className="font-mono text-[11px] text-slate-500">
                          Source: {ind.source} · Group: {ind.evidenceGroup}
                          {ind.matchedValue ? ` · Value: ${ind.matchedValue}` : ''}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          <div className="grid sm:grid-cols-2 gap-4 pt-2">
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="text-xs font-semibold flex items-center gap-1.5 text-emerald-500">
                <ShieldCheck className="w-4 h-4" />
                Contradictory / Mitigating Signals
              </div>
              <ul className="text-[11px] text-slate-600 dark:text-slate-400 space-y-1 list-disc pl-4">
                {scan.riskBreakdownJson.contradictoryEvidenceList.length > 0 ? (
                  scan.riskBreakdownJson.contradictoryEvidenceList.map((obs, i) => (
                    <li key={i}>{obs}</li>
                  ))
                ) : (
                  <li>No contradictory clean signals observed.</li>
                )}
              </ul>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="text-xs font-semibold flex items-center gap-1.5 text-[#FFB020]">
                <HelpCircle className="w-4 h-4" />
                Missing / Unavailable Checks
              </div>
              <ul className="text-[11px] text-slate-600 dark:text-slate-400 space-y-1 list-disc pl-4">
                {scan.riskBreakdownJson.missingInformation.length > 0 ? (
                  scan.riskBreakdownJson.missingInformation.map((miss, i) => (
                    <li key={i}>{miss}</li>
                  ))
                ) : (
                  <li>All core technical layers completed.</li>
                )}
              </ul>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF]">
                AI ANALYTICAL SYNTHESIS ({scan.aiSummaryJson.model})
              </div>
              <h3 className="font-display font-bold text-lg mt-0.5">
                Telemetry Interpretation
              </h3>
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              {scan.aiSummaryJson.status === 'available' ? 'Live Model' : 'Rule Engine'}
            </span>
          </div>

          <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
            {scan.aiSummaryJson.summary}
          </p>

          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <div>
              <span className="font-semibold text-slate-900 dark:text-white">Impersonation Cues: </span>
              <span className="text-slate-600 dark:text-slate-400">
                {scan.aiSummaryJson.impersonationAssessment}
              </span>
            </div>
            <div>
              <span className="font-semibold text-slate-900 dark:text-white">Signal Correlation: </span>
              <span className="text-slate-600 dark:text-slate-400">
                {scan.aiSummaryJson.indicatorRelationships}
              </span>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 dark:text-slate-400 border-t border-slate-100 dark:border-slate-800 pt-3">
            AI synthesis explains extracted evidence and never manufactures indicators or guarantees safety.
          </div>
        </div>
      </div>
    </div>
  );
}
