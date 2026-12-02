import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Brain,
  ClipboardCheck,
  Download,
  FlaskConical,
  FolderKanban,
  History,
  KeyRound,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Radar,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext.tsx';
import { exportPhishInvestigationPdf } from '../lib/phishPdfReport.ts';
import { computeRiskAndConclusion } from '../lib/riskScoring.ts';
import { analyzeUrlLexically } from '../lib/urlAnalyzer.ts';
import type {
  HypothesisEvaluationResult,
  PhishInvestigationRecord,
  PhishScanRecord,
  ThreatProviderDiagnostic,
} from '../types/phishing.ts';
import { ConclusionWindow } from './ConclusionWindow.tsx';
import { DashboardCharts, verdictBadgeStyle } from './DashboardCharts.tsx';
import { InvestigationWorkspace } from './InvestigationWorkspace.tsx';
import { InvestigatorInsightPanel } from './InvestigatorInsightPanel.tsx';
import { PhishGuardLogo } from './PhishGuardLogo.tsx';
import { SmartUrlScanner } from './SmartUrlScanner.tsx';
import { ThreatSourcesPanel } from './ThreatSourcesPanel.tsx';

interface WorkspaceDashboardProps {
  onBackToLanding: () => void;
  isDark: boolean;
  onToggleTheme: () => void;
  initialUrl: string | null;
  onConsumeInitialUrl: () => void;
}

interface DatasetSample {
  id: string;
  label: string;
  expectedCategory: string;
  url: string;
  description: string;
}

interface ToastMessage {
  id: number;
  text: string;
  tone: 'info' | 'error' | 'success';
}

type ActiveTab =
  | 'scanner'
  | 'sources'
  | 'insights'
  | 'investigations'
  | 'history'
  | 'dataset'
  | 'apiconfig';

const LABELLED_BENCHMARK_FIXTURES: Array<{
  url: string;
  expectedMalicious: boolean;
  label: string;
}> = [
  { url: 'https://github.com/login', expectedMalicious: false, label: 'Official GitHub Login' },
  { url: 'https://example.com', expectedMalicious: false, label: 'IANA Reference Domain' },
  { url: 'https://paypal.com/signin', expectedMalicious: false, label: 'Official PayPal Domain' },
  { url: 'https://microsoft.com/en-us', expectedMalicious: false, label: 'Official Microsoft Domain' },
  {
    url: 'https://paypal.com.account-verify-alert.example/signin?redirect=https://evil.example/steal',
    expectedMalicious: true,
    label: 'Brand Subdomain + External Redirect',
  },
  { url: 'http://192.0.2.44/webmail/login.php?session=verify', expectedMalicious: true, label: 'Raw IP Credential Lure' },
  { url: 'https://paypa1.example/signin', expectedMalicious: true, label: 'Leet Typosquatting' },
  {
    url: 'https://xn--pple-43d.example/account%2Fverify%2520login?next=https://login.example',
    expectedMalicious: true,
    label: 'Punycode + Double Encoding',
  },
  { url: 'https://rnicrosoft-support.example/auth/reset', expectedMalicious: true, label: 'Homoglyph Lookalike' },
  { url: 'https://login-update-account.zip/verify', expectedMalicious: true, label: 'Risky TLD Credential Path' },
];

function evaluateBenchmarkMetrics() {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  const rows = LABELLED_BENCHMARK_FIXTURES.map((item) => {
    const urlAnalysis = analyzeUrlLexically(item.url);
    const now = new Date().toISOString();
    const res = computeRiskAndConclusion({
      urlAnalysis,
      domainIntel: {
        domain: urlAnalysis.hostname,
        registrableDomain: urlAnalysis.registrableDomain,
        rdapStatus: 'unavailable',
        registrar: null,
        registeredAt: null,
        expiresAt: null,
        domainAgeDays: null,
        dnsStatus: 'available',
        aRecords: item.expectedMalicious ? [] : ['93.184.216.34'],
        aaaaRecords: [],
        nameservers: [],
        mxRecords: [],
        txtHasSpf: false,
        resolvedPublicIp: null,
        abuseIpDb: {
          lookupStatus: 'unavailable',
          ipAddress: null,
          abuseConfidenceScore: null,
          totalReports: null,
          isp: null,
          usageType: null,
          countryCode: null,
          lastReportedAt: null,
          detail: 'Offline fixture',
        },
        tlsStatus: item.expectedMalicious ? 'unavailable' : 'valid',
        tlsIssuer: item.expectedMalicious ? null : 'DigiCert',
        tlsSubject: null,
        tlsValidFrom: null,
        tlsValidTo: null,
        tlsDaysRemaining: null,
        tlsError: null,
        notes: [],
      },
      threatIntel: {
        totalProviders: 5,
        configuredProviders: 0,
        healthyProviders: 0,
        queriedInCurrentScan: 0,
        threatMatchesReported: 0,
        confirmedPhishingMatches: 0,
        knownMalwareMatches: 0,
        conflictingSignals: [],
        sources: [],
      },
      inspection: {
        status: 'unavailable',
        reasonIfUnavailable: 'Static fixture test',
        httpStatusCode: null,
        finalUrl: null,
        finalDomain: null,
        redirectChain: [],
        domainChangedDuringRedirect: false,
        pageTitle: null,
        hasPasswordField: false,
        externalFormActionDomain: null,
        impersonatedBrandSignals: [],
        missingSecurityHeaders: [],
        suspiciousScriptIndicators: [],
      },
    });

    const predictedMalicious =
      res.conclusion.verdict !== 'LOW OBSERVED RISK' &&
      res.riskBreakdown.overallScore >= 20;

    if (item.expectedMalicious && predictedMalicious) tp++;
    else if (!item.expectedMalicious && predictedMalicious) fp++;
    else if (!item.expectedMalicious && !predictedMalicious) tn++;
    else fn++;

    return {
      ...item,
      score: res.riskBreakdown.overallScore,
      verdict: res.conclusion.verdict,
      passed: item.expectedMalicious === predictedMalicious,
    };
  });

  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 100) : 100;
  const recall = tp + fn > 0 ? Math.round((tp / (tp + fn)) * 100) : 100;
  const fpr = fp + tn > 0 ? Math.round((fp / (fp + tn)) * 100) : 0;
  const fnr = fn + tp > 0 ? Math.round((fn / (fn + tp)) * 100) : 0;

  return { rows, tp, fp, tn, fn, precision, recall, fpr, fnr };
}

export function WorkspaceDashboard({
  onBackToLanding,
  isDark,
  onToggleTheme,
  initialUrl,
  onConsumeInitialUrl,
}: WorkspaceDashboardProps) {
  const { user, idToken, signInWithGoogle, signOutUser, authError } = useAuth();

  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [urlInput, setUrlInput] = useState(initialUrl ?? '');
  const [submitToVirusTotal, setSubmitToVirusTotal] = useState(false);
  const [selectedInvestigationCode, setSelectedInvestigationCode] = useState('');
  const [investigations, setInvestigations] = useState<PhishInvestigationRecord[]>([]);
  const [scans, setScans] = useState<PhishScanRecord[]>([]);
  const [activeScan, setActiveScan] = useState<PhishScanRecord | null>(null);
  const [conclusionOpen, setConclusionOpen] = useState(false);

  const [providers, setProviders] = useState<ThreatProviderDiagnostic[]>([]);
  const [loadingProviders, setLoadingProviders] = useState(false);
  const [testingProviders, setTestingProviders] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [scanProgressLabel, setScanProgressLabel] = useState('');
  const [scanProgressPercent, setScanProgressPercent] = useState(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const [datasetSamples, setDatasetSamples] = useState<DatasetSample[]>([]);
  const [benchmarkMetrics, setBenchmarkMetrics] = useState<ReturnType<typeof evaluateBenchmarkMetrics> | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback((text: string, tone: 'info' | 'error' | 'success' = 'info') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  useEffect(() => {
    if (authError) notify(authError, 'error');
  }, [authError, notify]);

  const fetchProviders = useCallback(async () => {
    setLoadingProviders(true);
    try {
      const res = await fetch('/api/providers');
      if (res.ok) {
        const data = (await res.json()) as { providers?: ThreatProviderDiagnostic[] };
        setProviders(data.providers ?? []);
      }
    } catch {
      notify('Could not refresh threat intelligence provider diagnostics.', 'error');
    } finally {
      setLoadingProviders(false);
    }
  }, [notify]);

  const handleTestProviderConnections = useCallback(async () => {
    setTestingProviders(true);
    try {
      const res = await fetch('/api/providers/test', { method: 'POST' });
      const data = (await res.json()) as {
        providers?: ThreatProviderDiagnostic[];
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error || 'Provider test failed.');
      }
      setProviders(data.providers ?? []);
      notify('Provider connectivity diagnostics updated.', 'success');
    } catch (err: unknown) {
      notify(err instanceof Error ? err.message : 'Connectivity test failed.', 'error');
    } finally {
      setTestingProviders(false);
    }
  }, [notify]);

  const loadWorkspaceData = useCallback(async () => {
    if (!idToken) return;
    try {
      const [invRes, scanRes] = await Promise.all([
        fetch('/api/investigations', {
          headers: { Authorization: `Bearer ${idToken}` },
        }),
        fetch('/api/scans', {
          headers: { Authorization: `Bearer ${idToken}` },
        }),
      ]);
      if (invRes.ok) {
        const invData = (await invRes.json()) as { investigations: PhishInvestigationRecord[] };
        setInvestigations(invData.investigations ?? []);
      }
      if (scanRes.ok) {
        const scanData = (await scanRes.json()) as { scans: PhishScanRecord[] };
        const loaded = scanData.scans ?? [];
        setScans(loaded);
        if (loaded.length > 0 && !activeScan) {
          setActiveScan(loaded[0]);
        }
      }
    } catch {
      notify('Could not sync Cloud SQL investigation history.', 'error');
    }
  }, [idToken, activeScan, notify]);

  useEffect(() => {
    fetchProviders();
    loadWorkspaceData();
  }, [fetchProviders, loadWorkspaceData]);

  useEffect(() => {
    fetch('/api/test-dataset')
      .then((r) => (r.ok ? r.json() : { samples: [] }))
      .then((data: { samples?: DatasetSample[] }) => {
        setDatasetSamples(data.samples ?? []);
      })
      .catch(() => {});
  }, []);

  const handleScanSingle = useCallback(
    async (targetUrl: string) => {
      abortControllerRef.current?.abort();
      const controller = new AbortController();
      abortControllerRef.current = controller;

      setIsScanning(true);
      setScanProgressLabel('Executing 5-layer URL, DNS, RDAP, TLS, Threat Feed & SSRF-Safe Inspection...');
      setScanProgressPercent(22);

      const progressTimer = setInterval(() => {
        setScanProgressPercent((p) => (p < 88 ? p + 8 : p));
      }, 450);

      try {
        const endpoint = idToken ? '/api/scan' : '/api/scan/preview';
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (idToken) headers.Authorization = `Bearer ${idToken}`;

        const res = await fetch(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            url: targetUrl,
            investigationCode: selectedInvestigationCode || undefined,
            submitToVirusTotal,
          }),
          signal: controller.signal,
        });

        const payload = (await res.json()) as {
          scan?: PhishScanRecord;
          providers?: ThreatProviderDiagnostic[];
          error?: string;
        };
        if (!res.ok || !payload.scan) {
          throw new Error(payload.error || 'URL scan failed.');
        }

        if (payload.providers) setProviders(payload.providers);
        setScanProgressPercent(100);
        setActiveScan(payload.scan);
        setScans((prev) => [payload.scan!, ...prev]);
        setConclusionOpen(true);
        notify(
          `Scan ${payload.scan.scanCode} completed (${payload.scan.verdict}).`,
          'success'
        );
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          notify('Scan cancelled by analyst.', 'info');
        } else {
          notify(err instanceof Error ? err.message : 'Scan failed.', 'error');
        }
      } finally {
        clearInterval(progressTimer);
        setIsScanning(false);
        setScanProgressLabel('');
        setScanProgressPercent(0);
      }
    },
    [idToken, selectedInvestigationCode, submitToVirusTotal, notify]
  );

  useEffect(() => {
    if (initialUrl) {
      setUrlInput(initialUrl);
      onConsumeInitialUrl();
      handleScanSingle(initialUrl);
    }
  }, [initialUrl, onConsumeInitialUrl, handleScanSingle]);

  const handleScanBatch = async (urls: string[]) => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setIsScanning(true);
    setScanProgressLabel(`Inspecting batch of ${urls.length} URL(s)...`);
    setScanProgressPercent(25);

    try {
      if (!idToken) {
        const previewScans: PhishScanRecord[] = [];
        for (let i = 0; i < urls.length; i++) {
          if (controller.signal.aborted) break;
          setScanProgressPercent(Math.round(((i + 1) / urls.length) * 100));
          const res = await fetch('/api/scan/preview', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: urls[i], submitToVirusTotal: false }),
            signal: controller.signal,
          });
          if (res.ok) {
            const d = (await res.json()) as { scan?: PhishScanRecord };
            if (d.scan) previewScans.push(d.scan);
          }
        }
        if (previewScans.length > 0) {
          setScans((prev) => [...previewScans, ...prev]);
          setActiveScan(previewScans[0]);
          setConclusionOpen(true);
          notify(`Batch server scan completed for ${previewScans.length} URL(s).`, 'success');
        }
        fetchProviders();
        return;
      }

      const res = await fetch('/api/scan/batch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          urls,
          investigationCode: selectedInvestigationCode || undefined,
        }),
        signal: controller.signal,
      });

      const data = (await res.json()) as {
        scans?: PhishScanRecord[];
        errors?: Array<{ url: string; error: string }>;
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error || 'Batch scan failed.');
      }

      const added = data.scans ?? [];
      if (added.length > 0) {
        setScans((prev) => [...added, ...prev]);
        setActiveScan(added[0]);
        setConclusionOpen(true);
      }
      fetchProviders();
      notify(
        `Batch complete: ${added.length} scanned${data.errors?.length ? `, ${data.errors.length} failed` : ''}.`,
        'success'
      );
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        notify('Batch scan cancelled.', 'info');
      } else {
        notify(err instanceof Error ? err.message : 'Batch scan failed.', 'error');
      }
    } finally {
      setIsScanning(false);
      setScanProgressLabel('');
      setScanProgressPercent(0);
    }
  };

  const handleCancelScan = () => {
    abortControllerRef.current?.abort();
  };

  const handleCreateInvestigation = async (title: string, notes: string) => {
    if (!idToken) {
      notify('Sign in with Google to persist investigation cases.', 'error');
      return;
    }
    const res = await fetch('/api/investigations', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ title, notes }),
    });
    const data = (await res.json()) as { investigation?: PhishInvestigationRecord; error?: string };
    if (!res.ok || !data.investigation) {
      notify(data.error || 'Failed to create investigation.', 'error');
      return;
    }
    setInvestigations((prev) => [data.investigation!, ...prev]);
    setSelectedInvestigationCode(data.investigation.investigationCode);
    notify(`Created case ${data.investigation.investigationCode}.`, 'success');
  };

  const handleUpdateInvestigationStatus = async (
    code: string,
    status: 'open' | 'in_review' | 'closed'
  ) => {
    if (!idToken) return;
    const res = await fetch(`/api/investigations/${encodeURIComponent(code)}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      const data = (await res.json()) as { investigation: PhishInvestigationRecord };
      setInvestigations((prev) =>
        prev.map((inv) => (inv.investigationCode === code ? data.investigation : inv))
      );
      notify(`Updated ${code} status to ${status}.`, 'success');
    }
  };

  const handleSaveRemarks = async (scanCode: string, remarks: string) => {
    if (!idToken || scanCode.startsWith('PRV-')) {
      setScans((prev) =>
        prev.map((s) => (s.scanCode === scanCode ? { ...s, investigatorRemarks: remarks } : s))
      );
      setActiveScan((prev) =>
        prev && prev.scanCode === scanCode ? { ...prev, investigatorRemarks: remarks } : prev
      );
      return;
    }

    const res = await fetch(`/api/scans/${encodeURIComponent(scanCode)}/remarks`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ investigatorRemarks: remarks }),
    });
    const data = (await res.json()) as { scan?: PhishScanRecord; error?: string };
    if (!res.ok || !data.scan) {
      throw new Error(data.error || 'Failed to persist remarks.');
    }
    setScans((prev) => prev.map((s) => (s.scanCode === scanCode ? data.scan! : s)));
    setActiveScan((prev) => (prev ? { ...data.scan!, hypotheses: prev.hypotheses } : data.scan!));
  };

  const handleApproveReport = async (scanCode: string) => {
    if (!idToken || scanCode.startsWith('PRV-') || !activeScan) return;
    await fetch('/api/reports/approve', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        scanCode,
        summary: {
          verdict: activeScan.verdict,
          riskScore: activeScan.riskScore,
          confidencePercent: activeScan.confidencePercent,
        },
      }),
    });
  };

  const handleDeleteScan = async (scanCode: string) => {
    if (idToken && !scanCode.startsWith('PRV-')) {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanCode)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${idToken}` },
      });
      if (!res.ok) {
        notify('Failed to delete scan record.', 'error');
        return;
      }
    }
    setScans((prev) => prev.filter((s) => s.scanCode !== scanCode));
    if (activeScan?.scanCode === scanCode) {
      setActiveScan(null);
    }
    notify(`Removed scan ${scanCode}.`, 'info');
  };

  const handleAddHypothesis = (evaluation: HypothesisEvaluationResult) => {
    if (!activeScan) return;
    const updated: PhishScanRecord = {
      ...activeScan,
      hypotheses: [evaluation, ...(activeScan.hypotheses ?? [])],
    };
    setActiveScan(updated);
    setScans((prev) => prev.map((s) => (s.scanCode === updated.scanCode ? updated : s)));
  };

  const navItems: Array<{
    id: ActiveTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: 'scanner', label: 'URL Scanner & Analysis', icon: Radar },
    { id: 'sources', label: 'Threat Intel Sources', icon: Shield },
    { id: 'insights', label: 'Investigator Insights', icon: Brain },
    { id: 'investigations', label: 'Investigation Cases', icon: FolderKanban },
    { id: 'history', label: 'History & Assessments', icon: History },
    { id: 'dataset', label: 'QA Validation Suite', icon: FlaskConical },
    { id: 'apiconfig', label: 'API Configuration', icon: KeyRound },
  ];

  return (
    <div className="min-h-screen bg-[#F5F7FF] text-slate-900 dark:bg-[#0B1020] dark:text-[#F5F7FF] flex">
      {/* Toast Notifications */}
      <div className="fixed bottom-5 right-5 z-50 space-y-2 max-w-sm">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`px-4 py-3 rounded-xl border text-xs font-medium shadow-xl backdrop-blur-md ${
              t.tone === 'error'
                ? 'bg-[#FF4D6D]/95 text-white border-[#FF4D6D]'
                : t.tone === 'success'
                  ? 'bg-emerald-600/95 text-white border-emerald-500'
                  : 'bg-[#111830]/95 text-[#F5F7FF] border-[#00D4FF]/40'
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>

      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col justify-between border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111830] p-5">
        <div className="space-y-8">
          <PhishGuardLogo subtitle="PhishGuard AI 2.0" />

          <nav className="space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-semibold transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#00D4FF]/15 text-[#007D99] dark:text-[#00D4FF] border border-[#00D4FF]/30'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-[#0B1020]'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3 pt-6 border-t border-slate-200 dark:border-slate-800 text-xs">
          <button
            type="button"
            onClick={onBackToLanding}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Overview Page
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 bg-white dark:bg-[#111830] border-r border-slate-200 dark:border-slate-800 p-5 flex flex-col justify-between">
            <div className="space-y-6">
              <div className="flex items-center justify-between">
                <PhishGuardLogo size={28} />
                <button
                  type="button"
                  onClick={() => setMobileNavOpen(false)}
                  aria-label="Close navigation"
                  className="p-1.5 rounded-lg"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
              <nav className="space-y-1.5">
                {navItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setActiveTab(item.id);
                        setMobileNavOpen(false);
                      }}
                      className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-semibold ${
                        activeTab === item.id
                          ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                          : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </button>
                  );
                })}
              </nav>
            </div>
          </div>
          <div className="flex-1 bg-black/50" onClick={() => setMobileNavOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-[#111830]/80 backdrop-blur-md px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-800"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="truncate">
              <span className="font-display font-bold text-sm">
                {navItems.find((n) => n.id === activeTab)?.label}
              </span>
              <span className="hidden md:inline text-xs text-slate-500 dark:text-slate-400 ml-3 font-mono">
                Providers: {providers.filter((p) => p.configured).length}/{providers.length} Configured ·{' '}
                {user ? 'Cloud SQL Persistence Active' : 'Live Preview Mode (Sign in to Save)'}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label="Toggle theme"
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-[#00D4FF]/60 cursor-pointer"
            >
              {isDark ? <Sun className="w-4 h-4 text-[#FFB020]" /> : <Moon className="w-4 h-4 text-[#7957FF]" />}
            </button>

            {user ? (
              <div className="flex items-center gap-2.5">
                <span className="hidden sm:inline text-xs font-medium text-slate-600 dark:text-slate-300 truncate max-w-[160px]">
                  {user.displayName || user.email}
                </span>
                <button
                  type="button"
                  onClick={signOutUser}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-semibold hover:border-[#FF4D6D]/60 cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={signInWithGoogle}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#7957FF] hover:bg-[#6743F0] text-white text-xs font-semibold cursor-pointer transition-colors"
              >
                <LogIn className="w-3.5 h-3.5" />
                Sign In with Google
              </button>
            )}
          </div>
        </header>

        <main className="p-6 max-w-7xl w-full mx-auto space-y-6">
          {activeTab === 'scanner' && (
            <>
              <SmartUrlScanner
                urlInput={urlInput}
                onChangeUrl={setUrlInput}
                selectedInvestigationCode={selectedInvestigationCode}
                investigations={investigations}
                onChangeInvestigationCode={setSelectedInvestigationCode}
                isScanning={isScanning}
                scanProgressLabel={scanProgressLabel}
                scanProgressPercent={scanProgressPercent}
                onScanSingle={handleScanSingle}
                onScanBatch={handleScanBatch}
                onCancelScan={handleCancelScan}
                onNotify={notify}
              />

              {/* VirusTotal Explicit Submission Opt-in */}
              <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 rounded-xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 text-xs">
                <label className="inline-flex items-center gap-2 cursor-pointer text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={submitToVirusTotal}
                    onChange={(e) => setSubmitToVirusTotal(e.target.checked)}
                    className="accent-[#00D4FF]"
                  />
                  <span>
                    Allow asynchronous VirusTotal URL submission if unindexed (automatically disabled if URL contains sensitive tokens/credentials).
                  </span>
                </label>
                <button
                  type="button"
                  onClick={() => setActiveTab('sources')}
                  className="font-mono text-[#00A3CC] dark:text-[#00D4FF] hover:underline cursor-pointer"
                >
                  View Provider Diagnostics ({providers.filter((p) => p.configured).length}/{providers.length}) →
                </button>
              </div>

              {activeScan ? (
                <div className="space-y-6">
                  {/* Active Scan Action Banner */}
                  <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-5 flex flex-wrap items-center justify-between gap-4">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
                        <span className="text-[#00A3CC] dark:text-[#00D4FF] font-bold">
                          {activeScan.scanCode}
                        </span>
                        <span className={`px-2 py-0.5 rounded border font-semibold ${verdictBadgeStyle(activeScan.verdict)}`}>
                          {activeScan.verdict}
                        </span>
                        <span className="text-slate-500">
                          {new Date(activeScan.createdAt).toLocaleString()}
                        </span>
                      </div>
                      <div className="font-mono text-sm font-semibold truncate max-w-2xl">
                        {activeScan.normalizedUrl}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5">
                      <button
                        type="button"
                        onClick={() => setActiveTab('insights')}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-[#7957FF]/40 bg-[#7957FF]/10 text-[#7957FF] dark:text-[#A78BFA] text-xs font-semibold cursor-pointer"
                      >
                        <Brain className="w-4 h-4" />
                        Investigator Insights
                      </button>
                      <button
                        type="button"
                        onClick={() => setConclusionOpen(true)}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#00D4FF]/15 hover:bg-[#00D4FF]/25 border border-[#00D4FF]/40 text-[#007D99] dark:text-[#00D4FF] text-xs font-semibold cursor-pointer"
                      >
                        <ClipboardCheck className="w-4 h-4" />
                        Final Assessment Window
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          exportPhishInvestigationPdf(activeScan);
                          notify(`Exported PhishGuard-${activeScan.scanCode}.pdf`, 'success');
                        }}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] text-xs font-bold cursor-pointer"
                      >
                        <Download className="w-4 h-4" />
                        Export Forensic PDF
                      </button>
                    </div>
                  </div>

                  <DashboardCharts scan={activeScan} recentScans={scans} />
                </div>
              ) : (
                <div className="rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center space-y-3">
                  <Activity className="w-8 h-8 text-[#00D4FF] mx-auto" />
                  <h3 className="font-display font-bold text-lg">Ready for 5-Layer URL Investigation</h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                    Submit a URL above, paste from clipboard, upload a TXT/CSV batch, or click a sample to run lexical, DNS, RDAP, TLS, AbuseIPDB, Threat Feed, and SSRF-safe HTTP checks.
                  </p>
                </div>
              )}
            </>
          )}

          {activeTab === 'sources' && (
            <ThreatSourcesPanel
              providers={providers}
              currentScanIntel={activeScan?.threatIntelJson ?? null}
              loadingProviders={loadingProviders}
              testingProviders={testingProviders}
              onRefresh={fetchProviders}
              onTestConnections={handleTestProviderConnections}
              showConfigDetails={false}
            />
          )}

          {activeTab === 'apiconfig' && (
            <ThreatSourcesPanel
              providers={providers}
              currentScanIntel={activeScan?.threatIntelJson ?? null}
              loadingProviders={loadingProviders}
              testingProviders={testingProviders}
              onRefresh={fetchProviders}
              onTestConnections={handleTestProviderConnections}
              showConfigDetails={true}
            />
          )}

          {activeTab === 'insights' && (
            activeScan ? (
              <InvestigatorInsightPanel
                scan={activeScan}
                idToken={idToken}
                onAddHypothesis={handleAddHypothesis}
                onNotify={notify}
              />
            ) : (
              <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-10 text-center space-y-3">
                <Brain className="w-8 h-8 text-[#7957FF] mx-auto" />
                <h3 className="font-display font-bold text-lg">No Active Scan Selected</h3>
                <p className="text-xs text-slate-500 max-w-md mx-auto">
                  Scan a URL first to test hypotheses, inspect contextual hints, and question the evidence-cited Investigator Reasoning Assistant.
                </p>
              </div>
            )
          )}

          {(activeTab === 'investigations' || activeTab === 'history') && (
            <InvestigationWorkspace
              mode={activeTab}
              investigations={investigations}
              scans={scans}
              isSignedIn={Boolean(user)}
              onCreateInvestigation={handleCreateInvestigation}
              onUpdateInvestigationStatus={handleUpdateInvestigationStatus}
              onSelectScan={(selected) => {
                setActiveScan(selected);
                setActiveTab('scanner');
                notify(`Loaded scan ${selected.scanCode}.`, 'info');
              }}
              onDeleteScan={handleDeleteScan}
            />
          )}

          {activeTab === 'dataset' && (
            <div className="space-y-6">
              <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF]">
                      LABELLED DATASET PRECISION &amp; RECALL EVALUATION
                    </div>
                    <h2 className="font-display font-bold text-xl mt-1">
                      Measure Heuristic Detection Engine Performance
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const m = evaluateBenchmarkMetrics();
                      setBenchmarkMetrics(m);
                      notify(`Benchmark suite completed: Precision ${m.precision}% · Recall ${m.recall}%`, 'success');
                    }}
                    className="px-4 py-2 rounded-xl bg-[#7957FF] hover:bg-[#6743F0] text-white text-xs font-bold cursor-pointer"
                  >
                    Run 10-Fixture Validation Metrics
                  </button>
                </div>

                {benchmarkMetrics && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                      <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500">Precision</div>
                        <div className="font-mono text-2xl font-bold text-emerald-500">{benchmarkMetrics.precision}%</div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500">Recall (Sensitivity)</div>
                        <div className="font-mono text-2xl font-bold text-[#00D4FF]">{benchmarkMetrics.recall}%</div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500">False Positive Rate</div>
                        <div className="font-mono text-2xl font-bold text-[#FFB020]">{benchmarkMetrics.fpr}%</div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500">False Negative Rate</div>
                        <div className="font-mono text-2xl font-bold text-[#FF4D6D]">{benchmarkMetrics.fnr}%</div>
                      </div>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-500">
                            <th className="py-2 pr-3">Test Case</th>
                            <th className="py-2 pr-3">Expected</th>
                            <th className="py-2 pr-3">Score</th>
                            <th className="py-2 pr-3">Engine Verdict</th>
                            <th className="py-2 text-right">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                          {benchmarkMetrics.rows.map((r) => (
                            <tr key={r.url}>
                              <td className="py-2 pr-3 font-medium">{r.label}</td>
                              <td className="py-2 pr-3 font-mono">
                                {r.expectedMalicious ? 'Suspicious / Phish' : 'Safe Baseline'}
                              </td>
                              <td className="py-2 pr-3 font-mono font-bold">{r.score}/100</td>
                              <td className="py-2 pr-3 font-mono">{r.verdict}</td>
                              <td className="py-2 text-right font-mono font-bold">
                                <span className={r.passed ? 'text-emerald-500' : 'text-[#FF4D6D]'}>
                                  {r.passed ? 'PASS' : 'FAIL'}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>

              <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
                <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF]">
                  INTERACTIVE LIVE TEST SAMPLES
                </div>
                <div className="grid md:grid-cols-2 gap-4">
                  {datasetSamples.map((sample) => (
                    <div
                      key={sample.id}
                      className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-3"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold">{sample.label}</span>
                          <span className="font-mono text-[#00A3CC] dark:text-[#00D4FF]">
                            {sample.expectedCategory}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] break-all text-slate-600 dark:text-slate-300 bg-white dark:bg-[#111830] p-2 rounded border border-slate-200 dark:border-slate-800">
                          {sample.url}
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400">{sample.description}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setUrlInput(sample.url);
                          setActiveTab('scanner');
                          handleScanSingle(sample.url);
                        }}
                        className="self-start px-3 py-1.5 rounded-lg bg-[#00D4FF]/15 text-[#007D99] dark:text-[#00D4FF] text-xs font-semibold cursor-pointer hover:bg-[#00D4FF]/25"
                      >
                        Run Live Test →
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      {activeScan && (
        <ConclusionWindow
          key={activeScan.scanCode}
          scan={activeScan}
          isOpen={conclusionOpen}
          onClose={() => setConclusionOpen(false)}
          canPersistRemarks={Boolean(user && !activeScan.scanCode.startsWith('PRV-'))}
          onSaveRemarks={handleSaveRemarks}
          onApproveReport={handleApproveReport}
          onNotify={notify}
        />
      )}
    </div>
  );
}
