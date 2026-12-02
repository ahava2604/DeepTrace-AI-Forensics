import React from 'react';
import {
  ArrowRight,
  CheckCircle2,
  FileSearch,
  Globe,
  Lock,
  Moon,
  Radar,
  Route,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import heroThreatImage from '../assets/images/hero_threat_command_1796150196577.jpg';
import { PhishGuardLogo } from './PhishGuardLogo.tsx';

interface LandingPageProps {
  onOpenWorkspace: (presetUrl?: string) => void;
  isDark: boolean;
  onToggleTheme: () => void;
}

const SAMPLE_TEST_CASES = [
  {
    id: 'lookalike-paypal',
    category: 'LOOKALIKE / BRAND SUBDOMAIN',
    title: 'Multi-Subdomain Credential Lure',
    url: 'https://paypal.com.account-verify-alert.example/signin?redirect=https://evil.example/steal',
    summary:
      'Places a protected financial brand inside the subdomain hierarchy while pointing the registrable domain elsewhere with an external redirect parameter.',
    expected: 'HIGH-RISK / STRONGLY SUSPICIOUS',
    accent: 'text-[#FFB020]',
  },
  {
    id: 'ip-literal',
    category: 'RAW IP / UNENCRYPTED HTTP',
    title: 'Direct IP Webmail Phish Pattern',
    url: 'http://192.0.2.44/webmail/login.php?session=verify',
    summary:
      'Bypasses domain-reputation filters via raw IPv4 host over plain HTTP paired with a credential-harvesting login path.',
    expected: 'HIGH-RISK / STRONGLY SUSPICIOUS',
    accent: 'text-[#FF4D6D]',
  },
  {
    id: 'legit-github',
    category: 'VERIFIED LEGITIMATE BASELINE',
    title: 'Authentic Developer Sign-In',
    url: 'https://github.com/login',
    summary:
      'Established infrastructure with valid TLS certificate, clean lexical structure, and consistent DNS/RDAP telemetry.',
    expected: 'LOW OBSERVED RISK',
    accent: 'text-emerald-400',
  },
];

export function LandingPage({
  onOpenWorkspace,
  isDark,
  onToggleTheme,
}: LandingPageProps) {
  return (
    <div className="min-h-screen bg-[#F5F7FF] text-slate-900 dark:bg-[#0B1020] dark:text-[#F5F7FF] transition-colors">
      {/* Strict 3-Zone Top Navigation */}
      <header className="sticky top-0 z-40 border-b border-slate-200/80 dark:border-slate-800/80 bg-[#F5F7FF]/90 dark:bg-[#0B1020]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-6">
          <PhishGuardLogo subtitle="Threat Intelligence & URL Forensics" />

          <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-slate-600 dark:text-slate-300">
            <a href="#capabilities" className="hover:text-[#00A3CC] dark:hover:text-[#00D4FF] transition-colors">
              Capabilities
            </a>
            <a href="#methodology" className="hover:text-[#00A3CC] dark:hover:text-[#00D4FF] transition-colors">
              Scoring Engine
            </a>
            <a href="#samples" className="hover:text-[#00A3CC] dark:hover:text-[#00D4FF] transition-colors">
              Test Cases
            </a>
            <a href="#architecture" className="hover:text-[#00A3CC] dark:hover:text-[#00D4FF] transition-colors">
              Safeguards
            </a>
          </nav>

          <button
            type="button"
            onClick={() => onOpenWorkspace()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] font-semibold text-sm transition-colors cursor-pointer"
          >
            Launch Scanner
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-200 dark:border-slate-800/80">
        <div className="max-w-7xl mx-auto px-6 py-16 lg:py-24 grid lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-6 space-y-6">
            <div className="text-xs font-mono uppercase tracking-[0.18em] text-[#7957FF] dark:text-[#00D4FF]">
              PHISHGUARD AI · EVIDENCE-BASED URL FORENSICS
            </div>
            <h1 className="font-display text-4xl sm:text-5xl lg:text-[54px] font-bold tracking-tight leading-[1.08]">
              Explainable phishing detection &amp; live domain forensics.
            </h1>
            <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed max-w-xl">
              Submit suspicious URLs—individually or in TXT/CSV batches—to inspect lexical obfuscation,
              DNS &amp; RDAP registration age, TLS certificates, SSRF-safe redirect chains, and
              server-side threat feeds with transparent risk scoring.
            </p>
            <div className="flex flex-wrap items-center gap-4 pt-2">
              <button
                type="button"
                onClick={() => onOpenWorkspace()}
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded-lg bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] font-semibold text-sm transition-colors cursor-pointer"
              >
                <Radar className="w-4 h-4" />
                Inspect a Suspicious URL
              </button>
              <a
                href="#samples"
                className="inline-flex items-center gap-2 px-5 py-3.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:border-[#00D4FF]/60 text-sm font-medium transition-colors"
              >
                Test Benchmark URLs
              </a>
            </div>
            <div className="grid grid-cols-3 gap-6 pt-6 border-t border-slate-200 dark:border-slate-800">
              <div>
                <div className="font-mono text-2xl font-bold text-[#00A3CC] dark:text-[#00D4FF]">5-Layer</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Lexical, DNS, TLS, Feeds &amp; HTTP
                </div>
              </div>
              <div>
                <div className="font-mono text-2xl font-bold text-[#7957FF]">0–100</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Rule-Audited Risk Scoring
                </div>
              </div>
              <div>
                <div className="font-mono text-2xl font-bold text-emerald-600 dark:text-emerald-400">SSRF</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Private IP &amp; Metadata Guarded
                </div>
              </div>
            </div>
          </div>

          <div className="lg:col-span-6">
            <div className="relative rounded-2xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-[#111830] shadow-2xl">
              <img
                src={heroThreatImage}
                alt="PhishGuard AI Cybersecurity Threat Intelligence Command Visual"
                className="w-full aspect-video object-cover opacity-90"
              />
              <div className="p-5 bg-white dark:bg-[#111830] border-t border-slate-200 dark:border-slate-800 grid sm:grid-cols-3 gap-4 text-xs">
                <div>
                  <div className="font-mono text-slate-500 dark:text-slate-400">THREAT INTEL</div>
                  <div className="font-semibold mt-0.5 text-slate-900 dark:text-[#F5F7FF]">
                    Safe Browsing · VT · URLhaus · PhishTank
                  </div>
                </div>
                <div>
                  <div className="font-mono text-slate-500 dark:text-slate-400">REDIRECT SAFETY</div>
                  <div className="font-semibold mt-0.5 text-slate-900 dark:text-[#F5F7FF]">
                    Manual Hop Validation (Max 5)
                  </div>
                </div>
                <div>
                  <div className="font-mono text-slate-500 dark:text-slate-400">HONEST TELEMETRY</div>
                  <div className="font-semibold mt-0.5 text-slate-900 dark:text-[#F5F7FF]">
                    Unavailable Checks Never Faked
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities Grid */}
      <section id="capabilities" className="max-w-7xl mx-auto px-6 py-20">
        <div className="max-w-2xl mb-12">
          <div className="text-xs font-mono uppercase tracking-[0.18em] text-[#7957FF] dark:text-[#00D4FF]">
            INVESTIGATION MODULES
          </div>
          <h2 className="font-display text-3xl font-bold tracking-tight mt-2">
            Built for security analysts—not black-box scores.
          </h2>
          <p className="text-slate-600 dark:text-slate-400 mt-3 text-sm leading-relaxed">
            Every verdict distinguishes verified technical telemetry from heuristics, explains missing feeds
            transparently, and never treats valid HTTPS or a single flag as definitive proof.
          </p>
        </div>

        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[
            {
              icon: FileSearch,
              title: 'URL Lexical & Homograph Forensics',
              desc: 'Detects typosquatting via edit distance & leet normalization, Punycode (xn--), @ userinfo tricks, raw IP literals, nested %25 encoding, and brand-stuffed subdomains.',
            },
            {
              icon: Globe,
              title: 'Live DNS, RDAP & TLS Telemetry',
              desc: 'Queries real DNS A/AAAA/NS/MX/SPF records, RDAP registration age, and live TLS certificate validity/issuer while clarifying HTTPS never guarantees safety.',
            },
            {
              icon: ShieldAlert,
              title: 'Server-Side Threat Intelligence',
              desc: 'Checks Google Safe Browsing, VirusTotal, URLhaus, and PhishTank securely from server routes—explicitly reporting unavailable feeds instead of fabricating matches.',
            },
            {
              icon: Route,
              title: 'SSRF-Safe Redirect & Page Inspection',
              desc: 'Follows redirects manually up to 5 hops, verifying every resolved IP against private/loopback/metadata CIDRs and scanning HTML safely for external password forms.',
            },
            {
              icon: Lock,
              title: 'Case Management & Batch Scanning',
              desc: 'Upload TXT/CSV URL lists, cancel active scans cleanly, group findings inside Investigation Cases, compare scanned domains side-by-side, and track scan history.',
            },
            {
              icon: ShieldCheck,
              title: 'Conclusion Window & 14-Point PDF',
              desc: 'Generates an auditable Conclusion Window with editable investigator remarks and exports a 14-section PDF report including SHA-256 of the submitted URL string.',
            },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.title}
                className="p-6 rounded-xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 hover:border-[#00D4FF]/50 transition-colors"
              >
                <div className="w-10 h-10 rounded-lg bg-[#00D4FF]/10 text-[#00A3CC] dark:text-[#00D4FF] flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="font-display font-semibold text-lg">{item.title}</h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
                  {item.desc}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Transparent Scoring Methodology */}
      <section
        id="methodology"
        className="border-y border-slate-200 dark:border-slate-800 bg-white/70 dark:bg-[#111830]/60 py-16"
      >
        <div className="max-w-7xl mx-auto px-6 grid lg:grid-cols-2 gap-12 items-center">
          <div className="space-y-4">
            <div className="text-xs font-mono uppercase tracking-[0.18em] text-[#7957FF] dark:text-[#00D4FF]">
              EXPLAINABLE RISK ENGINE
            </div>
            <h2 className="font-display text-3xl font-bold tracking-tight">
              Multi-indicator verdicts over arbitrary thresholds.
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              PhishGuard AI never marks a target malicious or safe based on a single isolated rule. Each rule
              emits exact point contributions alongside missing telemetry so analysts see why a score was assigned.
            </p>
            <ul className="space-y-2.5 text-sm pt-2">
              {[
                'CONFIRMED PHISHING MATCH / KNOWN MALWARE URL requires verified feed hits.',
                'HIGH-RISK / STRONGLY SUSPICIOUS requires corroborated multi-layer indicators.',
                'Independent Layer 5 heuristics detect lookalikes even without external API keys.',
                'Risk Score (0–100) and Analysis Coverage Confidence are measured separately.',
              ].map((line) => (
                <li key={line} className="flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[#00A3CC] dark:text-[#00D4FF] shrink-0 mt-0.5" />
                  <span className="text-slate-700 dark:text-slate-300">{line}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3.5">
            {[
              { range: '0 – 19', label: 'Very Low Observed Risk', desc: 'Clean lexical & active telemetry', color: 'text-emerald-500' },
              { range: '20 – 39', label: 'Low Risk', desc: 'Minor anomalies; verify sender', color: 'text-[#00D4FF]' },
              { range: '40 – 59', label: 'Moderate Risk', desc: 'Suspicious URL or infra cues', color: 'text-[#FFB020]' },
              { range: '60 – 79', label: 'High Risk', desc: 'Corroborated deceptive signals', color: 'text-orange-500' },
              { range: '80 – 100', label: 'Critical Risk', desc: 'Feed hit or multi-vector phishing', color: 'text-[#FF4D6D]' },
            ].map((band) => (
              <div
                key={band.range}
                className="p-4 rounded-xl bg-[#F5F7FF] dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800"
              >
                <div className={`font-mono text-xl font-bold ${band.color}`}>{band.range}</div>
                <div className="font-display font-semibold text-xs mt-1">{band.label}</div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{band.desc}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Interactive Benchmark Samples */}
      <section id="samples" className="max-w-7xl mx-auto px-6 py-20">
        <div className="flex flex-wrap items-end justify-between gap-4 mb-10">
          <div>
            <div className="text-xs font-mono uppercase tracking-[0.18em] text-[#7957FF] dark:text-[#00D4FF]">
              BENCHMARK TEST SAMPLES
            </div>
            <h2 className="font-display text-3xl font-bold tracking-tight mt-2">
              Load a sample URL directly into the inspector.
            </h2>
          </div>
          <button
            type="button"
            onClick={() => onOpenWorkspace()}
            className="text-sm font-medium text-[#00A3CC] dark:text-[#00D4FF] hover:underline cursor-pointer"
          >
            Open full workspace →
          </button>
        </div>

        <div className="grid md:grid-cols-3 gap-6">
          {SAMPLE_TEST_CASES.map((sample) => (
            <div
              key={sample.id}
              className="p-6 rounded-xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-5"
            >
              <div className="space-y-3">
                <div className={`text-[11px] font-mono font-semibold ${sample.accent}`}>
                  {sample.category}
                </div>
                <h3 className="font-display font-semibold text-lg">{sample.title}</h3>
                <div className="p-2.5 rounded-lg bg-slate-100 dark:bg-[#0B1020] font-mono text-xs break-all text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800">
                  {sample.url}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {sample.summary}
                </p>
              </div>
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  Expected: {sample.expected}
                </span>
                <button
                  type="button"
                  onClick={() => onOpenWorkspace(sample.url)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#00D4FF]/15 hover:bg-[#00D4FF]/25 text-[#007D99] dark:text-[#00D4FF] text-xs font-semibold cursor-pointer transition-colors"
                >
                  Inspect URL
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Safeguards & Architecture Footer */}
      <footer
        id="architecture"
        className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1020] py-12"
      >
        <div className="max-w-7xl mx-auto px-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <PhishGuardLogo size={28} />
            <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              Read-only inspection with strict SSRF IP blocking, non-credential HTML heuristics,
              server-side threat intelligence keys, and rate-limited analysis. Risk scores support
              human investigation and never guarantee website safety or maliciousness.
            </p>
          </div>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={onToggleTheme}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:border-[#00D4FF]/60 transition-colors cursor-pointer"
              aria-label="Toggle color theme"
            >
              {isDark ? <Sun className="w-4 h-4 text-[#FFB020]" /> : <Moon className="w-4 h-4 text-[#7957FF]" />}
              {isDark ? 'Light Theme' : 'Dark Theme'}
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkspace()}
              className="px-4 py-2 rounded-lg bg-[#00D4FF] text-[#0B1020] text-xs font-semibold hover:bg-[#00BCE3] transition-colors cursor-pointer"
            >
              Open Investigator Console
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
