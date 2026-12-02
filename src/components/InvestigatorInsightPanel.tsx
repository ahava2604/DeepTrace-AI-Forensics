import React, { useState } from 'react';
import {
  AlertCircle,
  Brain,
  CheckCircle2,
  Compass,
  HelpCircle,
  Lightbulb,
  Loader2,
  Send,
  ShieldQuestion,
} from 'lucide-react';
import type {
  HypothesisEvaluationResult,
  HypothesisEvaluationStatus,
  PhishScanRecord,
} from '../types/phishing.ts';

interface InvestigatorInsightPanelProps {
  scan: PhishScanRecord;
  idToken: string | null;
  onAddHypothesis: (evaluation: HypothesisEvaluationResult) => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

const HYPOTHESIS_TEMPLATES = [
  'This website may be impersonating a banking institution.',
  'This domain may be involved in phishing.',
  'This URL may redirect users to a malicious destination.',
  'This website may be collecting credentials fraudulently.',
];

const ASSISTANT_PROMPTS = [
  'Why is this URL suspicious?',
  'Which finding is the strongest evidence?',
  'Is my phishing hypothesis supported?',
  'What evidence contradicts my assumption?',
  'What should I investigate next?',
  'Why are two threat intelligence providers reporting different results?',
];

function evalBadgeStyle(status: HypothesisEvaluationStatus): string {
  switch (status) {
    case 'Supported':
      return 'text-[#FF4D6D] bg-[#FF4D6D]/10 border-[#FF4D6D]/40';
    case 'Partially Supported':
      return 'text-[#FFB020] bg-[#FFB020]/10 border-[#FFB020]/40';
    case 'Contradicted':
      return 'text-emerald-500 bg-emerald-500/10 border-emerald-500/40';
    case 'Not Supported':
      return 'text-slate-500 dark:text-slate-300 bg-slate-500/10 border-slate-500/30';
    default:
      return 'text-[#00A3CC] dark:text-[#00D4FF] bg-[#00D4FF]/10 border-[#00D4FF]/30';
  }
}

export function InvestigatorInsightPanel({
  scan,
  idToken,
  onAddHypothesis,
  onNotify,
}: InvestigatorInsightPanelProps) {
  const [hypothesisInput, setHypothesisInput] = useState('');
  const [evaluating, setEvaluating] = useState(false);

  const [questionInput, setQuestionInput] = useState('');
  const [asking, setAsking] = useState(false);
  const [qaHistory, setQaHistory] = useState<
    Array<{ question: string; answer: string; citedEvidenceIds: string[]; modelUsed: string }>
  >([]);

  const hypotheses = scan.hypotheses ?? [];
  const { confidenceBreakdown } = scan.riskBreakdownJson;

  const handleEvaluateHypothesis = async (textToEval: string) => {
    const trimmed = textToEval.trim();
    if (trimmed.length < 5) {
      onNotify('Enter an investigation hypothesis of at least 5 characters.', 'error');
      return;
    }
    setEvaluating(true);
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (idToken) headers.Authorization = `Bearer ${idToken}`;

      const res = await fetch('/api/investigator/evaluate-hypothesis', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          hypothesis: trimmed,
          scanCode: scan.scanCode,
          scanSnapshot: {
            urlAnalysisJson: scan.urlAnalysisJson,
            domainIntelJson: scan.domainIntelJson,
            threatIntelJson: scan.threatIntelJson,
            inspectionJson: scan.inspectionJson,
            riskBreakdownJson: scan.riskBreakdownJson,
            conclusionJson: scan.conclusionJson,
          },
        }),
      });
      const data = (await res.json()) as {
        evaluation?: HypothesisEvaluationResult;
        error?: string;
      };
      if (!res.ok || !data.evaluation) {
        throw new Error(data.error || 'Hypothesis evaluation failed.');
      }
      onAddHypothesis(data.evaluation);
      setHypothesisInput('');
      onNotify(`Hypothesis evaluated: ${data.evaluation.evaluation}`, 'success');
    } catch (err: unknown) {
      onNotify(
        err instanceof Error ? err.message : 'Unable to evaluate hypothesis.',
        'error'
      );
    } finally {
      setEvaluating(false);
    }
  };

  const handleAskAssistant = async (q: string) => {
    const trimmed = q.trim();
    if (trimmed.length < 3) return;
    setAsking(true);
    try {
      const res = await fetch('/api/investigator/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: trimmed,
          scanSnapshot: {
            normalizedUrl: scan.normalizedUrl,
            domain: scan.domain,
            domainIntelJson: scan.domainIntelJson,
            threatIntelJson: scan.threatIntelJson,
            inspectionJson: scan.inspectionJson,
            riskBreakdownJson: scan.riskBreakdownJson,
            conclusionJson: scan.conclusionJson,
            hypotheses,
          },
        }),
      });
      const data = (await res.json()) as {
        answer?: string;
        citedEvidenceIds?: string[];
        modelUsed?: string;
        error?: string;
      };
      if (!res.ok || !data.answer) {
        throw new Error(data.error || 'Assistant unavailable.');
      }
      setQaHistory((prev) => [
        ...prev,
        {
          question: trimmed,
          answer: data.answer!,
          citedEvidenceIds: data.citedEvidenceIds ?? [],
          modelUsed: data.modelUsed ?? 'assistant',
        },
      ]);
      setQuestionInput('');
    } catch (err: unknown) {
      onNotify(err instanceof Error ? err.message : 'Assistant request failed.', 'error');
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Confidence Breakdown & Coverage Banner (Module 6E) */}
      <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF]">
              INVESTIGATION CONFIDENCE &amp; COVERAGE (SEPARATE FROM RISK SCORE)
            </div>
            <h3 className="font-display font-bold text-lg mt-0.5">
              {confidenceBreakdown.level} Coverage Confidence ({confidenceBreakdown.score}%)
            </h3>
          </div>
          <span className="font-mono text-xs text-slate-500">
            Risk Score: {scan.riskScore}/100 ({scan.riskCategory})
          </span>
        </div>

        <div className="grid md:grid-cols-3 gap-4 text-xs">
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="font-semibold text-slate-900 dark:text-white">Evidence Strength</div>
            <p className="text-slate-600 dark:text-slate-400 mt-1">
              {confidenceBreakdown.evidenceStrength}
            </p>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="font-semibold text-slate-900 dark:text-white">Source Coverage</div>
            <p className="text-slate-600 dark:text-slate-400 mt-1">
              {confidenceBreakdown.sourceCoverage}
            </p>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800">
            <div className="font-semibold text-slate-900 dark:text-white">Corroboration Level</div>
            <p className="text-slate-600 dark:text-slate-400 mt-1">
              {confidenceBreakdown.corroborationLevel}
            </p>
          </div>
        </div>
      </div>

      {/* Hypothesis Workbench (Module 6A & 6B) */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#00A3CC] dark:text-[#00D4FF] flex items-center gap-1.5">
              <ShieldQuestion className="w-4 h-4" />
              INVESTIGATOR HYPOTHESIS &amp; EVIDENCE EVALUATION
            </div>
            <h3 className="font-display font-bold text-lg mt-1">
              Test Your Investigation Hypothesis Against Actual Evidence
            </h3>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleEvaluateHypothesis(hypothesisInput);
            }}
            className="flex flex-col sm:flex-row gap-2.5"
          >
            <input
              type="text"
              value={hypothesisInput}
              onChange={(e) => setHypothesisInput(e.target.value)}
              placeholder="Enter hypothesis (e.g. This domain may be impersonating a banking institution)"
              className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] px-3.5 py-2.5 text-xs focus:outline-none focus:border-[#00D4FF]"
            />
            <button
              type="submit"
              disabled={evaluating}
              className="px-4 py-2.5 rounded-xl bg-[#00D4FF] hover:bg-[#00BCE3] text-[#0B1020] font-bold text-xs cursor-pointer disabled:opacity-50 shrink-0"
            >
              {evaluating ? 'Evaluating...' : 'Evaluate Hypothesis'}
            </button>
          </form>

          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {HYPOTHESIS_TEMPLATES.map((tpl) => (
              <button
                key={tpl}
                type="button"
                onClick={() => handleEvaluateHypothesis(tpl)}
                className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 hover:border-[#00D4FF]/60 text-left cursor-pointer"
              >
                + {tpl}
              </button>
            ))}
          </div>

          {hypotheses.length === 0 ? (
            <div className="p-5 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
              Submit one or more hypotheses above to test whether current technical evidence supports, contradicts, or requires further verification.
            </div>
          ) : (
            <div className="space-y-4">
              {hypotheses.map((h, idx) => (
                <div
                  key={`${h.hypothesis}-${idx}`}
                  className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-3 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="text-[10px] font-mono uppercase text-slate-500">
                        INVESTIGATOR HYPOTHESIS
                      </div>
                      <div className="font-semibold text-sm mt-0.5">{h.hypothesis}</div>
                    </div>
                    <span
                      className={`px-2.5 py-1 rounded-md border font-mono text-[11px] font-bold ${evalBadgeStyle(
                        h.evaluation
                      )}`}
                    >
                      {h.evaluation}
                    </span>
                  </div>

                  <div className="text-slate-600 dark:text-slate-400">
                    {h.confidenceExplanation}
                  </div>

                  <div className="grid sm:grid-cols-2 gap-3">
                    <div className="p-3 rounded-lg bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 space-y-1">
                      <div className="font-semibold text-[#FF4D6D] flex items-center gap-1">
                        <AlertCircle className="w-3.5 h-3.5" />
                        Supporting Evidence ({h.supportingEvidence.length})
                      </div>
                      {h.supportingEvidence.length === 0 ? (
                        <div className="text-slate-500">None observed.</div>
                      ) : (
                        <ul className="space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                          {h.supportingEvidence.map((ev) => (
                            <li key={ev.evidenceId}>
                              <strong className="font-mono">[{ev.evidenceId}]</strong> {ev.title}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="p-3 rounded-lg bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 space-y-1">
                      <div className="font-semibold text-emerald-500 flex items-center gap-1">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Contradictory Evidence ({h.contradictoryEvidence.length})
                      </div>
                      {h.contradictoryEvidence.length === 0 ? (
                        <div className="text-slate-500">None observed.</div>
                      ) : (
                        <ul className="space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                          {h.contradictoryEvidence.map((ev) => (
                            <li key={ev.evidenceId}>
                              <strong className="font-mono">[{ev.evidenceId}]</strong> {ev.title}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  {h.missingEvidence.length > 0 && (
                    <div className="text-[11px] text-[#FFB020]">
                      <strong>Missing Evidence:</strong> {h.missingEvidence.join(' · ')}
                    </div>
                  )}

                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="font-semibold flex items-center gap-1 text-[#00A3CC] dark:text-[#00D4FF]">
                      <Compass className="w-3.5 h-3.5" />
                      Investigator Guidance
                    </div>
                    <ul className="list-disc pl-4 mt-1 space-y-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                      {h.investigatorGuidance.map((g, gi) => (
                        <li key={gi}>{g}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Intelligent Next-Step Investigation Hints (Module 6C) */}
        <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#FFB020] flex items-center gap-1.5">
              <Lightbulb className="w-4 h-4" />
              INTELLIGENT INVESTIGATION HINTS
            </div>
            <h3 className="font-display font-bold text-lg mt-1">
              Recommended Forensic Next Steps
            </h3>
          </div>

          <div className="space-y-3">
            {scan.conclusionJson.investigationHints.map((hint) => (
              <div
                key={hint.id}
                className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm">{hint.title}</span>
                  <span className="font-mono text-[10px] uppercase text-[#00A3CC] dark:text-[#00D4FF]">
                    {hint.priority} priority
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-500">
                  Trigger: {hint.trigger}
                </div>
                <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                  {hint.steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Module 6D: AI Investigator Reasoning Assistant */}
      <div className="rounded-2xl bg-white dark:bg-[#111830] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#7957FF] flex items-center gap-1.5">
              <Brain className="w-4 h-4" />
              INVESTIGATOR REASONING ASSISTANT (EVIDENCE-CITED)
            </div>
            <h3 className="font-display font-bold text-lg mt-0.5">
              Interrogate the Evidence &amp; Test Contradictions
            </h3>
          </div>
          <span className="text-[11px] text-slate-500 flex items-center gap-1">
            <HelpCircle className="w-3.5 h-3.5" />
            Cites verified evidence IDs; never fabricates matches
          </span>
        </div>

        <div className="flex flex-wrap gap-1.5 text-[11px]">
          {ASSISTANT_PROMPTS.map((q) => (
            <button
              key={q}
              type="button"
              onClick={() => handleAskAssistant(q)}
              disabled={asking}
              className="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 hover:border-[#7957FF]/60 cursor-pointer disabled:opacity-50"
            >
              {q}
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleAskAssistant(questionInput);
          }}
          className="flex gap-2.5"
        >
          <input
            type="text"
            value={questionInput}
            onChange={(e) => setQuestionInput(e.target.value)}
            placeholder="Ask about strongest evidence, provider disagreements, contradictions, or next steps..."
            className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1020] px-3.5 py-2.5 text-xs focus:outline-none focus:border-[#7957FF]"
          />
          <button
            type="submit"
            disabled={asking || !questionInput.trim()}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[#7957FF] hover:bg-[#6743F0] text-white font-semibold text-xs cursor-pointer disabled:opacity-50"
          >
            {asking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
            Ask Assistant
          </button>
        </form>

        {qaHistory.length > 0 && (
          <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
            {qaHistory.map((item, idx) => (
              <div
                key={idx}
                className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B1020] border border-slate-200 dark:border-slate-800 space-y-2 text-xs"
              >
                <div className="font-semibold text-[#00A3CC] dark:text-[#00D4FF]">
                  Q: {item.question}
                </div>
                <div className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed">
                  {item.answer}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500 pt-1 border-t border-slate-200 dark:border-slate-800">
                  <span>
                    Cited IDs: {item.citedEvidenceIds.length > 0 ? item.citedEvidenceIds.join(', ') : 'Telemetry summary'}
                  </span>
                  <span>Engine: {item.modelUsed}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
