import React from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { SecurityReport } from "../types";

interface SecurityCenterViewProps {
  report: SecurityReport | null;
  loading: boolean;
  onRefresh: () => void;
  onOpenEntry: (entryId: string) => void;
}

export const SecurityCenterView: React.FC<SecurityCenterViewProps> = ({
  report,
  loading,
  onRefresh,
  onOpenEntry,
}) => {
  const score = report?.security_score ?? 100;
  const scoreColor =
    score >= 85
      ? "text-emerald-400"
      : score >= 60
        ? "text-amber-400"
        : "text-red-400";

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight">Security Center</h2>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            100% local credential health audit. No passwords or hashes are ever
            transmitted.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="km-surface inline-flex cursor-pointer items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold hover:border-blue-500/40 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Re-scan Vault
        </button>
      </div>

      {report && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <div className="km-surface rounded-2xl p-5">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Security Score
              </div>
              <div className={`mt-2 text-3xl font-bold ${scoreColor}`}>
                {report.security_score}
                <span className="text-sm font-normal text-[var(--text-muted)]">
                  /100
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-700/35">
                <div
                  className="h-full rounded-full bg-blue-500 transition-all"
                  style={{ width: `${report.security_score}%` }}
                />
              </div>
            </div>

            <div className="km-surface rounded-2xl p-5">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Saved Credentials
              </div>
              <div className="mt-2 text-3xl font-bold">
                {report.total_credentials}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">
                Encrypted in SQLite
              </div>
            </div>

            <div className="km-surface rounded-2xl p-5">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Weak Passwords
              </div>
              <div className="mt-2 text-3xl font-bold text-amber-400">
                {report.weak_count}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">
                Empty: {report.empty_password_count}
              </div>
            </div>

            <div className="km-surface rounded-2xl p-5">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Reused / Duplicate
              </div>
              <div className="mt-2 text-3xl font-bold text-red-400">
                {report.reused_count}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">
                {report.duplicate_count} duplicate{" "}
                {report.duplicate_count === 1 ? "group" : "groups"}
              </div>
            </div>

            <div className="km-surface rounded-2xl p-5">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Needs Attention
              </div>
              <div className="mt-2 text-3xl font-bold text-blue-400">
                {report.attention_count}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">
                Missing info / weak / reused
              </div>
            </div>
          </div>

          <div className="km-surface rounded-2xl p-6">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <ShieldAlert className="h-5 w-5 text-blue-400" />
                Audit Findings ({report.findings.length})
              </h3>
              <span className="text-xs text-[var(--text-secondary)]">
                Click any entry to inspect or update
              </span>
            </div>

            {report.findings.length === 0 ? (
              <div className="km-elevated flex flex-col items-center justify-center rounded-xl py-12 text-center">
                <CheckCircle2 className="mb-3 h-10 w-10 text-emerald-400" />
                <p className="text-sm font-semibold">
                  All {report.total_credentials} entries look healthy
                </p>
                <p className="mt-1 max-w-md text-xs text-[var(--text-secondary)]">
                  No weak, reused, or empty passwords were detected in your
                  local vault.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5">
                {report.findings.map((finding) => {
                  const badge =
                    finding.severity === "high"
                      ? "border-red-500/30 bg-red-500/10 text-red-400"
                      : finding.severity === "medium"
                        ? "border-amber-500/30 bg-amber-500/10 text-amber-400"
                        : "border-blue-500/30 bg-blue-500/10 text-blue-400";

                  return (
                    <button
                      key={finding.entry_id}
                      type="button"
                      onClick={() => onOpenEntry(finding.entry_id)}
                      className="km-elevated flex w-full cursor-pointer items-center justify-between gap-4 rounded-xl p-4 text-left transition hover:border-blue-500/50"
                    >
                      <div className="flex min-w-0 items-start gap-3">
                        <div className="mt-0.5 rounded-lg bg-blue-500/10 p-2 text-blue-400">
                          {finding.severity === "high" ? (
                            <AlertCircle className="h-4 w-4 text-red-400" />
                          ) : finding.severity === "medium" ? (
                            <AlertTriangle className="h-4 w-4 text-amber-400" />
                          ) : (
                            <KeyRound className="h-4 w-4 text-blue-400" />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate font-semibold">
                              {finding.site_name}
                            </span>
                            <span className="km-muted-bg rounded-md px-2 py-0.5 text-[11px] text-[var(--text-secondary)]">
                              {finding.category}
                            </span>
                          </div>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            {finding.issues.map((issue) => (
                              <span
                                key={issue}
                                className="text-xs text-[var(--text-secondary)]"
                              >
                                • {issue}
                              </span>
                            ))}
                          </div>
                        </div>
                      </div>
                      <span
                        className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${badge}`}
                      >
                        {finding.severity}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}

      {!report && loading && (
        <div
          role="status"
          className="km-surface flex items-center justify-center rounded-2xl p-12 text-sm text-[var(--text-secondary)]"
        >
          <RefreshCw className="mr-2 h-5 w-5 animate-spin text-blue-400" />
          Scanning encrypted vault locally...
        </div>
      )}

      {!report && !loading && (
        <div className="km-surface flex items-center justify-center rounded-2xl p-12 text-sm text-[var(--text-secondary)]">
          <ShieldCheck className="mr-2 h-5 w-5 text-blue-400" />
          Click Re-scan Vault to run a local security analysis.
        </div>
      )}

      <div
        data-testid="security-score-limitations"
        className="km-elevated rounded-2xl p-4 text-xs leading-relaxed text-[var(--text-secondary)]"
      >
        <strong className="text-[var(--text-primary)]">
          How this score works &amp; its limits:
        </strong>{" "}
        The score is a local, heuristic estimate based only on password length,
        character variety, reuse between entries, and missing fields inside your
        vault. It is not a guarantee of account security. KeyManager performs no
        online checks and cannot know whether a password has appeared in a data
        breach or been compromised elsewhere — a password is never labeled
        &ldquo;compromised&rdquo; here. Reused passwords are grouped by an
        in-memory SHA-256 digest and plaintext passwords are not displayed in the
        findings list.
      </div>
    </div>
  );
};
