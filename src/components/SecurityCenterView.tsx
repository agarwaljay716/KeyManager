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
    score >= 85 ? "text-accent-strong" : score >= 60 ? "text-warning" : "text-danger";
  const scoreTrack =
    score >= 85 ? "var(--accent)" : score >= 60 ? "var(--warning)" : "var(--danger)";

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="km-eyebrow mb-2">Security</p>
          <h2 className="km-page-title">Security Center</h2>
          <p className="mt-1.5 text-sm text-secondary">
            100% local credential health audit. No passwords or hashes are ever
            transmitted.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="km-btn km-btn-secondary"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Re-scan Vault
        </button>
      </div>

      {report && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <div className="km-card p-5">
              <div className="text-xs font-medium text-secondary">Security Score</div>
              <div className={`mt-2 font-display text-3xl font-bold tracking-tight ${scoreColor}`}>
                {report.security_score}
                <span className="ml-1 text-sm font-semibold text-faint">/100</span>
              </div>
              <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full rounded-full transition-all"
                  style={{ width: `${report.security_score}%`, backgroundColor: scoreTrack }}
                />
              </div>
            </div>

            <div className="km-card p-5">
              <div className="text-xs font-medium text-secondary">Saved Credentials</div>
              <div className="mt-2 font-display text-3xl font-bold tracking-tight text-primary">
                {report.total_credentials}
              </div>
              <div className="mt-2 text-xs text-faint">Encrypted in local vault</div>
            </div>

            <div className="km-card p-5">
              <div className="text-xs font-medium text-secondary">Weak Passwords</div>
              <div className="mt-2 font-display text-3xl font-bold tracking-tight text-warning">
                {report.weak_count}
              </div>
              <div className="mt-2 text-xs text-faint">Empty: {report.empty_password_count}</div>
            </div>

            <div className="km-card p-5">
              <div className="text-xs font-medium text-secondary">Reused / Duplicate</div>
              <div className="mt-2 font-display text-3xl font-bold tracking-tight text-danger">
                {report.reused_count}
              </div>
              <div className="mt-2 text-xs text-faint">
                {report.duplicate_count} duplicate {report.duplicate_count === 1 ? "group" : "groups"}
              </div>
            </div>

            <div className="km-card p-5">
              <div className="text-xs font-medium text-secondary">Needs Attention</div>
              <div className="mt-2 font-display text-3xl font-bold tracking-tight text-info">
                {report.attention_count}
              </div>
              <div className="mt-2 text-xs text-faint">Missing info / weak / reused</div>
            </div>
          </div>

          <div className="km-card p-6">
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
              <h3 className="flex items-center gap-2 font-display text-base font-semibold text-primary">
                <ShieldAlert className="h-5 w-5 text-accent-strong" />
                Audit Findings ({report.findings.length})
              </h3>
              <span className="text-xs text-secondary">Click any entry to inspect or update</span>
            </div>

            {report.findings.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line-strong bg-elevated/30 py-12 text-center">
                <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-soft text-accent-strong">
                  <CheckCircle2 className="h-7 w-7" />
                </div>
                <p className="text-sm font-semibold text-primary">
                  All {report.total_credentials} entries look healthy
                </p>
                <p className="mt-1.5 max-w-md text-xs leading-relaxed text-secondary">
                  No weak, reused, or empty passwords were detected in your local vault.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5">
                {report.findings.map((finding) => {
                  const badge =
                    finding.severity === "high"
                      ? "border-danger-border bg-danger-soft text-danger"
                      : finding.severity === "medium"
                        ? "border-warning-border bg-warning-soft text-warning"
                        : "border-info-border bg-info-soft text-info";

                  return (
                    <button
                      key={finding.entry_id}
                      type="button"
                      onClick={() => onOpenEntry(finding.entry_id)}
                      className="flex w-full cursor-pointer items-center justify-between gap-4 rounded-xl border border-line bg-elevated/35 p-4 text-left transition hover:border-line-strong hover:bg-hover/70"
                    >
                      <div className="flex min-w-0 items-start gap-3">
                        <div className={`mt-0.5 rounded-lg p-2 ${badge}`}>
                          {finding.severity === "high" ? (
                            <AlertCircle className="h-4 w-4" />
                          ) : finding.severity === "medium" ? (
                            <AlertTriangle className="h-4 w-4" />
                          ) : (
                            <KeyRound className="h-4 w-4" />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate font-semibold text-primary">{finding.site_name}</span>
                            <span className="rounded-md bg-muted px-2 py-0.5 text-[11px] text-secondary">
                              {finding.category}
                            </span>
                          </div>
                          <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
                            {finding.issues.map((issue) => (
                              <span key={issue} className="text-xs text-secondary">
                                • {issue}
                              </span>
                            ))}
                          </div>
                        </div>
                      </div>
                      <span className={`shrink-0 rounded-full border px-2.5 py-1 text-[10px] font-bold tracking-wide uppercase ${badge}`}>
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
          className="km-card flex items-center justify-center gap-3 p-12 text-sm text-secondary"
        >
          <RefreshCw className="h-5 w-5 animate-spin text-accent-strong" />
          Scanning encrypted vault locally...
        </div>
      )}

      {!report && !loading && (
        <div className="km-card flex flex-col items-center justify-center gap-3 p-12 text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-soft text-accent-strong">
            <ShieldCheck className="h-7 w-7" />
          </div>
          <p className="text-sm text-secondary">Click Re-scan Vault to run a local security analysis.</p>
        </div>
      )}

      <div
        data-testid="security-score-limitations"
        className="rounded-xl border border-line bg-muted/30 p-4 text-xs leading-relaxed text-secondary"
      >
        <strong className="font-semibold text-primary">How this score works &amp; its limits:</strong>{" "}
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
