import React, { useState } from "react";
import {
  AlertTriangle,
  Archive,
  ArchiveRestore,
  CheckCircle2,
  FileCheck2,
  ShieldCheck,
} from "lucide-react";
import { api, formatError } from "../api";
import type { BackupVerificationResult, VaultStatus } from "../types";

interface BackupRestoreViewProps {
  status: VaultStatus;
  onRestored: (nextStatus: VaultStatus) => void;
  onToast: (type: "success" | "error" | "info", text: string) => void;
}

export const BackupRestoreView: React.FC<BackupRestoreViewProps> = ({
  status,
  onRestored,
  onToast,
}) => {
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState<BackupVerificationResult | null>(null);

  // Verify state
  const [verifyPath, setVerifyPath] = useState("");
  const [verifyPassword, setVerifyPassword] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifiedResult, setVerifiedResult] = useState<BackupVerificationResult | null>(null);

  // Restore state
  const [restorePath, setRestorePath] = useState("");
  const [restorePassword, setRestorePassword] = useState("");
  const [confirmOverwrite, setConfirmOverwrite] = useState(false);
  const [restoring, setRestoring] = useState(false);

  const handleExport = async () => {
    if (exporting) return;
    try {
      const dest = await api.pickBackupSavePath();
      if (!dest) return;
      setExporting(true);
      const res = await api.exportEncryptedBackup(dest);
      setLastExport(res);
      onToast("success", `Encrypted backup exported (${res.entry_count} entries).`);
    } catch (err) {
      onToast("error", formatError(err));
    } finally {
      setExporting(false);
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (verifying) return;
    if (!verifyPath || !verifyPassword) {
      onToast("error", "Select a backup file and enter its master password.");
      return;
    }
    setVerifying(true);
    setVerifiedResult(null);
    try {
      const res = await api.verifyEncryptedBackup(verifyPath, verifyPassword);
      setVerifiedResult(res);
      onToast("success", "Backup signature and AES-256-GCM tag verified.");
    } catch (err) {
      onToast("error", formatError(err));
    } finally {
      // Clear the backup password after every verification attempt.
      setVerifyPassword("");
      setVerifying(false);
    }
  };

  const handleRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (restoring) return;
    if (!restorePath || !restorePassword) {
      onToast("error", "Select a backup file and enter its master password.");
      return;
    }
    if (status.initialized && !confirmOverwrite) {
      onToast("error", "Confirm overwrite to replace your existing local vault.");
      return;
    }
    setRestoring(true);
    try {
      const next = await api.restoreEncryptedBackup(restorePath, restorePassword, confirmOverwrite);
      onToast("success", "Vault restored from verified encrypted backup.");
      onRestored(next);
    } catch (err) {
      onToast("error", formatError(err));
    } finally {
      // Clear the backup password and overwrite confirmation after every
      // restore attempt so retries require a fresh explicit confirmation.
      setRestorePassword("");
      setConfirmOverwrite(false);
      setRestoring(false);
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <p className="km-eyebrow mb-2">Vault</p>
        <h2 className="km-page-title">Backup & Restore</h2>
        <p className="mt-1.5 text-sm text-secondary">
          Export, verify, and restore versioned{" "}
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-primary">.kmbak</code> backups
          encrypted with Argon2id + AES-256-GCM. Plaintext backups are never created.
        </p>
      </div>

      {/* Export Card */}
      <div className="km-card p-6">
        <div className="flex flex-col justify-between gap-5 sm:flex-row sm:items-start">
          <div className="flex items-start gap-4">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
              <Archive className="h-6 w-6" />
            </div>
            <div>
              <h3 className="font-display text-base font-semibold text-primary">Export Encrypted Vault Backup</h3>
              <p className="mt-1.5 max-w-2xl text-xs leading-relaxed text-secondary">
                Preserves vault KDF metadata and all {status.entry_count} credentials encrypted with a fresh random
                backup salt, a fresh AES-256-GCM nonce, and authenticated metadata for every export. Verification
                requires your master password; plaintext backups are never written.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleExport}
            disabled={exporting}
            className="km-btn km-btn-primary shrink-0"
          >
            {exporting ? "Encrypting Backup..." : "Export .kmbak Backup"}
          </button>
        </div>
        {lastExport && (
          <div className="mt-4 flex items-center gap-2 rounded-xl border border-accent-border/60 bg-accent-soft/50 px-4 py-3 text-xs text-accent-strong">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              Exported v{lastExport.format_version} backup ({lastExport.entry_count} entries) at{" "}
              {new Date(lastExport.exported_at).toLocaleString()}.
            </span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Verify Card */}
        <form onSubmit={handleVerify} className="km-card space-y-4 p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-info-soft text-info">
              <FileCheck2 className="h-5 w-5" />
            </div>
            <div>
              <h3 className="font-display text-base font-semibold text-primary">Verify Backup Integrity</h3>
              <p className="mt-1 text-xs leading-relaxed text-secondary">
                Authenticate a <code className="font-mono text-[11px]">.kmbak</code> file using its master password
                without altering your active vault.
              </p>
            </div>
          </div>

          <div>
            <label htmlFor="verify-backup-path" className="km-label">
              Backup File
            </label>
            <div className="flex gap-2">
              <input
                id="verify-backup-path"
                type="text"
                readOnly
                value={verifyPath}
                placeholder="Choose .kmbak file..."
                className="km-input flex-1 rounded-xl px-3 py-2.5 text-xs"
              />
              <button
                type="button"
                disabled={verifying}
                onClick={async () => {
                  try {
                    const p = await api.pickBackupOpenPath();
                    if (p) setVerifyPath(p);
                  } catch (err) {
                    onToast("error", formatError(err));
                  }
                }}
                className="km-btn km-btn-secondary"
              >
                Browse
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="verify-backup-password" className="km-label">
              Backup Master Password
            </label>
            <input
              id="verify-backup-password"
              type="password"
              value={verifyPassword}
              disabled={verifying}
              onChange={(e) => setVerifyPassword(e.target.value)}
              placeholder="Master password for backup"
              autoComplete="off"
              className="km-input w-full rounded-xl px-3 py-2.5 text-sm"
            />
          </div>

          <button type="submit" disabled={verifying} className="km-btn km-btn-secondary w-full">
            {verifying ? "Authenticating..." : "Verify Backup Authenticity"}
          </button>

          {verifiedResult && (
            <div className="rounded-xl border border-accent-border/60 bg-accent-soft/50 p-4 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-accent-strong">
                <ShieldCheck className="h-4 w-4" />
                Backup Authenticated
              </div>
              <div className="mt-2 space-y-1 text-secondary">
                <div>Format: v{verifiedResult.format_version} ({verifiedResult.kdf.algorithm})</div>
                <div>Entries: {verifiedResult.entry_count}</div>
                <div>Exported: {new Date(verifiedResult.exported_at).toLocaleString()}</div>
              </div>
            </div>
          )}
        </form>

        {/* Restore Card */}
        <form onSubmit={handleRestore} className="km-card space-y-4 p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-warning-soft text-warning">
              <ArchiveRestore className="h-5 w-5" />
            </div>
            <div>
              <h3 className="font-display text-base font-semibold text-primary">Restore Encrypted Backup</h3>
              <p className="mt-1 text-xs leading-relaxed text-secondary">
                Corrupted or unauthenticated backups are rejected before touching your database.
              </p>
            </div>
          </div>

          <div>
            <label htmlFor="restore-backup-path" className="km-label">
              Backup File
            </label>
            <div className="flex gap-2">
              <input
                id="restore-backup-path"
                type="text"
                readOnly
                value={restorePath}
                placeholder="Choose .kmbak file..."
                className="km-input flex-1 rounded-xl px-3 py-2.5 text-xs"
              />
              <button
                type="button"
                disabled={restoring}
                onClick={async () => {
                  try {
                    const p = await api.pickBackupOpenPath();
                    if (p) setRestorePath(p);
                  } catch (err) {
                    onToast("error", formatError(err));
                  }
                }}
                className="km-btn km-btn-secondary"
              >
                Browse
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="restore-backup-password" className="km-label">
              Backup Master Password
            </label>
            <input
              id="restore-backup-password"
              type="password"
              value={restorePassword}
              disabled={restoring}
              onChange={(e) => setRestorePassword(e.target.value)}
              placeholder="Master password for backup"
              autoComplete="off"
              className="km-input w-full rounded-xl px-3 py-2.5 text-sm"
            />
          </div>

          {status.initialized && (
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-warning-border bg-warning-soft/60 p-3 text-xs">
              <input
                type="checkbox"
                checked={confirmOverwrite}
                disabled={restoring}
                onChange={(e) => setConfirmOverwrite(e.target.checked)}
                className="km-check mt-0.5"
              />
              <span className="leading-relaxed text-secondary">
                <span className="inline-flex items-center gap-1 font-semibold text-warning">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Overwrite Existing Vault:
                </span>{" "}
                Replace all {status.entry_count} current credentials once backup verification succeeds.
              </span>
            </label>
          )}

          <button type="submit" disabled={restoring} className="km-btn km-btn-primary w-full">
            {restoring ? "Verifying & Restoring..." : "Verify & Restore Vault"}
          </button>
        </form>
      </div>
    </div>
  );
};
