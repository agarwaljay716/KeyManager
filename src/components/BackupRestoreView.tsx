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
  const [lastExport, setLastExport] = useState<BackupVerificationResult | null>(
    null
  );

  // Verify state
  const [verifyPath, setVerifyPath] = useState("");
  const [verifyPassword, setVerifyPassword] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifiedResult, setVerifiedResult] =
    useState<BackupVerificationResult | null>(null);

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
      onToast(
        "success",
        `Encrypted backup exported (${res.entry_count} entries).`
      );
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
      onToast(
        "error",
        "Confirm overwrite to replace your existing local vault."
      );
      return;
    }
    setRestoring(true);
    try {
      const next = await api.restoreEncryptedBackup(
        restorePath,
        restorePassword,
        confirmOverwrite
      );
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
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight">Backup & Restore</h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Export, verify, and restore versioned{" "}
          <code className="rounded px-1 text-xs">.kmbak</code> backups encrypted
          with Argon2id + AES-256-GCM. Plaintext backups are never created.
        </p>
      </div>

      {/* Export Card */}
      <div className="km-surface rounded-2xl p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="flex items-start gap-3.5">
            <div className="rounded-xl bg-blue-500/15 p-3 text-blue-400">
              <Archive className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-semibold">
                Export Encrypted Vault Backup
              </h3>
              <p className="mt-1 text-xs text-[var(--text-secondary)]">
                Preserves vault KDF metadata and all {status.entry_count}{" "}
                credentials encrypted with a fresh random backup salt, a fresh
                AES-256-GCM nonce, and authenticated metadata for every export.
                Verification requires your master password; plaintext backups
                are never written.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleExport}
            disabled={exporting}
            className="shrink-0 cursor-pointer rounded-xl bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            {exporting ? "Encrypting Backup..." : "Export .kmbak Backup"}
          </button>
        </div>
        {lastExport && (
          <div className="km-elevated mt-4 flex items-center gap-2 rounded-xl px-4 py-3 text-xs text-emerald-400">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              Exported v{lastExport.format_version} backup ({lastExport.entry_count}{" "}
              entries) at {new Date(lastExport.exported_at).toLocaleString()}.
            </span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Verify Card */}
        <form onSubmit={handleVerify} className="km-surface space-y-4 rounded-2xl p-6">
          <div className="flex items-center gap-2.5">
            <FileCheck2 className="h-5 w-5 text-blue-400" />
            <h3 className="text-base font-semibold">Verify Backup Integrity</h3>
          </div>
          <p className="text-xs text-[var(--text-secondary)]">
            Authenticate a <code className="text-xs">.kmbak</code> file using its
            master password without altering your active vault.
          </p>

          <div>
            <label
              htmlFor="verify-backup-path"
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
              Backup File
            </label>
            <div className="flex gap-2">
              <input
                id="verify-backup-path"
                type="text"
                readOnly
                value={verifyPath}
                placeholder="Choose .kmbak file..."
                className="km-input flex-1 rounded-xl px-3 py-2 text-xs"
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
                className="km-elevated cursor-pointer rounded-xl px-3 py-2 text-xs font-medium disabled:opacity-50"
              >
                Browse
              </button>
            </div>
          </div>

          <div>
            <label
              htmlFor="verify-backup-password"
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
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
              className="km-input w-full rounded-xl px-3 py-2 text-sm"
            />
          </div>

          <button
            type="submit"
            disabled={verifying}
            className="km-elevated w-full cursor-pointer rounded-xl px-4 py-2.5 text-xs font-semibold hover:border-blue-500/50 disabled:opacity-50"
          >
            {verifying ? "Authenticating..." : "Verify Backup Authenticity"}
          </button>

          {verifiedResult && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-emerald-400">
                <ShieldCheck className="h-4 w-4" />
                Backup Authenticated
              </div>
              <div className="mt-1.5 space-y-0.5 text-[var(--text-secondary)]">
                <div>Format: v{verifiedResult.format_version} ({verifiedResult.kdf.algorithm})</div>
                <div>Entries: {verifiedResult.entry_count}</div>
                <div>
                  Exported: {new Date(verifiedResult.exported_at).toLocaleString()}
                </div>
              </div>
            </div>
          )}
        </form>

        {/* Restore Card */}
        <form onSubmit={handleRestore} className="km-surface space-y-4 rounded-2xl p-6">
          <div className="flex items-center gap-2.5">
            <ArchiveRestore className="h-5 w-5 text-blue-400" />
            <h3 className="text-base font-semibold">Restore Encrypted Backup</h3>
          </div>
          <p className="text-xs text-[var(--text-secondary)]">
            Corrupted or unauthenticated backups are rejected before touching your
            database.
          </p>

          <div>
            <label
              htmlFor="restore-backup-path"
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
              Backup File
            </label>
            <div className="flex gap-2">
              <input
                id="restore-backup-path"
                type="text"
                readOnly
                value={restorePath}
                placeholder="Choose .kmbak file..."
                className="km-input flex-1 rounded-xl px-3 py-2 text-xs"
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
                className="km-elevated cursor-pointer rounded-xl px-3 py-2 text-xs font-medium disabled:opacity-50"
              >
                Browse
              </button>
            </div>
          </div>

          <div>
            <label
              htmlFor="restore-backup-password"
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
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
              className="km-input w-full rounded-xl px-3 py-2 text-sm"
            />
          </div>

          {status.initialized && (
            <label className="flex cursor-pointer items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs">
              <input
                type="checkbox"
                checked={confirmOverwrite}
                disabled={restoring}
                onChange={(e) => setConfirmOverwrite(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-blue-600"
              />
              <span>
                <span className="inline-flex items-center gap-1 font-semibold text-amber-400">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Overwrite Existing Vault:
                </span>{" "}
                Replace all {status.entry_count} current credentials once backup
                verification succeeds.
              </span>
            </label>
          )}

          <button
            type="submit"
            disabled={restoring}
            className="w-full cursor-pointer rounded-xl bg-blue-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            {restoring ? "Verifying & Restoring..." : "Verify & Restore Vault"}
          </button>
        </form>
      </div>
    </div>
  );
};
