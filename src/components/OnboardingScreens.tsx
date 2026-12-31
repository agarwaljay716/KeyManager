import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArchiveRestore,
  CheckCircle2,
  Eye,
  EyeOff,
  HardDrive,
  KeyRound,
  Lock,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { api, formatError } from "../api";
import type { PasswordStrength, VaultStatus } from "../types";

interface OnboardingProps {
  status: VaultStatus;
  onUnlocked: (newStatus: VaultStatus) => void;
  onToast: (type: "success" | "error" | "info", text: string) => void;
}

export const OnboardingScreens: React.FC<OnboardingProps> = ({
  status,
  onUnlocked,
  onToast,
}) => {
  const [step, setStep] = useState<"welcome" | "create" | "unlock">(
    status.initialized ? "unlock" : "welcome"
  );
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [understoodIrrecoverable, setUnderstoodIrrecoverable] = useState(false);
  const [strength, setStrength] = useState<PasswordStrength | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Restore modal state for Welcome/Unlock screens
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [backupPath, setBackupPath] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [confirmOverwrite, setConfirmOverwrite] = useState(false);
  const [restoring, setRestoring] = useState(false);

  const clearMasterInputs = () => {
    setMasterPassword("");
    setConfirmPassword("");
    setShowPw(false);
    setStrength(null);
    setUnderstoodIrrecoverable(false);
  };

  const goToStep = (next: "welcome" | "create" | "unlock") => {
    clearMasterInputs();
    setErrorMsg(null);
    setStep(next);
  };

  const closeRestoreModal = () => {
    setRestoreOpen(false);
    setBackupPath("");
    setBackupPassword("");
    setConfirmOverwrite(false);
  };

  useEffect(() => {
    setStep(status.initialized ? "unlock" : "welcome");
    setMasterPassword("");
    setConfirmPassword("");
    setShowPw(false);
    setStrength(null);
    setErrorMsg(null);
    setRestoreOpen(false);
    setBackupPath("");
    setBackupPassword("");
    setConfirmOverwrite(false);
  }, [status.initialized]);

  // Escape closes the restore modal and wipes its sensitive fields.
  useEffect(() => {
    if (!restoreOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !restoring) {
        closeRestoreModal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [restoreOpen, restoring]);

  useEffect(() => {
    if (step !== "create") return;
    if (!masterPassword) {
      setStrength(null);
      return;
    }
    let active = true;
    api
      .evaluatePasswordStrength(masterPassword)
      .then((s) => {
        if (active) setStrength(s);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [masterPassword, step]);

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (masterPassword.length < 8) {
      setErrorMsg("Master password must be at least 8 characters long.");
      return;
    }
    if (masterPassword !== confirmPassword) {
      setErrorMsg("Master password and confirmation do not match.");
      return;
    }
    if (!understoodIrrecoverable) {
      setErrorMsg(
        "Please confirm that you understand forgetting the master password cannot be bypassed."
      );
      return;
    }
    setLoading(true);
    try {
      const next = await api.initializeVault(masterPassword, confirmPassword);
      clearMasterInputs();
      onToast("success", "Encrypted vault initialized locally.");
      onUnlocked(next);
    } catch (err) {
      clearMasterInputs();
      setErrorMsg(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!masterPassword) {
      setErrorMsg("Enter your master password to unlock.");
      return;
    }
    setLoading(true);
    try {
      const next = await api.unlockVault(masterPassword);
      clearMasterInputs();
      onToast("success", "Vault unlocked.");
      onUnlocked(next);
    } catch (err) {
      // Clear after any unlock attempt so a rejected password does not linger in memory/UI.
      clearMasterInputs();
      setErrorMsg(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  const handlePickBackup = async () => {
    if (restoring) return;
    try {
      const p = await api.pickBackupOpenPath();
      if (p) setBackupPath(p);
    } catch (err) {
      onToast("error", formatError(err));
    }
  };

  const handleRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backupPath || !backupPassword) {
      onToast("error", "Select a backup file and enter its master password.");
      return;
    }
    if (status.initialized && !confirmOverwrite) {
      onToast("error", "Confirm overwriting the existing local vault.");
      return;
    }
    setRestoring(true);
    try {
      const next = await api.restoreEncryptedBackup(
        backupPath,
        backupPassword,
        status.initialized ? confirmOverwrite : false
      );
      closeRestoreModal();
      onToast("success", "Encrypted backup verified and restored.");
      onUnlocked(next);
    } catch (err) {
      // Clear the password after a failed restore attempt; keep path for retry.
      setBackupPassword("");
      onToast("error", formatError(err));
    } finally {
      setRestoring(false);
    }
  };

  const strengthColors = [
    "bg-slate-500",
    "bg-red-500",
    "bg-amber-500",
    "bg-blue-500",
    "bg-emerald-500",
  ];

  return (
    <div className="flex h-screen w-screen items-center justify-center p-6">
      <div className="km-surface w-full max-w-xl rounded-2xl p-8 shadow-2xl">
        {/* Header Brand */}
        <div className="mb-6 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <img
              src="/logo.png"
              alt="KeyManager logo"
              className="h-11 w-11 rounded-xl border border-blue-500/30 object-cover shadow-md"
            />
            <div>
              <h1 className="text-xl font-bold tracking-tight">KeyManager</h1>
              <p className="text-xs text-[var(--text-secondary)]">
                v{status.app_version} · Offline Encrypted Vault
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-400">
            <WifiOff className="h-3.5 w-3.5" />
            100% Offline
          </span>
        </div>

        {step === "welcome" && (
          <div className="space-y-6">
            <div>
              <h2 className="text-2xl font-semibold tracking-tight">
                Welcome to KeyManager
              </h2>
              <p className="mt-2 text-sm leading-relaxed text-[var(--text-secondary)]">
                Your credentials never leave this Windows device. KeyManager stores
                everything inside a local SQLite vault encrypted with{" "}
                <span className="font-medium text-[var(--text-primary)]">
                  Argon2id
                </span>{" "}
                key derivation and{" "}
                <span className="font-medium text-[var(--text-primary)]">
                  AES-256-GCM
                </span>{" "}
                authenticated encryption.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="km-elevated rounded-xl p-3.5">
                <HardDrive className="mb-2 h-5 w-5 text-blue-400" />
                <div className="text-sm font-medium">Local Only</div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  No cloud servers, no telemetry, no accounts.
                </p>
              </div>
              <div className="km-elevated rounded-xl p-3.5">
                <ShieldCheck className="mb-2 h-5 w-5 text-blue-400" />
                <div className="text-sm font-medium">Zero Plaintext</div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  Keys stay in Rust memory and wipe on lock.
                </p>
              </div>
              <div className="km-elevated rounded-xl p-3.5">
                <KeyRound className="mb-2 h-5 w-5 text-blue-400" />
                <div className="text-sm font-medium">One Master Key</div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  One master password protects every entry.
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-3 pt-2 sm:flex-row">
              <button
                type="button"
                onClick={() => goToStep("create")}
                className="flex-1 cursor-pointer rounded-xl bg-blue-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-blue-500"
              >
                Create Master Password
              </button>
              <button
                type="button"
                onClick={() => {
                  closeRestoreModal();
                  setRestoreOpen(true);
                }}
                className="km-elevated inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl px-4 py-3 text-sm font-medium transition hover:border-blue-500/50"
              >
                <ArchiveRestore className="h-4 w-4 text-blue-400" />
                Restore Backup
              </button>
            </div>
          </div>
        )}

        {step === "create" && (
          <form onSubmit={handleCreateVault} className="space-y-4">
            <div>
              <h2 className="text-xl font-semibold">Create Your Master Password</h2>
              <p className="mt-1 text-xs text-[var(--text-secondary)]">
                Choose a strong, memorable passphrase. A unique 256-bit random salt
                will be generated for your vault.
              </p>
            </div>

            <div>
              <label
                htmlFor="create-master-password"
                className="mb-1.5 block text-xs font-medium text-[var(--text-secondary)]"
              >
                Master Password
              </label>
              <div className="relative">
                <input
                  id="create-master-password"
                  type={showPw ? "text" : "password"}
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder="Minimum 8 characters (14+ recommended)"
                  autoComplete="new-password"
                  disabled={loading}
                  autoFocus
                  className="km-input w-full rounded-xl py-2.5 pr-10 pl-3.5 text-sm"
                />
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide master password" : "Show master password"}
                  className="absolute top-1/2 right-3 -translate-y-1/2 cursor-pointer text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {strength && (
                <div className="mt-2 space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-[var(--text-secondary)]">
                      Strength:{" "}
                      <strong className="text-[var(--text-primary)]">
                        {strength.label}
                      </strong>
                    </span>
                    <span className="text-[var(--text-muted)]">
                      {strength.entropy_bits} bits entropy
                    </span>
                  </div>
                  <div className="grid grid-cols-4 gap-1.5">
                    {[1, 2, 3, 4].map((bar) => (
                      <div
                        key={bar}
                        className={`h-1.5 rounded-full transition-colors ${
                          strength.score >= bar
                            ? strengthColors[strength.score]
                            : "bg-slate-700/40"
                        }`}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div>
              <label
                htmlFor="create-confirm-password"
                className="mb-1.5 block text-xs font-medium text-[var(--text-secondary)]"
              >
                Confirm Master Password
              </label>
              <input
                id="create-confirm-password"
                type={showPw ? "text" : "password"}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your master password"
                autoComplete="new-password"
                disabled={loading}
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200/90">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <div className="space-y-1 text-[var(--text-primary)]">
                  <p className="font-semibold">No Password Recovery Backdoor</p>
                  <p className="text-[var(--text-secondary)]">
                    KeyManager never stores your master password and cannot reset or
                    recover your vault if forgotten unless you have an encrypted backup
                    with its known passphrase.
                  </p>
                </div>
              </div>
              <label className="mt-3 flex cursor-pointer items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
                <input
                  type="checkbox"
                  checked={understoodIrrecoverable}
                  disabled={loading}
                  onChange={(e) => setUnderstoodIrrecoverable(e.target.checked)}
                  className="h-4 w-4 rounded accent-blue-600"
                />
                I understand that forgetting my master password makes my vault
                unrecoverable.
              </label>
            </div>

            {errorMsg && (
              <div
                role="alert"
                aria-live="assertive"
                className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-400"
              >
                {errorMsg}
              </div>
            )}

            <div className="flex items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => goToStep("welcome")}
                disabled={loading}
                className="km-elevated cursor-pointer rounded-xl px-4 py-2.5 text-sm font-medium disabled:opacity-50"
              >
                Back
              </button>
              <button
                type="submit"
                disabled={loading}
                className="flex-1 cursor-pointer rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-50"
              >
                {loading ? "Deriving Key & Initializing..." : "Initialize Encrypted Vault"}
              </button>
            </div>
          </form>
        )}

        {step === "unlock" && (
          <form onSubmit={handleUnlock} className="space-y-5">
            <div className="km-elevated flex items-center gap-3 rounded-xl p-3.5">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-500/15 text-blue-400">
                <Lock className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold">Vault Locked</div>
                <div className="truncate text-xs text-[var(--text-secondary)]">
                  {status.entry_count} encrypted{" "}
                  {status.entry_count === 1 ? "entry" : "entries"} ·{" "}
                  {status.vault_path}
                </div>
              </div>
            </div>

            <div>
              <label
                htmlFor="unlock-master-password"
                className="mb-1.5 block text-xs font-medium text-[var(--text-secondary)]"
              >
                Master Password
              </label>
              <div className="relative">
                <input
                  id="unlock-master-password"
                  type={showPw ? "text" : "password"}
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder="Enter your master password"
                  autoComplete="current-password"
                  disabled={loading}
                  autoFocus
                  className="km-input w-full rounded-xl py-2.5 pr-10 pl-3.5 text-sm"
                />
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide password" : "Show password"}
                  className="absolute top-1/2 right-3 -translate-y-1/2 cursor-pointer text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {errorMsg && (
              <div
                role="alert"
                aria-live="assertive"
                className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-400"
              >
                {errorMsg}
              </div>
            )}

            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                disabled={loading}
                onClick={() => {
                  closeRestoreModal();
                  setRestoreOpen(true);
                }}
                className="km-elevated inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3.5 py-2.5 text-xs font-medium hover:border-blue-500/40 disabled:opacity-50"
              >
                <ArchiveRestore className="h-4 w-4 text-blue-400" />
                Restore Backup
              </button>
              <button
                type="submit"
                disabled={loading}
                className="flex-1 cursor-pointer rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-50"
              >
                {loading ? "Verifying Argon2id Key..." : "Unlock Vault"}
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Restore Encrypted Backup Modal */}
      {restoreOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="restore-dialog-title"
        >
          <div className="km-surface w-full max-w-md rounded-2xl p-6 shadow-2xl">
            <h3 id="restore-dialog-title" className="text-lg font-semibold">
              Restore Encrypted Backup
            </h3>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Backup authenticity is verified via AES-256-GCM before any local vault
              data is modified.
            </p>
            <form onSubmit={handleRestore} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="restore-backup-path"
                  className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
                >
                  Backup File (.kmbak)
                </label>
                <div className="flex gap-2">
                  <input
                    id="restore-backup-path"
                    type="text"
                    readOnly
                    value={backupPath}
                    placeholder="Select .kmbak file..."
                    className="km-input flex-1 rounded-xl px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    disabled={restoring}
                    onClick={handlePickBackup}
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
                  value={backupPassword}
                  onChange={(e) => setBackupPassword(e.target.value)}
                  placeholder="Enter master password used for this backup"
                  autoComplete="off"
                  disabled={restoring}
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
                    I understand restoring will replace the existing local vault (
                    {status.entry_count} entries) once the backup passes cryptographic
                    verification.
                  </span>
                </label>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  disabled={restoring}
                  onClick={closeRestoreModal}
                  className="km-elevated cursor-pointer rounded-xl px-4 py-2 text-xs font-medium disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={restoring}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  {restoring ? "Verifying & Restoring..." : "Verify & Restore"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
