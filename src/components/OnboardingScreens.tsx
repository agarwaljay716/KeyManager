import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArchiveRestore,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  HardDrive,
  KeyRound,
  Lock,
  ShieldCheck,
  Unlock,
  WifiOff,
} from "lucide-react";
import { api, formatError } from "../api";
import { BrandMark } from "./ui";
import { strengthColor } from "../lib/presentation";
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
  const [shake, setShake] = useState(false);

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

  const triggerShake = () => {
    setShake(true);
    window.setTimeout(() => setShake(false), 340);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (masterPassword.length < 8) {
      setErrorMsg("Master password must be at least 8 characters long.");
      triggerShake();
      return;
    }
    if (masterPassword !== confirmPassword) {
      setErrorMsg("Master password and confirmation do not match.");
      triggerShake();
      return;
    }
    if (!understoodIrrecoverable) {
      setErrorMsg(
        "Please confirm that you understand forgetting the master password cannot be bypassed."
      );
      triggerShake();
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
      triggerShake();
    } finally {
      setLoading(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!masterPassword) {
      setErrorMsg("Enter your master password to unlock.");
      triggerShake();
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
      triggerShake();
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

  return (
    <div className="km-lock-bg relative flex h-screen w-screen items-center justify-center overflow-hidden p-6">
      {/* decorative vault rings */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 flex items-center justify-center">
        <div className="km-vault-ring h-[520px] w-[520px]" />
        <div className="km-vault-ring h-[760px] w-[760px]" />
        <div className="km-vault-ring h-[1040px] w-[1040px]" />
      </div>

      <div className={`relative z-10 w-full max-w-[540px] ${shake ? "km-shake" : ""}`}>
        {/* Brand header */}
        <div className="mb-8 flex flex-col items-center text-center">
          <BrandMark size="xl" className="mb-5 drop-shadow-[0_12px_30px_rgba(0,0,0,0.45)]" />
          <p className="km-eyebrow mb-2 text-accent-strong">KeyManager</p>
          <h1 className="font-display text-[2rem] font-bold tracking-tight text-primary">
            {step === "unlock" ? "Open your vault" : "Your digital vault"}
          </h1>
          <p className="mt-2 max-w-sm text-sm leading-relaxed text-secondary">
            {step === "unlock"
              ? "Enter your master password to decrypt your credentials locally."
              : "A private, offline password vault protected by modern encryption."}
          </p>
        </div>

        <div className="km-card p-7 sm:p-8">
          <div className="mb-6 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs text-secondary">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-elevated px-2.5 py-1 font-medium">
                <WifiOff className="h-3.5 w-3.5 text-accent-strong" />
                100% offline
              </span>
              <span className="hidden rounded-full border border-line bg-elevated px-2.5 py-1 font-medium sm:inline-flex">
                v{status.app_version}
              </span>
            </div>
            {status.initialized && step !== "welcome" && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-secondary">
                <Lock className="h-3.5 w-3.5" />
                Encrypted vault
              </span>
            )}
          </div>

          {step === "welcome" && (
            <div className="space-y-6">
              <div>
                <h2 className="font-display text-xl font-semibold tracking-tight text-primary">
                  Welcome to KeyManager
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-secondary">
                  Your credentials never leave this Windows device. KeyManager stores
                  everything inside a local SQLite vault encrypted with{" "}
                  <span className="font-medium text-primary">Argon2id</span> key derivation and{" "}
                  <span className="font-medium text-primary">AES-256-GCM</span> authenticated
                  encryption.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-line bg-elevated/60 p-4">
                  <HardDrive className="mb-2.5 h-5 w-5 text-accent-strong" />
                  <div className="text-sm font-semibold text-primary">Local only</div>
                  <p className="mt-1 text-xs leading-relaxed text-secondary">
                    No cloud, no sync, no telemetry.
                  </p>
                </div>
                <div className="rounded-xl border border-line bg-elevated/60 p-4">
                  <ShieldCheck className="mb-2.5 h-5 w-5 text-accent-strong" />
                  <div className="text-sm font-semibold text-primary">Zero plaintext</div>
                  <p className="mt-1 text-xs leading-relaxed text-secondary">
                    Keys stay in memory and wipe on lock.
                  </p>
                </div>
                <div className="rounded-xl border border-line bg-elevated/60 p-4">
                  <KeyRound className="mb-2.5 h-5 w-5 text-accent-strong" />
                  <div className="text-sm font-semibold text-primary">One master key</div>
                  <p className="mt-1 text-xs leading-relaxed text-secondary">
                    A single password protects every entry.
                  </p>
                </div>
              </div>

              <div className="flex flex-col gap-3 pt-1 sm:flex-row">
                <button
                  type="button"
                  onClick={() => goToStep("create")}
                  className="km-btn km-btn-primary km-btn-lg flex-1"
                >
                  Create Master Password
                  <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    closeRestoreModal();
                    setRestoreOpen(true);
                  }}
                  className="km-btn km-btn-secondary km-btn-lg"
                >
                  <ArchiveRestore className="h-4 w-4 text-accent-strong" />
                  Restore Backup
                </button>
              </div>
            </div>
          )}
          {step === "create" && (
            <form onSubmit={handleCreateVault} className="space-y-5">
              <div>
                <h2 className="font-display text-xl font-semibold tracking-tight text-primary">
                  Create Your Master Password
                </h2>
                <p className="mt-1.5 text-sm leading-relaxed text-secondary">
                  Choose a strong, memorable passphrase. A unique 256-bit random salt
                  will be generated for your vault.
                </p>
              </div>

              <div>
                <label htmlFor="create-master-password" className="km-label">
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
                    className="km-input rounded-xl py-3 pr-11 pl-3.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? "Hide master password" : "Show master password"}
                    className="km-icon-btn absolute top-1/2 right-2 -translate-y-1/2"
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                {strength && (
                  <div className="mt-3 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-secondary">
                        Strength: <strong className="font-semibold text-primary">{strength.label}</strong>
                      </span>
                      <span className="font-mono text-[11px] text-faint">{strength.entropy_bits} bits</span>
                    </div>
                    <div className="grid grid-cols-4 gap-1.5">
                      {[1, 2, 3, 4].map((bar) => (
                        <div
                          key={bar}
                          className="h-1.5 rounded-full transition-all"
                          style={{
                            backgroundColor:
                              strength.score >= bar ? strengthColor(strength.score) : "var(--bg-hover)",
                          }}
                        />
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div>
                <label htmlFor="create-confirm-password" className="km-label">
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
                  className="km-input rounded-xl px-3.5 py-3 text-sm"
                />
              </div>

              <div className="rounded-xl border border-warning-border bg-warning-soft/70 p-4 text-xs">
                <div className="flex items-start gap-3">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
                  <div className="space-y-1">
                    <p className="font-semibold text-primary">No password recovery backdoor</p>
                    <p className="leading-relaxed text-secondary">
                      KeyManager never stores your master password and cannot reset or
                      recover your vault if forgotten unless you have an encrypted backup
                      with its known passphrase.
                    </p>
                  </div>
                </div>
                <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-xs font-medium text-primary">
                  <input
                    type="checkbox"
                    checked={understoodIrrecoverable}
                    disabled={loading}
                    onChange={(e) => setUnderstoodIrrecoverable(e.target.checked)}
                    className="km-check mt-0.5"
                  />
                  <span>I understand that forgetting my master password makes my vault unrecoverable.</span>
                </label>
              </div>

              {errorMsg && (
                <div
                  role="alert"
                  aria-live="assertive"
                  className="rounded-xl border border-danger-border bg-danger-soft px-3.5 py-3 text-xs text-danger"
                >
                  {errorMsg}
                </div>
              )}

              <div className="flex items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => goToStep("welcome")}
                  disabled={loading}
                  className="km-btn km-btn-secondary km-btn-lg"
                >
                  Back
                </button>
                <button type="submit" disabled={loading} className="km-btn km-btn-primary km-btn-lg flex-1">
                  {loading ? "Deriving key & initializing..." : "Initialize Encrypted Vault"}
                </button>
              </div>
            </form>
          )}

          {step === "unlock" && (
            <form onSubmit={handleUnlock} className="space-y-5">
              <div className="flex items-center gap-3.5 rounded-xl border border-line bg-elevated/60 p-4">
                <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
                  <Lock className="h-5 w-5" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-primary">Vault Locked</div>
                  <div className="truncate text-xs text-secondary">
                    {status.entry_count} encrypted {status.entry_count === 1 ? "entry" : "entries"} · stored locally
                  </div>
                </div>
              </div>

              <div>
                <label htmlFor="unlock-master-password" className="km-label">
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
                    className="km-input rounded-xl py-3 pr-11 pl-3.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? "Hide password" : "Show password"}
                    className="km-icon-btn absolute top-1/2 right-2 -translate-y-1/2"
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {errorMsg && (
                <div
                  role="alert"
                  aria-live="assertive"
                  className="rounded-xl border border-danger-border bg-danger-soft px-3.5 py-3 text-xs text-danger"
                >
                  {errorMsg}
                </div>
              )}

              <button type="submit" disabled={loading} className="km-btn km-btn-primary km-btn-lg w-full">
                {loading ? (
                  <>
                    <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-on-accent/30 border-t-on-accent" />
                    Verifying Argon2id Key...
                  </>
                ) : (
                  <>
                    <Unlock className="h-4 w-4" />
                    Unlock Vault
                  </>
                )}
              </button>

              <div className="flex items-center justify-center border-t border-line pt-4">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    closeRestoreModal();
                    setRestoreOpen(true);
                  }}
                  className="km-btn km-btn-ghost text-secondary"
                >
                  <ArchiveRestore className="h-4 w-4" />
                  Restore Backup
                </button>
              </div>
            </form>
          )}
        </div>

        <p className="mt-5 text-center text-[11px] text-faint">
          Encrypted locally with Argon2id + AES-256-GCM · Your data never leaves this device
        </p>
      </div>

      {/* Restore Encrypted Backup Modal */}
      {restoreOpen && (
        <div
          className="km-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="restore-dialog-title"
        >
          <div className="km-dialog w-full max-w-md p-6">
            <div className="mb-5 flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
                <ArchiveRestore className="h-5 w-5" />
              </div>
              <div>
                <h3 id="restore-dialog-title" className="font-display text-lg font-semibold text-primary">
                  Restore Encrypted Backup
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-secondary">
                  Backup authenticity is verified via AES-256-GCM before any local vault
                  data is modified.
                </p>
              </div>
            </div>
            <form onSubmit={handleRestore} className="space-y-4">
              <div>
                <label htmlFor="restore-backup-path" className="km-label">
                  Backup File (.kmbak)
                </label>
                <div className="flex gap-2">
                  <input
                    id="restore-backup-path"
                    type="text"
                    readOnly
                    value={backupPath}
                    placeholder="Select .kmbak file..."
                    className="km-input flex-1 rounded-xl px-3 py-2.5 text-xs"
                  />
                  <button
                    type="button"
                    disabled={restoring}
                    onClick={handlePickBackup}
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
                  value={backupPassword}
                  onChange={(e) => setBackupPassword(e.target.value)}
                  placeholder="Enter master password used for this backup"
                  autoComplete="off"
                  disabled={restoring}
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
                    I understand restoring will replace the existing local vault ({status.entry_count} entries) once the backup passes cryptographic verification.
                  </span>
                </label>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  disabled={restoring}
                  onClick={closeRestoreModal}
                  className="km-btn km-btn-secondary"
                >
                  Cancel
                </button>
                <button type="submit" disabled={restoring} className="km-btn km-btn-primary">
                  <CheckCircle2 className="h-4 w-4" />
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

