import React, { useState } from "react";
import { ClipboardCheck, Database, KeyRound, Lock, Monitor, Moon, Sun } from "lucide-react";
import { api, formatError } from "../api";
import type { AppPreferences, VaultStatus } from "../types";

interface SettingsViewProps {
  status: VaultStatus;
  preferences: AppPreferences;
  onPreferencesUpdated: (prefs: AppPreferences) => void;
  onToast: (type: "success" | "error" | "info", text: string) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  status,
  preferences,
  onPreferencesUpdated,
  onToast,
}) => {
  const [savingPrefs, setSavingPrefs] = useState(false);

  // Change master password state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [changingPw, setChangingPw] = useState(false);

  const savePrefs = async (next: AppPreferences) => {
    setSavingPrefs(true);
    try {
      const saved = await api.updatePreferences(next);
      onPreferencesUpdated(saved);
      onToast("success", "Settings saved.");
    } catch (err) {
      onToast("error", formatError(err));
    } finally {
      setSavingPrefs(false);
    }
  };

  const handleChangeMasterPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || !newPassword || !confirmNewPassword) {
      onToast("error", "Fill in all master password fields.");
      return;
    }
    if (changingPw) return;
    setChangingPw(true);
    try {
      await api.changeMasterPassword(currentPassword, newPassword, confirmNewPassword);
      onToast("success", "Master password updated and all credentials re-encrypted with a fresh salt.");
    } catch (err) {
      onToast("error", formatError(err));
    } finally {
      // Always clear master password fields after an attempt (success or failure).
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setChangingPw(false);
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <p className="km-eyebrow mb-2">Preferences</p>
        <h2 className="km-page-title">Settings</h2>
        <p className="mt-1.5 text-sm text-secondary">
          Configure appearance, automatic locking, clipboard protection, and master password rotation.
        </p>
      </div>

      {/* Appearance */}
      <div className="km-card p-6">
        <div className="flex items-center gap-2.5">
          <Monitor className="h-5 w-5 text-accent-strong" />
          <h3 className="font-display text-base font-semibold text-primary">Appearance</h3>
        </div>
        <p className="mt-1.5 text-xs text-secondary">Choose the theme that fits your workspace. Both are designed for clarity.</p>

        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 max-w-2xl">
          <button
            type="button"
            disabled={savingPrefs}
            onClick={() => savePrefs({ ...preferences, theme: "dark" })}
            className={`group cursor-pointer rounded-2xl border p-4 text-left transition ${
              preferences.theme === "dark"
                ? "border-accent-border bg-accent-soft/40 ring-1 ring-accent-border"
                : "border-line bg-elevated/30 hover:border-line-strong"
            }`}
          >
            <div className="km-theme-preview km-theme-preview-dark mb-4">
              <span />
              <span />
            </div>
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Moon className="h-4 w-4 text-secondary" />
                <span className="text-sm font-semibold text-primary">Dark Charcoal</span>
              </div>
              <span
                className={`h-4 w-4 rounded-full border-2 ${
                  preferences.theme === "dark" ? "border-accent bg-accent" : "border-line-strong"
                }`}
                aria-hidden="true"
              />
            </div>
            <p className="mt-1.5 text-xs text-secondary">Deep graphite surfaces with emerald accents.</p>
          </button>

          <button
            type="button"
            disabled={savingPrefs}
            onClick={() => savePrefs({ ...preferences, theme: "light" })}
            className={`group cursor-pointer rounded-2xl border p-4 text-left transition ${
              preferences.theme === "light"
                ? "border-accent-border bg-accent-soft/40 ring-1 ring-accent-border"
                : "border-line bg-elevated/30 hover:border-line-strong"
            }`}
          >
            <div className="km-theme-preview km-theme-preview-light mb-4">
              <span />
              <span />
            </div>
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Sun className="h-4 w-4 text-secondary" />
                <span className="text-sm font-semibold text-primary">Light Clean</span>
              </div>
              <span
                className={`h-4 w-4 rounded-full border-2 ${
                  preferences.theme === "light" ? "border-accent bg-accent" : "border-line-strong"
                }`}
                aria-hidden="true"
              />
            </div>
            <p className="mt-1.5 text-xs text-secondary">Bright, crisp surfaces with the same vault identity.</p>
          </button>
        </div>
      </div>

      {/* Vault Locking */}
      <div className="km-card space-y-5 p-6">
        <div className="flex items-center gap-2.5">
          <Lock className="h-5 w-5 text-accent-strong" />
          <div>
            <h3 className="font-display text-base font-semibold text-primary">Automatic Vault Locking</h3>
            <p className="mt-0.5 text-xs text-secondary">Control when encryption keys are cleared from memory.</p>
          </div>
        </div>

        <div className="flex flex-col justify-between gap-3 rounded-xl border border-line bg-elevated/35 px-4 py-4 sm:flex-row sm:items-center">
          <div>
            <div className="text-sm font-medium text-primary">Inactivity Auto-Lock Timeout</div>
            <div className="mt-0.5 text-xs text-secondary">
              Clears encryption keys from Rust memory after idle period.
            </div>
          </div>
          <select
            value={preferences.auto_lock_minutes}
            disabled={savingPrefs}
            onChange={(e) =>
              savePrefs({
                ...preferences,
                auto_lock_minutes: Number(e.target.value) as 1 | 5 | 10 | 15 | 30,
              })
            }
            className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm sm:w-auto"
          >
            <option value={1}>1 minute</option>
            <option value={5}>5 minutes (Default)</option>
            <option value={10}>10 minutes</option>
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
          </select>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {(
            [
              ["lock_on_exit", "Lock on application exit"],
              ["lock_on_system_lock", "Lock on Windows session lock"],
              ["lock_on_suspend", "Lock on Windows sleep / suspend"],
            ] as const
          ).map(([key, label]) => (
            <label
              key={key}
              className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-line bg-elevated/35 px-4 py-3.5 text-xs font-medium text-primary"
            >
              <span>{label}</span>
              <input
                type="checkbox"
                checked={preferences[key]}
                disabled={savingPrefs}
                onChange={(e) => savePrefs({ ...preferences, [key]: e.target.checked })}
                className="km-toggle"
              />
            </label>
          ))}
        </div>
      </div>

      {/* Clipboard Security */}
      <div className="km-card space-y-4 p-6">
        <div className="flex items-center gap-2.5">
          <ClipboardCheck className="h-5 w-5 text-accent-strong" />
          <div>
            <h3 className="font-display text-base font-semibold text-primary">Clipboard Security</h3>
            <p className="mt-0.5 text-xs text-secondary">Limit how long copied secrets remain on the clipboard.</p>
          </div>
        </div>
        <div className="flex flex-col justify-between gap-3 rounded-xl border border-line bg-elevated/35 px-4 py-4 sm:flex-row sm:items-center">
          <div>
            <div className="text-sm font-medium text-primary">Auto-Clear Clipboard Delay</div>
            <div className="mt-0.5 max-w-xl text-xs leading-relaxed text-secondary">
              Best-effort clearing: only clears if the clipboard still matches the exact value KeyManager copied.
              (Note: Windows Clipboard History is OS-managed.)
            </div>
          </div>
          <select
            value={preferences.clipboard_timeout_seconds}
            disabled={savingPrefs}
            onChange={(e) =>
              savePrefs({
                ...preferences,
                clipboard_timeout_seconds: Number(e.target.value),
              })
            }
            className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm sm:w-auto"
          >
            <option value={10}>10 seconds</option>
            <option value={15}>15 seconds</option>
            <option value={30}>30 seconds (Default)</option>
            <option value={60}>60 seconds</option>
            <option value={120}>120 seconds</option>
          </select>
        </div>
      </div>

      {/* Change Master Password */}
      <form onSubmit={handleChangeMasterPassword} className="km-card space-y-4 p-6">
        <div className="flex items-center gap-2.5">
          <KeyRound className="h-5 w-5 text-accent-strong" />
          <div>
            <h3 className="font-display text-base font-semibold text-primary">Change Master Password</h3>
            <p className="mt-0.5 text-xs leading-relaxed text-secondary">
              Generates a fresh 256-bit salt and atomically re-encrypts all vault entries with fresh AES-256-GCM
              nonces. If any step fails, the existing vault remains unchanged.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div>
            <label htmlFor="settings-current-password" className="km-label">Current password</label>
            <input
              id="settings-current-password"
              type="password"
              aria-label="Current master password"
              autoComplete="current-password"
              value={currentPassword}
              disabled={changingPw}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="Current master password"
              className="km-input rounded-xl px-3.5 py-2.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor="settings-new-password" className="km-label">New password</label>
            <input
              id="settings-new-password"
              type="password"
              aria-label="New master password"
              autoComplete="new-password"
              value={newPassword}
              disabled={changingPw}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New master password"
              className="km-input rounded-xl px-3.5 py-2.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor="settings-confirm-password" className="km-label">Confirm new password</label>
            <input
              id="settings-confirm-password"
              type="password"
              aria-label="Confirm new master password"
              autoComplete="new-password"
              value={confirmNewPassword}
              disabled={changingPw}
              onChange={(e) => setConfirmNewPassword(e.target.value)}
              placeholder="Confirm new password"
              className="km-input rounded-xl px-3.5 py-2.5 text-sm"
            />
          </div>
        </div>
        <button type="submit" disabled={changingPw} className="km-btn km-btn-primary">
          {changingPw ? "Re-keying Vault..." : "Update Master Password"}
        </button>
      </form>

      {/* Vault Diagnostics */}
      <div className="km-card space-y-3 p-6 text-xs">
        <div className="flex items-center gap-2.5">
          <Database className="h-5 w-5 text-accent-strong" />
          <h3 className="font-display text-base font-semibold text-primary">Local Vault Architecture</h3>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="rounded-xl border border-line bg-elevated/35 px-4 py-3">
            <div className="text-[11px] font-medium text-faint">Vault Location</div>
            <div className="mt-1 font-mono break-all text-secondary">{status.vault_path}</div>
          </div>
          {status.kdf_params && (
            <div className="rounded-xl border border-line bg-elevated/35 px-4 py-3">
              <div className="text-[11px] font-medium text-faint">Cryptography</div>
              <div className="mt-1 leading-relaxed text-secondary">
                {status.kdf_params.algorithm} (v{status.kdf_params.version}) ·{" "}
                {Math.round(status.kdf_params.memory_kib / 1024)} MiB · {status.kdf_params.iterations} iterations ·{" "}
                {status.kdf_params.parallelism} lane · AES-256-GCM (format v{status.format_version})
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
