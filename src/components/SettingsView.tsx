import React, { useState } from "react";
import {
  ClipboardCheck,
  Database,
  KeyRound,
  Lock,
  Moon,
  Sun,
} from "lucide-react";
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
      await api.changeMasterPassword(
        currentPassword,
        newPassword,
        confirmNewPassword
      );
      onToast(
        "success",
        "Master password updated and all credentials re-encrypted with a fresh salt."
      );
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
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight">Settings</h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Configure appearance, automatic locking, clipboard protection, and master
          password rotation.
        </p>
      </div>

      {/* Appearance */}
      <div className="km-surface rounded-2xl p-6">
        <h3 className="mb-4 text-base font-semibold">Appearance</h3>
        <div className="grid grid-cols-2 gap-3 max-w-md">
          <button
            type="button"
            disabled={savingPrefs}
            onClick={() => savePrefs({ ...preferences, theme: "dark" })}
            className={`flex cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium transition ${
              preferences.theme === "dark"
                ? "border-blue-500 bg-blue-500/15 text-blue-400"
                : "km-elevated"
            }`}
          >
            <Moon className="h-4 w-4" />
            Dark Charcoal
          </button>
          <button
            type="button"
            disabled={savingPrefs}
            onClick={() => savePrefs({ ...preferences, theme: "light" })}
            className={`flex cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium transition ${
              preferences.theme === "light"
                ? "border-blue-500 bg-blue-500/15 text-blue-500"
                : "km-elevated"
            }`}
          >
            <Sun className="h-4 w-4" />
            Light Clean
          </button>
        </div>
      </div>

      {/* Vault Locking */}
      <div className="km-surface space-y-4 rounded-2xl p-6">
        <div className="flex items-center gap-2">
          <Lock className="h-5 w-5 text-blue-400" />
          <h3 className="text-base font-semibold">Automatic Vault Locking</h3>
        </div>

        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <div className="text-sm font-medium">Inactivity Auto-Lock Timeout</div>
            <div className="text-xs text-[var(--text-secondary)]">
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
            className="km-input rounded-xl px-3.5 py-2 text-sm"
          >
            <option value={1}>1 minute</option>
            <option value={5}>5 minutes (Default)</option>
            <option value={10}>10 minutes</option>
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
          </select>
        </div>

        <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-3">
          {(
            [
              ["lock_on_exit", "Lock on application exit"],
              ["lock_on_system_lock", "Lock on Windows session lock"],
              ["lock_on_suspend", "Lock on Windows sleep / suspend"],
            ] as const
          ).map(([key, label]) => (
            <label
              key={key}
              className="km-elevated flex cursor-pointer items-center justify-between gap-2 rounded-xl px-3.5 py-3 text-xs font-medium"
            >
              <span>{label}</span>
              <input
                type="checkbox"
                checked={preferences[key]}
                disabled={savingPrefs}
                onChange={(e) =>
                  savePrefs({ ...preferences, [key]: e.target.checked })
                }
                className="h-4 w-4 accent-blue-600"
              />
            </label>
          ))}
        </div>
      </div>

      {/* Clipboard Security */}
      <div className="km-surface space-y-3 rounded-2xl p-6">
        <div className="flex items-center gap-2">
          <ClipboardCheck className="h-5 w-5 text-blue-400" />
          <h3 className="text-base font-semibold">Clipboard Security</h3>
        </div>
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <div className="text-sm font-medium">Auto-Clear Clipboard Delay</div>
            <div className="text-xs text-[var(--text-secondary)]">
              Best-effort clearing: only clears if the clipboard still matches the
              exact value KeyManager copied. (Note: Windows Clipboard History is
              OS-managed.)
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
            className="km-input rounded-xl px-3.5 py-2 text-sm"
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
      <form
        onSubmit={handleChangeMasterPassword}
        className="km-surface space-y-4 rounded-2xl p-6"
      >
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-blue-400" />
          <h3 className="text-base font-semibold">Change Master Password</h3>
        </div>
        <p className="text-xs text-[var(--text-secondary)]">
          Generates a fresh 256-bit salt and atomically re-encrypts all vault
          entries with fresh AES-256-GCM nonces. If any step fails, the existing
          vault remains unchanged.
        </p>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <input
            type="password"
            aria-label="Current master password"
            autoComplete="current-password"
            value={currentPassword}
            disabled={changingPw}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current master password"
            className="km-input rounded-xl px-3.5 py-2.5 text-sm"
          />
          <input
            type="password"
            aria-label="New master password"
            autoComplete="new-password"
            value={newPassword}
            disabled={changingPw}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New master password"
            className="km-input rounded-xl px-3.5 py-2.5 text-sm"
          />
          <input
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
        <button
          type="submit"
          disabled={changingPw}
          className="cursor-pointer rounded-xl bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
        >
          {changingPw ? "Re-keying Vault..." : "Update Master Password"}
        </button>
      </form>

      {/* Vault Diagnostics */}
      <div className="km-surface space-y-2 rounded-2xl p-6 text-xs">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Database className="h-4 w-4 text-blue-400" />
          Local Vault Architecture
        </div>
        <div className="text-[var(--text-secondary)]">
          <strong>Vault Location:</strong>{" "}
          <span className="font-mono break-all">{status.vault_path}</span>
        </div>
        {status.kdf_params && (
          <div className="text-[var(--text-secondary)]">
            <strong>Cryptography:</strong> {status.kdf_params.algorithm} (v
            {status.kdf_params.version}) ·{" "}
            {Math.round(status.kdf_params.memory_kib / 1024)} MiB ·{" "}
            {status.kdf_params.iterations} iterations ·{" "}
            {status.kdf_params.parallelism} lane · AES-256-GCM (format v
            {status.format_version})
          </div>
        )}
      </div>
    </div>
  );
};
