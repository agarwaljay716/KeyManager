import React, { useEffect, useState } from "react";
import { Eye, EyeOff, RefreshCw, Star, X } from "lucide-react";
import { api, formatError } from "../api";
import type { CredentialInput, CredentialView, PasswordStrength } from "../types";

const PRESET_CATEGORIES = [
  "Personal",
  "Work",
  "Finance",
  "Developer",
  "Email",
  "Social",
  "Shopping",
  "General",
];

interface CredentialModalProps {
  open: boolean;
  editing: CredentialView | null;
  onClose: () => void;
  onSaved: (saved: CredentialView, isEdit: boolean) => void;
  onToast: (type: "success" | "error" | "info", text: string) => void;
}

export const CredentialModal: React.FC<CredentialModalProps> = ({
  open,
  editing,
  onClose,
  onSaved,
  onToast,
}) => {
  const [siteName, setSiteName] = useState("");
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [category, setCategory] = useState("Personal");
  const [notes, setNotes] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const [strength, setStrength] = useState<PasswordStrength | null>(null);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setSiteName(editing.site_name);
      setUrl(editing.url);
      setUsername(editing.username);
      setEmail(editing.email);
      setPassword(editing.password);
      setCategory(editing.category || "General");
      setNotes(editing.notes);
      setFavorite(editing.favorite);
    } else {
      setSiteName("");
      setUrl("");
      setUsername("");
      setEmail("");
      setPassword("");
      setCategory("Personal");
      setNotes("");
      setFavorite(false);
    }
    setShowPw(false);
    setErrorMsg(null);
  }, [open, editing]);

  useEffect(() => {
    if (!open || !password) {
      setStrength(null);
      return;
    }
    let active = true;
    api
      .evaluatePasswordStrength(password)
      .then((s) => {
        if (active) setStrength(s);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [password, open]);

  if (!open) return null;

  const handleQuickGenerate = async () => {
    try {
      const res = await api.generatePassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        exclude_ambiguous: true,
      });
      setPassword(res.password);
      setShowPw(true);
    } catch (err) {
      onToast("error", formatError(err));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!siteName.trim()) {
      setErrorMsg("Site or application name is required.");
      return;
    }

    const payload: CredentialInput = {
      site_name: siteName.trim(),
      url: url.trim(),
      username: username.trim(),
      email: email.trim(),
      password,
      category: category.trim() || "General",
      notes,
      favorite,
    };

    setSaving(true);
    try {
      if (editing) {
        const updated = await api.updateCredential(editing.id, payload);
        onSaved(updated, true);
      } else {
        const created = await api.addCredential(payload);
        onSaved(created, false);
      }
      onClose();
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setSaving(false);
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
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label={editing ? "Edit Credential" : "Add Credential"}
    >
      <div className="km-surface max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-2xl p-6 shadow-2xl">
        <div className="mb-5 flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold">
              {editing ? "Edit Credential" : "Add New Credential"}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Encrypted with AES-256-GCM and a unique random nonce before saving.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="km-elevated cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                Site / Application Name *
              </label>
              <input
                type="text"
                value={siteName}
                onChange={(e) => setSiteName(e.target.value)}
                placeholder="e.g. GitHub, Chase Bank, AWS Console"
                autoFocus
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                Website URL
              </label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                Category
              </label>
              <select
                value={PRESET_CATEGORIES.includes(category) ? category : "General"}
                onChange={(e) => setCategory(e.target.value)}
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              >
                {PRESET_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                Username
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="username"
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>
          </div>

          <div>
            <div className="mb-1 flex items-center justify-between">
              <label className="text-xs font-medium text-[var(--text-secondary)]">
                Password
              </label>
              <button
                type="button"
                onClick={handleQuickGenerate}
                className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-blue-400 hover:text-blue-300"
              >
                <RefreshCw className="h-3 w-3" />
                Generate Strong Password
              </button>
            </div>
            <div className="relative">
              <input
                type={showPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter or generate a strong password"
                className="km-input w-full rounded-xl py-2.5 pr-10 pl-3.5 font-mono text-sm"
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
            {strength && (
              <div className="mt-2 flex items-center gap-3">
                <div className="grid flex-1 grid-cols-4 gap-1">
                  {[1, 2, 3, 4].map((bar) => (
                    <div
                      key={bar}
                      className={`h-1.5 rounded-full ${
                        strength.score >= bar
                          ? strengthColors[strength.score]
                          : "bg-slate-700/40"
                      }`}
                    />
                  ))}
                </div>
                <span className="text-xs text-[var(--text-secondary)]">
                  {strength.label} ({strength.entropy_bits}b)
                </span>
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
              Encrypted Notes
            </label>
            <textarea
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Recovery hints, account IDs, or security notes..."
              className="km-input w-full rounded-xl px-3.5 py-2 text-sm"
            />
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="h-4 w-4 accent-blue-600"
            />
            <Star
              className={`h-4 w-4 ${
                favorite ? "fill-amber-400 text-amber-400" : "text-[var(--text-muted)]"
              }`}
            />
            <span>Mark as Favorite</span>
          </label>

          {errorMsg && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-400">
              {errorMsg}
            </div>
          )}

          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="km-elevated cursor-pointer rounded-xl px-4 py-2.5 text-sm font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="cursor-pointer rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-50"
            >
              {saving
                ? "Encrypting..."
                : editing
                  ? "Save Changes"
                  : "Save Credential"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
