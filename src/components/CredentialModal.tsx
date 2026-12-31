import React, { useEffect, useRef, useState } from "react";
import { Eye, EyeOff, RefreshCw, Star, X } from "lucide-react";
import { api, formatError } from "../api";
import { strengthColor } from "../lib/presentation";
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
  // Tracks whether the modal is still open so async responses started before a
  // close/lock cannot repopulate hidden credential state.
  const openRef = useRef(open);
  openRef.current = open;

  useEffect(() => {
    if (!open) {
      // Wipe all credential fields whenever the modal closes (save, cancel, Escape, or vault lock).
      setSiteName("");
      setUrl("");
      setUsername("");
      setEmail("");
      setPassword("");
      setCategory("Personal");
      setNotes("");
      setFavorite(false);
      setShowPw(false);
      setStrength(null);
      setErrorMsg(null);
      setSaving(false);
      return;
    }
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
      if (!openRef.current) return;
      setPassword(res.password);
      setShowPw(true);
    } catch (err) {
      if (openRef.current) onToast("error", formatError(err));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving) return;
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
      if (openRef.current) {
        setErrorMsg(formatError(err));
      }
    } finally {
      if (openRef.current) {
        setSaving(false);
      }
    }
  };

  return (
    <div
      className="km-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={editing ? "Edit Credential" : "Add Credential"}
    >
      <div className="km-dialog max-h-[92vh] w-full max-w-2xl overflow-y-auto p-6 sm:p-7">
        <div className="mb-6 flex items-start justify-between gap-4">
          <div>
            <p className="km-eyebrow mb-2 text-accent-strong">{editing ? "Update entry" : "New entry"}</p>
            <h2 className="font-display text-xl font-semibold tracking-tight text-primary">
              {editing ? "Edit Credential" : "Add New Credential"}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-secondary">
              Encrypted with AES-256-GCM and a unique random nonce before saving.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            aria-label="Close modal"
            className="km-btn km-btn-secondary km-btn-icon"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label htmlFor="credential-site-name" className="km-label">
                Site / Application Name *
              </label>
              <input
                id="credential-site-name"
                type="text"
                value={siteName}
                onChange={(e) => setSiteName(e.target.value)}
                placeholder="e.g. GitHub, Chase Bank, AWS Console"
                maxLength={200}
                required
                autoFocus
                className="km-input rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label htmlFor="credential-url" className="km-label">
                Website URL
              </label>
              <input
                id="credential-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                maxLength={2048}
                className="km-input rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label htmlFor="credential-category" className="km-label">
                Category
              </label>
              <select
                id="credential-category"
                value={PRESET_CATEGORIES.includes(category) ? category : "General"}
                onChange={(e) => setCategory(e.target.value)}
                className="km-input rounded-xl px-3.5 py-2.5 text-sm"
              >
                {PRESET_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="credential-username" className="km-label">
                Username
              </label>
              <input
                id="credential-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="username"
                maxLength={300}
                autoComplete="off"
                className="km-input rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label htmlFor="credential-email" className="km-label">
                Email
              </label>
              <input
                id="credential-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                maxLength={320}
                autoComplete="off"
                className="km-input rounded-xl px-3.5 py-2.5 text-sm"
              />
            </div>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between gap-3">
              <label htmlFor="credential-password" className="km-label mb-0">
                Password
              </label>
              <button
                type="button"
                onClick={handleQuickGenerate}
                className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-semibold text-accent-strong hover:underline"
              >
                <RefreshCw className="h-3 w-3" />
                Generate Strong Password
              </button>
            </div>
            <div className="relative">
              <input
                id="credential-password"
                type={showPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter or generate a strong password"
                maxLength={4096}
                autoComplete="new-password"
                className="km-input w-full rounded-xl py-2.5 pr-11 pl-3.5 font-mono text-sm"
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
            {strength && (
              <div className="mt-3 flex items-center gap-3">
                <div className="grid flex-1 grid-cols-4 gap-1.5">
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
                <span className="shrink-0 text-xs text-secondary">
                  {strength.label} <span className="font-mono text-[11px] text-faint">({strength.entropy_bits}b)</span>
                </span>
              </div>
            )}
          </div>

          <div>
            <label htmlFor="credential-notes" className="km-label">
              Encrypted Notes
            </label>
            <textarea
              id="credential-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Recovery hints, account IDs, or security notes..."
              maxLength={16384}
              className="km-input w-full rounded-xl px-3.5 py-2.5 text-sm"
            />
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2.5 text-sm text-primary">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="km-check"
            />
            <Star className={`h-4 w-4 ${favorite ? "fill-warning text-warning" : "text-faint"}`} />
            <span>Mark as Favorite</span>
          </label>

          {errorMsg && (
            <div className="rounded-xl border border-danger-border bg-danger-soft px-3.5 py-3 text-xs text-danger">
              {errorMsg}
            </div>
          )}

          <div className="flex justify-end gap-2.5 border-t border-line pt-5">
            <button
              type="button"
              onClick={onClose}
              disabled={saving}
              className="km-btn km-btn-secondary"
            >
              Cancel
            </button>
            <button type="submit" disabled={saving} className="km-btn km-btn-primary">
              {saving ? "Encrypting..." : editing ? "Save Changes" : "Save Credential"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
