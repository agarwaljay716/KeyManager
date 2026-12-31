import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Archive,
  ArrowUpDown,
  CheckCircle2,
  Clock,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FolderKanban,
  KeyRound,
  LayoutDashboard,
  Lock,
  Moon,
  Plus,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Star,
  Sun,
  Trash2,
  Unlock,
  Wand2,
  X,
} from "lucide-react";
import { api, formatError } from "./api";
import { BackupRestoreView } from "./components/BackupRestoreView";
import { CredentialModal } from "./components/CredentialModal";
import { OnboardingScreens } from "./components/OnboardingScreens";
import { PasswordGeneratorView } from "./components/PasswordGeneratorView";
import { SecurityCenterView } from "./components/SecurityCenterView";
import { SettingsView } from "./components/SettingsView";
import type {
  AppPreferences,
  CredentialView,
  NavSection,
  SecurityReport,
  ToastMessage,
  VaultStatus,
} from "./types";

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ReactNode }[] = [
  { id: "dashboard", label: "Dashboard", icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: "all", label: "All Passwords", icon: <KeyRound className="h-4 w-4" /> },
  { id: "favorites", label: "Favorites", icon: <Star className="h-4 w-4" /> },
  { id: "categories", label: "Categories", icon: <FolderKanban className="h-4 w-4" /> },
  { id: "recent", label: "Recently Added", icon: <Clock className="h-4 w-4" /> },
  { id: "generator", label: "Password Generator", icon: <Wand2 className="h-4 w-4" /> },
  { id: "security", label: "Security Center", icon: <ShieldAlert className="h-4 w-4" /> },
  { id: "backup", label: "Backup & Restore", icon: <Archive className="h-4 w-4" /> },
  { id: "settings", label: "Settings", icon: <Settings className="h-4 w-4" /> },
];

export default function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [preferences, setPreferences] = useState<AppPreferences>({
    theme: "dark",
    auto_lock_minutes: 5,
    clipboard_timeout_seconds: 30,
    lock_on_exit: true,
    lock_on_system_lock: true,
    lock_on_suspend: true,
  });
  const [credentials, setCredentials] = useState<CredentialView[]>([]);
  const [securityReport, setSecurityReport] = useState<SecurityReport | null>(null);
  const [securityLoading, setSecurityLoading] = useState(false);

  const [activeNav, setActiveNav] = useState<NavSection>("dashboard");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("All");
  const [sortAsc, setSortAsc] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [revealDetailPw, setRevealDetailPw] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<CredentialView | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<CredentialView | null>(null);

  const [clipboardRemaining, setClipboardRemaining] = useState<number>(0);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [bootError, setBootError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const searchInputRef = useRef<HTMLInputElement>(null);
  // Incremented whenever the unlocked session changes or is wiped. Async
  // responses started in an older epoch are discarded so they can never
  // repopulate vault data after the vault has been locked.
  const sessionEpochRef = useRef(0);

  const addToast = useCallback(
    (type: "success" | "error" | "info", text: string) => {
      const id = `${Date.now()}-${Math.random()}`;
      setToasts((prev) => [...prev.slice(-3), { id, type, text }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3600);
    },
    []
  );

  // Sync theme to document root
  useEffect(() => {
    const root = document.documentElement;
    if (preferences.theme === "dark") {
      root.classList.add("dark");
      root.classList.remove("light");
    } else {
      root.classList.remove("dark");
      root.classList.add("light");
    }
  }, [preferences.theme]);

  const wipeSensitiveFrontendState = useCallback(() => {
    sessionEpochRef.current += 1;
    setCredentials([]);
    setSecurityReport(null);
    setSecurityLoading(false);
    setClipboardRemaining(0);
    setSelectedId(null);
    setRevealDetailPw(false);
    setModalOpen(false);
    setEditingEntry(null);
    setDeleteTarget(null);
    setDeleting(false);
    setSearchQuery("");
    setSelectedCategory("All");
  }, []);

  const loadUnlockedData = useCallback(async () => {
    const epoch = sessionEpochRef.current;
    try {
      const [list, report, nextStatus] = await Promise.all([
        api.listCredentials(),
        api.analyzeSecurity(),
        api.getVaultStatus(),
      ]);
      if (sessionEpochRef.current !== epoch) return;
      if (!nextStatus.unlocked) {
        // Backend reports locked state (e.g. auto-lock raced this request).
        wipeSensitiveFrontendState();
        setStatus(nextStatus);
        return;
      }
      setCredentials(list);
      setSecurityReport(report);
      setStatus(nextStatus);
    } catch (err) {
      if (sessionEpochRef.current === epoch) {
        addToast("error", formatError(err));
      }
    }
  }, [addToast, wipeSensitiveFrontendState]);

  const refreshSecurity = useCallback(async () => {
    const epoch = sessionEpochRef.current;
    setSecurityLoading(true);
    try {
      const report = await api.analyzeSecurity();
      if (sessionEpochRef.current === epoch) {
        setSecurityReport(report);
      }
    } catch (err) {
      if (sessionEpochRef.current === epoch) {
        addToast("error", formatError(err));
      }
    } finally {
      if (sessionEpochRef.current === epoch) {
        setSecurityLoading(false);
      }
    }
  }, [addToast]);

  const beginUnlockedSession = useCallback(
    (next: VaultStatus) => {
      sessionEpochRef.current += 1;
      setStatus(next);
      setActiveNav("dashboard");
      void loadUnlockedData();
    },
    [loadUnlockedData]
  );

  // Initial bootstrap
  useEffect(() => {
    Promise.all([api.getVaultStatus(), api.getPreferences()])
      .then(([st, prefs]) => {
        setStatus(st);
        setPreferences(prefs);
        if (st.unlocked) {
          loadUnlockedData();
        }
      })
      .catch((err) => {
        setBootError(formatError(err));
      });
  }, [loadUnlockedData]);

  // Listen to backend lock & clipboard events
  useEffect(() => {
    const unlistenLock = listen<string>("vault-locked", (ev) => {
      wipeSensitiveFrontendState();
      setStatus((prev) => (prev ? { ...prev, unlocked: false } : prev));
      const reasonMap: Record<string, string> = {
        inactivity: "Vault locked automatically due to inactivity.",
        system_lock: "Vault locked on Windows session lock.",
        suspend: "Vault locked before Windows sleep/suspend.",
        manual: "Vault locked.",
      };
      addToast("info", reasonMap[ev.payload] || "Vault locked.");
    });

    const unlistenClip = listen("clipboard-cleared", () => {
      setClipboardRemaining(0);
    });

    return () => {
      unlistenLock.then((fn) => fn());
      unlistenClip.then((fn) => fn());
    };
  }, [addToast, wipeSensitiveFrontendState]);

  // Clipboard countdown UI timer
  useEffect(() => {
    if (clipboardRemaining <= 0) return;
    const timer = setInterval(() => {
      setClipboardRemaining((v) => (v > 0 ? v - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [clipboardRemaining]);

  // Activity tracking (throttled)
  useEffect(() => {
    if (!status?.unlocked) return;
    let lastSent = 0;
    const ping = () => {
      const now = Date.now();
      if (now - lastSent > 15000) {
        lastSent = now;
        api.touchActivity().catch(() => {});
      }
    };
    window.addEventListener("mousedown", ping);
    window.addEventListener("keydown", ping);
    return () => {
      window.removeEventListener("mousedown", ping);
      window.removeEventListener("keydown", ping);
    };
  }, [status?.unlocked]);

  const handleLockVault = useCallback(async () => {
    try {
      const next = await api.lockVault();
      wipeSensitiveFrontendState();
      setStatus(next);
    } catch (err) {
      addToast("error", formatError(err));
    }
  }, [addToast, wipeSensitiveFrontendState]);

  // Keyboard shortcuts: Ctrl+K, Ctrl+N, Ctrl+L, Ctrl+G, Escape
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (deleteTarget) {
          setDeleteTarget(null);
          return;
        }
        if (modalOpen) {
          setModalOpen(false);
          setEditingEntry(null);
          return;
        }
        if (selectedId) {
          setSelectedId(null);
          setRevealDetailPw(false);
        }
        return;
      }

      if (!status?.unlocked) return;

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setEditingEntry(null);
        setModalOpen(true);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        handleLockVault();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "g") {
        e.preventDefault();
        setActiveNav("generator");
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [deleteTarget, handleLockVault, modalOpen, selectedId, status?.unlocked]);

  const categories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of credentials) {
      counts.set(c.category, (counts.get(c.category) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [credentials]);

  const filteredCredentials = useMemo(() => {
    let list = [...credentials];

    if (activeNav === "favorites") {
      list = list.filter((c) => c.favorite);
    } else if (activeNav === "categories" && selectedCategory !== "All") {
      list = list.filter((c) => c.category === selectedCategory);
    } else if (activeNav === "recent") {
      list.sort((a, b) => b.created_at.localeCompare(a.created_at));
    }

    if (searchQuery.trim()) {
      const q = searchQuery.trim().toLowerCase();
      list = list.filter(
        (c) =>
          c.site_name.toLowerCase().includes(q) ||
          c.username.toLowerCase().includes(q) ||
          c.email.toLowerCase().includes(q) ||
          c.url.toLowerCase().includes(q) ||
          c.category.toLowerCase().includes(q)
      );
    }

    if (activeNav !== "recent") {
      list.sort((a, b) => {
        const cmp = a.site_name
          .toLowerCase()
          .localeCompare(b.site_name.toLowerCase());
        return sortAsc ? cmp : -cmp;
      });
    }

    return list;
  }, [activeNav, credentials, searchQuery, selectedCategory, sortAsc]);

  const selectedEntry = useMemo(
    () => credentials.find((c) => c.id === selectedId) || null,
    [credentials, selectedId]
  );

  const handleToggleFavorite = async (id: string) => {
    const epoch = sessionEpochRef.current;
    try {
      const updated = await api.toggleFavorite(id);
      if (sessionEpochRef.current !== epoch) return;
      setCredentials((prev) => prev.map((c) => (c.id === id ? updated : c)));
    } catch (err) {
      if (sessionEpochRef.current === epoch) {
        addToast("error", formatError(err));
      }
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deleteTarget || deleting) return;
    const targetId = deleteTarget.id;
    const epoch = sessionEpochRef.current;
    setDeleting(true);
    try {
      await api.deleteCredential(targetId);
      if (sessionEpochRef.current !== epoch) return;
      if (selectedId === targetId) {
        setSelectedId(null);
        setRevealDetailPw(false);
      }
      setDeleteTarget(null);
      addToast("success", "Credential deleted.");
      await loadUnlockedData();
    } catch (err) {
      if (sessionEpochRef.current === epoch) {
        addToast("error", formatError(err));
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleCopyField = async (
    entryId: string,
    field: "password" | "username" | "email"
  ) => {
    const epoch = sessionEpochRef.current;
    try {
      const timeout = await api.copySensitiveToClipboard(entryId, field);
      if (sessionEpochRef.current !== epoch) return;
      setClipboardRemaining(timeout);
      addToast(
        "success",
        `${field[0].toUpperCase() + field.slice(1)} copied. Auto-clears in ${timeout}s.`
      );
    } catch (err) {
      if (sessionEpochRef.current === epoch) {
        addToast("error", formatError(err));
      }
    }
  };

  const handleOpenUrl = async (url: string) => {
    try {
      await api.openExternalUrl(url);
    } catch (err) {
      addToast("error", formatError(err));
    }
  };

  const handleToggleThemeQuick = async () => {
    const nextTheme: "dark" | "light" =
      preferences.theme === "dark" ? "light" : "dark";
    try {
      const saved = await api.updatePreferences({
        ...preferences,
        theme: nextTheme,
      });
      setPreferences(saved);
    } catch (err) {
      addToast("error", formatError(err));
    }
  };

  if (bootError) {
    return (
      <div className="flex h-screen items-center justify-center p-6">
        <div className="km-surface max-w-md rounded-2xl p-6 text-center">
          <ShieldAlert className="mx-auto mb-3 h-10 w-10 text-red-400" />
          <h1 className="text-lg font-semibold">Vault Initialization Error</h1>
          <p className="mt-2 text-sm text-[var(--text-secondary)]">
            {bootError}
          </p>
        </div>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="flex h-screen items-center justify-center" role="status">
        <div className="text-sm text-[var(--text-secondary)]">
          Loading KeyManager...
        </div>
      </div>
    );
  }

  const isCredentialListView =
    activeNav === "all" ||
    activeNav === "favorites" ||
    activeNav === "categories" ||
    activeNav === "recent";

  return (
    <>
      {!status.unlocked ? (
        <OnboardingScreens
          status={status}
          onUnlocked={beginUnlockedSession}
          onToast={addToast}
        />
      ) : (
        <div className="flex h-screen w-screen overflow-hidden">
          {/* Sidebar */}
          <aside className="km-surface flex w-64 shrink-0 flex-col justify-between border-r">
            <div>
              <div className="flex items-center gap-3 border-b border-[var(--border-subtle)] px-5 py-4">
                <img
                  src="/logo.png"
                  alt="KeyManager"
                  className="h-9 w-9 rounded-xl border border-blue-500/30 object-cover"
                />
                <div>
                  <div className="text-sm font-bold tracking-tight">
                    KeyManager
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    v{status.app_version} · Offline
                  </div>
                </div>
              </div>

              <div className="px-3 py-3">
                <div className="mb-3 flex items-center justify-between rounded-xl border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-xs">
                  <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                    <Unlock className="h-3.5 w-3.5" />
                    Vault Unlocked
                  </span>
                  <span className="text-[11px] text-[var(--text-secondary)]">
                    {credentials.length} items
                  </span>
                </div>

                <nav className="space-y-1" aria-label="Primary Navigation">
                  {NAV_ITEMS.map((item) => {
                    const active = activeNav === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        aria-current={active ? "page" : undefined}
                        onClick={() => {
                          setActiveNav(item.id);
                          if (item.id === "security") {
                            void refreshSecurity();
                          }
                        }}
                        className={`flex w-full cursor-pointer items-center justify-between rounded-xl px-3 py-2.5 text-xs font-medium transition ${
                          active
                            ? "bg-blue-600 text-white shadow-sm"
                            : "text-[var(--text-secondary)] hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          {item.icon}
                          {item.label}
                        </span>
                        {item.id === "security" &&
                          securityReport &&
                          securityReport.attention_count > 0 && (
                            <span
                              className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold ${
                                active
                                  ? "bg-white/20 text-white"
                                  : "bg-amber-500/20 text-amber-400"
                              }`}
                            >
                              {securityReport.attention_count}
                            </span>
                          )}
                      </button>
                    );
                  })}
                </nav>
              </div>
            </div>

            <div className="border-t border-[var(--border-subtle)] p-3 text-[11px] text-[var(--text-muted)]">
              <div className="flex items-center justify-between">
                <span>Argon2id + AES-256-GCM</span>
                <span className="font-mono">v{status.format_version ?? 1}</span>
              </div>
              <div className="mt-1">Shortcuts: Ctrl+K, Ctrl+N, Ctrl+L</div>
            </div>
          </aside>

          {/* Main Workspace */}
          <div className="flex min-w-0 flex-1 flex-col">
            {/* Top Header */}
            <header className="km-surface flex items-center justify-between gap-3 border-b px-6 py-3.5">
              <div className="relative max-w-md flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
                <input
                  ref={searchInputRef}
                  type="search"
                  aria-label="Search vault"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    if (!isCredentialListView && e.target.value.trim()) {
                      setActiveNav("all");
                    }
                  }}
                  placeholder="Search vault (Ctrl+K)..."
                  className="km-input w-full rounded-xl py-2 pr-8 pl-10 text-xs"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery("")}
                    aria-label="Clear search"
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 cursor-pointer text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="flex items-center gap-2.5">
                {clipboardRemaining > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      api.clearClipboardNow().catch((err) => {
                        addToast("error", formatError(err));
                      });
                    }}
                    title="Click to clear guarded clipboard immediately"
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs font-medium text-amber-400"
                  >
                    <Clock className="h-3.5 w-3.5" />
                    Clipboard clears in {clipboardRemaining}s
                  </button>
                )}

                <button
                  type="button"
                  onClick={handleToggleThemeQuick}
                  aria-label="Toggle theme"
                  className="km-elevated cursor-pointer rounded-xl p-2 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  {preferences.theme === "dark" ? (
                    <Sun className="h-4 w-4" />
                  ) : (
                    <Moon className="h-4 w-4" />
                  )}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setEditingEntry(null);
                    setModalOpen(true);
                  }}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-blue-500"
                >
                  <Plus className="h-4 w-4" />
                  Add Password
                </button>

                <button
                  type="button"
                  onClick={handleLockVault}
                  className="km-elevated inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium text-[var(--text-primary)] hover:border-red-500/40 hover:text-red-400"
                >
                  <Lock className="h-3.5 w-3.5" />
                  Lock Vault
                </button>
              </div>
            </header>

            {/* Content Area */}
            <main className="flex-1 overflow-y-auto p-6">
              {activeNav === "dashboard" && (
                <div className="mx-auto max-w-5xl space-y-6">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h2 className="text-2xl font-bold tracking-tight">
                        Vault Overview
                      </h2>
                      <p className="mt-1 text-sm text-[var(--text-secondary)]">
                        Offline encrypted storage active on this Windows device.
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <button
                      type="button"
                      onClick={() => setActiveNav("all")}
                      className="km-surface cursor-pointer rounded-2xl p-5 text-left transition hover:border-blue-500/40"
                    >
                      <div className="text-xs font-medium text-[var(--text-secondary)]">
                        Total Credentials
                      </div>
                      <div className="mt-2 text-3xl font-bold">
                        {credentials.length}
                      </div>
                      <div className="mt-1 text-xs text-blue-400">
                        View all entries →
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveNav("favorites")}
                      className="km-surface cursor-pointer rounded-2xl p-5 text-left transition hover:border-blue-500/40"
                    >
                      <div className="text-xs font-medium text-[var(--text-secondary)]">
                        Favorites
                      </div>
                      <div className="mt-2 text-3xl font-bold text-amber-400">
                        {credentials.filter((c) => c.favorite).length}
                      </div>
                      <div className="mt-1 text-xs text-[var(--text-muted)]">
                        Pinned quick access
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setActiveNav("security");
                        void refreshSecurity();
                      }}
                      className="km-surface cursor-pointer rounded-2xl p-5 text-left transition hover:border-blue-500/40"
                    >
                      <div className="text-xs font-medium text-[var(--text-secondary)]">
                        Security Score
                      </div>
                      <div className="mt-2 text-3xl font-bold text-emerald-400">
                        {securityReport?.security_score ?? 100}%
                      </div>
                      <div className="mt-1 text-xs text-[var(--text-muted)]">
                        {securityReport?.attention_count ?? 0} entries need
                        attention
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveNav("categories")}
                      className="km-surface cursor-pointer rounded-2xl p-5 text-left transition hover:border-blue-500/40"
                    >
                      <div className="text-xs font-medium text-[var(--text-secondary)]">
                        Categories
                      </div>
                      <div className="mt-2 text-3xl font-bold">
                        {categories.length}
                      </div>
                      <div className="mt-1 text-xs text-[var(--text-muted)]">
                        Organized groups
                      </div>
                    </button>
                  </div>

                  <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                    <div className="km-surface rounded-2xl p-6">
                      <div className="mb-4 flex items-center justify-between">
                        <h3 className="text-base font-semibold">
                          Recently Added
                        </h3>
                        <button
                          type="button"
                          onClick={() => setActiveNav("recent")}
                          className="cursor-pointer text-xs font-medium text-blue-400 hover:underline"
                        >
                          See all
                        </button>
                      </div>
                      {credentials.length === 0 ? (
                        <div className="km-elevated rounded-xl py-8 text-center text-xs text-[var(--text-secondary)]">
                          No credentials saved yet. Click{" "}
                          <strong>Add Password</strong> to encrypt your first
                          entry.
                        </div>
                      ) : (
                        <div className="space-y-2.5">
                          {[...credentials]
                            .sort((a, b) =>
                              b.created_at.localeCompare(a.created_at)
                            )
                            .slice(0, 5)
                            .map((entry) => (
                              <div
                                key={entry.id}
                                className="km-elevated flex items-center justify-between rounded-xl px-4 py-3"
                              >
                                <button
                                  type="button"
                                  onClick={() => {
                                    setActiveNav("all");
                                    setSelectedId(entry.id);
                                    setRevealDetailPw(false);
                                  }}
                                  className="min-w-0 flex-1 cursor-pointer text-left"
                                >
                                  <div className="truncate text-sm font-semibold">
                                    {entry.site_name}
                                  </div>
                                  <div className="truncate text-xs text-[var(--text-secondary)]">
                                    {entry.username || entry.email || "No username"}
                                  </div>
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleCopyField(entry.id, "password")
                                  }
                                  className="km-surface inline-flex cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium hover:border-blue-500/40"
                                >
                                  <Copy className="h-3.5 w-3.5" />
                                  Copy
                                </button>
                              </div>
                            ))}
                        </div>
                      )}
                    </div>

                    <div className="km-surface flex flex-col justify-between rounded-2xl p-6">
                      <div>
                        <h3 className="text-base font-semibold">
                          Quick Security Actions
                        </h3>
                        <p className="mt-1 text-xs text-[var(--text-secondary)]">
                          Keep your offline vault resilient and backed up.
                        </p>
                        <div className="mt-4 space-y-2.5">
                          <button
                            type="button"
                            onClick={() => setActiveNav("generator")}
                            className="km-elevated flex w-full cursor-pointer items-center justify-between rounded-xl px-4 py-3 text-left text-sm hover:border-blue-500/40"
                          >
                            <span className="flex items-center gap-2.5 font-medium">
                              <Wand2 className="h-4 w-4 text-blue-400" />
                              Generate Cryptographic Password
                            </span>
                            <span className="text-xs text-[var(--text-muted)]">
                              Ctrl+G
                            </span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setActiveNav("backup")}
                            className="km-elevated flex w-full cursor-pointer items-center justify-between rounded-xl px-4 py-3 text-left text-sm hover:border-blue-500/40"
                          >
                            <span className="flex items-center gap-2.5 font-medium">
                              <Archive className="h-4 w-4 text-blue-400" />
                              Export Encrypted .kmbak Backup
                            </span>
                            <span className="text-xs text-[var(--text-muted)]">
                              AES-256-GCM
                            </span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setActiveNav("security")}
                            className="km-elevated flex w-full cursor-pointer items-center justify-between rounded-xl px-4 py-3 text-left text-sm hover:border-blue-500/40"
                          >
                            <span className="flex items-center gap-2.5 font-medium">
                              <ShieldCheck className="h-4 w-4 text-emerald-400" />
                              Inspect Weak & Reused Passwords
                            </span>
                            <span className="text-xs text-[var(--text-muted)]">
                              Local Scan
                            </span>
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {isCredentialListView && (
                <div className="mx-auto flex h-full max-w-6xl flex-col gap-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h2 className="text-2xl font-bold tracking-tight">
                        {activeNav === "all" && "All Passwords"}
                        {activeNav === "favorites" && "Favorites"}
                        {activeNav === "categories" && "Categories"}
                        {activeNav === "recent" && "Recently Added"}
                      </h2>
                      <p className="text-xs text-[var(--text-secondary)]">
                        Showing {filteredCredentials.length} of{" "}
                        {credentials.length} encrypted entries
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      {activeNav === "categories" && (
                        <select
                          value={selectedCategory}
                          onChange={(e) => setSelectedCategory(e.target.value)}
                          className="km-input rounded-xl px-3 py-2 text-xs"
                        >
                          <option value="All">All Categories</option>
                          {categories.map(([cat, count]) => (
                            <option key={cat} value={cat}>
                              {cat} ({count})
                            </option>
                          ))}
                        </select>
                      )}
                      {activeNav !== "recent" && (
                        <button
                          type="button"
                          onClick={() => setSortAsc((v) => !v)}
                          className="km-surface inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium hover:border-blue-500/40"
                        >
                          <ArrowUpDown className="h-3.5 w-3.5" />
                          {sortAsc ? "A → Z" : "Z → A"}
                        </button>
                      )}
                    </div>
                  </div>

                  {activeNav === "categories" && categories.length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedCategory("All")}
                        className={`cursor-pointer rounded-full px-3 py-1 text-xs font-medium transition ${
                          selectedCategory === "All"
                            ? "bg-blue-600 text-white"
                            : "km-surface text-[var(--text-secondary)]"
                        }`}
                      >
                        All ({credentials.length})
                      </button>
                      {categories.map(([cat, count]) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setSelectedCategory(cat)}
                          className={`cursor-pointer rounded-full px-3 py-1 text-xs font-medium transition ${
                            selectedCategory === cat
                              ? "bg-blue-600 text-white"
                              : "km-surface text-[var(--text-secondary)]"
                          }`}
                        >
                          {cat} ({count})
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 lg:grid-cols-12">
                    {/* Credential List */}
                    <div className="km-surface overflow-y-auto rounded-2xl p-3 lg:col-span-7">
                      {filteredCredentials.length === 0 ? (
                        <div className="flex h-full min-h-[260px] flex-col items-center justify-center p-6 text-center">
                          <KeyRound className="mb-3 h-10 w-10 text-[var(--text-muted)]" />
                          <div className="text-sm font-semibold">
                            No matching credentials
                          </div>
                          <p className="mt-1 text-xs text-[var(--text-secondary)]">
                            {searchQuery
                              ? "Try clearing your search filter."
                              : "Add a credential to store it securely in your encrypted vault."}
                          </p>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingEntry(null);
                              setModalOpen(true);
                            }}
                            className="mt-4 inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                          >
                            <Plus className="h-4 w-4" />
                            Add Password
                          </button>
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          {filteredCredentials.map((entry) => {
                            const active = selectedId === entry.id;
                            return (
                              <div
                                key={entry.id}
                                onClick={() => {
                                  setSelectedId(entry.id);
                                  setRevealDetailPw(false);
                                }}
                                className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl px-3.5 py-3 transition ${
                                  active
                                    ? "border border-blue-500/50 bg-blue-500/12"
                                    : "hover:bg-[var(--bg-muted)]"
                                }`}
                              >
                                <div className="flex min-w-0 items-center gap-3">
                                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-blue-500/15 text-sm font-bold text-blue-400">
                                    {entry.site_name.charAt(0).toUpperCase()}
                                  </div>
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-2">
                                      <span className="truncate text-sm font-semibold">
                                        {entry.site_name}
                                      </span>
                                      <span className="km-muted-bg rounded px-1.5 py-0.5 text-[10px] text-[var(--text-secondary)]">
                                        {entry.category}
                                      </span>
                                    </div>
                                    <div className="truncate text-xs text-[var(--text-secondary)]">
                                      {entry.username ||
                                        entry.email ||
                                        entry.url ||
                                        "No username"}
                                    </div>
                                  </div>
                                </div>

                                <div
                                  className="flex shrink-0 items-center gap-1"
                                  onClick={(e) => e.stopPropagation()}
                                >
                                  <button
                                    type="button"
                                    onClick={() => handleToggleFavorite(entry.id)}
                                    aria-label="Toggle favorite"
                                    className="cursor-pointer rounded-lg p-1.5 hover:bg-[var(--bg-elevated)]"
                                  >
                                    <Star
                                      className={`h-4 w-4 ${
                                        entry.favorite
                                          ? "fill-amber-400 text-amber-400"
                                          : "text-[var(--text-muted)]"
                                      }`}
                                    />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleCopyField(entry.id, "password")
                                    }
                                    aria-label="Copy password"
                                    className="cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                                  >
                                    <Copy className="h-4 w-4" />
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {/* Password Details Panel */}
                    <div className="km-surface overflow-y-auto rounded-2xl p-6 lg:col-span-5">
                      {!selectedEntry ? (
                        <div className="flex h-full min-h-[260px] flex-col items-center justify-center text-center text-xs text-[var(--text-secondary)]">
                          <ShieldCheck className="mb-2 h-8 w-8 text-blue-400/70" />
                          Select an entry to view decrypted credential details.
                        </div>
                      ) : (
                        <div className="space-y-5">
                          <div className="flex items-start justify-between gap-3">
                            <div>
                              <span className="km-muted-bg rounded-md px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]">
                                {selectedEntry.category}
                              </span>
                              <h3 className="mt-1.5 text-xl font-bold">
                                {selectedEntry.site_name}
                              </h3>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingEntry(selectedEntry);
                                  setModalOpen(true);
                                }}
                                aria-label="Edit credential"
                                className="km-elevated cursor-pointer rounded-xl p-2 hover:border-blue-500/40"
                              >
                                <Edit3 className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeleteTarget(selectedEntry)}
                                aria-label="Delete credential"
                                className="km-elevated cursor-pointer rounded-xl p-2 text-red-400 hover:border-red-500/40"
                              >
                                <Trash2 className="h-4 w-4" />
                              </button>
                            </div>
                          </div>

                          <div className="space-y-3">
                            {selectedEntry.username && (
                              <div className="km-elevated flex items-center justify-between rounded-xl px-3.5 py-2.5">
                                <div className="min-w-0">
                                  <div className="text-[11px] text-[var(--text-muted)]">
                                    Username
                                  </div>
                                  <div className="truncate text-sm font-medium">
                                    {selectedEntry.username}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleCopyField(selectedEntry.id, "username")
                                  }
                                  aria-label="Copy username"
                                  className="cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            )}

                            {selectedEntry.email && (
                              <div className="km-elevated flex items-center justify-between rounded-xl px-3.5 py-2.5">
                                <div className="min-w-0">
                                  <div className="text-[11px] text-[var(--text-muted)]">
                                    Email
                                  </div>
                                  <div className="truncate text-sm font-medium">
                                    {selectedEntry.email}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleCopyField(selectedEntry.id, "email")
                                  }
                                  aria-label="Copy email"
                                  className="cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            )}

                            <div className="km-elevated flex items-center justify-between rounded-xl px-3.5 py-2.5">
                              <div className="min-w-0 flex-1 pr-2">
                                <div className="text-[11px] text-[var(--text-muted)]">
                                  Password
                                </div>
                                <div className="truncate font-mono text-sm">
                                  {revealDetailPw
                                    ? selectedEntry.password || "(empty)"
                                    : "•".repeat(
                                        Math.max(
                                          8,
                                          Math.min(20, selectedEntry.password.length)
                                        )
                                      )}
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => setRevealDetailPw((v) => !v)}
                                  aria-label={
                                    revealDetailPw
                                      ? "Hide password"
                                      : "Reveal password"
                                  }
                                  className="cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                                >
                                  {revealDetailPw ? (
                                    <EyeOff className="h-4 w-4" />
                                  ) : (
                                    <Eye className="h-4 w-4" />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleCopyField(selectedEntry.id, "password")
                                  }
                                  aria-label="Copy password"
                                  className="cursor-pointer rounded-lg p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            </div>

                            {selectedEntry.url && (
                              <div className="km-elevated flex items-center justify-between rounded-xl px-3.5 py-2.5">
                                <div className="min-w-0">
                                  <div className="text-[11px] text-[var(--text-muted)]">
                                    Website URL
                                  </div>
                                  <div className="truncate text-sm text-blue-400">
                                    {selectedEntry.url}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => handleOpenUrl(selectedEntry.url)}
                                  aria-label="Open URL in default browser"
                                  className="inline-flex cursor-pointer items-center gap-1 rounded-lg bg-blue-600/15 px-2.5 py-1.5 text-xs font-medium text-blue-400 hover:bg-blue-600/25"
                                >
                                  <ExternalLink className="h-3.5 w-3.5" />
                                  Open
                                </button>
                              </div>
                            )}

                            {selectedEntry.notes && (
                              <div className="km-elevated rounded-xl px-3.5 py-2.5">
                                <div className="text-[11px] text-[var(--text-muted)]">
                                  Notes
                                </div>
                                <div className="mt-1 whitespace-pre-wrap text-xs leading-relaxed">
                                  {selectedEntry.notes}
                                </div>
                              </div>
                            )}
                          </div>

                          <div className="border-t border-[var(--border-subtle)] pt-3 text-[11px] text-[var(--text-muted)]">
                            <div>
                              Created:{" "}
                              {new Date(selectedEntry.created_at).toLocaleString()}
                            </div>
                            <div>
                              Updated:{" "}
                              {new Date(selectedEntry.updated_at).toLocaleString()}
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeNav === "generator" && (
                <PasswordGeneratorView
                  onCopied={(t) => setClipboardRemaining(t)}
                  onToast={addToast}
                />
              )}

              {activeNav === "security" && (
                <SecurityCenterView
                  report={securityReport}
                  loading={securityLoading}
                  onRefresh={() => {
                    void refreshSecurity();
                  }}
                  onOpenEntry={(entryId) => {
                    setActiveNav("all");
                    setSelectedId(entryId);
                    setRevealDetailPw(false);
                  }}
                />
              )}

              {activeNav === "backup" && (
                <BackupRestoreView
                  status={status}
                  onRestored={(next) => {
                    sessionEpochRef.current += 1;
                    setStatus(next);
                    void loadUnlockedData();
                  }}
                  onToast={addToast}
                />
              )}

              {activeNav === "settings" && (
                <SettingsView
                  status={status}
                  preferences={preferences}
                  onPreferencesUpdated={setPreferences}
                  onToast={addToast}
                />
              )}
            </main>
          </div>
        </div>
      )}

      {/* Add / Edit Credential Modal */}
      <CredentialModal
        open={modalOpen}
        editing={editingEntry}
        onClose={() => {
          setModalOpen(false);
          setEditingEntry(null);
        }}
        onSaved={async (saved, isEdit) => {
          const epoch = sessionEpochRef.current;
          addToast(
            "success",
            isEdit ? "Credential updated." : "Credential encrypted and saved."
          );
          await loadUnlockedData();
          if (sessionEpochRef.current !== epoch) return;
          setSelectedId(saved.id);
          if (!isCredentialListView) {
            setActiveNav("all");
          }
        }}
        onToast={addToast}
      />

      {/* Delete Confirmation Dialog */}
      {deleteTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-dialog-title"
        >
          <div className="km-surface w-full max-w-sm rounded-2xl p-6 shadow-2xl">
            <h3 id="delete-dialog-title" className="text-base font-semibold">
              Delete Credential?
            </h3>
            <p className="mt-2 text-xs text-[var(--text-secondary)]">
              Permanently remove <strong>{deleteTarget.site_name}</strong> from
              your encrypted vault? This action cannot be undone.
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeleteTarget(null)}
                autoFocus
                className="km-elevated cursor-pointer rounded-xl px-4 py-2 text-xs font-medium disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={handleDeleteConfirm}
                className="cursor-pointer rounded-xl bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-500 disabled:opacity-50"
              >
                {deleting ? "Deleting..." : "Delete Entry"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Toast Notifications */}
      <div className="pointer-events-none fixed right-5 bottom-5 z-50 flex flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-lg backdrop-blur-md ${
              t.type === "error"
                ? "border-red-500/40 bg-red-950/90 text-red-200"
                : t.type === "success"
                  ? "border-emerald-500/40 bg-emerald-950/90 text-emerald-200"
                  : "border-blue-500/40 bg-slate-900/95 text-blue-200"
            }`}
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </>
  );
}
