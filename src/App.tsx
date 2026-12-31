import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Archive,
  ArrowUpDown,
  CheckCircle2,
  Clock3,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FolderKanban,
  Globe,
  KeyRound,
  LayoutDashboard,
  Lock,
  Mail,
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
  UserRound,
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
import { BrandMark, ToneTile } from "./components/ui";
import { formatDateTime } from "./lib/presentation";
import type {
  AppPreferences,
  CredentialView,
  NavSection,
  SecurityReport,
  ToastMessage,
  VaultStatus,
} from "./types";

const NAV_MAIN: { id: NavSection; label: string; icon: React.ReactNode }[] = [
  { id: "dashboard", label: "Dashboard", icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: "all", label: "All Passwords", icon: <KeyRound className="h-4 w-4" /> },
  { id: "favorites", label: "Favorites", icon: <Star className="h-4 w-4" /> },
  { id: "categories", label: "Categories", icon: <FolderKanban className="h-4 w-4" /> },
  { id: "recent", label: "Recently Added", icon: <Clock3 className="h-4 w-4" /> },
];

const NAV_TOOLS: { id: NavSection; label: string; icon: React.ReactNode }[] = [
  { id: "generator", label: "Password Generator", icon: <Wand2 className="h-4 w-4" /> },
  { id: "security", label: "Security Center", icon: <ShieldAlert className="h-4 w-4" /> },
  { id: "backup", label: "Backup & Restore", icon: <Archive className="h-4 w-4" /> },
  { id: "settings", label: "Settings", icon: <Settings className="h-4 w-4" /> },
];

function navLabel(id: NavSection): string {
  return [...NAV_MAIN, ...NAV_TOOLS].find((n) => n.id === id)?.label ?? "Vault";
}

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

  const addToast = useCallback((type: "success" | "error" | "info", text: string) => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev.slice(-3), { id, type, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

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
        const cmp = a.site_name.toLowerCase().localeCompare(b.site_name.toLowerCase());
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

  const handleCopyField = async (entryId: string, field: "password" | "username" | "email") => {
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
    const nextTheme: "dark" | "light" = preferences.theme === "dark" ? "light" : "dark";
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
      <div className="km-lock-bg flex h-screen items-center justify-center p-6">
        <div className="km-card max-w-md rounded-2xl p-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-danger-soft text-danger">
            <ShieldAlert className="h-7 w-7" />
          </div>
          <h1 className="font-display text-lg font-semibold text-primary">Vault Initialization Error</h1>
          <p className="mt-2 text-sm leading-relaxed text-secondary">{bootError}</p>
        </div>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="km-lock-bg flex h-screen flex-col items-center justify-center gap-5" role="status">
        <BrandMark size="xl" className="opacity-90" />
        <div className="flex items-center gap-2.5 text-sm text-secondary">
          <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-line-strong border-t-accent" />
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

  const navItems = (items: { id: NavSection; label: string; icon: React.ReactNode }[]) =>
    items.map((item) => {
      const active = activeNav === item.id;
      return (
        <button
          key={item.id}
          type="button"
          aria-label={item.label}
          aria-current={active ? "page" : undefined}
          onClick={() => {
            setActiveNav(item.id);
            if (item.id === "security") {
              void refreshSecurity();
            }
          }}
          className="km-nav-item"
        >
          <span className="flex h-4 w-4 shrink-0 items-center justify-center">{item.icon}</span>
          <span className="flex-1 truncate">{item.label}</span>
          {item.id === "security" && securityReport && securityReport.attention_count > 0 && (
            <span
              className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold leading-none ${
                active ? "bg-accent/20 text-accent-strong" : "bg-warning-soft text-warning"
              }`}
            >
              {securityReport.attention_count}
            </span>
          )}
          {item.id === "all" && (
            <span className="font-mono text-[10px] text-faint">{credentials.length}</span>
          )}
        </button>
      );
    });

  const recent = [...credentials].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 6);
  const favoriteCount = credentials.filter((c) => c.favorite).length;

  return (
    <>
      {!status.unlocked ? (
        <OnboardingScreens status={status} onUnlocked={beginUnlockedSession} onToast={addToast} />
      ) : (
        <div className="flex h-screen w-screen overflow-hidden">
          {/* Sidebar */}
          <aside className="km-sidebar flex w-[260px] shrink-0 flex-col">
            <div className="flex items-center gap-3 border-b border-line px-5 py-[18px]">
              <BrandMark size="md" />
              <div className="min-w-0">
                <div className="font-display text-[15px] font-bold tracking-tight text-primary">
                  KeyManager
                </div>
                <div className="mt-0.5 flex items-center gap-1.5 text-[10px] font-medium tracking-[0.14em] text-faint uppercase">
                  <span className="inline-block h-1 w-1 rounded-full bg-accent" aria-hidden="true" />
                  Digital Vault
                </div>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto px-3 py-4">
              <div className="mb-4 flex items-center justify-between rounded-xl border border-accent-border/60 bg-accent-soft/60 px-3 py-2.5">
                <span className="inline-flex items-center gap-2 text-xs font-semibold text-accent-strong">
                  <span className="km-pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                  <Unlock className="h-3.5 w-3.5" />
                  Vault Unlocked
                </span>
                <span className="font-mono text-[10px] text-secondary">{credentials.length} items</span>
              </div>

              <p className="km-eyebrow mb-2 px-3">Vault</p>
              <nav className="space-y-0.5" aria-label="Primary Navigation">
                {navItems(NAV_MAIN)}
              </nav>

              <p className="km-eyebrow mt-6 mb-2 px-3">Tools</p>
              <nav className="space-y-0.5" aria-label="Tools">
                {navItems(NAV_TOOLS)}
              </nav>
            </div>

            <div className="border-t border-line px-4 py-3.5">
              <div className="flex items-center justify-between text-[11px] text-secondary">
                <span className="inline-flex items-center gap-1.5">
                  <ShieldCheck className="h-3.5 w-3.5 text-accent-strong" />
                  Argon2id + AES-256-GCM
                </span>
                <span className="font-mono text-[10px] text-faint">v{status.format_version ?? 1}</span>
              </div>
              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-faint">
                <kbd className="km-kbd">Ctrl</kbd><kbd className="km-kbd">K</kbd>
                <span className="mx-1">Â·</span>
                <kbd className="km-kbd">Ctrl</kbd><kbd className="km-kbd">N</kbd>
                <span className="mx-1">Â·</span>
                <kbd className="km-kbd">Ctrl</kbd><kbd className="km-kbd">L</kbd>
              </div>
            </div>
          </aside>

          {/* Main Workspace */}
          <div className="flex min-w-0 flex-1 flex-col">
            {/* Top Header */}
            <header className="km-topbar flex items-center justify-between gap-4 px-6 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-3">
                  <h1 className="font-display text-[15px] font-semibold tracking-tight text-primary">
                    {navLabel(activeNav)}
                  </h1>
                  <span className="hidden items-center gap-1.5 rounded-full border border-line bg-elevated px-2.5 py-1 text-[10px] font-medium text-secondary sm:inline-flex">
                    <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                    Local vault
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <div className="relative w-full max-w-[220px] sm:max-w-[340px]">
                  <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-faint" />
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
                    className="km-input h-9 w-full rounded-xl py-2 pr-8 pl-9 text-xs"
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery("")}
                      aria-label="Clear search"
                      className="km-icon-btn absolute top-1/2 right-1.5 -translate-y-1/2 !p-1"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                {clipboardRemaining > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      api.clearClipboardNow().catch((err) => {
                        addToast("error", formatError(err));
                      });
                    }}
                    title="Click to clear guarded clipboard immediately"
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-warning-border bg-warning-soft px-3 py-2 text-xs font-medium text-warning"
                  >
                    <Clock3 className="h-3.5 w-3.5" />
                    Clipboard clears in {clipboardRemaining}s
                  </button>
                )}

                <button
                  type="button"
                  onClick={handleToggleThemeQuick}
                  aria-label="Toggle theme"
                  className="km-btn km-btn-secondary km-btn-icon"
                  title={preferences.theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
                >
                  {preferences.theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                </button>

                <button
                  type="button"
                  aria-label="Add Password"
                  onClick={() => {
                    setEditingEntry(null);
                    setModalOpen(true);
                  }}
                  className="km-btn km-btn-primary"
                >
                  <Plus className="h-4 w-4" />
                  <span className="hidden sm:inline">Add Password</span>
                  <span className="sm:hidden">Add</span>
                </button>

                <button type="button" onClick={handleLockVault} className="km-btn km-btn-secondary">
                  <Lock className="h-3.5 w-3.5" />
                  Lock Vault
                </button>
              </div>
            </header>

            {/* Content Area */}
            <main className="flex-1 overflow-y-auto p-6">
              {activeNav === "dashboard" && (
                <div className="km-page mx-auto max-w-6xl space-y-6">
                  <div className="flex flex-wrap items-end justify-between gap-4">
                    <div>
                      <p className="km-eyebrow mb-2">Overview</p>
                      <h2 className="km-page-title">Vault Overview</h2>
                      <p className="mt-1.5 text-sm text-secondary">
                        Your encrypted vault is active on this Windows device. Everything stays local.
                      </p>
                    </div>
                    <div className="inline-flex items-center gap-2 rounded-full border border-accent-border/60 bg-accent-soft/50 px-3.5 py-2 text-xs font-medium text-accent-strong">
                      <ShieldCheck className="h-4 w-4" />
                      Protected by Argon2id + AES-256-GCM
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                    <button
                      type="button"
                      onClick={() => setActiveNav("all")}
                      className="km-card km-card-hover cursor-pointer p-5 text-left"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <p className="text-xs font-medium text-secondary">Total Credentials</p>
                          <p className="mt-2 font-display text-3xl font-bold tracking-tight text-primary">
                            {credentials.length}
                          </p>
                          <p className="mt-2 text-xs font-medium text-accent-strong">View all entries â†’</p>
                        </div>
                        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
                          <KeyRound className="h-5 w-5" />
                        </div>
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveNav("favorites")}
                      className="km-card km-card-hover cursor-pointer p-5 text-left"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <p className="text-xs font-medium text-secondary">Favorites</p>
                          <p className="mt-2 font-display text-3xl font-bold tracking-tight text-primary">
                            {favoriteCount}
                          </p>
                          <p className="mt-2 text-xs text-faint">Pinned for quick access</p>
                        </div>
                        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-warning-soft text-warning">
                          <Star className="h-5 w-5" />
                        </div>
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setActiveNav("security");
                        void refreshSecurity();
                      }}
                      className="km-card km-card-hover cursor-pointer p-5 text-left"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <p className="text-xs font-medium text-secondary">Security Score</p>
                          <p className="mt-2 font-display text-3xl font-bold tracking-tight text-primary">
                            {securityReport?.security_score ?? 100}
                            <span className="ml-1 text-base font-semibold text-faint">/100</span>
                          </p>
                          <p className="mt-2 text-xs text-faint">
                            {securityReport?.attention_count ?? 0} entries need attention
                          </p>
                        </div>
                        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-info-soft text-info">
                          <ShieldCheck className="h-5 w-5" />
                        </div>
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveNav("categories")}
                      className="km-card km-card-hover cursor-pointer p-5 text-left"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <p className="text-xs font-medium text-secondary">Categories</p>
                          <p className="mt-2 font-display text-3xl font-bold tracking-tight text-primary">
                            {categories.length}
                          </p>
                          <p className="mt-2 text-xs text-faint">Organized credential groups</p>
                        </div>
                        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-elevated text-secondary ring-1 ring-line">
                          <FolderKanban className="h-5 w-5" />
                        </div>
                      </div>
                    </button>
                  </div>

                  <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
                    <div className="km-card p-6 xl:col-span-7">
                      <div className="mb-5 flex items-center justify-between gap-3">
                        <div>
                          <h3 className="km-card-title">Recently Added</h3>
                          <p className="mt-1 text-xs text-secondary">Latest credentials saved to your vault.</p>
                        </div>
                        <button
                          type="button"
                          onClick={() => setActiveNav("recent")}
                          className="cursor-pointer text-xs font-semibold text-accent-strong hover:underline"
                        >
                          See all
                        </button>
                      </div>

                      {credentials.length === 0 ? (
                        <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line-strong bg-elevated/40 px-6 py-12 text-center">
                          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-soft text-accent-strong">
                            <KeyRound className="h-7 w-7" />
                          </div>
                          <p className="text-sm font-semibold text-primary">Your vault is ready</p>
                          <p className="mt-1.5 max-w-xs text-xs leading-relaxed text-secondary">
                            No credentials saved yet. Add your first password and it will be encrypted locally with AES-256-GCM.
                          </p>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingEntry(null);
                              setModalOpen(true);
                            }}
                            className="km-btn km-btn-primary mt-5"
                          >
                            <Plus className="h-4 w-4" />
                            Add Password
                          </button>
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {recent.map((entry) => (
                            <div
                              key={entry.id}
                              className="group flex items-center gap-3 rounded-xl border border-transparent px-3 py-2.5 transition hover:border-line hover:bg-elevated/70"
                            >
                              <button
                                type="button"
                                onClick={() => {
                                  setActiveNav("all");
                                  setSelectedId(entry.id);
                                  setRevealDetailPw(false);
                                }}
                                className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 text-left"
                              >
                                <ToneTile category={entry.category} />
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-2">
                                    <span className="truncate text-sm font-semibold text-primary">
                                      {entry.site_name}
                                    </span>
                                    {entry.favorite && (
                                      <Star className="h-3 w-3 shrink-0 fill-warning text-warning" />
                                    )}
                                  </div>
                                  <div className="truncate text-xs text-secondary">
                                    {entry.username || entry.email || "No username"}
                                  </div>
                                </div>
                              </button>
                              <span className="hidden shrink-0 text-[11px] text-faint lg:block">
                                {entry.category}
                              </span>
                              <button
                                type="button"
                                onClick={() => handleCopyField(entry.id, "password")}
                                className="km-btn km-btn-secondary km-btn-sm shrink-0 opacity-80 group-hover:opacity-100"
                              >
                                <Copy className="h-3.5 w-3.5" />
                                Copy
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="km-card flex flex-col p-6 xl:col-span-5">
                      <div>
                        <h3 className="km-card-title">Quick Actions</h3>
                        <p className="mt-1 text-xs text-secondary">Common vault actions, one click away.</p>
                      </div>

                      <div className="mt-5 space-y-2.5">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingEntry(null);
                            setModalOpen(true);
                          }}
                          className="group flex w-full cursor-pointer items-center gap-4 rounded-xl border border-line bg-elevated/40 px-4 py-3.5 text-left transition hover:border-accent-border hover:bg-accent-soft/40"
                        >
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
                            <Plus className="h-5 w-5" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-sm font-semibold text-primary">Add a new password</div>
                            <div className="text-xs text-secondary">Encrypt and store a credential</div>
                          </div>
                          <span className="text-xs text-faint">Ctrl+N</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => setActiveNav("generator")}
                          className="group flex w-full cursor-pointer items-center gap-4 rounded-xl border border-line bg-elevated/40 px-4 py-3.5 text-left transition hover:border-line-strong hover:bg-hover"
                        >
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-info-soft text-info">
                            <Wand2 className="h-5 w-5" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-sm font-semibold text-primary">Generate a strong password</div>
                            <div className="text-xs text-secondary">Cryptographic, locally generated</div>
                          </div>
                          <span className="text-xs text-faint">Ctrl+G</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => setActiveNav("backup")}
                          className="group flex w-full cursor-pointer items-center gap-4 rounded-xl border border-line bg-elevated/40 px-4 py-3.5 text-left transition hover:border-line-strong hover:bg-hover"
                        >
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-elevated text-secondary ring-1 ring-line">
                            <Archive className="h-5 w-5" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-sm font-semibold text-primary">Create encrypted backup</div>
                            <div className="text-xs text-secondary">Export a verified .kmbak file</div>
                          </div>
                          <span className="text-xs text-faint">AES-256-GCM</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => {
                            setActiveNav("security");
                            void refreshSecurity();
                          }}
                          className="group flex w-full cursor-pointer items-center gap-4 rounded-xl border border-line bg-elevated/40 px-4 py-3.5 text-left transition hover:border-line-strong hover:bg-hover"
                        >
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
                            <ShieldCheck className="h-5 w-5" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-sm font-semibold text-primary">Run a security check</div>
                            <div className="text-xs text-secondary">Review weak, reused, or missing data</div>
                          </div>
                          <span className="text-xs text-faint">Local only</span>
                        </button>
                      </div>

                      <div className="mt-auto pt-5">
                        <div className="rounded-xl border border-line bg-muted/30 px-4 py-3">
                          <div className="flex items-center gap-2 text-xs font-medium text-secondary">
                            <Lock className="h-3.5 w-3.5 text-accent-strong" />
                            Vault locks automatically after {preferences.auto_lock_minutes} min of inactivity.
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
              {isCredentialListView && (
                <div className="km-page mx-auto flex h-full max-w-6xl flex-col gap-4">
                  <div className="flex flex-wrap items-end justify-between gap-4">
                    <div>
                      <p className="km-eyebrow mb-2">Vault</p>
                      <h2 className="km-page-title">
                        {activeNav === "all" && "All Passwords"}
                        {activeNav === "favorites" && "Favorites"}
                        {activeNav === "categories" && "Categories"}
                        {activeNav === "recent" && "Recently Added"}
                      </h2>
                      <p className="mt-1.5 text-xs text-secondary">
                        Showing {filteredCredentials.length} of {credentials.length} encrypted entries
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      {activeNav === "categories" && (
                        <select
                          value={selectedCategory}
                          onChange={(e) => setSelectedCategory(e.target.value)}
                          className="km-input h-9 w-auto rounded-xl px-3 py-2 text-xs"
                          aria-label="Filter by category"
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
                          className="km-btn km-btn-secondary km-btn-sm"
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
                        data-active={selectedCategory === "All"}
                        className="km-chip"
                      >
                        All ({credentials.length})
                      </button>
                      {categories.map(([cat, count]) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setSelectedCategory(cat)}
                          data-active={selectedCategory === cat}
                          className="km-chip"
                        >
                          {cat} ({count})
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 xl:grid-cols-12">
                    {/* Credential List */}
                    <div className="km-card min-h-[320px] overflow-y-auto p-2 xl:col-span-7">
                      {filteredCredentials.length === 0 ? (
                        <div className="flex h-full min-h-[280px] flex-col items-center justify-center p-8 text-center">
                          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-muted text-faint">
                            <KeyRound className="h-7 w-7" />
                          </div>
                          <p className="text-sm font-semibold text-primary">No matching credentials</p>
                          <p className="mt-1.5 max-w-xs text-xs leading-relaxed text-secondary">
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
                            className="km-btn km-btn-primary mt-5"
                          >
                            <Plus className="h-4 w-4" />
                            Add Password
                          </button>
                        </div>
                      ) : (
                        <div className="space-y-1">
                          {filteredCredentials.map((entry) => {
                            const active = selectedId === entry.id;
                            return (
                              <div
                                key={entry.id}
                                onClick={() => {
                                  setSelectedId(entry.id);
                                  setRevealDetailPw(false);
                                }}
                                className={`group flex cursor-pointer items-center gap-3 rounded-xl px-3 py-3 transition ${
                                  active
                                    ? "bg-accent-soft/70 ring-1 ring-accent-border"
                                    : "hover:bg-hover/70"
                                }`}
                              >
                                <ToneTile category={entry.category} />

                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-2">
                                    <span className="truncate text-sm font-semibold text-primary">
                                      {entry.site_name}
                                    </span>
                                    <span className="hidden shrink-0 rounded-md bg-muted px-1.5 py-0.5 text-[10px] font-medium text-secondary sm:inline-flex">
                                      {entry.category}
                                    </span>
                                  </div>
                                  <div className="truncate text-xs text-secondary">
                                    {entry.username || entry.email || entry.url || "No username"}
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
                                    className="km-icon-btn"
                                  >
                                    <Star
                                      className={`h-4 w-4 ${
                                        entry.favorite ? "fill-warning text-warning" : "text-faint"
                                      }`}
                                    />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleCopyField(entry.id, "password")}
                                    aria-label="Copy password"
                                    className="km-icon-btn"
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
                    <div className="km-card min-h-[320px] overflow-y-auto p-6 xl:col-span-5">
                      {!selectedEntry ? (
                        <div className="flex h-full min-h-[280px] flex-col items-center justify-center text-center">
                          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-soft text-accent-strong">
                            <ShieldCheck className="h-7 w-7" />
                          </div>
                          <p className="text-sm font-semibold text-primary">No entry selected</p>
                          <p className="mt-1.5 max-w-[240px] text-xs leading-relaxed text-secondary">
                            Select an entry to view decrypted credential details.
                          </p>
                        </div>
                      ) : (
                        <div className="space-y-5">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex min-w-0 items-start gap-3">
                              <ToneTile category={selectedEntry.category} size="lg" />
                              <div className="min-w-0">
                                <span className="inline-flex rounded-md bg-muted px-2 py-0.5 text-[10px] font-semibold tracking-wide text-secondary uppercase">
                                  {selectedEntry.category}
                                </span>
                                <h3 className="mt-2 truncate font-display text-xl font-bold tracking-tight text-primary">
                                  {selectedEntry.site_name}
                                </h3>
                                <p className="mt-0.5 truncate text-xs text-secondary">
                                  {selectedEntry.username || selectedEntry.email || selectedEntry.url || "Saved credential"}
                                </p>
                              </div>
                            </div>
                            <div className="flex shrink-0 items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleToggleFavorite(selectedEntry.id)}
                                aria-label="Toggle favorite"
                                className="km-btn km-btn-secondary km-btn-icon"
                              >
                                <Star
                                  className={`h-4 w-4 ${
                                    selectedEntry.favorite ? "fill-warning text-warning" : ""
                                  }`}
                                />
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingEntry(selectedEntry);
                                  setModalOpen(true);
                                }}
                                aria-label="Edit credential"
                                className="km-btn km-btn-secondary km-btn-icon"
                              >
                                <Edit3 className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeleteTarget(selectedEntry)}
                                aria-label="Delete credential"
                                className="km-btn km-btn-danger-ghost km-btn-icon"
                              >
                                <Trash2 className="h-4 w-4" />
                              </button>
                            </div>
                          </div>

                          <div className="space-y-2.5">
                            {selectedEntry.username && (
                              <div className="flex items-center gap-3 rounded-xl border border-line bg-elevated/50 px-3.5 py-3">
                                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-faint">
                                  <UserRound className="h-4 w-4" />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="text-[11px] font-medium text-faint">Username</div>
                                  <div className="truncate text-sm font-medium text-primary">{selectedEntry.username}</div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => handleCopyField(selectedEntry.id, "username")}
                                  aria-label="Copy username"
                                  className="km-icon-btn"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            )}

                            {selectedEntry.email && (
                              <div className="flex items-center gap-3 rounded-xl border border-line bg-elevated/50 px-3.5 py-3">
                                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-faint">
                                  <Mail className="h-4 w-4" />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="text-[11px] font-medium text-faint">Email</div>
                                  <div className="truncate text-sm font-medium text-primary">{selectedEntry.email}</div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => handleCopyField(selectedEntry.id, "email")}
                                  aria-label="Copy email"
                                  className="km-icon-btn"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            )}

                            <div className="flex items-center gap-3 rounded-xl border border-line bg-elevated/50 px-3.5 py-3">
                              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-faint">
                                <KeyRound className="h-4 w-4" />
                              </div>
                              <div className="min-w-0 flex-1">
                                <div className="text-[11px] font-medium text-faint">Password</div>
                                <div className="truncate font-mono text-sm text-primary">
                                  {revealDetailPw
                                    ? selectedEntry.password || "(empty)"
                                    : "â€¢".repeat(Math.max(8, Math.min(20, selectedEntry.password.length)))}
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-0.5">
                                <button
                                  type="button"
                                  onClick={() => setRevealDetailPw((v) => !v)}
                                  aria-label={revealDetailPw ? "Hide password" : "Reveal password"}
                                  className="km-icon-btn"
                                >
                                  {revealDetailPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleCopyField(selectedEntry.id, "password")}
                                  aria-label="Copy password"
                                  className="km-icon-btn"
                                >
                                  <Copy className="h-4 w-4" />
                                </button>
                              </div>
                            </div>

                            {selectedEntry.url && (
                              <div className="flex items-center gap-3 rounded-xl border border-line bg-elevated/50 px-3.5 py-3">
                                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-faint">
                                  <Globe className="h-4 w-4" />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="text-[11px] font-medium text-faint">Website URL</div>
                                  <div className="truncate text-sm text-accent-strong">{selectedEntry.url}</div>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => handleOpenUrl(selectedEntry.url)}
                                  aria-label="Open URL in default browser"
                                  className="km-btn km-btn-secondary km-btn-sm"
                                >
                                  <ExternalLink className="h-3.5 w-3.5" />
                                  Open
                                </button>
                              </div>
                            )}

                            {selectedEntry.notes && (
                              <div className="rounded-xl border border-line bg-elevated/50 px-3.5 py-3">
                                <div className="text-[11px] font-medium text-faint">Notes</div>
                                <div className="mt-1.5 whitespace-pre-wrap text-xs leading-relaxed text-secondary">
                                  {selectedEntry.notes}
                                </div>
                              </div>
                            )}
                          </div>

                          <div className="flex flex-wrap gap-x-5 gap-y-1 border-t border-line pt-4 text-[11px] text-faint">
                            <span>Created: {formatDateTime(selectedEntry.created_at)}</span>
                            <span>Updated: {formatDateTime(selectedEntry.updated_at)}</span>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeNav === "generator" && (
                <div className="km-page">
                  <PasswordGeneratorView onCopied={(t) => setClipboardRemaining(t)} onToast={addToast} />
                </div>
              )}

              {activeNav === "security" && (
                <div className="km-page">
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
                </div>
              )}

              {activeNav === "backup" && (
                <div className="km-page">
                  <BackupRestoreView
                    status={status}
                    onRestored={(next) => {
                      sessionEpochRef.current += 1;
                      setStatus(next);
                      void loadUnlockedData();
                    }}
                    onToast={addToast}
                  />
                </div>
              )}

              {activeNav === "settings" && (
                <div className="km-page">
                  <SettingsView
                    status={status}
                    preferences={preferences}
                    onPreferencesUpdated={setPreferences}
                    onToast={addToast}
                  />
                </div>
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
          addToast("success", isEdit ? "Credential updated." : "Credential encrypted and saved.");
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
          className="km-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-dialog-title"
        >
          <div className="km-dialog w-full max-w-md p-6">
            <div className="flex items-start gap-4">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-danger-soft text-danger">
                <Trash2 className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <h3 id="delete-dialog-title" className="font-display text-base font-semibold text-primary">
                  Delete Credential?
                </h3>
                <p className="mt-1.5 text-sm leading-relaxed text-secondary">
                  Permanently remove <strong className="font-semibold text-primary">{deleteTarget.site_name}</strong> from
                  your encrypted vault? This action cannot be undone.
                </p>
              </div>
            </div>
            <div className="mt-6 flex justify-end gap-2.5">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeleteTarget(null)}
                autoFocus
                className="km-btn km-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={handleDeleteConfirm}
                className="km-btn km-btn-danger"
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
            role={t.type === "error" ? "alert" : "status"}
            className={`km-toast ${
              t.type === "error"
                ? "border-danger-border"
                : t.type === "success"
                  ? "border-accent-border"
                  : "border-info-border"
            }`}
          >
            <span
              className={`mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full ${
                t.type === "error"
                  ? "bg-danger-soft text-danger"
                  : t.type === "success"
                    ? "bg-accent-soft text-accent-strong"
                    : "bg-info-soft text-info"
              }`}
            >
              {t.type === "error" ? (
                <ShieldAlert className="h-3 w-3" />
              ) : t.type === "success" ? (
                <CheckCircle2 className="h-3 w-3" />
              ) : (
                <Lock className="h-3 w-3" />
              )}
            </span>
            <span className="min-w-0 flex-1">{t.text}</span>
          </div>
        ))}
      </div>
    </>
  );
}





