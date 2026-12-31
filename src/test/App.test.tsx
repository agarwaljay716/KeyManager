import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";
import {
  MockBackend,
  lockedStatus,
  makeCredential,
  mockDialog,
  uninitializedStatus,
  unlockedStatus,
} from "./mockTauri";

const backendRef: { current: MockBackend | null } = { current: null };

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    if (!backendRef.current) throw new Error("Mock backend not configured");
    return backendRef.current.invoke(cmd, args);
  },
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: async (event: string, cb: (e: { payload: unknown }) => void) => {
    const backend = backendRef.current;
    if (!backend) throw new Error("Mock backend not configured");
    let set = backend.listeners.get(event);
    if (!set) {
      set = new Set();
      backend.listeners.set(event, set);
    }
    set.add(cb);
    return () => {
      set!.delete(cb);
    };
  },
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn(async () => mockDialog.open ?? null),
  save: vi.fn(async () => mockDialog.save ?? null),
}));

async function renderApp(backend: MockBackend) {
  backendRef.current = backend;
  const user = userEvent.setup();
  const result = render(<App />);
  // App always registers its backend event listeners right after mount.
  await waitFor(() => {
    expect(backend.listenerCount("vault-locked")).toBe(1);
    expect(backend.listenerCount("clipboard-cleared")).toBe(1);
  });
  return { user, ...result };
}

describe("Onboarding & unlock flow", () => {
  it("shows the welcome screen for a fresh install and creates a vault with the typed password", async () => {
    const backend = new MockBackend({ status: uninitializedStatus() });
    const { user } = await renderApp(backend);

    expect(await screen.findByText("Welcome to KeyManager")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create Master Password" }));

    const pwInput = screen.getByLabelText("Master Password");
    const confirmInput = screen.getByLabelText("Confirm Master Password");
    await user.type(pwInput, "CreateMaster#2026");
    await user.type(confirmInput, "CreateMaster#2026");

    // Mismatch is rejected client-side without calling the backend
    await user.clear(confirmInput);
    await user.type(confirmInput, "WrongConfirm#1");
    await user.click(screen.getByLabelText(/I understand that forgetting/i));
    await user.click(screen.getByRole("button", { name: "Initialize Encrypted Vault" }));
    expect(
      await screen.findByText("Master password and confirmation do not match.")
    ).toBeInTheDocument();
    expect(backend.calls.some((c) => c.cmd === "initialize_vault")).toBe(false);

    // Fix the confirmation and initialize (the acknowledgement checkbox stays checked)
    expect(screen.getByLabelText(/I understand that forgetting/i)).toBeChecked();
    await user.clear(confirmInput);
    await user.type(confirmInput, "CreateMaster#2026");
    await user.click(screen.getByRole("button", { name: "Initialize Encrypted Vault" }));

    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "initialize_vault")).toBe(true);
    });
    const initCall = backend.calls.find((c) => c.cmd === "initialize_vault");
    expect(initCall?.args).toEqual({
      masterPassword: "CreateMaster#2026",
      confirmPassword: "CreateMaster#2026",
    });
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
  });

  it("shows unlock errors, clears the password input after failed unlock, then unlocks on the next attempt", async () => {
    const backend = new MockBackend({
      status: lockedStatus(),
      credentials: [makeCredential({ site_name: "UnlockSite" })],
    });
    backend.overrides.unlock_vault = async () => {
      throw {
        code: "INVALID_MASTER_PASSWORD",
        message: "Incorrect master password.",
      };
    };
    const { user } = await renderApp(backend);

    expect(await screen.findByText("Vault Locked")).toBeInTheDocument();
    const pwInput = screen.getByLabelText("Master Password");
    await user.type(pwInput, "BadPassword#1");
    await user.click(screen.getByRole("button", { name: "Unlock Vault" }));

    expect(
      await screen.findByText("Incorrect master password.")
    ).toBeInTheDocument();
    // Password must not linger in the input or remain revealed after a failed attempt.
    expect(pwInput).toHaveValue("");
    expect(pwInput).toHaveAttribute("type", "password");

    // Next attempt succeeds with a different password
    delete backend.overrides.unlock_vault;
    await user.type(pwInput, "CorrectMaster#2026");
    await user.click(screen.getByRole("button", { name: "Unlock Vault" }));
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("UnlockSite").length).toBeGreaterThan(0);
    });
  });

  it("restores from backup on onboarding and clears the restore password after failure and success", async () => {
    const backend = new MockBackend({ status: lockedStatus() });
    backend.overrides.restore_encrypted_backup = async (args) => {
      if (args?.backupMasterPassword === "WrongBackup#1") {
        throw { code: "BACKUP_ERROR", message: "Backup authentication failed." };
      }
      backend.status = unlockedStatus({ entry_count: 2 });
      backend.credentials = [
        makeCredential({ id: "r1", site_name: "RestoredBank" }),
      ];
      return { ...backend.status };
    };
    mockDialog.open = "C:\\backups\\vault.kmbak";
    const { user } = await renderApp(backend);

    await user.click(await screen.findByRole("button", { name: /Restore Backup/i }));
    await user.click(screen.getByRole("button", { name: "Browse" }));
    await waitFor(() => {
      expect(screen.getByLabelText("Backup File (.kmbak)")).toHaveValue(
        "C:\\backups\\vault.kmbak"
      );
    });

    const restorePw = screen.getByLabelText("Backup Master Password");
    await user.type(restorePw, "WrongBackup#1");
    await user.click(screen.getByLabelText(/I understand restoring will replace/i));
    await user.click(screen.getByRole("button", { name: /Verify & Restore/i }));

    expect(
      await screen.findByText("Backup authentication failed.")
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(restorePw).toHaveValue("");
    });
    // Still on the onboarding screen after failed restore
    expect(screen.getByText("Vault Locked")).toBeInTheDocument();
    // The overwrite acknowledgement remains checked after the failed attempt
    expect(screen.getByLabelText(/I understand restoring will replace/i)).toBeChecked();

    await user.type(restorePw, "CorrectBackup#2026");
    await user.click(screen.getByRole("button", { name: /Verify & Restore/i }));

    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("RestoredBank").length).toBeGreaterThan(0);
    });
  });
});

describe("Vault lock and sensitive state handling", () => {
  it("locks via the Lock Vault button, clears credential state from the DOM, and emits a lock call", async () => {
    const backend = new MockBackend({
      status: unlockedStatus({ entry_count: 1 }),
      credentials: [
        makeCredential({
          site_name: "LockedAwaySite",
          password: "LockedAwaySecret#1",
        }),
      ],
    });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("LockedAwaySite").length).toBeGreaterThan(0);
    });

    // Open the entry so its plaintext password is visible before locking
    await user.click(screen.getByRole("button", { name: "All Passwords" }));
    await user.click(screen.getAllByText("LockedAwaySite")[0]);
    await user.click(screen.getByRole("button", { name: "Reveal password" }));
    expect(screen.getByText("LockedAwaySecret#1")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Lock Vault" }));

    expect(await screen.findByText("Vault Locked")).toBeInTheDocument();
    expect(screen.queryByText("LockedAwaySite")).not.toBeInTheDocument();
    expect(screen.queryByText("LockedAwaySecret#1")).not.toBeInTheDocument();
    expect(screen.queryByText("Vault Overview")).not.toBeInTheDocument();
    expect(backend.calls.some((c) => c.cmd === "lock_vault")).toBe(true);
  });

  it("wipes unlocked UI on a backend vault-locked event and shows the lock reason", async () => {
    const backend = new MockBackend({
      status: unlockedStatus({ entry_count: 1 }),
      credentials: [makeCredential({ site_name: "EventLockedSite" })],
    });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("EventLockedSite").length).toBeGreaterThan(0);
    });

    backend.status = { ...backend.status, unlocked: false };
    backend.emit("vault-locked", "system_lock");

    expect(await screen.findByText("Vault Locked")).toBeInTheDocument();
    expect(screen.queryByText("EventLockedSite")).not.toBeInTheDocument();
    expect(
      await screen.findByText("Vault locked on Windows session lock.")
    ).toBeInTheDocument();
    // Calling lock on an already-locked UI is harmless
    await user.click(screen.getByRole("button", { name: /Restore Backup/i }));
    expect(screen.getByText("Restore Encrypted Backup")).toBeInTheDocument();
  });

  it("discards stale in-flight credential loads after the vault locks (no repopulation)", async () => {
    let resolveSecurity: ((value: unknown) => void) | null = null;
    const backend = new MockBackend({
      status: unlockedStatus(),
      credentials: [makeCredential({ site_name: "StaleSecretSite" })],
    });
    backend.overrides.analyze_security = () =>
      new Promise((resolve) => {
        resolveSecurity = resolve;
      });
    await renderApp(backend);

    expect(await screen.findByText("Vault Unlocked")).toBeInTheDocument();
    // Initial data load is still in flight (analyze_security pending). Lock via
    // session-lock event while it is outstanding.
    backend.status = { ...backend.status, unlocked: false };
    backend.emit("vault-locked", "system_lock");
    expect(await screen.findByText("Vault Locked")).toBeInTheDocument();

    // Resolve the stale request with data; it must be discarded entirely.
    expect(resolveSecurity).not.toBeNull();
    resolveSecurity!({
      total_credentials: 1,
      weak_count: 0,
      reused_count: 0,
      duplicate_count: 0,
      empty_password_count: 0,
      missing_username_count: 0,
      missing_url_count: 0,
      attention_count: 0,
      security_score: 100,
      findings: [],
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText("StaleSecretSite")).not.toBeInTheDocument();
    expect(screen.getByText("Vault Locked")).toBeInTheDocument();
  });

  it("clears the clipboard countdown when the backend reports clipboard-cleared", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Password Generator" }));
    const copyButton = await screen.findByRole("button", { name: "Copy" });
    await waitFor(() => expect(copyButton).toBeEnabled());
    await user.click(copyButton);

    expect(
      await screen.findByRole("button", { name: /Clipboard clears in 30s/i })
    ).toBeInTheDocument();

    backend.emit("clipboard-cleared", true);
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: /Clipboard clears in/i })
      ).not.toBeInTheDocument();
    });
  });
});

describe("Credential CRUD, search, filter and modal hygiene", () => {
  it("supports add, edit, favorite toggle, and confirmed delete with modal state clearing", async () => {
    const backend = new MockBackend({
      status: unlockedStatus(),
      credentials: [
        makeCredential({
          id: "id-github",
          site_name: "GitHub",
          username: "octocat",
          category: "Work",
        }),
      ],
    });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("GitHub").length).toBeGreaterThan(0);
    });

    // --- Add ---
    await user.click(screen.getAllByRole("button", { name: "Add Password" })[0]);
    const dialog = await screen.findByRole("dialog", { name: "Add Credential" });
    await user.type(within(dialog).getByLabelText(/Site \/ Application Name/), "BankPortal");
    await user.type(within(dialog).getByLabelText("Website URL"), "https://bank.example.com");
    await user.type(within(dialog).getByLabelText("Username"), "bankuser");
    await user.type(within(dialog).getByLabelText("Password"), "BankSecret#99");
    await user.click(within(dialog).getByRole("button", { name: "Save Credential" }));

    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "add_credential")).toBe(true);
    });
    const addCall = backend.calls.find((c) => c.cmd === "add_credential");
    expect(addCall?.args?.input).toEqual({
      site_name: "BankPortal",
      url: "https://bank.example.com",
      username: "bankuser",
      email: "",
      password: "BankSecret#99",
      category: "Personal",
      notes: "",
      favorite: false,
    });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Add Credential" })).not.toBeInTheDocument();
    });
    // Selected entry is shown after save
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "BankPortal" })).toBeInTheDocument();
    });

    // --- Edit ---
    await user.click(screen.getByRole("button", { name: "Edit credential" }));
    const editDialog = await screen.findByRole("dialog", { name: "Edit Credential" });
    const siteInput = within(editDialog).getByLabelText(/Site \/ Application Name/);
    expect(siteInput).toHaveValue("BankPortal");
    const editPwInput = within(editDialog).getByLabelText("Password");
    expect(editPwInput).toHaveValue("BankSecret#99");
    await user.clear(siteInput);
    await user.type(siteInput, "BankPortal Pro");
    await user.click(within(editDialog).getByRole("button", { name: "Save Changes" }));

    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "update_credential")).toBe(true);
    });
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "BankPortal Pro" })).toBeInTheDocument();
    });

    // --- Cancel add clears modal inputs before next open ---
    await user.click(screen.getAllByRole("button", { name: "Add Password" })[0]);
    const addDialog2 = await screen.findByRole("dialog", { name: "Add Credential" });
    await user.type(within(addDialog2).getByLabelText(/Site \/ Application Name/), "ScratchSite");
    await user.type(within(addDialog2).getByLabelText("Password"), "ScratchSecret#1");
    await user.click(within(addDialog2).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Add Credential" })).not.toBeInTheDocument();
    });
    await user.click(screen.getAllByRole("button", { name: "Add Password" })[0]);
    const addDialog3 = await screen.findByRole("dialog", { name: "Add Credential" });
    expect(within(addDialog3).getByLabelText(/Site \/ Application Name/)).toHaveValue("");
    expect(within(addDialog3).getByLabelText("Password")).toHaveValue("");
    await user.click(within(addDialog3).getByRole("button", { name: "Cancel" }));

    // --- Delete: cancel keeps entry, confirm removes it ---
    await user.click(screen.getByRole("button", { name: "Delete credential" }));
    const deleteDialog = await screen.findByRole("dialog", { name: "Delete Credential?" });
    await user.click(within(deleteDialog).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("heading", { name: "BankPortal Pro" })).toBeInTheDocument();
    expect(backend.calls.some((c) => c.cmd === "delete_credential")).toBe(false);

    await user.click(screen.getByRole("button", { name: "Delete credential" }));
    const deleteDialog2 = await screen.findByRole("dialog", { name: "Delete Credential?" });
    await user.click(within(deleteDialog2).getByRole("button", { name: "Delete Entry" }));

    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "delete_credential")).toBe(true);
    });
    const deleteCall = backend.calls.find((c) => c.cmd === "delete_credential");
    expect(deleteCall?.args).toEqual({ id: expect.any(String) });
    await waitFor(() => {
      expect(screen.queryByRole("heading", { name: "BankPortal Pro" })).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(screen.queryByText("BankPortal Pro")).not.toBeInTheDocument();
    });
  });

  it("closes the credential modal with Escape and wipes typed secrets", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();

    await user.click(screen.getAllByRole("button", { name: "Add Password" })[0]);
    const dialog = await screen.findByRole("dialog", { name: "Add Credential" });
    await user.type(within(dialog).getByLabelText(/Site \/ Application Name/), "EscapeSite");
    await user.type(within(dialog).getByLabelText("Password"), "EscapeSecret#1");
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Add Credential" })).not.toBeInTheDocument();
    });

    // Reopening starts from a clean form
    await user.click(screen.getAllByRole("button", { name: "Add Password" })[0]);
    const dialog2 = await screen.findByRole("dialog", { name: "Add Credential" });
    expect(within(dialog2).getByLabelText(/Site \/ Application Name/)).toHaveValue("");
    expect(within(dialog2).getByLabelText("Password")).toHaveValue("");
    expect(screen.queryByDisplayValue("EscapeSecret#1")).not.toBeInTheDocument();
  });

  it("filters credentials via search, favorites view, category filter and sort toggle", async () => {
    const backend = new MockBackend({
      status: unlockedStatus({
        entry_count: 3,
      }),
      credentials: [
        makeCredential({
          id: "c1",
          site_name: "Alpha Mail",
          username: "alice",
          category: "Email",
          favorite: false,
          created_at: "2026-01-01T00:00:00Z",
        }),
        makeCredential({
          id: "c2",
          site_name: "Zeta Bank",
          username: "zoe",
          category: "Finance",
          favorite: true,
          created_at: "2026-01-03T00:00:00Z",
        }),
        makeCredential({
          id: "c3",
          site_name: "Mid Shop",
          username: "mallory",
          category: "Shopping",
          favorite: false,
          created_at: "2026-01-02T00:00:00Z",
        }),
      ],
    });
    const { user } = await renderApp(backend);
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();

    // Navigate to All Passwords
    await user.click(screen.getByRole("button", { name: "All Passwords" }));
    expect(await screen.findByText("Showing 3 of 3 encrypted entries")).toBeInTheDocument();
    const list = screen.getByText("Showing 3 of 3 encrypted entries").closest("div")!
      .parentElement!.parentElement!;
    const names = () =>
      Array.from(list.querySelectorAll("span.truncate.text-sm.font-semibold")).map(
        (n) => n.textContent
      );
    // Default A -> Z
    expect(names()).toEqual(["Alpha Mail", "Mid Shop", "Zeta Bank"]);

    // Sort Z -> A
    await user.click(screen.getByRole("button", { name: "A → Z" }));
    expect(names()).toEqual(["Zeta Bank", "Mid Shop", "Alpha Mail"]);
    expect(screen.getByRole("button", { name: "Z → A" })).toBeInTheDocument();

    // Search matches username too, case-insensitive
    const search = screen.getByLabelText("Search vault");
    await user.type(search, "MALLORY");
    expect(screen.getByText("Showing 1 of 3 encrypted entries")).toBeInTheDocument();
    expect(names()).toEqual(["Mid Shop"]);

    // Clearing search restores all entries
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.getByText("Showing 3 of 3 encrypted entries")).toBeInTheDocument();

    // No-results empty state
    await user.type(search, "does-not-exist");
    expect(screen.getByText("No matching credentials")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Clear search" }));

    // Favorites view shows only favorite entries
    await user.click(screen.getByRole("button", { name: "Favorites" }));
    expect(await screen.findByText("Showing 1 of 3 encrypted entries")).toBeInTheDocument();
    expect(names()).toEqual(["Zeta Bank"]);

    // Categories filter
    await user.click(screen.getByRole("button", { name: "Categories" }));
    expect(await screen.findByText("Showing 3 of 3 encrypted entries")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Email (1)" }));
    expect(await screen.findByText("Showing 1 of 3 encrypted entries")).toBeInTheDocument();
    expect(names()).toEqual(["Alpha Mail"]);
  });

  it("shows an error toast when a backend command fails, without leaking secrets", async () => {
    const backend = new MockBackend({
      status: unlockedStatus(),
      credentials: [makeCredential({ id: "c1", site_name: "ErrorSite" })],
    });
    backend.overrides.list_credentials = async () => {
      throw { code: "CRYPTO_ERROR", message: "Failed to verify credential integrity." };
    };
    const { user } = await renderApp(backend);
    // Boot load error is surfaced as a toast
    expect(
      await screen.findByText("Failed to verify credential integrity.")
    ).toBeInTheDocument();

    // Clipboard failure is also surfaced
    backend.overrides.copy_sensitive_to_clipboard = async () => {
      throw { code: "STORAGE_ERROR", message: "Unable to access system clipboard." };
    };
    delete backend.overrides.list_credentials;
    // The vault is still unlocked at boot; lock it via the UI and unlock again.
    await user.click(screen.getByRole("button", { name: "Lock Vault" }));
    const pwInput = await screen.findByLabelText("Master Password");
    await user.type(pwInput, "CorrectMaster#2026");
    await user.click(screen.getByRole("button", { name: "Unlock Vault" }));
    expect(await screen.findByText("Vault Overview")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "All Passwords" }));
    await user.click(await screen.findByRole("button", { name: "Copy password" }));
    expect(
      await screen.findByText("Unable to access system clipboard.")
    ).toBeInTheDocument();
  });
});
