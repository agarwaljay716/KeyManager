import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BackupRestoreView } from "../components/BackupRestoreView";
import { PasswordGeneratorView } from "../components/PasswordGeneratorView";
import { SecurityCenterView } from "../components/SecurityCenterView";
import { SettingsView } from "../components/SettingsView";
import {
  MockBackend,
  defaultKdf,
  makeCredential,
  mockDialog,
  unlockedStatus,
} from "./mockTauri";

const backendRef: { current: MockBackend | null } = { current: null };

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    if (!backendRef.current) throw new Error("Mock backend not configured");
    return backendRef.current.invoke(cmd, args);
  },
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn(async () => mockDialog.open ?? null),
  save: vi.fn(async () => mockDialog.save ?? null),
}));

describe("BackupRestoreView", () => {
  it("exports an encrypted backup and reports the result", async () => {
    const backend = new MockBackend({
      status: unlockedStatus({ entry_count: 2 }),
      credentials: [
        makeCredential({ id: "e1", site_name: "ExportOne" }),
        makeCredential({ id: "e2", site_name: "ExportTwo" }),
      ],
    });
    backendRef.current = backend;
    mockDialog.save = "C:\\backups\\vault.kmbak";
    const toast = vi.fn();
    const user = userEvent.setup();
    render(
      <BackupRestoreView
        status={backend.status}
        onRestored={vi.fn()}
        onToast={toast}
      />
    );

    await user.click(screen.getByRole("button", { name: "Export .kmbak Backup" }));

    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "export_encrypted_backup")).toBe(true);
    });
    expect(backend.calls.find((c) => c.cmd === "export_encrypted_backup")?.args).toEqual({
      destPath: "C:\\backups\\vault.kmbak",
    });
    expect(await screen.findByText(/Exported v2 backup \(2 entries\)/)).toBeInTheDocument();
    expect(toast).toHaveBeenCalledWith(
      "success",
      "Encrypted backup exported (2 entries)."
    );
  });

  it("verifies a backup, clears the password after both failure and success, and surfaces errors", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    backend.overrides.verify_encrypted_backup = async (args) => {
      if (args?.backupMasterPassword === "wrong") {
        throw {
          code: "BACKUP_ERROR",
          message: "Backup authentication failed: wrong master password or corrupted backup data.",
        };
      }
      return {
        valid: true,
        format_version: 2,
        vault_id: "11111111-1111-4111-8111-111111111111",
        exported_at: "2026-01-01T00:00:00Z",
        entry_count: 2,
        kdf: defaultKdf,
      };
    };
    backendRef.current = backend;
    mockDialog.open = "C:\\backups\\vault.kmbak";
    const toast = vi.fn();
    const user = userEvent.setup();
    render(
      <BackupRestoreView
        status={backend.status}
        onRestored={vi.fn()}
        onToast={toast}
      />
    );

    const browseButtons = screen.getAllByRole("button", { name: "Browse" });
    await user.click(browseButtons[0]);
    await waitFor(() => {
      expect(screen.getByLabelText("Backup File", { selector: "#verify-backup-path" })).toHaveValue(
        "C:\\backups\\vault.kmbak"
      );
    });

    const pwInput = screen.getByLabelText("Backup Master Password", {
      selector: "#verify-backup-password",
    });
    await user.type(pwInput, "wrong");
    await user.click(screen.getByRole("button", { name: "Verify Backup Authenticity" }));

    await waitFor(() => {
      expect(toast).toHaveBeenCalledWith(
        "error",
        expect.stringContaining("Backup authentication failed")
      );
    });
    await waitFor(() => {
      expect(pwInput).toHaveValue("");
    });
    expect(screen.queryByText("Backup Authenticated")).not.toBeInTheDocument();

    await user.type(pwInput, "correct");
    await user.click(screen.getByRole("button", { name: "Verify Backup Authenticity" }));
    expect(await screen.findByText("Backup Authenticated")).toBeInTheDocument();
    expect(screen.getByText("Entries: 2")).toBeInTheDocument();
    await waitFor(() => {
      expect(pwInput).toHaveValue("");
    });
    expect(toast).toHaveBeenCalledWith(
      "success",
      "Backup signature and AES-256-GCM tag verified."
    );
    const verifyCalls = backend.calls.filter((c) => c.cmd === "verify_encrypted_backup");
    expect(verifyCalls[1].args).toEqual({
      backupPath: "C:\\backups\\vault.kmbak",
      backupMasterPassword: "correct",
    });
  });

  it("requires overwrite confirmation before restoring into an existing vault and clears the password on failure", async () => {
    const backend = new MockBackend({ status: unlockedStatus({ entry_count: 3 }) });
    backend.overrides.restore_encrypted_backup = async (args) => {
      expect(args?.overwriteConfirmed).toBe(true);
      throw { code: "BACKUP_ERROR", message: "Vault restore failed." };
    };
    backendRef.current = backend;
    mockDialog.open = "C:\\backups\\vault.kmbak";
    const toast = vi.fn();
    const onRestored = vi.fn();
    const user = userEvent.setup();
    render(
      <BackupRestoreView
        status={backend.status}
        onRestored={onRestored}
        onToast={toast}
      />
    );

    const browseButtons = screen.getAllByRole("button", { name: "Browse" });
    await user.click(browseButtons[1]);
    const pwInput = screen.getByLabelText("Backup Master Password", {
      selector: "#restore-backup-password",
    });
    await user.type(pwInput, "BackupPass#2026");
    await user.click(screen.getByRole("button", { name: "Verify & Restore Vault" }));

    // Without overwrite confirmation the backend must not be called
    expect(toast).toHaveBeenCalledWith(
      "error",
      "Confirm overwrite to replace your existing local vault."
    );
    expect(backend.calls.some((c) => c.cmd === "restore_encrypted_backup")).toBe(false);

    await user.click(screen.getByLabelText(/Overwrite Existing Vault/i));
    await user.click(screen.getByRole("button", { name: "Verify & Restore Vault" }));

    await waitFor(() => {
      expect(toast).toHaveBeenCalledWith("error", "Vault restore failed.");
    });
    await waitFor(() => {
      expect(pwInput).toHaveValue("");
    });
    expect(onRestored).not.toHaveBeenCalled();
    const restoreCall = backend.calls.find((c) => c.cmd === "restore_encrypted_backup");
    expect(restoreCall?.args).toEqual({
      backupPath: "C:\\backups\\vault.kmbak",
      backupMasterPassword: "BackupPass#2026",
      overwriteConfirmed: true,
    });
    // Confirmation checkbox is reset after a restore attempt
    await waitFor(() => {
      expect(screen.getByLabelText(/Overwrite Existing Vault/i)).not.toBeChecked();
    });
  });
});

describe("SettingsView", () => {
  it("clears all master password fields after a failed and a successful change attempt", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    backend.overrides.change_master_password = async (args) => {
      if (args?.currentPassword === "WrongCurrent#1") {
        throw { code: "INVALID_PASSWORD", message: "Current master password is incorrect." };
      }
      return undefined;
    };
    backendRef.current = backend;
    const toast = vi.fn();
    const user = userEvent.setup();
    render(
      <SettingsView
        status={backend.status}
        preferences={backend.preferences}
        onPreferencesUpdated={vi.fn()}
        onToast={toast}
      />
    );

    const current = screen.getByLabelText("Current master password");
    const next = screen.getByLabelText("New master password");
    const confirm = screen.getByLabelText("Confirm new master password");

    await user.type(current, "WrongCurrent#1");
    await user.type(next, "NewMaster#2026");
    await user.type(confirm, "NewMaster#2026");
    await user.click(screen.getByRole("button", { name: "Update Master Password" }));

    await waitFor(() => {
      expect(toast).toHaveBeenCalledWith(
        "error",
        "Current master password is incorrect."
      );
    });
    await waitFor(() => {
      expect(current).toHaveValue("");
      expect(next).toHaveValue("");
      expect(confirm).toHaveValue("");
    });

    await user.type(current, "OldMaster#2026");
    await user.type(next, "NewMaster#2026");
    await user.type(confirm, "NewMaster#2026");
    await user.click(screen.getByRole("button", { name: "Update Master Password" }));

    await waitFor(() => {
      expect(toast).toHaveBeenCalledWith(
        "success",
        "Master password updated and all credentials re-encrypted with a fresh salt."
      );
    });
    await waitFor(() => {
      expect(current).toHaveValue("");
      expect(next).toHaveValue("");
      expect(confirm).toHaveValue("");
    });
  });

  it("persists preference changes via update_preferences", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    backendRef.current = backend;
    const onUpdated = vi.fn();
    const user = userEvent.setup();
    render(
      <SettingsView
        status={backend.status}
        preferences={backend.preferences}
        onPreferencesUpdated={onUpdated}
        onToast={vi.fn()}
      />
    );

    await user.click(screen.getByRole("button", { name: /Light Clean/i }));
    await waitFor(() => {
      expect(onUpdated).toHaveBeenCalledWith(
        expect.objectContaining({ theme: "light" })
      );
    });
    expect(backend.calls.some((c) => c.cmd === "update_preferences")).toBe(true);

    await user.click(screen.getByLabelText("Lock on Windows sleep / suspend"));
    await waitFor(() => {
      expect(onUpdated).toHaveBeenCalledWith(
        expect.objectContaining({ lock_on_suspend: false })
      );
    });
  });
});

describe("PasswordGeneratorView", () => {
  it("generates a password on mount, copies it through the guarded clipboard command, and reports timeout", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    backendRef.current = backend;
    const onCopied = vi.fn();
    const onToast = vi.fn();
    const user = userEvent.setup();
    render(<PasswordGeneratorView onCopied={onCopied} onToast={onToast} />);

    expect(await screen.findByText("Ab3$Ab3$Ab3$Ab3$Ab3$")).toBeInTheDocument();
    const genCall = backend.calls.find((c) => c.cmd === "generate_password_cmd");
    expect(genCall?.args).toEqual({
      options: {
        length: 20,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        exclude_ambiguous: true,
      },
    });

    await user.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => {
      expect(backend.calls.some((c) => c.cmd === "copy_generated_to_clipboard")).toBe(true);
    });
    expect(onCopied).toHaveBeenCalledWith(30);
    expect(onToast).toHaveBeenCalledWith(
      "success",
      "Password copied. Clipboard will auto-clear in 30s if unchanged."
    );
    expect(await screen.findByRole("button", { name: "Copied" })).toBeInTheDocument();
  });

  it("regenerates on option change, prevents disabling every character set, and discards stale results", async () => {
    const backend = new MockBackend({ status: unlockedStatus() });
    let resolveFirst: ((value: unknown) => void) | null = null;
    let callCount = 0;
    backend.overrides.generate_password_cmd = (args) => {
      callCount += 1;
      if (callCount === 1) {
        return new Promise((resolve) => {
          resolveFirst = resolve;
        });
      }
      const opts = args?.options as { length: number };
      return {
        password: `Fresh-${opts.length}`,
        strength: { score: 4, label: "Very Strong", entropy_bits: 100, feedback: [] },
      };
    };
    backendRef.current = backend;
    const onToast = vi.fn();
    const user = userEvent.setup();
    render(
      <PasswordGeneratorView onCopied={vi.fn()} onToast={onToast} />
    );

    // Change length to trigger a second request before the first resolves
    const slider = screen.getByLabelText("Password Length");
    fireEvent.change(slider, { target: { value: "32" } });
    expect(await screen.findByText("Fresh-32")).toBeInTheDocument();

    // Resolve the stale first request afterwards; it must not replace the fresh result
    expect(resolveFirst).not.toBeNull();
    resolveFirst!({
      password: "StalePassword-20",
      strength: { score: 3, label: "Strong", entropy_bits: 70, feedback: [] },
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText("StalePassword-20")).not.toBeInTheDocument();
    expect(screen.getByText("Fresh-32")).toBeInTheDocument();

    // Disabling all character sets is rejected and leaves current options intact
    for (const label of [
      /Uppercase Letters/,
      /Lowercase Letters/,
      /Numbers/,
      /Symbols/,
    ]) {
      await user.click(screen.getByLabelText(label));
    }
    expect(
      onToast.mock.calls.some(
        (c) => c[0] === "error" && /At least one character set/.test(c[1])
      )
    ).toBe(true);
  });
});

describe("SecurityCenterView", () => {
  const report = {
    total_credentials: 2,
    weak_count: 1,
    reused_count: 2,
    duplicate_count: 1,
    empty_password_count: 0,
    missing_username_count: 1,
    missing_url_count: 1,
    attention_count: 2,
    security_score: 62,
    findings: [
      {
        entry_id: "a",
        site_name: "WeakSite",
        category: "Personal",
        issues: ["Weak password (Weak)"],
        severity: "high" as const,
      },
      {
        entry_id: "b",
        site_name: "ReusedSite",
        category: "Work",
        issues: ["Reused password across multiple entries"],
        severity: "high" as const,
      },
    ],
  };

  it("shows a loading state, renders local findings, and explains score limitations honestly", async () => {
    const user = userEvent.setup();
    const onRefresh = vi.fn();
    const onOpenEntry = vi.fn();
    const { rerender } = render(
      <SecurityCenterView
        report={null}
        loading={true}
        onRefresh={onRefresh}
        onOpenEntry={onOpenEntry}
      />
    );
    expect(screen.getByText("Scanning encrypted vault locally...")).toBeInTheDocument();
    expect(screen.getByTestId("security-score-limitations")).toBeInTheDocument();

    rerender(
      <SecurityCenterView
        report={report}
        loading={false}
        onRefresh={onRefresh}
        onOpenEntry={onOpenEntry}
      />
    );
    expect(screen.getByText("62")).toBeInTheDocument();
    expect(screen.getByText("WeakSite")).toBeInTheDocument();
    expect(screen.getByText("ReusedSite")).toBeInTheDocument();

    // Limitations are explicitly disclosed: heuristic, no online checks, no compromise claims
    const limitations = screen.getByTestId("security-score-limitations");
    expect(limitations).toHaveTextContent(/local, heuristic estimate/i);
    expect(limitations).toHaveTextContent(/no online checks/i);
    expect(limitations).toHaveTextContent(/cannot know whether a password has appeared in a data breach/i);
    expect(limitations).toHaveTextContent(/never labeled “compromised” here/i);

    await user.click(screen.getByRole("button", { name: "Re-scan Vault" }));
    expect(onRefresh).toHaveBeenCalledTimes(1);
    await user.click(screen.getByText("WeakSite"));
    expect(onOpenEntry).toHaveBeenCalledWith("a");
  });

  it("shows an empty prompt when no report is loaded", () => {
    render(
      <SecurityCenterView
        report={null}
        loading={false}
        onRefresh={vi.fn()}
        onOpenEntry={vi.fn()}
      />
    );
    expect(
      screen.getByText("Click Re-scan Vault to run a local security analysis.")
    ).toBeInTheDocument();
    expect(screen.getByTestId("security-score-limitations")).toBeInTheDocument();
  });
});
