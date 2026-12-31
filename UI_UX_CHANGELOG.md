# UI/UX Changelog — KeyManager Digital Vault Refresh

## Scope
This update refreshes the visual identity and UI/UX of the existing KeyManager Tauri desktop application. It preserves the existing vault architecture, encryption, backup/restore logic, IPC commands, and security mechanisms.

## Visual identity & branding
- Created an original **KeyManager digital vault** logo (geometric vault door + keyhole/security mark) with a graphite/metallic palette and restrained emerald accent.
- Added source and production branding assets:
  - `branding/keymanager-logo.svg` (master vector)
  - `branding/keymanager-wordmark.svg/.png`
  - `branding/keymanager-logo-*.png` (size set)
  - `branding/keymanager.ico`
  - `branding/nsis/header.bmp`, `branding/nsis/sidebar.bmp`, `branding/nsis/installer.ico`
  - `branding/build_assets.py` (reproducible asset generation script)
- Regenerated Windows/Tauri app icons from the new master logo (`src-tauri/icons/*`, including `.ico`).
- Added in-app web assets: `public/logo.png`, `public/logo-compact.png`, `public/favicon.png`, `public/favicon.ico`.

## UI/UX improvements
- **Design system / theme tokens:** Rebuilt `src/index.css` with a coherent “digital vault” token system (graphite/charcoal dark theme, clean light theme, semantic colors, typography, spacing/radius/shadows, focus rings, scrollbars, reduced-motion support).
- **Dashboard:** New premium overview with branded header, vault status, total credentials, favorites, categories, security score summary, recent credentials, and quick actions. Uses only real app data.
- **Sidebar/navigation:** Branded sidebar with compact logo, clearer section grouping, active indicator, hover/focus states, vault status chip, and keyboard shortcut hints.
- **Credential management:** Refined list/detail layout with consistent category icon tiles, clearer metadata rows, improved empty states, visible but restrained actions, and preserved copy/reveal/edit/delete behavior.
- **Unlock/onboarding:** Vault-inspired unlock/create flow with centered branding, clearer hierarchy, polished inputs/buttons, loading state, and preserved restore/error/confirmation behavior.
- **Security Center:** Cleaner security dashboard presentation, clearer score/metric cards, improved findings list, and preserved honest local-analysis limitations notice.
- **Password generator:** Polished generator layout, clearer strength meter, improved controls and copy/regenerate states.
- **Backup & restore:** Clearer export/verify/restore cards with consistent controls and preserved confirmation/authentication flows.
- **Settings:** Polished theme selection, lock/clipboard controls, master-password rotation form, and vault diagnostics presentation.
- **Dialogs/components:** Consistent modal, button, input, checkbox/toggle, toast, badge, and empty/loading states across the app.

## Desktop/config polish
- Updated `src-tauri/tauri.conf.json` window title/background and bundle metadata (publisher/category/descriptions).
- Configured NSIS installer branding (installer icon and custom header/sidebar images).
- Updated `index.html` metadata/theme-color/favicon references for the new identity.

## Accessibility & quality
- Preserved keyboard-accessible controls and existing ARIA labels used by the app/tests.
- Maintained visible focus styles and reduced-motion fallback.
- Kept sensitive credential values hidden by default.

## Security/functionality note
No encryption, database schema, vault storage format, master-password handling, backup cryptography, or Tauri security capabilities were changed. The work is limited to UI, branding, and related presentation/configuration.
