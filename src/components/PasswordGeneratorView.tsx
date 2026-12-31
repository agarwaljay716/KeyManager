import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, Copy, Info, RefreshCw, ShieldCheck } from "lucide-react";
import { api, formatError } from "../api";
import type { GeneratedPasswordResult, PasswordGeneratorOptions } from "../types";

interface PasswordGeneratorViewProps {
  onCopied: (timeoutSecs: number) => void;
  onToast: (type: "success" | "error" | "info", text: string) => void;
}

export const PasswordGeneratorView: React.FC<PasswordGeneratorViewProps> = ({
  onCopied,
  onToast,
}) => {
  const [options, setOptions] = useState<PasswordGeneratorOptions>({
    length: 20,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
    exclude_ambiguous: true,
  });
  const [result, setResult] = useState<GeneratedPasswordResult | null>(null);
  const [copiedJustNow, setCopiedJustNow] = useState(false);
  const [generating, setGenerating] = useState(false);
  // Sequence token: a slow earlier request must never overwrite a newer result.
  const requestSeqRef = useRef(0);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      // Invalidate in-flight generation and clear the copy badge timer on unmount.
      requestSeqRef.current += 1;
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const regenerate = useCallback(
    async (opts: PasswordGeneratorOptions) => {
      const requestId = ++requestSeqRef.current;
      setGenerating(true);
      try {
        const res = await api.generatePassword(opts);
        if (requestSeqRef.current === requestId) {
          setResult(res);
        }
      } catch (err) {
        if (requestSeqRef.current === requestId) {
          setResult(null);
          onToast("error", formatError(err));
        }
      } finally {
        if (requestSeqRef.current === requestId) {
          setGenerating(false);
        }
      }
    },
    [onToast]
  );

  useEffect(() => {
    void regenerate(options);
  }, [options, regenerate]);

  const handleCopy = async () => {
    if (!result || generating) return;
    try {
      const timeout = await api.copyGeneratedToClipboard(result.password);
      setCopiedJustNow(true);
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
      copiedTimerRef.current = window.setTimeout(() => {
        copiedJustNow && setCopiedJustNow(false);
      }, 1800);
      onCopied(timeout);
      onToast(
        "success",
        `Password copied. Clipboard will auto-clear in ${timeout}s if unchanged.`
      );
    } catch (err) {
      onToast("error", formatError(err));
    }
  };

  const toggleOption = (key: keyof Omit<PasswordGeneratorOptions, "length">) => {
    const next = { ...options, [key]: !options[key] };
    if (
      !next.uppercase &&
      !next.lowercase &&
      !next.numbers &&
      !next.symbols
    ) {
      onToast("error", "At least one character set must remain enabled.");
      return;
    }
    setOptions(next);
  };

  const strengthColors = [
    "bg-slate-500",
    "bg-red-500",
    "bg-amber-500",
    "bg-blue-500",
    "bg-emerald-500",
  ];

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight">Password Generator</h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Cryptographically secure generation powered by Rust{" "}
          <code className="rounded px-1 text-xs">OsRng</code> with unbiased
          rejection sampling.
        </p>
      </div>

      <div className="km-surface rounded-2xl p-6 shadow-sm">
        <div className="km-elevated flex flex-col gap-4 rounded-xl p-4 sm:flex-row sm:items-center sm:justify-between">
          <div
            className="min-w-0 flex-1 font-mono text-lg tracking-wide break-all select-all"
            aria-live="polite"
            aria-label="Generated password"
          >
            {result?.password || "..."}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => regenerate(options)}
              disabled={generating}
              aria-label="Regenerate password"
              className="km-surface inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3.5 py-2.5 text-xs font-medium hover:border-blue-500/40 disabled:opacity-50"
            >
              <RefreshCw className="h-4 w-4" />
              Regenerate
            </button>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!result || generating}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
            >
              {copiedJustNow ? (
                <Check className="h-4 w-4" />
              ) : (
                <Copy className="h-4 w-4" />
              )}
              {copiedJustNow ? "Copied" : "Copy"}
            </button>
          </div>
        </div>

        {result && (
          <div className="mt-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                Strength: {result.strength.label}
              </span>
              <span className="text-[var(--text-secondary)]">
                {result.strength.entropy_bits} bits entropy
              </span>
            </div>
            <div className="grid grid-cols-4 gap-1.5">
              {[1, 2, 3, 4].map((bar) => (
                <div
                  key={bar}
                  className={`h-2 rounded-full transition-colors ${
                    result.strength.score >= bar
                      ? strengthColors[result.strength.score]
                      : "bg-slate-700/35"
                  }`}
                />
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="km-surface space-y-5 rounded-2xl p-6">
        <div>
          <div className="mb-2 flex items-center justify-between">
            <label htmlFor="generator-length" className="text-sm font-medium">
              Password Length
            </label>
            <span className="rounded-lg bg-blue-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-blue-400">
              {options.length} characters
            </span>
          </div>
          <input
            id="generator-length"
            type="range"
            min={8}
            max={64}
            value={options.length}
            onChange={(e) =>
              setOptions({ ...options, length: Number(e.target.value) })
            }
            className="w-full cursor-pointer accent-blue-600"
          />
          <div className="mt-1 flex justify-between text-[11px] text-[var(--text-muted)]">
            <span>8</span>
            <span>16</span>
            <span>32</span>
            <span>48</span>
            <span>64</span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {(
            [
              ["uppercase", "Uppercase Letters (A–Z)"],
              ["lowercase", "Lowercase Letters (a–z)"],
              ["numbers", "Numbers (0–9)"],
              ["symbols", "Symbols (!@#$%^&*...)"],
              ["exclude_ambiguous", "Exclude Ambiguous (0, O, 1, l, I, |)"],
            ] as const
          ).map(([key, label]) => (
            <label
              key={key}
              className="km-elevated flex cursor-pointer items-center justify-between rounded-xl px-4 py-3 text-sm"
            >
              <span>{label}</span>
              <input
                type="checkbox"
                checked={options[key]}
                onChange={() => toggleOption(key)}
                className="h-4 w-4 accent-blue-600"
              />
            </label>
          ))}
        </div>

        <div className="km-elevated flex items-start gap-2.5 rounded-xl p-3.5 text-xs text-[var(--text-secondary)]">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" />
          <span>
            Generated passwords are never automatically saved to your vault. Copy
            or generate directly inside the Add/Edit Credential dialog when ready.
          </span>
        </div>
      </div>
    </div>
  );
};
