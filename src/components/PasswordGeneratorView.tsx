import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, Copy, Info, RefreshCw, ShieldCheck } from "lucide-react";
import { api, formatError } from "../api";
import { strengthColor } from "../lib/presentation";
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
    if (!next.uppercase && !next.lowercase && !next.numbers && !next.symbols) {
      onToast("error", "At least one character set must remain enabled.");
      return;
    }
    setOptions(next);
  };

  const progress = ((options.length - 8) / (64 - 8)) * 100;

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <p className="km-eyebrow mb-2">Tools</p>
        <h2 className="km-page-title">Password Generator</h2>
        <p className="mt-1.5 text-sm text-secondary">
          Cryptographically secure generation powered by Rust{" "}
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-primary">OsRng</code> with
          unbiased rejection sampling.
        </p>
      </div>

      <div className="km-card p-6">
        <div className="flex flex-col gap-4 rounded-xl border border-line bg-elevated/50 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div
            className="min-w-0 flex-1 font-mono text-lg tracking-wide break-all select-all text-primary"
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
              className="km-btn km-btn-secondary"
            >
              <RefreshCw className={`h-4 w-4 ${generating ? "animate-spin" : ""}`} />
              Regenerate
            </button>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!result || generating}
              className="km-btn km-btn-primary"
            >
              {copiedJustNow ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copiedJustNow ? "Copied" : "Copy"}
            </button>
          </div>
        </div>

        {result && (
          <div className="mt-5 space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 font-medium text-primary">
                <ShieldCheck className="h-4 w-4 text-accent-strong" />
                Strength: {result.strength.label}
              </span>
              <span className="font-mono text-[11px] text-secondary">{result.strength.entropy_bits} bits entropy</span>
            </div>
            <div className="grid grid-cols-4 gap-1.5">
              {[1, 2, 3, 4].map((bar) => (
                <div
                  key={bar}
                  className="h-1.5 rounded-full transition-all"
                  style={{
                    backgroundColor:
                      result.strength.score >= bar ? strengthColor(result.strength.score) : "var(--bg-hover)",
                  }}
                />
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="km-card space-y-6 p-6">
        <div>
          <div className="mb-3 flex items-center justify-between gap-3">
            <label htmlFor="generator-length" className="text-sm font-semibold text-primary">
              Password Length
            </label>
            <span className="rounded-lg border border-accent-border/60 bg-accent-soft px-2.5 py-1 font-mono text-xs font-semibold text-accent-strong">
              {options.length} characters
            </span>
          </div>
          <input
            id="generator-length"
            type="range"
            min={8}
            max={64}
            value={options.length}
            onChange={(e) => setOptions({ ...options, length: Number(e.target.value) })}
            className="km-range"
            style={{ ["--km-range-progress" as string]: `${progress}%` }}
          />
          <div className="mt-2 flex justify-between text-[11px] text-faint">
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
              className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-line bg-elevated/40 px-4 py-3 text-sm text-primary transition hover:bg-hover/70"
            >
              <span>{label}</span>
              <input
                type="checkbox"
                checked={options[key]}
                onChange={() => toggleOption(key)}
                className="km-check"
              />
            </label>
          ))}
        </div>

        <div className="flex items-start gap-3 rounded-xl border border-line bg-muted/30 p-4 text-xs leading-relaxed text-secondary">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent-strong" />
          <span>
            Generated passwords are never automatically saved to your vault. Copy
            or generate directly inside the Add/Edit Credential dialog when ready.
          </span>
        </div>
      </div>
    </div>
  );
};
