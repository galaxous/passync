import React, { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  ShieldCheck,
  HardDrive,
  RefreshCw,
  Eye,
  EyeOff,
  ExternalLink,
  AlertTriangle,
  PlusCircle,
  Trash2,
  ArrowLeftRight,
  KeyRound,
  FileText,
  CheckCircle2,
  Database,
  Search,
  Download,
  Lock,
  Check,
  Sparkles,
} from "lucide-react";

interface ChromeProfileDto {
  profile_name: string;
  display_name: string;
}

interface AppStatusDto {
  app_version: string;
  baseline_count: number;
  last_sync_iso: string | null;
  chrome_running: boolean;
  chrome_profiles: string[];
  chrome_profile_details: ChromeProfileDto[];
  active_profile: string;
  ramdisk_mounted: boolean;
  ramdisk_path: string | null;
  apple_export_expected_path: string | null;
  apple_export_detected: boolean;
  detected_apple_csv_name: string | null;
  detected_chrome_csv_name: string | null;
  has_staged_commit: boolean;
  staged_baseline_count: number;
  watcher_active: boolean;
  available_update_tag: string | null;
}

interface MergeSummary {
  in_sync_count: number;
  add_to_chrome_count: number;
  add_to_apple_count: number;
  update_chrome_count: number;
  update_apple_count: number;
  delete_from_apple_count: number;
  delete_from_chrome_count: number;
  conflict_count: number;
  duplicate_warning_count: number;
}

interface DuplicateWarning {
  source: "apple" | "chrome";
  key: { host: string; port: number | null; username: string };
  occurrences: number;
  passwords_differ: boolean;
}

interface UiDiffItemDto {
  id: string;
  domain: string;
  username: string;
  action_type: string;
  title: string;
  url: string;
  apple_password: string | null;
  chrome_password: string | null;
  notes: string;
  has_totp: boolean;
  totp_uri: string | null;
  conflict_reason: string | null;
  chrome_deep_link: string;
  apple_deep_link: string;
}

interface UiDiffResponseDto {
  summary: MergeSummary;
  items: UiDiffItemDto[];
  duplicates: DuplicateWarning[];
  empty_side_blocked: string | null;
  chrome_entry_count: number;
  apple_entry_count: number;
}

interface StageSyncResultDto {
  apple_import_csv_path: string | null;
  chrome_import_csv_path: string | null;
  apple_delta_count: number;
  chrome_delta_count: number;
  apple_deletions_count: number;
  chrome_deletions_count: number;
  chrome_sqlite_deleted_count: number;
  skipped_count: number;
  pending_baseline_count: number;
  message: string;
}

interface CommitBaselineResultDto {
  committed_baseline_count: number;
  ramdisk_unmounted: boolean;
  message: string;
}

interface RamDiskCsvStatus {
  apple_csv_path: string | null;
  apple_csv_name: string | null;
  chrome_csv_path: string | null;
  chrome_csv_name: string | null;
}

type FilterTab = "changes" | "additions" | "updates" | "deletions" | "conflicts" | "in_sync";

export default function App() {
  const [status, setStatus] = useState<AppStatusDto | null>(null);
  const [selectedProfile, setSelectedProfile] = useState<string>("Default");
  const [appleCsvPath, setAppleCsvPath] = useState<string>("");
  const [chromeCsvPath, setChromeCsvPath] = useState<string>("");
  const [diff, setDiff] = useState<UiDiffResponseDto | null>(null);
  const [filterTab, setFilterTab] = useState<FilterTab>("changes");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [skippedIds, setSkippedIds] = useState<Record<string, boolean>>({});
  const [conflictChoices, setConflictChoices] = useState<Record<string, "apple" | "chrome">>({});
  const [directSqliteDelete, setDirectSqliteDelete] = useState<boolean>(false);
  const [unmountAfterCommit, setUnmountAfterCommit] = useState<boolean>(true);
  const [showDuplicates, setShowDuplicates] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [banner, setBanner] = useState<{ type: "info" | "success" | "error"; text: string } | null>(
    null
  );
  const [stagedResult, setStagedResult] = useState<StageSyncResultDto | null>(null);

  const refreshStatus = async (prof?: string) => {
    try {
      const s = await invoke<AppStatusDto>("get_app_status", {
        profile: prof || selectedProfile,
      });
      setStatus(s);
      if (s.active_profile && !prof) {
        setSelectedProfile(s.active_profile);
      }
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    }
  };

  useEffect(() => {
    refreshStatus();

    const unlistenChrome = listen<string>("chrome-db-changed", (ev) => {
      setBanner({
        type: "info",
        text: `Live FSEvents Watcher: Detected Chrome password DB change (${ev.payload}). Re-run Analyze 3-Way Diff.`,
      });
      refreshStatus();
    });

    const unlistenRam = listen<boolean>("ramdisk-changed", () => {
      refreshStatus();
    });

    const unlistenRamCsv = listen<RamDiskCsvStatus>("ramdisk-csv-detected", (ev) => {
      refreshStatus();
      const found: string[] = [];
      if (ev.payload.apple_csv_name) found.push(`Apple (${ev.payload.apple_csv_name})`);
      if (ev.payload.chrome_csv_name) found.push(`Chrome (${ev.payload.chrome_csv_name})`);
      if (found.length > 0) {
        setBanner({
          type: "success",
          text: `RAM Disk Auto-Detected: ${found.join(" & ")}. Click 'Analyze 3-Way Diff' to review changes.`,
        });
      }
    });

    const unlistenProfile = listen<string>("profile-selected", (ev) => {
      setSelectedProfile(ev.payload);
      refreshStatus(ev.payload);
    });

    const unlistenUpdate = listen<string>("update-available", (ev) => {
      refreshStatus();
      setBanner({
        type: "info",
        text: `New release ${ev.payload} is available on GitHub! Click the Update button in the header or press ⌘U.`,
      });
    });

    const unlistenTriggerAnalyze = listen<boolean>("trigger-analyze-diff", () => {
      handleComputeDiff();
    });

    return () => {
      unlistenChrome.then((f) => f());
      unlistenRam.then((f) => f());
      unlistenRamCsv.then((f) => f());
      unlistenProfile.then((f) => f());
      unlistenUpdate.then((f) => f());
      unlistenTriggerAnalyze.then((f) => f());
    };
  }, []);

  const handleMountRamDisk = async () => {
    setLoading(true);
    try {
      const s = await invoke<AppStatusDto>("mount_ramdisk_session", {
        profile: selectedProfile,
      });
      setStatus(s);
      setBanner({
        type: "success",
        text: `Mounted 16 MB in-memory RAM disk at ${s.ramdisk_path} (chmod 700). Live CSV auto-detection is active.`,
      });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleUnmountRamDisk = async () => {
    setLoading(true);
    try {
      const s = await invoke<AppStatusDto>("unmount_ramdisk_session", {
        profile: selectedProfile,
      });
      setStatus(s);
      setStagedResult(null);
      setBanner({
        type: "info",
        text: "Zeroized all files in memory and force-unmounted RAM disk.",
      });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleComputeDiff = async () => {
    setLoading(true);
    setBanner(null);
    setStagedResult(null);
    setSkippedIds({});
    try {
      const res = await invoke<UiDiffResponseDto>("compute_three_way_diff", {
        profile: selectedProfile,
        appleCsvOverride: appleCsvPath.trim() ? appleCsvPath.trim() : null,
        chromeCsvOverride: chromeCsvPath.trim() ? chromeCsvPath.trim() : null,
      });
      setDiff(res);
      await refreshStatus(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleStageSync = async () => {
    if (!diff) return;
    setLoading(true);
    setBanner(null);
    try {
      const choices = diff.items
        .filter((item) => item.action_type === "conflict" && conflictChoices[item.id])
        .map((item) => {
          const [host, portStr] = item.domain.split(":");
          return {
            host,
            port: portStr ? parseInt(portStr, 10) : null,
            username: item.username,
            prefer: conflictChoices[item.id],
          };
        });

      const skippedList = Object.entries(skippedIds)
        .filter(([, isSkipped]) => isSkipped)
        .map(([id]) => id);

      const res = await invoke<StageSyncResultDto>("stage_sync_plan", {
        req: {
          profile: selectedProfile,
          conflict_choices: choices,
          default_prefer: null,
          skipped_action_ids: skippedList,
          direct_sqlite_delete: directSqliteDelete,
          override_empty_side_safeguard: false,
        },
      });
      setStagedResult(res);
      setBanner({ type: "success", text: res.message });
      await refreshStatus(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleCommitBaseline = async () => {
    setLoading(true);
    setBanner(null);
    try {
      const res = await invoke<CommitBaselineResultDto>("commit_staged_baseline", {
        unmountRamdiskAfter: unmountAfterCommit,
      });
      setStagedResult(null);
      setDiff(null);
      setBanner({ type: "success", text: res.message });
      await refreshStatus(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleInstallUpdate = async () => {
    setLoading(true);
    try {
      const msg = await invoke<string>("install_latest_github_release");
      setBanner({ type: "success", text: msg });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const openDeepLink = async (
    target: "apple" | "chrome" | "chrome_settings" | "ramdisk" | "fda",
    domain?: string
  ) => {
    try {
      await invoke("open_external_deep_link", { target, domain: domain || null });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    }
  };

  const toggleReveal = (id: string) => {
    setRevealedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const toggleRowSkip = (id: string) => {
    setSkippedIds((prev) => ({ ...prev, [id]: !prev[id] }));
    if (stagedResult) {
      setStagedResult(null);
      setBanner({
        type: "info",
        text: "Selection changed — click 'Stage Sync' again to regenerate delta CSVs for your updated selection.",
      });
    }
  };

  const preferAllConflicts = (side: "apple" | "chrome") => {
    if (!diff) return;
    const next: Record<string, "apple" | "chrome"> = { ...conflictChoices };
    for (const item of diff.items) {
      if (item.action_type === "conflict") {
        next[item.id] = side;
      }
    }
    setConflictChoices(next);
    if (stagedResult) {
      setStagedResult(null);
      setBanner({
        type: "info",
        text: "Conflict resolution changed — click 'Stage Sync' again to regenerate delta CSVs.",
      });
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (diff?.items || []).filter((item) => {
      if (filterTab === "changes" && item.action_type === "in_sync") return false;
      if (
        filterTab === "additions" &&
        item.action_type !== "add_to_chrome" &&
        item.action_type !== "add_to_apple"
      )
        return false;
      if (
        filterTab === "updates" &&
        item.action_type !== "update_chrome" &&
        item.action_type !== "update_apple"
      )
        return false;
      if (
        filterTab === "deletions" &&
        item.action_type !== "delete_from_chrome" &&
        item.action_type !== "delete_from_apple"
      )
        return false;
      if (filterTab === "conflicts" && item.action_type !== "conflict") return false;
      if (filterTab === "in_sync" && item.action_type !== "in_sync") return false;

      if (q) {
        return (
          item.domain.toLowerCase().includes(q) ||
          item.username.toLowerCase().includes(q) ||
          item.title.toLowerCase().includes(q) ||
          item.notes.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [diff, filterTab, searchQuery]);

  const setFilteredSelection = (includeAll: boolean) => {
    const next = { ...skippedIds };
    for (const item of filteredItems) {
      if (item.action_type !== "in_sync") {
        next[item.id] = !includeAll;
      }
    }
    setSkippedIds(next);
    if (stagedResult) {
      setStagedResult(null);
      setBanner({
        type: "info",
        text: "Selection changed — click 'Stage Sync' again to regenerate delta CSVs for your updated selection.",
      });
    }
  };

  const totalActionableCount = useMemo(
    () => (diff?.items || []).filter((i) => i.action_type !== "in_sync").length,
    [diff]
  );

  // Compute current active step (1..4) for the Guided Stepper
  const currentStep = stagedResult
    ? 4
    : diff
    ? 3
    : status?.ramdisk_mounted
    ? 2
    : 1;

  const skippedCount = Object.values(skippedIds).filter(Boolean).length;
  const selectedActionableCount = Math.max(0, totalActionableCount - skippedCount);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header & Security Status Bar */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur px-6 py-3.5 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-semibold tracking-tight text-white">passync</h1>
              <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                v{status?.app_version ?? "0.4.0"} • Zero-Disk 3-Way Sync
              </span>
              {status?.available_update_tag && (
                <button
                  onClick={handleInstallUpdate}
                  disabled={loading}
                  className="text-[11px] px-2.5 py-0.5 rounded-full bg-sky-500/20 hover:bg-sky-500/30 text-sky-300 border border-sky-500/40 font-medium flex items-center gap-1 transition"
                >
                  <Download className="w-3 h-3" />
                  <span>Update to {status.available_update_tag}</span>
                </button>
              )}
            </div>
            <p className="text-[11px] text-slate-400">
              iCloud Passwords ↔ Google Password Manager (Zero-Knowledge BLAKE3 + Ephemeral RAM Disk)
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 text-xs">
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center gap-1.5">
            <Database className="w-3.5 h-3.5 text-sky-400" />
            <span className="text-slate-400">Baseline:</span>
            <span className="font-semibold text-white">{status?.baseline_count ?? 0}</span>
          </div>

          <div className="px-2.5 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center gap-1.5">
            <span
              className={`h-2 w-2 rounded-full ${
                status?.watcher_active ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
              }`}
            />
            <span className="text-slate-300">
              {status?.watcher_active ? "FSEvents Live" : "Watcher Idle"}
            </span>
          </div>

          {status?.ramdisk_mounted ? (
            <button
              onClick={handleUnmountRamDisk}
              disabled={loading}
              className="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 flex items-center gap-1.5 transition"
            >
              <HardDrive className="w-3.5 h-3.5" />
              <span>RAM Disk Active</span>
            </button>
          ) : (
            <button
              onClick={handleMountRamDisk}
              disabled={loading}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1.5 transition"
            >
              <HardDrive className="w-3.5 h-3.5 text-slate-400" />
              <span>Mount RAM Disk</span>
            </button>
          )}
        </div>
      </header>

      {/* 4-Step Guided Progress Bar */}
      <div className="px-6 py-2.5 bg-slate-900/60 border-b border-slate-800/80 flex items-center justify-between text-xs">
        <div className="flex items-center gap-2">
          {[
            { num: 1, label: "Mount RAM Disk" },
            { num: 2, label: "Export Sources" },
            { num: 3, label: "Review 3-Way Diff" },
            { num: 4, label: "Import & Commit Baseline" },
          ].map((step, idx) => {
            const done = currentStep > step.num;
            const active = currentStep === step.num;
            return (
              <React.Fragment key={step.num}>
                <div
                  className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border ${
                    active
                      ? "bg-sky-500/15 border-sky-500/40 text-sky-300 font-medium"
                      : done
                      ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                      : "bg-slate-900 border-slate-800 text-slate-500"
                  }`}
                >
                  <span
                    className={`h-4 w-4 rounded-full flex items-center justify-center text-[10px] font-bold ${
                      done
                        ? "bg-emerald-500 text-slate-950"
                        : active
                        ? "bg-sky-500 text-slate-950"
                        : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    {done ? <Check className="w-2.5 h-2.5" /> : step.num}
                  </span>
                  <span>{step.label}</span>
                </div>
                {idx < 3 && <span className="text-slate-700">→</span>}
              </React.Fragment>
            );
          })}
        </div>

        {/* Live Source Detection Pills */}
        <div className="flex items-center gap-2 text-[11px]">
          <span
            className={`px-2 py-0.5 rounded border ${
              status?.detected_apple_csv_name
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                : "bg-slate-900 border-slate-800 text-slate-500"
            }`}
          >
            {status?.detected_apple_csv_name
              ? `✓ Apple CSV: ${status.detected_apple_csv_name}`
              : "Apple CSV: Waiting"}
          </span>
          <span
            className={`px-2 py-0.5 rounded border ${
              status?.detected_chrome_csv_name
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                : "bg-sky-500/10 border-sky-500/30 text-sky-300"
            }`}
          >
            {status?.detected_chrome_csv_name
              ? `✓ Chrome CSV: ${status.detected_chrome_csv_name}`
              : `Chrome: Direct SQLite (${selectedProfile})`}
          </span>
        </div>
      </div>

      {/* Controls Bar */}
      <section className="px-6 py-3.5 bg-slate-900/30 border-b border-slate-800/80 grid grid-cols-12 gap-3 items-end">
        <div className="col-span-4">
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Apple Passwords CSV (Auto-detected on `/Volumes/PassyncRAM`)
          </label>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={appleCsvPath}
              onChange={(e) => setAppleCsvPath(e.target.value)}
              placeholder={
                status?.detected_apple_csv_name
                  ? `Detected: ${status.detected_apple_csv_name}`
                  : "Auto-detect on /Volumes/PassyncRAM"
              }
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <button
              onClick={() => openDeepLink("apple")}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 whitespace-nowrap flex items-center gap-1"
              title="Open Apple Passwords.app (File -> Export All Passwords to /Volumes/PassyncRAM)"
            >
              <span>iCloud</span>
              <ExternalLink className="w-3 h-3" />
            </button>
          </div>
        </div>

        <div className="col-span-5">
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Google Chrome Source (RAM Disk CSV Auto-Detect OR Direct SQLite Profile)
          </label>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={chromeCsvPath}
              onChange={(e) => setChromeCsvPath(e.target.value)}
              placeholder={
                status?.detected_chrome_csv_name
                  ? `Detected: ${status.detected_chrome_csv_name}`
                  : "Leave empty for Direct SQLite (or drop CSV on RAM Disk)"
              }
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <select
              value={selectedProfile}
              onChange={(e) => setSelectedProfile(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-white focus:outline-none focus:border-emerald-500 max-w-[160px]"
              title="Chrome Profile for Direct SQLite mode"
            >
              {(status?.chrome_profile_details?.length
                ? status.chrome_profile_details
                : [{ profile_name: "Default", display_name: "Default" }]
              ).map((p) => (
                <option key={p.profile_name} value={p.profile_name}>
                  {p.display_name}
                </option>
              ))}
            </select>
            <button
              onClick={() => openDeepLink("chrome_settings")}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 whitespace-nowrap flex items-center gap-1"
              title="Open Chrome Password Settings (Export/Import CSV to /Volumes/PassyncRAM)"
            >
              <span>Chrome</span>
              <ExternalLink className="w-3 h-3" />
            </button>
          </div>
        </div>

        <div className="col-span-3 flex items-center justify-end gap-2">
          <button
            onClick={handleComputeDiff}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium flex items-center gap-1.5 shadow-sm transition disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Analyze Diff</span>
          </button>

          <button
            onClick={handleStageSync}
            disabled={loading || !diff || !!diff.empty_side_blocked || (totalActionableCount > 0 && selectedActionableCount === 0)}
            className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium flex items-center gap-1.5 shadow-sm transition disabled:opacity-40"
            title={
              diff?.empty_side_blocked
                ? "Blocked by Empty-Side Safeguard"
                : "Stage delta CSVs onto /Volumes/PassyncRAM before committing baseline"
            }
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>
              {diff && totalActionableCount > 0
                ? `Stage Sync (${selectedActionableCount})`
                : "Stage Sync"}
            </span>
          </button>
        </div>
      </section>

      {/* Banner Notification */}
      {banner && (
        <div
          className={`mx-6 mt-3 px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
            banner.type === "error"
              ? "bg-rose-950/60 border-rose-500/40 text-rose-200"
              : banner.type === "success"
              ? "bg-emerald-950/60 border-emerald-500/40 text-emerald-200"
              : "bg-sky-950/60 border-sky-500/40 text-sky-200"
          }`}
        >
          <span>{banner.text}</span>
          <div className="flex items-center gap-2 shrink-0">
            {banner.text.includes("Full Disk Access") && (
              <>
                <button
                  onClick={() => openDeepLink("chrome_settings")}
                  className="px-2.5 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white font-medium"
                >
                  Export Chrome CSV (Zero Consent)
                </button>
                <button
                  onClick={() => openDeepLink("fda")}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                >
                  Open Full Disk Access
                </button>
              </>
            )}
            <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-white ml-1">
              ✕
            </button>
          </div>
        </div>
      )}

      {/* P0 Empty-Side Safeguard Banner */}
      {diff?.empty_side_blocked && (
        <div className="mx-6 mt-3 px-4 py-3 rounded-xl bg-amber-950/60 border border-amber-500/50 text-amber-200 text-xs flex items-center gap-3">
          <Lock className="w-4 h-4 text-amber-400 shrink-0" />
          <div className="flex-1">
            <strong className="text-amber-300">Empty-Side Safeguard Active:</strong>{" "}
            {diff.empty_side_blocked}
          </div>
        </div>
      )}

      {/* P0 Duplicate Warnings Banner */}
      {diff && diff.duplicates.length > 0 && (
        <div className="mx-6 mt-3 px-4 py-2.5 rounded-xl bg-indigo-950/40 border border-indigo-500/30 text-indigo-200 text-xs">
          <div className="flex items-center justify-between">
            <span>
              <strong>{diff.duplicates.length} duplicate key(s)</strong> detected within your source
              exports (merged automatically keeping the richest password/TOTP).
            </span>
            <button
              onClick={() => setShowDuplicates((v) => !v)}
              className="text-indigo-300 underline hover:text-white"
            >
              {showDuplicates ? "Hide Details" : "Inspect Duplicates"}
            </button>
          </div>
          {showDuplicates && (
            <ul className="mt-2 space-y-1 text-[11px] font-mono text-indigo-300/90">
              {diff.duplicates.map((d, i) => (
                <li key={i}>
                  [{d.source.toUpperCase()}] {d.key.host}
                  {d.key.port ? `:${d.key.port}` : ""} ({d.key.username}) — {d.occurrences} rows
                  {d.passwords_differ ? " (⚠ passwords differed)" : " (identical passwords)"}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Phase 2 Commit Card: Stage -> Import -> Confirm & Commit Baseline */}
      {stagedResult && (
        <div className="mx-6 mt-3 p-4 rounded-xl bg-slate-900 border border-emerald-500/40 text-xs space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <div>
              <span className="font-semibold text-emerald-400 text-sm">
                Step 4: Import Staged CSVs & Confirm Baseline Commit
              </span>
              <p className="text-slate-400 text-[11px] mt-0.5">
                Baseline is NOT written to <code>state.sqlite</code> yet. Import the generated delta
                CSVs below, then click <strong>Confirm Import & Commit Baseline</strong>.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => openDeepLink("ramdisk")}
                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Open RAM Disk
              </button>
              <button
                onClick={() => openDeepLink("apple")}
                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Open Passwords.app
              </button>
              <button
                onClick={() => openDeepLink("chrome_settings")}
                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Open Chrome Import
              </button>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 text-slate-300 bg-slate-950/60 p-3 rounded-lg border border-slate-800">
            <div>
              <div className="text-slate-400 text-[11px]">Apple Import CSV</div>
              <div className="font-semibold text-emerald-300">
                {stagedResult.apple_delta_count} entries
              </div>
              <code className="text-[10px] text-slate-400 break-all">
                {stagedResult.apple_import_csv_path}
              </code>
            </div>
            <div>
              <div className="text-slate-400 text-[11px]">Chrome Import CSV</div>
              <div className="font-semibold text-sky-300">
                {stagedResult.chrome_delta_count} entries
              </div>
              <code className="text-[10px] text-slate-400 break-all">
                {stagedResult.chrome_import_csv_path}
              </code>
            </div>
            <div>
              <div className="text-slate-400 text-[11px]">Deletions & Skipped</div>
              <div className="text-slate-200">
                SQLite Deleted: <strong>{stagedResult.chrome_sqlite_deleted_count}</strong> •
                Skipped: <strong>{stagedResult.skipped_count}</strong>
              </div>
              <div className="text-[10px] text-slate-400">
                Pending Baseline: {stagedResult.pending_baseline_count} BLAKE3 hashes
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={unmountAfterCommit}
                onChange={(e) => setUnmountAfterCommit(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-emerald-500"
              />
              <span>Zeroize & Unmount `/Volumes/PassyncRAM` immediately after commit</span>
            </label>

            <button
              onClick={handleCommitBaseline}
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center gap-2 shadow transition"
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>Confirm Import & Commit Baseline ({stagedResult.pending_baseline_count})</span>
            </button>
          </div>
        </div>
      )}

      {/* Filter Tabs, Search, Bulk Conflict Buttons & Options */}
      {diff && (
        <div className="px-6 pt-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 text-xs flex-wrap">
              {(
                [
                  {
                    id: "changes",
                    label: `Pending (${
                      diff.items.filter((i) => i.action_type !== "in_sync").length
                    })`,
                  },
                  {
                    id: "additions",
                    label: `+ Add (${
                      diff.summary.add_to_chrome_count + diff.summary.add_to_apple_count
                    })`,
                  },
                  {
                    id: "updates",
                    label: `~ Update (${
                      diff.summary.update_chrome_count + diff.summary.update_apple_count
                    })`,
                  },
                  {
                    id: "deletions",
                    label: `- Delete (${
                      diff.summary.delete_from_chrome_count + diff.summary.delete_from_apple_count
                    })`,
                  },
                  {
                    id: "conflicts",
                    label: `! Conflicts (${diff.summary.conflict_count})`,
                  },
                  {
                    id: "in_sync",
                    label: `✓ In Sync (${diff.summary.in_sync_count})`,
                  },
                ] as { id: FilterTab; label: string }[]
              ).map((t) => (
                <button
                  key={t.id}
                  onClick={() => setFilterTab(t.id)}
                  className={`px-2.5 py-1 rounded-lg border font-medium transition ${
                    filterTab === t.id
                      ? "bg-slate-800 border-emerald-500/50 text-white"
                      : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {/* Instant Search */}
            <div className="relative w-64">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search domain, username, notes..."
                className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <div className="flex items-center gap-3">
              <button
                onClick={() => setFilteredSelection(true)}
                className="hover:text-white underline"
              >
                Select All Shown
              </button>
              <button
                onClick={() => setFilteredSelection(false)}
                className="hover:text-white underline"
              >
                Skip All Shown
              </button>
              {skippedCount > 0 && (
                <span className="text-amber-400 font-medium">({skippedCount} skipped)</span>
              )}

              {diff.summary.conflict_count > 0 && (
                <div className="flex items-center gap-1.5 pl-2 border-l border-slate-800">
                  <span className="text-purple-300">Bulk Conflicts:</span>
                  <button
                    onClick={() => preferAllConflicts("apple")}
                    className="px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300"
                  >
                    Prefer All iCloud
                  </button>
                  <button
                    onClick={() => preferAllConflicts("chrome")}
                    className="px-2 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300"
                  >
                    Prefer All Chrome
                  </button>
                </div>
              )}
            </div>

            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={directSqliteDelete}
                onChange={(e) => setDirectSqliteDelete(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-emerald-500"
              />
              <span>Direct Chrome SQLite Deletion (auto-backup, Chrome closed)</span>
            </label>
          </div>
        </div>
      )}

      {/* Main 3-Way Diff Table */}
      <main className="flex-1 px-6 py-3 overflow-auto">
        {!diff ? (
          <div className="h-72 rounded-2xl border border-dashed border-slate-800 flex flex-col items-center justify-center text-center p-8">
            <ArrowLeftRight className="w-9 h-9 text-slate-600 mb-3" />
            <h2 className="text-sm font-medium text-slate-300">
              Guided 4-Step Zero-Disk 3-Way Sync
            </h2>
            <p className="text-xs text-slate-500 max-w-lg mt-1.5 leading-relaxed">
              <strong>Step 1:</strong> Click <strong>Mount RAM Disk</strong> to create{" "}
              <code>/Volumes/PassyncRAM</code> in memory.
              <br />
              <strong>Step 2:</strong> Export Apple Passwords CSV into{" "}
              <code>/Volumes/PassyncRAM</code> (auto-detected live via FSEvents).
              <br />
              <strong>Step 3:</strong> Click <strong>Analyze Diff</strong> to inspect additions,
              updates, deletions, and conflicts with per-row approval.
              <br />
              <strong>Step 4:</strong> Stage delta CSVs, import them, then{" "}
              <strong>Confirm & Commit Baseline</strong>.
            </p>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="h-56 rounded-2xl border border-slate-800 bg-slate-900/30 flex flex-col items-center justify-center text-slate-400 text-sm">
            No items match this filter or search query.
          </div>
        ) : (
          <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-900/40">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[10px]">
                  <th className="py-2.5 px-3 w-10 text-center">Apply</th>
                  <th className="py-2.5 px-3">3-Way Action</th>
                  <th className="py-2.5 px-3">Domain & Username</th>
                  <th className="py-2.5 px-3">iCloud Passwords</th>
                  <th className="py-2.5 px-3">Google Chrome</th>
                  <th className="py-2.5 px-3">Metadata (TOTP / Notes)</th>
                  <th className="py-2.5 px-3 text-right">Actions / Resolution</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredItems.map((item) => {
                  const revealed = !!revealedIds[item.id];
                  const isSkipped = !!skippedIds[item.id];
                  const isActionable = item.action_type !== "in_sync";
                  return (
                    <tr
                      key={item.id}
                      className={`hover:bg-slate-900/80 transition ${
                        isSkipped ? "opacity-45" : ""
                      }`}
                    >
                      <td className="py-2.5 px-3 text-center">
                        {isActionable ? (
                          <input
                            type="checkbox"
                            checked={!isSkipped}
                            onChange={() => toggleRowSkip(item.id)}
                            title={isSkipped ? "Skipped — click to include" : "Included — click to skip"}
                            className="rounded border-slate-600 bg-slate-900 text-emerald-500 cursor-pointer"
                          />
                        ) : (
                          <span className="text-slate-600">✓</span>
                        )}
                      </td>

                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {renderActionBadge(item.action_type)}
                        {item.conflict_reason && (
                          <div className="text-[10px] text-amber-400 mt-1">
                            {item.conflict_reason}
                          </div>
                        )}
                      </td>

                      <td className="py-2.5 px-3">
                        <div className="font-medium text-white">{item.domain}</div>
                        <div className="text-slate-400 font-mono text-[11px]">{item.username}</div>
                      </td>

                      <td className="py-2.5 px-3 font-mono">
                        {item.apple_password ? (
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                            {revealed ? item.apple_password : "••••••••••••"}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">Absent</span>
                        )}
                      </td>

                      <td className="py-2.5 px-3 font-mono">
                        {item.chrome_password ? (
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                            {revealed ? item.chrome_password : "••••••••••••"}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">Absent</span>
                        )}
                      </td>

                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {item.has_totp && (
                            <span
                              className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 flex items-center gap-1"
                              title="TOTP 2FA secret preserved via [passync-otp:...]"
                            >
                              <KeyRound className="w-3 h-3" />
                              <span>2FA</span>
                            </span>
                          )}
                          {item.notes && (
                            <span
                              className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 flex items-center gap-1 max-w-[160px] truncate"
                              title={item.notes}
                            >
                              <FileText className="w-3 h-3 shrink-0" />
                              <span className="truncate">{item.notes}</span>
                            </span>
                          )}
                          {!item.has_totp && !item.notes && (
                            <span className="text-slate-600">—</span>
                          )}
                        </div>
                      </td>

                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => toggleReveal(item.id)}
                            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                            title={revealed ? "Mask Passwords" : "Reveal Passwords"}
                          >
                            {revealed ? (
                              <EyeOff className="w-3.5 h-3.5" />
                            ) : (
                              <Eye className="w-3.5 h-3.5" />
                            )}
                          </button>

                          {item.action_type === "conflict" && (
                            <div className="inline-flex rounded-lg border border-slate-700 overflow-hidden">
                              <button
                                onClick={() => {
                                  setConflictChoices((p) => ({ ...p, [item.id]: "apple" }));
                                  if (stagedResult) setStagedResult(null);
                                }}
                                className={`px-2 py-1 text-[11px] font-medium ${
                                  conflictChoices[item.id] === "apple"
                                    ? "bg-emerald-600 text-white"
                                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                                }`}
                              >
                                Keep iCloud
                              </button>
                              <button
                                onClick={() => {
                                  setConflictChoices((p) => ({ ...p, [item.id]: "chrome" }));
                                  if (stagedResult) setStagedResult(null);
                                }}
                                className={`px-2 py-1 text-[11px] font-medium ${
                                  conflictChoices[item.id] === "chrome"
                                    ? "bg-sky-600 text-white"
                                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                                }`}
                              >
                                Keep Chrome
                              </button>
                            </div>
                          )}

                          {(item.action_type === "delete_from_chrome" ||
                            item.action_type === "update_chrome") && (
                            <button
                              onClick={() => openDeepLink("chrome", item.domain.split(":")[0])}
                              className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1"
                              title={item.chrome_deep_link}
                            >
                              <span>Chrome</span>
                              <ExternalLink className="w-3 h-3" />
                            </button>
                          )}

                          {(item.action_type === "delete_from_apple" ||
                            item.action_type === "update_apple") && (
                            <button
                              onClick={() => openDeepLink("apple", item.domain.split(":")[0])}
                              className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1"
                            >
                              <span>iCloud</span>
                              <ExternalLink className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}

function renderActionBadge(actionType: string) {
  switch (actionType) {
    case "add_to_chrome":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
          <PlusCircle className="w-3 h-3" />
          <span>Add → Chrome</span>
        </span>
      );
    case "add_to_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
          <PlusCircle className="w-3 h-3" />
          <span>Add → iCloud</span>
        </span>
      );
    case "update_chrome":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
          <RefreshCw className="w-3 h-3" />
          <span>Update Chrome</span>
        </span>
      );
    case "update_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
          <RefreshCw className="w-3 h-3" />
          <span>Update iCloud</span>
        </span>
      );
    case "delete_from_chrome":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
          <Trash2 className="w-3 h-3" />
          <span>Delete Chrome</span>
        </span>
      );
    case "delete_from_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
          <Trash2 className="w-3 h-3" />
          <span>Delete iCloud</span>
        </span>
      );
    case "conflict":
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 font-medium">
          <AlertTriangle className="w-3 h-3" />
          <span>Conflict</span>
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
          <CheckCircle2 className="w-3 h-3" />
          <span>In Sync</span>
        </span>
      );
  }
}
