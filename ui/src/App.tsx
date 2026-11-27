import React, { useEffect, useState } from "react";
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
} from "lucide-react";

interface AppStatusDto {
  baseline_count: number;
  last_sync_iso: string | null;
  chrome_running: boolean;
  chrome_profiles: string[];
  active_profile: string;
  ramdisk_mounted: boolean;
  ramdisk_path: string | null;
  apple_export_expected_path: string | null;
  apple_export_detected: boolean;
  watcher_active: boolean;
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
  chrome_entry_count: number;
  apple_entry_count: number;
}

interface ApplySyncResultDto {
  apple_import_csv_path: string | null;
  chrome_import_csv_path: string | null;
  apple_delta_count: number;
  chrome_delta_count: number;
  chrome_sqlite_deleted_count: number;
  new_baseline_count: number;
  message: string;
}

type FilterTab = "changes" | "additions" | "updates" | "deletions" | "conflicts" | "in_sync";

export default function App() {
  const [status, setStatus] = useState<AppStatusDto | null>(null);
  const [selectedProfile, setSelectedProfile] = useState<string>("Default");
  const [appleCsvPath, setAppleCsvPath] = useState<string>("");
  const [chromeCsvPath, setChromeCsvPath] = useState<string>("");
  const [diff, setDiff] = useState<UiDiffResponseDto | null>(null);
  const [filterTab, setFilterTab] = useState<FilterTab>("changes");
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [conflictChoices, setConflictChoices] = useState<Record<string, "apple" | "chrome">>({});
  const [directSqliteDelete, setDirectSqliteDelete] = useState<boolean>(false);
  const [unmountAfterSync, setUnmountAfterSync] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [banner, setBanner] = useState<{ type: "info" | "success" | "error"; text: string } | null>(
    null
  );
  const [lastApplyResult, setLastApplyResult] = useState<ApplySyncResultDto | null>(null);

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
        text: `Live FSEvents Watcher: Detected Chrome password DB change (${ev.payload}). Re-run 3-Way Diff to inspect.`,
      });
      refreshStatus();
    });

    const unlistenRam = listen<boolean>("ramdisk-changed", () => {
      refreshStatus();
    });

    const unlistenProfile = listen<string>("profile-selected", (ev) => {
      setSelectedProfile(ev.payload);
      refreshStatus(ev.payload);
    });

    const unlistenTriggerAnalyze = listen<boolean>("trigger-analyze-diff", () => {
      handleComputeDiff();
    });

    return () => {
      unlistenChrome.then((f) => f());
      unlistenRam.then((f) => f());
      unlistenProfile.then((f) => f());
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
        text: `Mounted 16 MB in-memory RAM disk at ${s.ramdisk_path} (chmod 700). Zero bytes touch your SSD.`,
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

  const handleApplySync = async () => {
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

      const res = await invoke<ApplySyncResultDto>("apply_sync_plan", {
        req: {
          profile: selectedProfile,
          conflict_choices: choices,
          default_prefer: null,
          direct_sqlite_delete: directSqliteDelete,
          unmount_ramdisk_after: unmountAfterSync,
        },
      });
      setLastApplyResult(res);
      setBanner({ type: "success", text: res.message });
      await refreshStatus(selectedProfile);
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

  const filteredItems = (diff?.items || []).filter((item) => {
    if (filterTab === "changes") return item.action_type !== "in_sync";
    if (filterTab === "additions")
      return item.action_type === "add_to_chrome" || item.action_type === "add_to_apple";
    if (filterTab === "updates")
      return item.action_type === "update_chrome" || item.action_type === "update_apple";
    if (filterTab === "deletions")
      return item.action_type === "delete_from_chrome" || item.action_type === "delete_from_apple";
    if (filterTab === "conflicts") return item.action_type === "conflict";
    if (filterTab === "in_sync") return item.action_type === "in_sync";
    return true;
  });

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header & Security Status Bar */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold tracking-tight text-white">passync</h1>
              <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                Zero-Disk Plaintext • 3-Way Sync
              </span>
            </div>
            <p className="text-xs text-slate-400">
              iCloud Passwords ↔ Google Password Manager (Direct SQLite + Keyed BLAKE3 State)
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <div className="px-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center gap-2">
            <Database className="w-3.5 h-3.5 text-sky-400" />
            <span className="text-slate-400">Baseline:</span>
            <span className="font-semibold text-white">{status?.baseline_count ?? 0} hashes</span>
          </div>

          <div className="px-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                status?.watcher_active ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
              }`}
            />
            <span className="text-slate-300">
              {status?.watcher_active ? "FSEvents Live Watcher" : "Watcher Idle"}
            </span>
          </div>

          {status?.ramdisk_mounted ? (
            <button
              onClick={handleUnmountRamDisk}
              disabled={loading}
              className="px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 flex items-center gap-1.5 transition"
            >
              <HardDrive className="w-3.5 h-3.5" />
              <span>RAM Disk Active (Unmount)</span>
            </button>
          ) : (
            <button
              onClick={handleMountRamDisk}
              disabled={loading}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1.5 transition"
            >
              <HardDrive className="w-3.5 h-3.5 text-slate-400" />
              <span>Mount Ephemeral RAM Disk</span>
            </button>
          )}
        </div>
      </header>

      {/* Controls Bar */}
      <section className="px-6 py-4 bg-slate-900/40 border-b border-slate-800/80 grid grid-cols-12 gap-3 items-end">
        <div className="col-span-4">
          <label className="block text-xs font-medium text-slate-400 mb-1">
            Apple Passwords CSV (Auto-detects on `/Volumes/PassyncRAM`)
          </label>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={appleCsvPath}
              onChange={(e) => setAppleCsvPath(e.target.value)}
              placeholder="Auto-detect on /Volumes/PassyncRAM"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <button
              onClick={() => openDeepLink("apple")}
              className="px-2.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 whitespace-nowrap flex items-center gap-1"
              title="Open macOS Passwords.app (File -> Export All Passwords to /Volumes/PassyncRAM)"
            >
              <span>iCloud</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="col-span-5">
          <label className="block text-xs font-medium text-slate-400 mb-1">
            Google Chrome Source (RAM Disk CSV Auto-Detect OR Direct SQLite Profile)
          </label>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={chromeCsvPath}
              onChange={(e) => setChromeCsvPath(e.target.value)}
              placeholder="Auto-detect Chrome CSV on RAM Disk (or leave empty for SQLite)"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <select
              value={selectedProfile}
              onChange={(e) => setSelectedProfile(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-lg px-2 py-2 text-xs text-white focus:outline-none focus:border-emerald-500"
              title="Chrome Profile for Direct SQLite mode"
            >
              {(status?.chrome_profiles?.length ? status.chrome_profiles : ["Default"]).map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <button
              onClick={() => openDeepLink("chrome_settings")}
              className="px-2.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 whitespace-nowrap flex items-center gap-1"
              title="Open Chrome Password Settings (Export/Import CSV to /Volumes/PassyncRAM)"
            >
              <span>Chrome</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="col-span-3 flex items-center justify-end gap-2">
          <button
            onClick={handleComputeDiff}
            disabled={loading}
            className="px-3.5 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium flex items-center gap-1.5 shadow-sm transition disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Analyze 3-Way Diff</span>
          </button>

          <button
            onClick={handleApplySync}
            disabled={loading || !diff}
            className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium flex items-center gap-1.5 shadow-sm transition disabled:opacity-40"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Apply Sync</span>
          </button>
        </div>
      </section>

      {/* Banner Notification */}
      {banner && (
        <div
          className={`mx-6 mt-4 px-4 py-3 rounded-lg border text-xs flex items-center justify-between gap-3 ${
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
                  Export Chrome CSV to RAM Disk (No Mac Consent)
                </button>
                <button
                  onClick={() => openDeepLink("fda")}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                >
                  Or Grant Full Disk Access
                </button>
              </>
            )}
            <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-white ml-2">
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Post-Apply Output Card */}
      {lastApplyResult && (
        <div className="mx-6 mt-4 p-4 rounded-xl bg-slate-900 border border-emerald-500/30 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-emerald-400">
              Sync Files Ready on Ephemeral RAM Disk (/Volumes/PassyncRAM)
            </span>
            <div className="flex gap-2">
              <button
                onClick={() => openDeepLink("ramdisk")}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Open /Volumes/PassyncRAM in Finder
              </button>
              <button
                onClick={() => openDeepLink("chrome")}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Open Chrome Password Manager
              </button>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-3 text-slate-300">
            <div>
              Apple Delta CSV ({lastApplyResult.apple_delta_count} entries):{" "}
              <code className="text-emerald-300">{lastApplyResult.apple_import_csv_path}</code>
            </div>
            <div>
              Chrome Delta CSV ({lastApplyResult.chrome_delta_count} entries):{" "}
              <code className="text-sky-300">{lastApplyResult.chrome_import_csv_path}</code>
            </div>
            <div>
              Direct SQLite Deletions Applied:{" "}
              <strong className="text-white">{lastApplyResult.chrome_sqlite_deleted_count}</strong>
            </div>
          </div>
        </div>
      )}

      {/* Summary Cards & Option B Deletion Toggles */}
      {diff && (
        <div className="px-6 pt-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs">
            {(
              [
                {
                  id: "changes",
                  label: `All Pending Changes (${
                    diff.items.filter((i) => i.action_type !== "in_sync").length
                  })`,
                },
                {
                  id: "additions",
                  label: `+ Additions (${
                    diff.summary.add_to_chrome_count + diff.summary.add_to_apple_count
                  })`,
                },
                {
                  id: "updates",
                  label: `~ Password Updates (${
                    diff.summary.update_chrome_count + diff.summary.update_apple_count
                  })`,
                },
                {
                  id: "deletions",
                  label: `- Deletions (${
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
                className={`px-3 py-1.5 rounded-lg border font-medium transition ${
                  filterTab === t.id
                    ? "bg-slate-800 border-emerald-500/50 text-white"
                    : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-4 text-xs text-slate-300">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={directSqliteDelete}
                onChange={(e) => setDirectSqliteDelete(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-emerald-500"
              />
              <span>Direct Chrome SQLite Deletion (when Chrome is closed)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={unmountAfterSync}
                onChange={(e) => setUnmountAfterSync(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-emerald-500"
              />
              <span>Auto-Unmount RAM Disk After Apply</span>
            </label>
          </div>
        </div>
      )}

      {/* Main 3-Way Diff Table */}
      <main className="flex-1 px-6 py-4 overflow-auto">
        {!diff ? (
          <div className="h-80 rounded-2xl border border-dashed border-slate-800 flex flex-col items-center justify-center text-center p-8">
            <ArrowLeftRight className="w-10 h-10 text-slate-600 mb-3" />
            <h2 className="text-base font-medium text-slate-300">
              Ready to Inspect 3-Way Password Diff
            </h2>
            <p className="text-xs text-slate-500 max-w-lg mt-1">
              1. Click <strong>Mount Ephemeral RAM Disk</strong> to create{" "}
              <code>/Volumes/PassyncRAM</code> in memory.
              <br />
              2. Export Apple Passwords to <code>/Volumes/PassyncRAM/apple_export.csv</code> (or
              leave blank to preview Chrome vs Baseline).
              <br />
              3. Click <strong>Analyze 3-Way Diff</strong> to decrypt Chrome SQLite directly via
              macOS Keychain and review additions, password changes, and deletions.
            </p>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="h-64 rounded-2xl border border-slate-800 bg-slate-900/30 flex flex-col items-center justify-center text-slate-400 text-sm">
            No items in this category. Everything looks clean!
          </div>
        ) : (
          <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-900/40">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-4">3-Way Action</th>
                  <th className="py-3 px-4">Domain & Username</th>
                  <th className="py-3 px-4">iCloud Passwords</th>
                  <th className="py-3 px-4">Google Chrome</th>
                  <th className="py-3 px-4">Metadata (TOTP / Notes)</th>
                  <th className="py-3 px-4 text-right">Option B Actions / Resolution</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredItems.map((item) => {
                  const revealed = !!revealedIds[item.id];
                  return (
                    <tr key={item.id} className="hover:bg-slate-900/80 transition">
                      <td className="py-3 px-4 whitespace-nowrap">
                        {renderActionBadge(item.action_type)}
                        {item.conflict_reason && (
                          <div className="text-[11px] text-amber-400 mt-1">
                            {item.conflict_reason}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4">
                        <div className="font-medium text-white">{item.domain}</div>
                        <div className="text-slate-400 font-mono text-[11px]">{item.username}</div>
                      </td>

                      <td className="py-3 px-4 font-mono">
                        {item.apple_password ? (
                          <span className="px-2 py-1 rounded bg-slate-800 text-slate-200">
                            {revealed ? item.apple_password : "••••••••••••"}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">Absent</span>
                        )}
                      </td>

                      <td className="py-3 px-4 font-mono">
                        {item.chrome_password ? (
                          <span className="px-2 py-1 rounded bg-slate-800 text-slate-200">
                            {revealed ? item.chrome_password : "••••••••••••"}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">Absent</span>
                        )}
                      </td>

                      <td className="py-3 px-4">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {item.has_totp && (
                            <span
                              className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 flex items-center gap-1"
                              title="TOTP 2FA secret preserved via [passync-otp:...]"
                            >
                              <KeyRound className="w-3 h-3" />
                              <span>2FA TOTP</span>
                            </span>
                          )}
                          {item.notes && (
                            <span
                              className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 flex items-center gap-1 max-w-[180px] truncate"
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

                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end gap-2">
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
                                onClick={() =>
                                  setConflictChoices((p) => ({ ...p, [item.id]: "apple" }))
                                }
                                className={`px-2.5 py-1 text-[11px] font-medium ${
                                  conflictChoices[item.id] === "apple"
                                    ? "bg-emerald-600 text-white"
                                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                                }`}
                              >
                                Keep iCloud
                              </button>
                              <button
                                onClick={() =>
                                  setConflictChoices((p) => ({ ...p, [item.id]: "chrome" }))
                                }
                                className={`px-2.5 py-1 text-[11px] font-medium ${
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
                              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1"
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
                              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1"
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
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
          <PlusCircle className="w-3.5 h-3.5" />
          <span>Add → Chrome</span>
        </span>
      );
    case "add_to_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
          <PlusCircle className="w-3.5 h-3.5" />
          <span>Add → iCloud</span>
        </span>
      );
    case "update_chrome":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Update Chrome</span>
        </span>
      );
    case "update_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Update iCloud</span>
        </span>
      );
    case "delete_from_chrome":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
          <Trash2 className="w-3.5 h-3.5" />
          <span>Delete in Chrome</span>
        </span>
      );
    case "delete_from_apple":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
          <Trash2 className="w-3.5 h-3.5" />
          <span>Delete in iCloud</span>
        </span>
      );
    case "conflict":
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 font-medium">
          <AlertTriangle className="w-3.5 h-3.5" />
          <span>3-Way Conflict</span>
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
          <CheckCircle2 className="w-3.5 h-3.5" />
          <span>In Sync</span>
        </span>
      );
  }
}
