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
  Sparkles,
  Zap,
  Send,
} from "lucide-react";

interface BrowserDto {
  id: string;
  display_name: string;
}

interface ChromeProfileDto {
  profile_name: string;
  display_name: string;
}

interface AppStatusDto {
  app_version: string;
  baseline_count: number;
  last_sync_iso: string | null;
  chrome_running: boolean;
  installed_browsers: BrowserDto[];
  active_browser: string;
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
  accessibility_granted: boolean;
}

interface QuickPushItemDto {
  id: string;
  domain: string;
  username: string;
  status: "new" | "updated" | "synced";
  title: string;
  url: string;
  password: string;
  notes: string;
  has_totp: boolean;
  chrome_deep_link: string;
}

interface QuickPushResponseDto {
  profile: string;
  new_count: number;
  updated_count: number;
  synced_count: number;
  items: QuickPushItemDto[];
}

interface QuickPushStageResultDto {
  csv_path: string;
  pushed_count: number;
  updated_in_place_count: number;
  csv_import_count: number;
  changed_skipped_count: number;
  auto_import_triggered: boolean;
  auto_committed: boolean;
  message: string;
}

interface AppleImportProgressEvent {
  stage: string;
  detail: string;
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

interface AuditAccountRef {
  domain: string;
  username: string;
  title: string;
  url: string;
}

interface ReusedPasswordGroup {
  count: number;
  accounts: AuditAccountRef[];
}

interface WeakPasswordFinding {
  domain: string;
  username: string;
  title: string;
  length: number;
  score: number;
  reason: string;
}

interface BreachFinding {
  domain: string;
  username: string;
  title: string;
  breach_count: number;
}

interface HygieneAuditReport {
  total_entries: number;
  overall_score: number;
  reused_group_count: number;
  reused_account_count: number;
  weak_password_count: number;
  strong_password_count: number;
  totp_enabled_count: number;
  breached_count: number;
  breach_check_performed: boolean;
  reused_groups: ReusedPasswordGroup[];
  weak_findings: WeakPasswordFinding[];
  breach_findings: BreachFinding[];
}

interface DoctorReportDto {
  accessibility_granted: boolean;
  full_disk_access_granted: boolean;
  state_db_ready: boolean;
  ramdisk_mounted: boolean;
  installed_browsers: string[];
  firefox_profiles_count: number;
  baseline_count: number;
}

interface SyncHistoryRecord {
  id: number;
  timestamp: number;
  direction: string;
  browser: string;
  profile: string;
  added_count: number;
  updated_count: number;
  deleted_count: number;
}

interface ConvertVaultResultDto {
  converted_count: number;
  output_path: string;
  message: string;
}

type AppMode = "quick_push" | "two_way" | "audit" | "migrate";
type QuickFilter = "pending" | "updated" | "new" | "synced" | "all";
type TwoWayFilterTab = "changes" | "additions" | "updates" | "deletions" | "conflicts" | "in_sync";

export default function App() {
  const [mode, setMode] = useState<AppMode>("quick_push");
  const [status, setStatus] = useState<AppStatusDto | null>(null);
  const [selectedBrowser, setSelectedBrowser] = useState<string>("chrome");
  const [selectedProfile, setSelectedProfile] = useState<string>("Default");
  const [loading, setLoading] = useState<boolean>(false);
  const [banner, setBanner] = useState<{ type: "info" | "success" | "error"; text: string } | null>(
    null
  );

  // --- Quick Push (Chrome -> iCloud) State ---
  const [quickPush, setQuickPush] = useState<QuickPushResponseDto | null>(null);
  const [quickFilter, setQuickFilter] = useState<QuickFilter>("pending");
  const [quickSearch, setQuickSearch] = useState<string>("");
  const [qpSelected, setQpSelected] = useState<Record<string, boolean>>({});
  const [qpStaged, setQpStaged] = useState<QuickPushStageResultDto | null>(null);

  // --- Full 2-Way Sync (iCloud <-> Chrome) State ---
  const [appleCsvPath, setAppleCsvPath] = useState<string>("");
  const [chromeCsvPath, setChromeCsvPath] = useState<string>("");
  const [diff, setDiff] = useState<UiDiffResponseDto | null>(null);
  const [filterTab, setFilterTab] = useState<TwoWayFilterTab>("changes");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [skippedIds, setSkippedIds] = useState<Record<string, boolean>>({});
  const [conflictChoices, setConflictChoices] = useState<Record<string, "apple" | "chrome">>({});
  const [directSqliteDelete, setDirectSqliteDelete] = useState<boolean>(false);
  const [unmountAfterCommit, setUnmountAfterCommit] = useState<boolean>(true);
  const [showDuplicates, setShowDuplicates] = useState<boolean>(false);
  const [stagedResult, setStagedResult] = useState<StageSyncResultDto | null>(null);

  // Shared reveal password state & live Apple Passwords Touch ID bridge progress
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [appleProgress, setAppleProgress] = useState<AppleImportProgressEvent | null>(null);
  const [auditReport, setAuditReport] = useState<HygieneAuditReport | null>(null);
  const [doctorReport, setDoctorReport] = useState<DoctorReportDto | null>(null);
  const [syncHistory, setSyncHistory] = useState<SyncHistoryRecord[]>([]);
  const [fromProvider, setFromProvider] = useState<string>("bitwarden");
  const [toProvider, setToProvider] = useState<string>("apple");
  const [convertInputPath, setConvertInputPath] = useState<string>(
    "/Volumes/PassyncRAM/sample_bitwarden.csv"
  );
  const [convertOutputPath, setConvertOutputPath] = useState<string>(
    "/Volumes/PassyncRAM/converted_apple.csv"
  );

  const runHygieneAudit = async (breachCheck = false) => {
    setLoading(true);
    try {
      const report = await invoke<HygieneAuditReport>("run_password_hygiene_audit", {
        breachCheck,
      });
      setAuditReport(report);
      if (breachCheck) {
        setBanner({
          type: report.breached_count > 0 ? "error" : "success",
          text:
            report.breached_count > 0
              ? `HIBP k-Anonymity check found ${report.breached_count} breached password(s)!`
              : "HIBP k-Anonymity check complete — 0 breached passwords found!",
        });
      }
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const loadToolsTabData = async () => {
    try {
      const [doc, hist] = await Promise.all([
        invoke<DoctorReportDto>("get_doctor_report"),
        invoke<SyncHistoryRecord[]>("get_sync_history", { limit: 25 }),
      ]);
      setDoctorReport(doc);
      setSyncHistory(hist);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    }
  };

  const handleGenerateSampleVault = async () => {
    setLoading(true);
    try {
      const res = await invoke<ConvertVaultResultDto>("generate_sample_provider_vault", {
        providerId: fromProvider,
      });
      setConvertInputPath(res.output_path);
      setConvertOutputPath(`/Volumes/PassyncRAM/converted_${toProvider}.csv`);
      setBanner({ type: "success", text: res.message });
      await refreshStatus(selectedProfile, selectedBrowser);
      await loadToolsTabData();
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleConvertVault = async () => {
    setLoading(true);
    try {
      const res = await invoke<ConvertVaultResultDto>("convert_vault_files", {
        fromProvider,
        toProvider,
        inputPath: convertInputPath,
        outputPath: convertOutputPath,
      });
      setBanner({ type: "success", text: res.message });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const refreshStatus = async (prof?: string, browser?: string) => {
    try {
      const s = await invoke<AppStatusDto>("get_app_status", {
        profile: prof || selectedProfile,
        browser: browser || selectedBrowser,
      });
      setStatus(s);
      if (s.active_browser && !browser) {
        setSelectedBrowser(s.active_browser);
      }
      if (s.active_profile && !prof) {
        setSelectedProfile(s.active_profile);
      }
      return s;
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
      return null;
    }
  };

  const loadQuickPushList = async (prof?: string, browser?: string) => {
    const targetProf = prof || selectedProfile;
    const targetBrowser = browser || selectedBrowser;
    setLoading(true);
    setBanner(null);
    setQpStaged(null);
    try {
      const res = await invoke<QuickPushResponseDto>("load_chrome_quick_push", {
        profile: targetProf,
        browser: targetBrowser,
      });
      setQuickPush(res);
      // Pre-select updated & new items if there are <= 15 of them; otherwise let user pick/select all
      const initialSel: Record<string, boolean> = {};
      const pendingItems = res.items.filter((i) => i.status !== "synced");
      if (pendingItems.length > 0 && pendingItems.length <= 15) {
        for (const item of pendingItems) {
          initialSel[item.id] = true;
        }
      }
      setQpSelected(initialSel);
      await refreshStatus(targetProf, targetBrowser);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    (async () => {
      const s = await refreshStatus();
      const prof = s?.active_profile || "Default";
      // Auto-load Chrome passwords immediately on launch (0 clicks!)
      await loadQuickPushList(prof);
    })();

    const unlistenChrome = listen<string>("chrome-db-changed", () => {
      setBanner({
        type: "info",
        text: "Detected a password change in Google Chrome — refreshing list...",
      });
      loadQuickPushList();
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
          text: `RAM Disk Auto-Detected: ${found.join(" & ")}.`,
        });
      }
    });

    const unlistenProfile = listen<string>("profile-selected", (ev) => {
      setSelectedProfile(ev.payload);
      loadQuickPushList(ev.payload);
    });

    const unlistenUpdate = listen<string>("update-available", (ev) => {
      refreshStatus();
      setBanner({
        type: "info",
        text: `New release ${ev.payload} is available on GitHub! Click Update in the header or press ⌘U.`,
      });
    });

    const unlistenTriggerAnalyze = listen<boolean>("trigger-analyze-diff", () => {
      loadQuickPushList();
    });

    const unlistenAppleProgress = listen<AppleImportProgressEvent>(
      "apple-import-progress",
      (ev) => {
        setAppleProgress(ev.payload);
      }
    );

    return () => {
      unlistenChrome.then((f) => f());
      unlistenRam.then((f) => f());
      unlistenRamCsv.then((f) => f());
      unlistenProfile.then((f) => f());
      unlistenUpdate.then((f) => f());
      unlistenTriggerAnalyze.then((f) => f());
      unlistenAppleProgress.then((f) => f());
    };
  }, []);

  // --- Quick Push Handlers ---
  const handleQuickPushToIcloud = async () => {
    const selectedIds = Object.entries(qpSelected)
      .filter(([, checked]) => checked)
      .map(([id]) => id);
    if (selectedIds.length === 0) return;

    setLoading(true);
    setBanner(null);
    setAppleProgress({
      stage: "launching",
      detail: "Opening Apple Passwords — confirm with Touch ID when prompted…",
    });
    try {
      const res = await invoke<QuickPushStageResultDto>("quick_push_to_icloud", {
        selectedIds,
      });
      if (res.auto_committed) {
        // 1-click sync completed & baseline committed automatically — refresh list immediately!
        setQpStaged(null);
        await loadQuickPushList(selectedProfile);
        setBanner({ type: "success", text: res.message });
      } else if (res.csv_import_count > 0 && !res.auto_import_triggered) {
        setQpStaged(res);
        setBanner({ type: "info", text: res.message });
        await refreshStatus(selectedProfile);
      } else {
        setQpStaged(null);
        setBanner({ type: "info", text: res.message });
        await refreshStatus(selectedProfile);
      }
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
      setAppleProgress(null);
    }
  };

  const handleAutoImportStagedApple = async () => {
    setLoading(true);
    setBanner(null);
    setAppleProgress({
      stage: "launching",
      detail: "Opening Apple Passwords — confirm with Touch ID to import staged delta CSV…",
    });
    try {
      const msg = await invoke<string>("auto_import_staged_apple_csv");
      setBanner({ type: "success", text: msg });
      await refreshStatus(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
      setAppleProgress(null);
    }
  };

  const handleRequestAccessibility = async () => {
    const granted = await invoke<boolean>("request_accessibility_permission");
    await refreshStatus(selectedProfile);
    if (!granted) {
      await openDeepLink("accessibility");
    }
  };

  const handleCopyPasswordAndOpenIcloud = async (item: QuickPushItemDto) => {
    try {
      const msg = await invoke<string>("copy_password_and_open_icloud", {
        itemId: item.id,
      });
      setBanner({ type: "info", text: msg });
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    }
  };

  const handleMarkSingleSynced = async (item: QuickPushItemDto) => {
    setLoading(true);
    try {
      const res = await invoke<CommitBaselineResultDto>("mark_single_entry_synced", {
        itemId: item.id,
      });
      setBanner({ type: "success", text: res.message });
      await loadQuickPushList(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  const handleCommitQuickPush = async () => {
    setLoading(true);
    setBanner(null);
    try {
      const res = await invoke<CommitBaselineResultDto>("commit_quick_push_baseline");
      setQpStaged(null);
      setBanner({ type: "success", text: res.message });
      await loadQuickPushList(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
    }
  };

  // --- Full 2-Way Sync Handlers ---
  const handleAutoExportAndCompare = async () => {
    setLoading(true);
    setBanner(null);
    setStagedResult(null);
    setSkippedIds({});
    setAppleProgress({
      stage: "launching",
      detail: "Opening Apple Passwords — confirm Touch ID to auto-export & compare…",
    });
    try {
      const res = await invoke<UiDiffResponseDto>("auto_export_and_compare_two_way", {
        profile: selectedProfile,
      });
      setDiff(res);
      setBanner({
        type: "success",
        text: `1-Click Export & Compare complete: ${res.apple_entry_count} iCloud ↔ ${res.chrome_entry_count} Chrome entries analyzed.`,
      });
      await refreshStatus(selectedProfile);
    } catch (e: any) {
      setBanner({ type: "error", text: String(e) });
    } finally {
      setLoading(false);
      setAppleProgress(null);
    }
  };

  const handlePrepareAppleExport = async () => {
    setLoading(true);
    try {
      await invoke<AppStatusDto>("mount_ramdisk_session", { profile: selectedProfile });
      await openDeepLink("apple");
      setBanner({
        type: "info",
        text: "RAM Disk mounted at /Volumes/PassyncRAM & Apple Passwords opened. Choose File → Export All Passwords... → save into PassyncRAM.",
      });
      await refreshStatus(selectedProfile);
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

  const handleUnmountRamDisk = async () => {
    setLoading(true);
    try {
      const s = await invoke<AppStatusDto>("unmount_ramdisk_session", {
        profile: selectedProfile,
      });
      setStatus(s);
      setStagedResult(null);
      setQpStaged(null);
      setBanner({ type: "info", text: "Zeroized & unmounted ephemeral RAM disk." });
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
    target: "apple" | "chrome" | "chrome_settings" | "ramdisk" | "fda" | "accessibility",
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

  // --- Quick Push Derived Lists ---
  const filteredQuickItems = useMemo(() => {
    const q = quickSearch.trim().toLowerCase();
    return (quickPush?.items || []).filter((item) => {
      if (quickFilter === "pending" && item.status === "synced") return false;
      if (quickFilter === "updated" && item.status !== "updated") return false;
      if (quickFilter === "new" && item.status !== "new") return false;
      if (quickFilter === "synced" && item.status !== "synced") return false;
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
  }, [quickPush, quickFilter, quickSearch]);

  const qpSelectedCount = useMemo(
    () => Object.values(qpSelected).filter(Boolean).length,
    [qpSelected]
  );

  const toggleQpRow = (id: string) => {
    setQpSelected((prev) => ({ ...prev, [id]: !prev[id] }));
    if (qpStaged) setQpStaged(null);
  };

  const setQpFilteredSelection = (checked: boolean) => {
    const next = { ...qpSelected };
    for (const item of filteredQuickItems) {
      next[item.id] = checked;
    }
    setQpSelected(next);
    if (qpStaged) setQpStaged(null);
  };

  // --- Two-Way Derived Lists ---
  const filteredTwoWayItems = useMemo(() => {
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

  const totalActionableCount = useMemo(
    () => (diff?.items || []).filter((i) => i.action_type !== "in_sync").length,
    [diff]
  );
  const skippedCount = Object.values(skippedIds).filter(Boolean).length;
  const selectedActionableCount = Math.max(0, totalActionableCount - skippedCount);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur px-6 py-3 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-semibold tracking-tight text-white">passync</h1>
              <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                v{status?.app_version ?? "0.4.0"}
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
              iCloud Passwords ↔ Google Chrome • Zero-Disk RAM Bridge
            </p>
          </div>
        </div>

        {/* Mode Switcher Tabs */}
        <div className="flex items-center bg-slate-950/80 p-1 rounded-xl border border-slate-800 text-xs">
          <button
            onClick={() => {
              setMode("quick_push");
              setBanner(null);
            }}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              mode === "quick_push"
                ? "bg-emerald-600 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Quick Push (Chrome → iCloud)</span>
          </button>
          <button
            onClick={() => {
              setMode("two_way");
              setBanner(null);
            }}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              mode === "two_way"
                ? "bg-sky-600 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <ArrowLeftRight className="w-3.5 h-3.5" />
            <span>Full 2-Way Sync (iCloud ↔ Chrome)</span>
          </button>
          <button
            onClick={() => {
              setMode("audit");
              setBanner(null);
              runHygieneAudit(false);
            }}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              mode === "audit"
                ? "bg-amber-600 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Hygiene Audit</span>
          </button>
          <button
            onClick={() => {
              setMode("migrate");
              setBanner(null);
              loadToolsTabData();
            }}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              mode === "migrate"
                ? "bg-indigo-600 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <Database className="w-3.5 h-3.5" />
            <span>Migrate &amp; Doctor</span>
          </button>
        </div>

        {/* Right Status Pills */}
        <div className="flex items-center gap-2 text-xs">
          {(status?.installed_browsers?.length ?? 0) > 1 && (
            <select
              value={selectedBrowser}
              onChange={async (e) => {
                const nextBrowser = e.target.value;
                setSelectedBrowser(nextBrowser);
                const s = await refreshStatus(undefined, nextBrowser);
                const nextProf = s?.active_profile || "Default";
                setSelectedProfile(nextProf);
                await loadQuickPushList(nextProf, nextBrowser);
              }}
              className="bg-slate-800 border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-white focus:outline-none focus:border-emerald-500 max-w-[140px]"
              title="Active Chromium Browser (Chrome / Brave / Arc / Edge / Vivaldi)"
            >
              {status!.installed_browsers.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.display_name}
                </option>
              ))}
            </select>
          )}
          <select
            value={selectedProfile}
            onChange={(e) => {
              setSelectedProfile(e.target.value);
              loadQuickPushList(e.target.value, selectedBrowser);
            }}
            className="bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-emerald-500 max-w-[175px]"
            title="Active Google Chrome Profile"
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

          <div
            className="px-2.5 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center gap-1.5"
            title="Zero-Knowledge BLAKE3 Baseline Hashes"
          >
            <Database className="w-3.5 h-3.5 text-sky-400" />
            <span className="font-semibold text-white">{status?.baseline_count ?? 0}</span>
          </div>

          {status?.ramdisk_mounted && (
            <button
              onClick={handleUnmountRamDisk}
              disabled={loading}
              className="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 flex items-center gap-1 transition"
              title="RAM Disk is currently mounted in memory — click to zeroize & unmount"
            >
              <HardDrive className="w-3.5 h-3.5" />
              <span>RAM</span>
            </button>
          )}
        </div>
      </header>

      {/* Live Touch ID & Native Apple Passwords Bridge Progress */}
      {appleProgress && (
        <div className="mx-6 mt-3 px-4 py-2.5 rounded-lg border bg-emerald-950/70 border-emerald-500/40 text-emerald-200 text-xs flex items-center gap-3 animate-pulse">
          <Lock className="w-4 h-4 text-emerald-400 shrink-0" />
          <div className="flex-1">
            <span className="font-semibold text-emerald-300 mr-2">Apple Passwords Bridge:</span>
            <span>{appleProgress.detail}</span>
          </div>
        </div>
      )}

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
              <button
                onClick={() => openDeepLink("fda")}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
              >
                Open Full Disk Access
              </button>
            )}
            {banner.text.includes("Accessibility") && (
              <button
                onClick={handleRequestAccessibility}
                className="px-2.5 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-white font-medium"
              >
                Grant Accessibility
              </button>
            )}
            <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-white ml-1">
              ✕
            </button>
          </div>
        </div>
      )}

      {/* =====================================================================
          MODE 1: QUICK PUSH (CHROME -> iCLOUD) — 0-CLICK READ, 1-CLICK BULK PUSH
         ===================================================================== */}
      {mode === "quick_push" && (
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Quick Push Staged Ready Card */}
          {qpStaged && (
            <div className="mx-6 mt-3 p-4 rounded-xl bg-slate-900 border border-emerald-500/40 text-xs flex items-center justify-between gap-4 shadow-lg">
              <div className="space-y-1">
                <div className="font-semibold text-emerald-400 text-sm flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>
                    {qpStaged.auto_import_triggered
                      ? `Auto-Import Triggered for ${qpStaged.pushed_count} Password(s)!`
                      : `${qpStaged.pushed_count} Password(s) Ready in RAM Disk — Path Copied to Clipboard!`}
                  </span>
                </div>
                {qpStaged.auto_import_triggered ? (
                  <p className="text-slate-300">
                    Confirm the <strong>Touch ID / Import</strong> dialog in{" "}
                    <strong>Apple Passwords</strong>, then click{" "}
                    <strong>Done (Mark Synced & Clean RAM)</strong>.
                  </p>
                ) : (
                  <p className="text-slate-300">
                    In <strong>Apple Passwords</strong>: click{" "}
                    <code>File → Import Passwords from File…</code>, press{" "}
                    <kbd className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-white">
                      ⌘⇧G
                    </kbd>{" "}
                    →{" "}
                    <kbd className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-white">
                      ⌘V
                    </kbd>{" "}
                    → Confirm with <strong>Touch ID</strong>.{" "}
                    <button
                      onClick={handleRequestAccessibility}
                      className="text-sky-400 underline hover:text-sky-300 ml-1"
                    >
                      Enable 1-Click Auto-Import (Accessibility)
                    </button>
                  </p>
                )}
                {qpStaged.changed_skipped_count > 0 && (
                  <p className="text-amber-300 text-[11px] mt-1">
                    Note: {qpStaged.changed_skipped_count} <strong>~ Changed in Chrome</strong>{" "}
                    entry(ies) were excluded from CSV because Apple Passwords CSV import only adds
                    new accounts. Use each row&apos;s <strong>Copy Password &amp; Open iCloud</strong>{" "}
                    → <strong>Mark Synced</strong> buttons below.
                  </p>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => openDeepLink("apple")}
                  className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                >
                  Focus Passwords.app
                </button>
                <button
                  onClick={handleCommitQuickPush}
                  disabled={loading}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center gap-1.5 shadow"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Done (Mark {qpStaged.pushed_count} Synced & Clean RAM)</span>
                </button>
              </div>
            </div>
          )}

          {/* Quick Push Action Bar */}
          <div className="px-6 pt-3 pb-2 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 text-xs">
              {(
                [
                  {
                    id: "pending",
                    label: `Not Yet Synced (${
                      (quickPush?.new_count ?? 0) + (quickPush?.updated_count ?? 0)
                    })`,
                  },
                  { id: "updated", label: `~ Changed (${quickPush?.updated_count ?? 0})` },
                  { id: "new", label: `+ New (${quickPush?.new_count ?? 0})` },
                  { id: "synced", label: `✓ Synced (${quickPush?.synced_count ?? 0})` },
                  { id: "all", label: `All (${quickPush?.items.length ?? 0})` },
                ] as { id: QuickFilter; label: string }[]
              ).map((t) => (
                <button
                  key={t.id}
                  onClick={() => setQuickFilter(t.id)}
                  className={`px-2.5 py-1 rounded-lg border font-medium transition ${
                    quickFilter === t.id
                      ? "bg-slate-800 border-emerald-500/50 text-white"
                      : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <div className="relative w-56">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={quickSearch}
                  onChange={(e) => setQuickSearch(e.target.value)}
                  placeholder="Search Chrome passwords..."
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>

              <button
                onClick={() => loadQuickPushList(selectedProfile)}
                disabled={loading}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                title="Refresh Chrome SQLite passwords"
              >
                <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
              </button>

              <button
                onClick={handleQuickPushToIcloud}
                disabled={loading || qpSelectedCount === 0}
                className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center gap-1.5 shadow transition disabled:opacity-40"
              >
                <Send className="w-3.5 h-3.5" />
                <span>Push Selected to iCloud ({qpSelectedCount})</span>
              </button>
            </div>
          </div>

          {/* Selection shortcuts */}
          <div className="px-6 pb-2 flex items-center justify-between text-xs text-slate-400">
            <div className="flex items-center gap-3">
              <button
                onClick={() => setQpFilteredSelection(true)}
                className="hover:text-white underline"
              >
                Select All Shown ({filteredQuickItems.length})
              </button>
              <button
                onClick={() => setQpFilteredSelection(false)}
                className="hover:text-white underline"
              >
                Clear Selection
              </button>
              <span className="text-slate-500">
                • Pick 1 or bulk-select passwords to send directly to Apple Passwords (RAM Disk is
                managed automatically)
              </span>
            </div>
            <div className="flex items-center gap-1.5 text-[11px] text-emerald-400">
              <span
                className={`h-2 w-2 rounded-full ${
                  status?.watcher_active ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                }`}
              />
              <span>{status?.watcher_active ? "Live Chrome FSEvents Active" : "Watcher Idle"}</span>
            </div>
          </div>

          {/* Quick Push Table */}
          <main className="flex-1 px-6 pb-4 overflow-auto">
            {!quickPush ? (
              <div className="h-64 rounded-2xl border border-dashed border-slate-800 flex flex-col items-center justify-center text-slate-400 text-xs">
                Loading Google Chrome passwords via Direct SQLite + macOS Keychain...
              </div>
            ) : filteredQuickItems.length === 0 ? (
              <div className="h-56 rounded-2xl border border-slate-800 bg-slate-900/30 flex flex-col items-center justify-center text-slate-400 text-sm">
                {quickFilter === "pending"
                  ? "All Chrome passwords in this profile are synced with your baseline!"
                  : "No passwords match your filter."}
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-900/40">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[10px]">
                      <th className="py-2.5 px-3 w-10 text-center">Pick</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3">Domain & Username</th>
                      <th className="py-2.5 px-3">Password</th>
                      <th className="py-2.5 px-3">Notes / 2FA</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredQuickItems.map((item) => {
                      const checked = !!qpSelected[item.id];
                      const revealed = !!revealedIds[item.id];
                      return (
                        <tr
                          key={item.id}
                          onClick={() => toggleQpRow(item.id)}
                          className={`cursor-pointer transition ${
                            checked ? "bg-emerald-950/25 hover:bg-emerald-950/35" : "hover:bg-slate-900/80"
                          }`}
                        >
                          <td
                            className="py-2.5 px-3 text-center"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleQpRow(item.id)}
                              className="rounded border-slate-600 bg-slate-900 text-emerald-500 cursor-pointer"
                            />
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {item.status === "updated" ? (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
                                <RefreshCw className="w-3 h-3" />
                                <span>Changed in Chrome</span>
                              </span>
                            ) : item.status === "new" ? (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
                                <PlusCircle className="w-3 h-3" />
                                <span>New in Chrome</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
                                <CheckCircle2 className="w-3 h-3" />
                                <span>Synced</span>
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-medium text-white">{item.domain}</div>
                            <div className="text-slate-400 font-mono text-[11px]">
                              {item.username}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                              {revealed ? item.password : "••••••••••••"}
                            </span>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex items-center gap-1.5">
                              {item.has_totp && (
                                <span className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 flex items-center gap-1">
                                  <KeyRound className="w-3 h-3" />
                                  <span>2FA</span>
                                </span>
                              )}
                              {item.notes ? (
                                <span
                                  className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 max-w-[180px] truncate"
                                  title={item.notes}
                                >
                                  {item.notes}
                                </span>
                              ) : !item.has_totp ? (
                                <span className="text-slate-600">—</span>
                              ) : null}
                            </div>
                          </td>
                          <td
                            className="py-2.5 px-3 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {item.status === "updated" && (
                                <>
                                  <button
                                    onClick={() => handleCopyPasswordAndOpenIcloud(item)}
                                    disabled={loading}
                                    className="px-2.5 py-1 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 font-medium text-[11px] flex items-center gap-1 transition"
                                    title="Copy updated password to clipboard and open Apple Passwords.app"
                                  >
                                    <ExternalLink className="w-3 h-3" />
                                    <span>Copy Password & Open iCloud</span>
                                  </button>
                                  <button
                                    onClick={() => handleMarkSingleSynced(item)}
                                    disabled={loading}
                                    className="px-2.5 py-1 rounded-md bg-emerald-600/80 hover:bg-emerald-500 text-white font-medium text-[11px] flex items-center gap-1 transition"
                                    title="Mark this single updated entry as synced in Zero-Knowledge Baseline"
                                  >
                                    <CheckCircle2 className="w-3 h-3" />
                                    <span>Mark Synced</span>
                                  </button>
                                </>
                              )}
                              <button
                                onClick={() => toggleReveal(item.id)}
                                className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                                title={revealed ? "Hide Password" : "Reveal Password"}
                              >
                                {revealed ? (
                                  <EyeOff className="w-3.5 h-3.5" />
                                ) : (
                                  <Eye className="w-3.5 h-3.5" />
                                )}
                              </button>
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
      )}

      {/* =====================================================================
          MODE 2: FULL 2-WAY SYNC (iCLOUD <-> CHROME) — 3-WAY MERGE & DELETIONS
         ===================================================================== */}
      {mode === "two_way" && (
        <div className="flex-1 flex flex-col overflow-hidden">
          <section className="px-6 py-3 bg-slate-900/30 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs">
              <button
                onClick={handleAutoExportAndCompare}
                disabled={loading}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center gap-1.5 shadow"
                title="Automatically export iCloud Passwords to RAM Disk after Touch ID and run 3-way comparison in 1 click"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>1-Click Auto-Export iCloud &amp; Compare (Touch ID)</span>
              </button>

              <button
                onClick={handlePrepareAppleExport}
                disabled={loading}
                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium flex items-center gap-1.5"
                title="Manual fallback: mount RAM disk and open Passwords.app"
              >
                <ExternalLink className="w-3.5 h-3.5 text-slate-400" />
                <span>Manual Export</span>
              </button>

              <span
                className={`px-2.5 py-1 rounded-lg border text-[11px] ${
                  status?.detected_apple_csv_name
                    ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                    : "bg-slate-900 border-slate-800 text-slate-500"
                }`}
              >
                {status?.detected_apple_csv_name
                  ? `✓ Detected: ${status.detected_apple_csv_name}`
                  : "Waiting for Apple CSV in PassyncRAM"}
              </span>

              <input
                type="text"
                value={appleCsvPath}
                onChange={(e) => setAppleCsvPath(e.target.value)}
                placeholder="Optional custom Apple CSV path"
                className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-white placeholder-slate-500 w-48 focus:outline-none focus:border-sky-500"
              />
              <input
                type="text"
                value={chromeCsvPath}
                onChange={(e) => setChromeCsvPath(e.target.value)}
                placeholder="Optional Chrome CSV (default: SQLite)"
                className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-white placeholder-slate-500 w-52 focus:outline-none focus:border-sky-500"
              />
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={handleComputeDiff}
                disabled={loading}
                className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium flex items-center gap-1.5"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>2. Compare Both Vaults</span>
              </button>

              <button
                onClick={handleStageSync}
                disabled={
                  loading ||
                  !diff ||
                  !!diff.empty_side_blocked ||
                  (totalActionableCount > 0 && selectedActionableCount === 0)
                }
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium flex items-center gap-1.5 disabled:opacity-40"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>
                  {diff && totalActionableCount > 0
                    ? `3. Stage Sync (${selectedActionableCount})`
                    : "3. Stage Sync"}
                </span>
              </button>
            </div>
          </section>

          {diff?.empty_side_blocked && (
            <div className="mx-6 mt-3 px-4 py-3 rounded-xl bg-amber-950/60 border border-amber-500/50 text-amber-200 text-xs flex items-center gap-3">
              <Lock className="w-4 h-4 text-amber-400 shrink-0" />
              <div className="flex-1">
                <strong className="text-amber-300">Empty-Side Safeguard:</strong>{" "}
                {diff.empty_side_blocked}
              </div>
            </div>
          )}

          {diff && diff.duplicates.length > 0 && (
            <div className="mx-6 mt-3 px-4 py-2 rounded-xl bg-indigo-950/40 border border-indigo-500/30 text-indigo-200 text-xs">
              <div className="flex items-center justify-between">
                <span>
                  <strong>{diff.duplicates.length} duplicate key(s)</strong> merged automatically.
                </span>
                <button
                  onClick={() => setShowDuplicates((v) => !v)}
                  className="text-indigo-300 underline"
                >
                  {showDuplicates ? "Hide" : "Inspect"}
                </button>
              </div>
              {showDuplicates && (
                <ul className="mt-2 space-y-1 text-[11px] font-mono text-indigo-300/90">
                  {diff.duplicates.map((d, i) => (
                    <li key={i}>
                      [{d.source.toUpperCase()}] {d.key.host}
                      {d.key.port ? `:${d.key.port}` : ""} ({d.key.username}) — {d.occurrences} rows
                      {d.passwords_differ ? " (⚠ passwords differed)" : ""}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {stagedResult && (
            <div className="mx-6 mt-3 p-4 rounded-xl bg-slate-900 border border-emerald-500/40 text-xs space-y-3 shadow-lg">
              <div className="flex items-center justify-between">
                <div>
                  <span className="font-semibold text-emerald-400 text-sm">
                    Staged Delta CSVs Ready on `/Volumes/PassyncRAM`
                  </span>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Import Apple ({stagedResult.apple_delta_count}) / Chrome (
                    {stagedResult.chrome_delta_count}) CSVs, then commit the Zero-Knowledge
                    baseline.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {stagedResult.apple_delta_count > 0 && (
                    <button
                      onClick={handleAutoImportStagedApple}
                      disabled={loading}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center gap-1.5 shadow"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Auto-Import to iCloud ({stagedResult.apple_delta_count})</span>
                    </button>
                  )}
                  <button
                    onClick={() => openDeepLink("ramdisk")}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                  >
                    Open RAM Disk
                  </button>
                  <button
                    onClick={() => openDeepLink("apple")}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                  >
                    Passwords.app
                  </button>
                  <button
                    onClick={() => openDeepLink("chrome_settings")}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
                  >
                    Chrome Import
                  </button>
                </div>
              </div>
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={unmountAfterCommit}
                    onChange={(e) => setUnmountAfterCommit(e.target.checked)}
                    className="rounded border-slate-700 bg-slate-950 text-emerald-500"
                  />
                  <span>Zeroize & Unmount RAM Disk after commit</span>
                </label>
                <button
                  onClick={handleCommitBaseline}
                  disabled={loading}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center gap-2"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>
                    Confirm Import & Commit Baseline ({stagedResult.pending_baseline_count})
                  </span>
                </button>
              </div>
            </div>
          )}

          {diff && (
            <div className="px-6 pt-3 pb-2 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-1.5 flex-wrap">
                {(
                  [
                    {
                      id: "changes",
                      label: `Pending (${totalActionableCount})`,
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
                    { id: "conflicts", label: `! Conflicts (${diff.summary.conflict_count})` },
                    { id: "in_sync", label: `✓ In Sync (${diff.summary.in_sync_count})` },
                  ] as { id: TwoWayFilterTab; label: string }[]
                ).map((t) => (
                  <button
                    key={t.id}
                    onClick={() => setFilterTab(t.id)}
                    className={`px-2.5 py-1 rounded-lg border font-medium ${
                      filterTab === t.id
                        ? "bg-slate-800 border-sky-500/50 text-white"
                        : "bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-3">
                <label className="flex items-center gap-1.5 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={directSqliteDelete}
                    onChange={(e) => setDirectSqliteDelete(e.target.checked)}
                    className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                  />
                  <span>Direct Chrome SQLite Delete</span>
                </label>

                <div className="relative w-52">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search diff..."
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500"
                  />
                </div>
              </div>
            </div>
          )}

          <main className="flex-1 px-6 pb-4 overflow-auto">
            {!diff ? (
              <div className="h-64 rounded-2xl border border-dashed border-slate-800 flex flex-col items-center justify-center text-center p-8">
                <ArrowLeftRight className="w-8 h-8 text-slate-600 mb-2" />
                <h2 className="text-sm font-medium text-slate-300">
                  Full 2-Way Comparison (iCloud ↔ Chrome)
                </h2>
                <p className="text-xs text-slate-500 max-w-md mt-1">
                  Use this tab when you want to sync passwords <strong>from iCloud to Chrome</strong>{" "}
                  or propagate <strong>deletions</strong> across both managers. Click{" "}
                  <strong>1. Export Apple CSV to RAM Disk</strong>, save in PassyncRAM, then click{" "}
                  <strong>2. Compare Both Vaults</strong>.
                </p>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-900/40">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[10px]">
                      <th className="py-2.5 px-3 w-10 text-center">Apply</th>
                      <th className="py-2.5 px-3">3-Way Action</th>
                      <th className="py-2.5 px-3">Domain & Username</th>
                      <th className="py-2.5 px-3">iCloud</th>
                      <th className="py-2.5 px-3">Chrome</th>
                      <th className="py-2.5 px-3">Metadata</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredTwoWayItems.map((item) => {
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
                                onChange={() => {
                                  setSkippedIds((p) => ({ ...p, [item.id]: !p[item.id] }));
                                  if (stagedResult) setStagedResult(null);
                                }}
                                className="rounded border-slate-600 bg-slate-900 text-emerald-500 cursor-pointer"
                              />
                            ) : (
                              <span className="text-slate-600">✓</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {renderActionBadge(item.action_type)}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-medium text-white">{item.domain}</div>
                            <div className="text-slate-400 font-mono text-[11px]">
                              {item.username}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            {item.apple_password ? (
                              <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                                {revealed ? item.apple_password : "••••••••"}
                              </span>
                            ) : (
                              <span className="text-slate-600 italic">Absent</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            {item.chrome_password ? (
                              <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                                {revealed ? item.chrome_password : "••••••••"}
                              </span>
                            ) : (
                              <span className="text-slate-600 italic">Absent</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex items-center gap-1">
                              {item.has_totp && (
                                <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                                  2FA
                                </span>
                              )}
                              {item.notes && (
                                <FileText
                                  className="w-3.5 h-3.5 text-slate-400"
                                  aria-label={item.notes}
                                />
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                onClick={() => toggleReveal(item.id)}
                                className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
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
                                    className={`px-2 py-1 text-[11px] ${
                                      conflictChoices[item.id] === "apple"
                                        ? "bg-emerald-600 text-white"
                                        : "bg-slate-800 text-slate-300"
                                    }`}
                                  >
                                    iCloud
                                  </button>
                                  <button
                                    onClick={() => {
                                      setConflictChoices((p) => ({ ...p, [item.id]: "chrome" }));
                                      if (stagedResult) setStagedResult(null);
                                    }}
                                    className={`px-2 py-1 text-[11px] ${
                                      conflictChoices[item.id] === "chrome"
                                        ? "bg-sky-600 text-white"
                                        : "bg-slate-800 text-slate-300"
                                    }`}
                                  >
                                    Chrome
                                  </button>
                                </div>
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
      )}

      {/* =====================================================================
          MODE 3: PASSWORD HYGIENE AUDIT (IN-MEMORY KEYED BLAKE3 — ZERO DISK)
         ===================================================================== */}
      {mode === "audit" && (
        <div className="flex-1 flex flex-col overflow-auto px-6 py-4 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">
                In-Memory Password Hygiene Audit
              </h2>
              <p className="text-xs text-slate-400">
                Detects reused &amp; weak passwords strictly in RAM using ephemeral BLAKE3 hashes
                (never logs or persists plaintext).
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => runHygieneAudit(true)}
                disabled={loading}
                className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold flex items-center gap-1.5"
                title="Sends ONLY the first 5 SHA-1 hash chars to Have I Been Pwned (k-Anonymity)"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Check Breaches (HIBP k-Anonymity)</span>
              </button>
              <button
                onClick={() => runHygieneAudit(false)}
                disabled={loading}
                className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold flex items-center gap-1.5"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>Re-run Local Audit</span>
              </button>
            </div>
          </div>

          {auditReport && (
            <>
              <div className="grid grid-cols-4 gap-3 text-xs">
                <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Hygiene Score</div>
                  <div
                    className={`text-2xl font-bold mt-1 ${
                      auditReport.overall_score >= 80
                        ? "text-emerald-400"
                        : auditReport.overall_score >= 55
                        ? "text-amber-400"
                        : "text-rose-400"
                    }`}
                  >
                    {auditReport.overall_score}/100
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Reused Passwords</div>
                  <div className="text-2xl font-bold mt-1 text-amber-300">
                    {auditReport.reused_account_count}{" "}
                    <span className="text-xs font-normal text-slate-500">
                      ({auditReport.reused_group_count} groups)
                    </span>
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Weak Passwords</div>
                  <div className="text-2xl font-bold mt-1 text-rose-400">
                    {auditReport.weak_password_count}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Strong / Total</div>
                  <div className="text-2xl font-bold mt-1 text-emerald-400">
                    {auditReport.strong_password_count}{" "}
                    <span className="text-xs font-normal text-slate-500">
                      / {auditReport.total_entries}
                    </span>
                  </div>
                </div>
              </div>

              {auditReport.breach_findings.length > 0 && (
                <div className="rounded-xl border border-rose-500/50 bg-rose-950/30 overflow-hidden text-xs">
                  <div className="px-4 py-2.5 border-b border-rose-500/30 font-semibold text-rose-300 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4" />
                    <span>
                      Breached Passwords — Have I Been Pwned ({auditReport.breached_count})
                    </span>
                  </div>
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-rose-500/20 text-[10px] uppercase text-rose-200/70">
                        <th className="py-2 px-4">Domain &amp; Username</th>
                        <th className="py-2 px-4 text-right">Known Breach Exposures</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-rose-500/20">
                      {auditReport.breach_findings.map((b, idx) => (
                        <tr key={idx}>
                          <td className="py-2 px-4">
                            <span className="font-medium text-white">{b.domain}</span>{" "}
                            <span className="text-rose-200/80 font-mono text-[11px]">
                              ({b.username})
                            </span>
                          </td>
                          <td className="py-2 px-4 text-right font-semibold text-rose-300">
                            {b.breach_count.toLocaleString()}×
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {auditReport.reused_groups.length > 0 && (
                <div className="rounded-xl border border-amber-500/30 bg-slate-900/60 p-4 space-y-2 text-xs">
                  <h3 className="font-semibold text-amber-300 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4" />
                    <span>Reused Password Groups ({auditReport.reused_group_count})</span>
                  </h3>
                  <div className="space-y-2">
                    {auditReport.reused_groups.map((grp, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800"
                      >
                        <div className="text-[11px] font-semibold text-amber-200 mb-1">
                          Shared across {grp.count} accounts:
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {grp.accounts.map((acc, j) => (
                            <span
                              key={j}
                              className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 font-mono text-[11px]"
                            >
                              {acc.domain} ({acc.username || "—"})
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {auditReport.weak_findings.length > 0 && (
                <div className="rounded-xl border border-rose-500/30 bg-slate-900/60 overflow-hidden text-xs">
                  <div className="px-4 py-2.5 border-b border-slate-800 font-semibold text-rose-300 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4" />
                    <span>Weak Passwords ({auditReport.weak_findings.length})</span>
                  </div>
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-400">
                        <th className="py-2 px-4">Domain &amp; Username</th>
                        <th className="py-2 px-4">Length</th>
                        <th className="py-2 px-4">Score</th>
                        <th className="py-2 px-4">Reason</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {auditReport.weak_findings.map((w, idx) => (
                        <tr key={idx}>
                          <td className="py-2 px-4">
                            <span className="font-medium text-white">{w.domain}</span>{" "}
                            <span className="text-slate-400 font-mono text-[11px]">
                              ({w.username})
                            </span>
                          </td>
                          <td className="py-2 px-4 text-slate-300">{w.length}</td>
                          <td className="py-2 px-4 font-semibold text-rose-400">{w.score}/100</td>
                          <td className="py-2 px-4 text-slate-300">{w.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {auditReport.reused_groups.length === 0 && auditReport.weak_findings.length === 0 && (
                <div className="p-8 rounded-xl border border-emerald-500/30 bg-emerald-950/20 text-center text-emerald-300 text-sm">
                  All {auditReport.total_entries} passwords in this profile are unique and strong!
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* =====================================================================
          MODE 4: 7-PROVIDER MIGRATOR, SYSTEM DOCTOR & ZERO-KNOWLEDGE HISTORY
         ===================================================================== */}
      {mode === "migrate" && (
        <div className="flex-1 flex flex-col overflow-auto px-6 py-4 space-y-4 text-xs">
          {/* 1. Universal 7-Provider Vault Converter */}
          <div className="rounded-xl border border-indigo-500/30 bg-slate-900/70 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-white">
                  7-Provider Universal Vault Converter (RAM Disk)
                </h2>
                <p className="text-slate-400 text-[11px]">
                  Convert between Apple Passwords, Chrome/Chromium, Bitwarden, Proton Pass,
                  1Password, KeePassXC, and Firefox with lossless 2FA/TOTP preservation.
                </p>
              </div>
              <button
                onClick={handleGenerateSampleVault}
                disabled={loading}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-indigo-300 font-medium"
              >
                Generate Sample Vault (Test)
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-400">Source Provider</span>
                <select
                  value={fromProvider}
                  onChange={(e) => {
                    setFromProvider(e.target.value);
                    setConvertInputPath(`/Volumes/PassyncRAM/sample_${e.target.value}.csv`);
                  }}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-white"
                >
                  <option value="bitwarden">Bitwarden / Vaultwarden (JSON or CSV)</option>
                  <option value="proton">Proton Pass (CSV)</option>
                  <option value="1password">1Password (CSV)</option>
                  <option value="keepassxc">KeePassXC (CSV)</option>
                  <option value="firefox">Mozilla Firefox (CSV)</option>
                  <option value="apple">Apple Passwords (CSV)</option>
                  <option value="chrome">Chrome / Chromium (CSV)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Target Provider</span>
                <select
                  value={toProvider}
                  onChange={(e) => {
                    setToProvider(e.target.value);
                    setConvertOutputPath(`/Volumes/PassyncRAM/converted_${e.target.value}.csv`);
                  }}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-white"
                >
                  <option value="apple">Apple Passwords (iCloud CSV)</option>
                  <option value="chrome">Chrome / Chromium (CSV)</option>
                  <option value="bitwarden">Bitwarden / Vaultwarden (CSV)</option>
                  <option value="proton">Proton Pass (CSV)</option>
                  <option value="1password">1Password (CSV)</option>
                  <option value="keepassxc">KeePassXC (CSV)</option>
                  <option value="firefox">Mozilla Firefox (CSV)</option>
                </select>
              </label>
              <input
                type="text"
                value={convertInputPath}
                onChange={(e) => setConvertInputPath(e.target.value)}
                placeholder="/Volumes/PassyncRAM/input.csv"
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
              />
              <input
                type="text"
                value={convertOutputPath}
                onChange={(e) => setConvertOutputPath(e.target.value)}
                placeholder="/Volumes/PassyncRAM/output.csv"
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
              />
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                onClick={() => openDeepLink("ramdisk")}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
              >
                Open RAM Disk
              </button>
              <button
                onClick={handleConvertVault}
                disabled={loading}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
              >
                Convert Vault Now
              </button>
            </div>
          </div>

          {/* 2. System Health (passync doctor) */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">
                System &amp; Permission Health (Doctor)
              </h3>
              <button
                onClick={loadToolsTabData}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
              >
                Refresh
              </button>
            </div>
            {doctorReport && (
              <div className="grid grid-cols-2 gap-2.5">
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between">
                  <span>Accessibility (1-Click Touch ID Bridge)</span>
                  {doctorReport.accessibility_granted ? (
                    <span className="text-emerald-400 font-semibold">✓ Granted</span>
                  ) : (
                    <button
                      onClick={handleRequestAccessibility}
                      className="px-2 py-0.5 rounded bg-amber-600 text-white"
                    >
                      Grant
                    </button>
                  )}
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between">
                  <span>Full Disk Access (0-Click Browser SQLite)</span>
                  {doctorReport.full_disk_access_granted ? (
                    <span className="text-emerald-400 font-semibold">✓ Granted</span>
                  ) : (
                    <button
                      onClick={() => openDeepLink("fda")}
                      className="px-2 py-0.5 rounded bg-amber-600 text-white"
                    >
                      Open Settings
                    </button>
                  )}
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between">
                  <span>Zero-Knowledge Baseline DB</span>
                  <span className="text-emerald-400 font-semibold">
                    {doctorReport.state_db_ready
                      ? `✓ Ready (${doctorReport.baseline_count} hashes)`
                      : "Initializing"}
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between">
                  <span>Discovered Browsers</span>
                  <span className="text-sky-300 font-medium">
                    {doctorReport.installed_browsers.join(", ")}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* 3. Zero-Knowledge Sync History Timeline */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-800 font-semibold text-white">
              Zero-Knowledge Sync History ({syncHistory.length} recent events)
            </div>
            {syncHistory.length === 0 ? (
              <div className="p-6 text-center text-slate-500">
                No sync events recorded yet. Run a Quick Push or 2-Way Sync to log zero-knowledge
                history.
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-400">
                    <th className="py-2 px-4">Time</th>
                    <th className="py-2 px-4">Direction</th>
                    <th className="py-2 px-4">Browser / Profile</th>
                    <th className="py-2 px-4 text-right">Counts</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {syncHistory.map((h) => (
                    <tr key={h.id}>
                      <td className="py-2 px-4 text-slate-300 font-mono text-[11px]">
                        {new Date(h.timestamp * 1000).toLocaleString()}
                      </td>
                      <td className="py-2 px-4 text-emerald-300 font-medium">{h.direction}</td>
                      <td className="py-2 px-4 text-slate-300">
                        {h.browser} / {h.profile}
                      </td>
                      <td className="py-2 px-4 text-right font-mono text-[11px] text-slate-200">
                        +{h.added_count} ~{h.updated_count} -{h.deleted_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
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
