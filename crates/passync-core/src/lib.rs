pub mod apple;
pub mod audit;
pub mod backup;
pub mod bitwarden;
pub mod chrome;
pub mod firefox;
pub mod keepassxc;
pub mod merge;
pub mod model;
pub mod onepassword;
pub mod proton;
pub mod provider;
pub mod ramdisk;
pub mod state;
pub mod watcher;

pub use apple::ApplePasswordsProvider;
pub use audit::{
    AuditAccountRef, BreachFinding, HygieneAuditReport, PasswordHygieneAuditor,
    ReusedPasswordGroup, WeakPasswordFinding,
};
pub use backup::EncryptedVaultBackup;
pub use bitwarden::BitwardenProvider;
pub use chrome::{ChromeProfileInfo, ChromeProvider, ChromiumBrowser};
pub use firefox::FirefoxProvider;
pub use keepassxc::KeePassXCProvider;
pub use onepassword::OnePasswordProvider;
pub use proton::ProtonPassProvider;
pub use merge::{
    ConflictReason, DuplicateWarning, MergeAction, MergePlan, MergeSummary, ResolveOptions,
    ResolvedSyncTargets, ThreeWayMerger,
};
pub use model::{CredentialEntry, EntryKey, ProviderSource};
pub use provider::{convert_vault_file, resolve_provider, PasswordProvider, ProviderCapabilities};
pub use ramdisk::EphemeralRamDisk;
pub use state::{SyncHistoryRecord, ZeroKnowledgeStateStore};
pub use watcher::{ChromeWatcher, RamDiskCsvStatus, RamDiskWatcher};
