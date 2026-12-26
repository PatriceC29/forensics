//! Mutates real files and feeds them to every public entry point that reads
//! evidence -- type identification, the viewers, embedded elements,
//! archives, file systems, virtual disks, partition tables, every artefact
//! reader, registry hives, ESE -- recording the panics (by place), the hangs
//! (20 s) and, through the process dying, an allocation without bound.
//! Written for the code review of 2026-10-22 (it found the panics of LHA,
//! RAR, RPM and rav1d); run it after touching a reader:
//!
//! `FUZZ_DIRS` (':'-separated folders of files, at most `FUZZ_MAX_MB` (8)
//! MiB each; absolute paths: the test runs in the crate's folder; the
//! crate's `testdata` is a start), `FUZZ_N` mutations a file (20),
//! `FUZZ_OUT` a folder for `fuzz-progress.txt` (the case being run: the
//! one a crash stopped on) and `fuzz-report.txt`, `FUZZ_STACK` the
//! readers' stack (64 MiB; 2 MiB is the application's rendering threads').
//! Debug catches arithmetic overflows; `--release` runs ten times more
//! cases. A non-empty report fails the test.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use forensics_core::datasource::memory::BytesSource;
use forensics_core::datasource::DataSource;
use forensics_core::filesystem::FileSystem;

static PANICS: OnceLock<Mutex<BTreeMap<String, (usize, String)>>> = OnceLock::new();
thread_local! {
    static CASE: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn record_panics() {
    PANICS.get_or_init(Default::default);
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        let case = CASE.with(|c| c.borrow().clone());
        let mut p = PANICS
            .get()
            .unwrap()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let e = p.entry(loc).or_insert((
            0,
            format!("{} | {}", msg.chars().take(160).collect::<String>(), case),
        ));
        e.0 += 1;
    }));
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(orig: &[u8], seed: u64) -> Vec<u8> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut d = orig.to_vec();
    if d.is_empty() {
        return d;
    }
    match seed % 5 {
        // A few random bytes.
        0 => {
            for _ in 0..1 + r.below(8) {
                let i = r.below(d.len());
                d[i] = r.next() as u8;
            }
        }
        // Extreme 32-bit values in the first 4 KiB (headers, counts, offsets).
        1 => {
            for _ in 0..1 + r.below(4) {
                let i = r.below(d.len().min(4096).saturating_sub(4).max(1));
                let v: u32 = [0, u32::MAX, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF, 0x10000][r.below(6)];
                if i + 4 <= d.len() {
                    d[i..i + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
        }
        // Cut short.
        2 => {
            let n = r.below(d.len());
            d.truncate(n);
        }
        // Extreme values anywhere.
        3 => {
            for _ in 0..1 + r.below(6) {
                let i = r.below(d.len().saturating_sub(4).max(1));
                let v: u32 = [0, u32::MAX, 0x7FFF_FFFF, 0x8000_0000][r.below(4)];
                if i + 4 <= d.len() {
                    d[i..i + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
        }
        // A block copied over another place (self-referencing structures).
        _ => {
            let len = 1 + r.below(64.min(d.len()));
            let from = r.below(d.len() - len + 1);
            let to = r.below(d.len() - len + 1);
            let block = d[from..from + len].to_vec();
            d[to..to + len].copy_from_slice(&block);
        }
    }
    d
}

/// Walks a mounted tree a little and reads what it lists.
fn walk(fs: &dyn FileSystem, path: &str, depth: usize, budget: &mut usize) {
    if depth > 3 || *budget == 0 {
        return;
    }
    let Ok(list) = fs.read_dir(path) else { return };
    for e in list.into_iter().take(40) {
        if e.name == "." || e.name == ".." || *budget == 0 {
            continue;
        }
        *budget -= 1;
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        if e.is_dir {
            walk(fs, &child, depth + 1, budget);
        } else if let Ok(src) = fs.open_entry(&child, Some(&e.address)) {
            let _ = src.read_range(0..src.len().min(1 << 20));
            let _ = fs.extra_metadata(&child, Some(&e.address));
        }
    }
}

const ROLE_PATHS: &[&str] = &[
    // A Microsoft Defender detection (its history).
    "/ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/19/92192A8C-2673-4C89-94E3-DDEE101A3B28",
    // A Microsoft Defender quarantine entry.
    "/ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{80008A1B-0000-0000-9708-DD110FC42DFA}",
    // A site's IndexedDB and Cache Storage (Firefox, Chromium).
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/p.default/storage/default/https+++a.example/idb/1abc.sqlite",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/p.default/storage/default/https+++a.example/cache/caches.sqlite",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Service Worker/CacheStorage/0a1b/2c3d/0123456789abcdef_0",
    // Phones' browsers and WebKit's local storage.
    "/data/data/com.opera.browser/app_opera/session_db",
    "/data/data/com.android.chrome/app_tabs/0/tab7",
    "/data/data/com.huawei.browser/databases/huawei_browser.db",
    "/data/data/org.mozilla.firefox/files/mozilla_components_session_storage_gecko.json",
    "/private/var/mobile/Containers/Data/Application/X/Library/WebKit/WebsiteData/Default/h/h/LocalStorage/localstorage.sqlite3",
    // The HTTP cache (Chromium's simple entries and block files, Firefox's cache2).
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/data_1",
    "/Users/u/AppData/Local/Mozilla/Firefox/Profiles/p.default/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567",
    // An iPhone's places and health, and Firefox for iOS.
    "/private/var/mobile/Library/Health/healthdb_secure.sqlite",
    "/private/var/mobile/Containers/Data/Application/com.burbn.instagram/Documents/time_in_app_5.db",
    "/private/var/mobile/Containers/Data/Application/com.ubercab.UberClient/Documents/ur_message.db",
    "/private/var/mobile/Containers/Data/Application/com.ubercab.UberClient/Documents/database.db",
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.bluetooth/Library/Database/com.apple.MobileBluetooth.ledevices.other.db",
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.bluetooth/Library/Preferences/com.apple.MobileBluetooth.devices.plist",
    "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.VoiceMemos.shared/Recordings/CloudRecordings.db",
    "/private/var/mobile/Library/SMS/Drafts/+33600000001/composition.plist",
    "/private/var/mobile/Library/Passes/Cards/abc.pkpass/pass.json",
    "/private/var/mobile/Containers/Shared/AppGroup/243LU875E5.groups.com.apple.podcasts/Documents/MTLibrary.sqlite",
    "/private/var/mobile/Library/Preferences/com.apple.mobiletimerd.plist",
    "/private/var/mobile/Library/Shortcuts/Shortcuts.sqlite",
    "/private/var/mobile/Library/Application Support/CloudDocs/session/db/client.db",
    "/private/var/mobile/Library/PersonalizationPortrait/PPSQLDatabase.db",
    "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.Maps/Maps/MapsSync_0.0.1",
    "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.weather/Library/Preferences/group.com.apple.weather.plist",
    "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile/places.db",
    // An Android phone's (the Android catalogue).
    "/Dump/data/system/packages.xml",
    "/Dump/data/misc/wifi/WifiConfigStore.xml",
    "/Dump/data/misc/bluedroid/bt_config.conf",
    "/Dump/data/system_ce/0/accounts_ce.db",
    "/Dump/data/data/com.android.providers.calendar/databases/calendar.db",
    "/Dump/data/data/com.android.providers.downloads/databases/downloads.db",
    "/Dump/data/data/com.android.providers.media/databases/external.db",
    "/Dump/data/system/users/0.xml",
    "/Dump/data/system/users/0/runtime-permissions.xml",
    "/Dump/data/system/dropbox/SYSTEM_BOOT@1700000000000.txt",
    "/Dump/data/data/com.android.vending/databases/localappstate.db",
    "/Dump/data/data/com.google.android.keep/databases/keep.db",
    "/Dump/data/system/usagestats/0/daily/1700006400000",
    "/Dump/data/system_ce/0/usagestats/daily/1699000000000",
    "/Dump/data/misc_de/0/apexdata/com.android.permission/runtime-permissions.xml",
    "/Dump/data/data/com.google.android.gms/databases/odlh-storage.db",
    // What says how its battery was.
    "/Dump/data/system/battery-history/1.bin",
    "/Dump/data/system/batterystats-checkin.bin",
    "/Dump/data/system/batterystats.bin",
    "/Dump/data/log/batterystats/newbatterystats250101120000",
    "/Dump/data/data/com.sec.android.sdhms/databases/sec_batterystats_history",
    "/Dump/data/data/com.google.android.apps.turbo/databases/turbo.db",
    "/Dump/data/user_de/0/com.android.settings/databases/battery-usage-db-v10",
    "/Dump/data/log/dubai/dubai.db",
    "/Dump/data/user_de/0/com.huawei.systemmanager/files/smart_charge/base/power.db",
    "/Dump/data/user_de/0/com.huawei.systemmanager/databases/smartpowerprovider.db",
    "/Dump/splash2/charge_monitor/chargeReport-E000000000-2026-03-01-07-00-00",
    "/Dump/data/data/com.samsung.android.networkdiagnostic/databases/NetworkDiagnostic_Database_Secure",
    // What an extraction keeps of the phone's secrets: Cellebrite's (Android, iPhone), GrayKey's, a backup's.
    "/extra/Secrets/secrets.json",
    "/extra/KeychainDump/backup_keychain_v2.plist",
    "/_GrayKey/00008020-000000000000002E_keychain.plist",
    "/_Backup/keychain-backup (decrypted).json",
    "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/{B}.xml",
    "/ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x/Report.wer",
    "/ProgramData/Microsoft/Windows Defender/Support/MPLog-20231114-231500.log",
    "/ProgramData/Microsoft/Network/Downloader/qmgr.db",
    "/Users/u/Documents/Default.rdp",
    "/Windows/System32/wbem/Repository/INDEX.BTR",
    "/Users/u/AppData/Local/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D",
    "/Users/u/AppData/Local/Microsoft/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28/66055E7A1DCEE3A7B770DE38CC320C49CD196075.vcrd",
    "/$MFT",
    "/Users/u/Library/Safari/History.db",
    "/Volumes/private/var/mobile/Library/Safari/BrowserState.db",
    "/Volumes/private/var/mobile/Containers/Data/Application/com.opera.OperaTouch/Library/Application Support/Opera_Touch.sqlite",
    "/Volumes/private/var/mobile/Library/Safari/SafariTabs.db",
    "/Volumes/private/var/mobile/Library/Safari/Bookmarks.db",
    "/Users/u/Library/Safari/Downloads.plist",
    "/Users/u/Library/Safari/LastSession.plist",
    "/Users/u/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
    "/Windows/appcompat/pca/PcaGeneralDb0.txt",
    "/Windows/appcompat/pca/PcaAppLaunchDic.txt",
    "/Windows/Prefetch/X.EXE-12345678.pf",
    "/Users/u/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1.automaticDestinations-ms",
    "/Users/u/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/1.customDestinations-ms",
    "/Windows/System32/Tasks/T",
    "/Windows/Tasks/t.job",
    "/Users/u/AppData/Local/ConnectedDevicesPlatform/x/ActivitiesCache.db",
    "/Windows/System32/winevt/Logs/x.evtx",
    "/Windows/System32/config/AppEvent.Evt",
    "/Users/u/AppData/Roaming/Microsoft/Windows/Recent/x.lnk",
    "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$I1A2B3C.txt",
    "/RECYCLER/S-1-5-21-1-2-3-1003/INFO2",
    "/Users/u/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    "/Windows/INF/setupapi.dev.log",
    "/Users/u/.ssh/known_hosts",
    "/Users/u/.ssh/id_ed25519",
    "/$Extend/$UsnJrnl/:$J",
    "/$LogFile",
    "/Users/u/Downloads/x.pdf/:Zone.Identifier",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/History",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Network/Cookies",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Preferences",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Secure Preferences",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Local State",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Top Sites",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Shortcuts",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Favicons",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/favicons.sqlite",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Network Action Predictor",
    "/Users/u/Library/Safari/TopSites.plist",
    "/Users/u/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
    "/Library/Receipts/InstallHistory.plist",
    "/Users/u/.zsh_history",
    "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
    "/Library/Preferences/com.apple.Bluetooth.plist",
    "/Library/Preferences/com.apple.TimeMachine.plist",
    "/Library/Preferences/com.apple.loginwindow.plist",
    "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
    "/private/var/db/dslocal/nodes/Default/users/u.plist",
    "/Users/u/Library/Application Support/Knowledge/knowledgeC.db",
    "/Users/u/Library/Preferences/com.apple.dock.plist",
    "/Users/u/Library/Preferences/com.apple.finder.plist",
    "/Users/u/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
    "/Applications/Safari.app/Contents/Info.plist",
    "/Users/u/Library/LaunchAgents/x.plist",
    "/Users/u/Library/Messages/chat.db",
    "/Users/u/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
    "/Users/u/Library/Application Support/AddressBook/AddressBook-v22.abcddb",
    "/Users/u/Library/Calendars/Calendar Cache",
    "/Users/u/Library/Application Support/CallHistoryDB/CallHistory.storedata",
    "/private/var/mobile/Library/Voicemail/voicemail.db",
    "/private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db",
    "/private/var/db/biome/streams/restricted/Device.ScreenLocked/local/1",
    "/private/var/db/biome/streams/restricted/Device.ScreenLocked/local/tombstone/1",
    "/private/var/db/biome/streams/restricted/Device.Display.Backlight/local/1",
    "/private/var/db/biome/streams/restricted/Device.BootSession/local/1",
    "/private/var/db/biome/streams/restricted/Device.Power.BatteryLevel/local/1",
    "/private/var/db/biome/streams/restricted/Device.Power.PluggedIn/local/1",
    "/private/var/db/biome/streams/restricted/Device.Power.PluggedIn/local/tombstone/1",
    "/private/var/db/biome/streams/restricted/_DKEvent.Device.BatteryPercentage/local/1",
    "/private/var/db/biome/streams/restricted/_DKEvent.Device.IsPluggedIn/local/1",
    "/private/var/db/diagnostics/timesync/000000000000000a.timesync",
    "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile/loginsPerField.db",
    "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile/window-data/window-1",
    "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile/tab-session-data/tab-1",
    "/Users/u/Library/Group Containers/group.com.apple.FaceTime/com.apple.facetimemessagestored/Data Store/FaceTimeMessageStore-local.sqlitedb",
    "/Users/u/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts.v3",
    "/Users/u/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
    "/Users/u/Library/Keychains/login.keychain-db",
    "/Library/Application Support/com.apple.TCC/TCC.db",
    "/private/var/networkd/netusage.sqlite",
    "/private/var/folders/21/x/C/com.apple.QuickLook.thumbnailcache/index.sqlite",
    "/Users/u/Library/Saved Application State/x.savedState/windows.plist",
    "/Users/u/Library/Preferences/org.videolan.vlc.plist",
    "/System/Library/CoreServices/SystemVersion.plist",
    "/Users/u/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
    "/Users/u/Pictures/Photos Library.photoslibrary/database/photos.db",
    "/Users/u/Library/Reminders/Container_v1/Stores/Data-local.sqlite",
    "/Users/u/Library/Preferences/com.apple.iPod.plist",
    "/Users/u/Library/Application Support/MobileSync/Backup/0bb10c29/Info.plist",
    "/private/var/db/receipts/com.apple.pkg.InstallOS.plist",
    "/.fseventsd/00000000000a1b2c",
    "/Users/u/Documents/.DS_Store",
    "/private/var/db/powerlog/Library/BatteryLife/CurrentPowerlog.PLSQL",
    "/Library/Preferences/SystemConfiguration/preferences.plist",
    "/private/var/db/dhcpclient/leases/en0-1,02:00:00:00:00:07",
    "/Users/u/Library/Safari/CloudTabs.db",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Web Data",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Login Data",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Bookmarks",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Extensions/abc/1.0_0/manifest.json",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/cookies.sqlite",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/formhistory.sqlite",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/logins.json",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/extensions.json",
    "/Users/u/AppData/Local/Google/Chrome/User Data/Default/Sessions/Session_13344473600000000",
    "/Users/u/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/sessionstore-backups/recovery.jsonlz4",
    "/Windows/System32/sru/SRUDB.dat",
    "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
    "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db",
    "/Windows/System32/config/SYSTEM",
    "/Windows/System32/config/SOFTWARE",
    "/Windows/System32/config/SAM",
    "/Users/u/NTUSER.DAT",
    "/Users/u/AppData/Local/Microsoft/Windows/UsrClass.dat",
    "/Windows/AppCompat/Programs/Amcache.hve",
    "/Users/u/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db",
    "/Windows/SoftwareDistribution/DataStore/DataStore.edb",
    "/Users/u/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
    "/Users/u/Local Settings/History/History.IE5/index.dat",
    "/Users/u/AppData/Local/Packages/Microsoft.Windows.Cortana_x/LocalState/DeviceSearchCache/AppCache1.txt",
    "/Users/u/AppData/Local/Packages/Microsoft.Windows.Cortana_x/AppData/Indexed DB/IndexedDB.edb",
    "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/x.lnk",
];

fn all_readers(bytes: &[u8], name: &str) {
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes.to_vec()));
    let step = |what: &str| {
        CASE.with(|c| {
            let mut c = c.borrow_mut();
            let base = c.split(" @").next().unwrap_or("").to_string();
            *c = format!("{base} @{what}");
        })
    };
    step("typeid");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        forensics_core::typeid::identify(name, &bytes[..bytes.len().min(8192)])
    }));
    step("viewer");
    let reg = forensics_core::viewer::ViewerRegistry::with_defaults();
    for page in [0, 1] {
        let _ = reg.render(
            &src,
            name,
            &forensics_core::viewer::ViewOptions {
                page,
                ..Default::default()
            },
        );
    }
    let _ = reg.picture(&src, name);
    step("embedded");
    if let Ok(Ok(Some(fs))) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        forensics_core::filesystem::embedded::open(src.clone(), Some(name))
    })) {
        let mut budget = 200;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walk(fs.as_ref(), "/", 0, &mut budget)
        }));
    }
    step("archive");
    if let Ok(Ok(Some(fs))) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        forensics_core::filesystem::archive::open(src.clone(), Some(name))
    })) {
        let mut budget = 200;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walk(fs.as_ref(), "/", 0, &mut budget)
        }));
    }
    step("filesystem");
    if let Ok(Ok(Some(fs))) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        forensics_core::filesystem::FileSystemRegistry::with_defaults().mount(src.clone())
    })) {
        let mut budget = 200;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walk(fs.as_ref(), "/", 0, &mut budget);
            let _ = fs.info();
        }));
    }
    let lower = name.to_ascii_lowercase();
    if [".vhd", ".vhdx", ".vmdk", ".qcow2", ".vdi", ".e01"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        step("vdisk");
        let dir = std::env::temp_dir().join(format!(
            "fuzz-vdisk-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(name);
        if std::fs::write(&path, bytes).is_ok() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let disk: Option<Arc<dyn DataSource>> = if lower.ends_with(".e01") {
                    forensics_core::datasource::ewf_image::EwfDataSource::open(&path)
                        .ok()
                        .map(|d| Arc::new(d) as Arc<dyn DataSource>)
                } else {
                    forensics_core::datasource::vdisk::open(&path)
                        .ok()
                        .flatten()
                        .map(|d| Arc::new(d) as Arc<dyn DataSource>)
                };
                if let Some(disk) = disk {
                    let len = disk.len();
                    for at in [0, len / 2, len.saturating_sub(4096)] {
                        let _ = disk.read_range(at..at + 65536);
                    }
                    if let Ok(Some((_, parts))) =
                        forensics_core::partition::PartitionSchemeRegistry::with_defaults()
                            .identify(disk.as_ref())
                    {
                        for p in parts.iter().take(4) {
                            let view: Arc<dyn DataSource> = Arc::new(
                                forensics_core::datasource::partition_view::PartitionViewSource::new(
                                    disk.clone(),
                                    p.start,
                                    p.size,
                                    "p".into(),
                                ),
                            );
                            if let Ok(Some(fs)) =
                                forensics_core::filesystem::FileSystemRegistry::with_defaults()
                                    .mount(view)
                            {
                                let mut budget = 100;
                                walk(fs.as_ref(), "/", 0, &mut budget);
                            }
                        }
                    }
                }
            }));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    step("lvm");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(pv) = forensics_core::lvm::read_pv(src.as_ref(), 0) {
            for lv in pv.logical_volumes().into_iter().take(4) {
                if let Ok(lvs) =
                    forensics_core::lvm::LvSource::new(src.clone(), 0, &lv.uuid, lv.name.clone())
                {
                    let lvs: Arc<dyn DataSource> = Arc::new(lvs);
                    let _ = lvs.read_range(0..65536);
                    if let Ok(Some(fs)) =
                        forensics_core::filesystem::FileSystemRegistry::with_defaults().mount(lvs)
                    {
                        let mut budget = 100;
                        walk(fs.as_ref(), "/", 0, &mut budget);
                    }
                }
            }
        }
    }));
    step("partition");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        forensics_core::partition::PartitionSchemeRegistry::with_defaults().identify(src.as_ref())
    }));
    step("artifacts");
    let wanted: HashSet<&str> = forensics_core::artifacts::CATALOG
        .iter()
        .filter(|d| d.implemented)
        .map(|d| d.id)
        .collect();
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    for p in ROLE_PATHS {
        let Some(role) = forensics_core::artifacts::classify(p) else {
            continue;
        };
        step(&format!("artifact {role:?}"));
        let input = forensics_core::artifacts::Input {
            path: p,
            source: src.clone(),
            sibling: &none,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            forensics_core::artifacts::read(
                role,
                &input,
                &wanted,
                &forensics_core::artifacts::EventFilter::default(),
            )
        }));
    }
    step("indexeddb value");
    let _ = std::panic::catch_unwind(|| {
        forensics_core::indexeddb::wrapped_value(bytes);
        forensics_core::indexeddb::key_text(bytes);
        forensics_core::http_cache::chromium_response(bytes);
    });
    step("android messengers");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        use forensics_core::messenger::{android_messages, whatsapp_android};
        let own = whatsapp_android::own_from_me_file(bytes);
        if let Ok(db) = forensics_core::sqlite::Database::open(src.clone(), None) {
            let _ = whatsapp_android::check_layout(&db);
            let _ = whatsapp_android::read(&db, Some(&db), own);
            let files = [android_messages::PartFile {
                path: "/d/app_parts/PART_1700000000000".into(),
                size: bytes.len() as u64,
            }];
            let _ = android_messages::read_with_parts(&db, &files);
        }
    }));
    step("airbnb, facebook messenger");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        use forensics_core::messenger::{airbnb, facebook};
        if let Ok(db) = forensics_core::sqlite::Database::open(src.clone(), None) {
            let _ = airbnb::read(&db, "/a/com.airbnb.app/user_1_messaging_core.sqlite3");
            let _ = facebook::read(&db);
        }
        let _ = forensics_core::messenger::discord::read([bytes.to_vec()]);
    }));
    step("slack, teams, zoom, firefox clone, sqlite pages");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        use forensics_core::indexeddb::{structured_clone, v8};
        use forensics_core::messenger::{slack, teams, zoom};
        // A Chromium blob (Blink's version tag, V8), a Firefox clone (Snappy's framing,
        // then a structured clone), a raw clone.
        let states: Vec<_> = [slack::snapshot(bytes), structured_clone::parse(bytes)]
            .into_iter()
            .chain([structured_clone::unsnappy(bytes).and_then(|b| structured_clone::parse(&b))])
            .chain([v8::parse(bytes)])
            .flatten()
            .collect();
        let _ = slack::read(&states);
        let _ = slack::downloads(bytes);
        for key in [
            "https://ca.slack-edge.com/T1-U2-abc-72",
            "1/0/https://files.slack.com/files-tmb/T1-F1-e/x.jpg",
        ] {
            let _ = (slack::image_url(key), slack::file_thumb_id(key));
        }
        let idb = forensics_core::indexeddb::IndexedDb::new(Default::default());
        let _ = teams::read(&idb);
        let _ = teams::installed(
            "/Users/a/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/Settings/settings.dat",
        );
        if let Ok(db) = forensics_core::sqlite::Database::open(src.clone(), None) {
            // Firefox's IndexedDB table, a Zoom meeting database read as if it were open.
            let _ = slack::firefox_states(&db, &|_| Some(bytes.to_vec()));
            let _ = zoom::read(
                &db,
                Some(&db),
                &["11111111-2222-5333-8444-555555555555".to_string()],
            );
            // The pages of a database taken one by one, as a log or a journal gives them.
            let size = db.page_size();
            for (i, page) in bytes.chunks_exact(size.max(512)).take(64).enumerate() {
                let n = i as u32 + 1;
                let _ = db.page_kind(page, n);
                let _ = db.leaf_cells(page, n);
                if let Ok(Some(t)) = db
                    .table("sqlite_master")
                    .or_else(|_| db.objects().map(|o| o.into_iter().next()))
                {
                    let _ = db.carve_cells(page, n, &t);
                }
            }
        }
        // SQLCipher with a passphrase, of any page size.
        for size in [512usize, 1024, 4096, 1000] {
            let _ = forensics_core::sqlite::cipher::Cipher::open_passphrase(
                src.as_ref(),
                b"passphrase",
                2,
                size,
            );
        }
    }));
    step("evt/evtx/ese/hive");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(h) = forensics_core::registry::Hive::open(src.as_ref()) {
            if let Some(root) = h.root() {
                for k in h.subkeys(&root).iter().take(50) {
                    let _ = h.values(k);
                    let _ = h.subkeys(k);
                }
            }
        }
    }));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(db) = forensics_core::ese::Database::open(src.clone()) {
            for t in db.tables().iter().take(20) {
                let mut n = 0;
                let _ = db.scan(t, &mut |_| {
                    n += 1;
                    n < 2000
                });
            }
        }
    }));
}

#[test]
#[ignore]
fn fuzz_every_reader() {
    let Ok(dirs) = std::env::var("FUZZ_DIRS") else {
        return;
    };
    let n: u64 = std::env::var("FUZZ_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let out = std::path::PathBuf::from(std::env::var("FUZZ_OUT").unwrap_or_else(|_| ".".into()));
    let only: Option<String> = std::env::var("FUZZ_ONLY").ok();
    let max_bytes: u64 = std::env::var("FUZZ_MAX_MB")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(8)
        << 20;
    record_panics();
    let mut files = Vec::new();
    for d in dirs.split(':') {
        let mut stack = vec![std::path::PathBuf::from(d)];
        while let Some(p) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&p) else {
                continue;
            };
            for e in rd.flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                } else if e
                    .metadata()
                    .map(|m| m.len() > 0 && m.len() <= max_bytes)
                    .unwrap_or(false)
                {
                    files.push(path);
                }
            }
        }
    }
    files.sort();
    let progress = out.join("fuzz-progress.txt");
    let mut hangs = Vec::new();
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if only.as_deref().is_some_and(|o| !name.contains(o)) {
            continue;
        }
        let orig = std::fs::read(f).unwrap();
        for seed in 0..=n {
            let bytes = if seed == 0 {
                orig.clone()
            } else {
                mutate(&orig, seed)
            };
            let case = format!("{} seed {seed}", f.display());
            std::fs::write(&progress, &case).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let name2 = name.clone();
            let case2 = case.clone();
            std::thread::Builder::new()
                .stack_size(
                    std::env::var("FUZZ_STACK")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(64 << 20),
                )
                .spawn(move || {
                    CASE.with(|c| *c.borrow_mut() = case2);
                    all_readers(&bytes, &name2);
                    let _ = tx.send(());
                })
                .unwrap();
            if rx.recv_timeout(Duration::from_secs(20)).is_err() {
                hangs.push(case.clone());
                println!("HANG {case}");
            }
        }
    }
    let p = PANICS.get().unwrap().lock().unwrap();
    let mut report = format!("{} files, {} mutations each\n", files.len(), n);
    for (loc, (count, example)) in p.iter() {
        report.push_str(&format!("PANIC {loc} x{count}: {example}\n"));
    }
    for h in &hangs {
        report.push_str(&format!("HANG {h}\n"));
    }
    std::fs::write(out.join("fuzz-report.txt"), &report).unwrap();
    println!("{report}");
    // The lock released first: the assertion's panic goes through the hook,
    // which takes it (held, the process hung instead of failing).
    let clean = p.is_empty() && hangs.is_empty();
    drop(p);
    assert!(clean, "{report}");
}
