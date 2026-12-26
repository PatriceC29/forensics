use super::*;

fn located(path: &str) -> Option<(Role, String, String, String)> {
    crate::mail::locate(path).map(|l| (l.role, l.profile_root, l.server_dir, l.folder))
}

#[test]
fn a_files_place_in_the_store_is_read_from_its_path() {
    let p = "C:\\Users\\Ann\\AppData\\Roaming\\Thunderbird\\Profiles\\ab12cd34.default-release";
    assert_eq!(
        located(&format!("{p}\\prefs.js")),
        Some((
            Role::Settings,
            format!("/{}", p.replace('\\', "/")),
            String::new(),
            String::new()
        ))
    );
    let (role, root, server, folder) = located(&format!(
        "{p}\\ImapMail\\imap.example.org\\Archives.sbd\\2025"
    ))
    .unwrap();
    assert_eq!(role, Role::Mailbox);
    assert!(root.ends_with("ab12cd34.default-release"));
    assert_eq!(
        (server.as_str(), folder.as_str()),
        ("imap.example.org", "Archives/2025")
    );
    // What sits beside a mailbox is not one.
    for name in [
        "Archives.sbd",
        "msgFilterRules.dat",
        "filterlog.html",
        "Trash.sbd.copy0",
        "INBOX.copy1",
    ] {
        assert_eq!(
            located(&format!("{p}/Mail/Local Folders/{name}")),
            None,
            "{name}"
        );
    }
    // A folder's `.msf` index proves the folder exists (an IMAP folder not
    // downloaded has nothing else), nested like its mailbox.
    let (role, _, server, folder) = located(&format!(
        "{p}/ImapMail/imap.example.org/Archives.sbd/2019.msf"
    ))
    .unwrap();
    assert_eq!(role, Role::FolderIndex);
    assert_eq!(
        (server.as_str(), folder.as_str()),
        ("imap.example.org", "Archives/2019")
    );
    // A profile copied out under any name is told by its `prefs.js`.
    let renamed = [
        "/Messagerie/prefs.js",
        "/Messagerie/Mail/Local Folders/Inbox",
    ];
    assert_eq!(crate::mail::locate(renamed[1]).map(|l| l.role), None);
    let roots = crate::mail::profile_roots(renamed);
    assert_eq!(roots, ["/Messagerie".to_string()].into());
    assert_eq!(
        crate::mail::locate_in(renamed[0], &roots).map(|l| l.role),
        Some(Role::Settings)
    );
    let l = crate::mail::locate_in(renamed[1], &roots).unwrap();
    assert_eq!(
        (l.role, l.profile_root.as_str(), l.server_dir.as_str()),
        (Role::Mailbox, "/Messagerie", "Local Folders")
    );
    // `Feeds.sbd` beside `Feeds`: the same account, not a second one.
    let (_, _, server, folder) = located(&format!("{p}/Mail/Feeds.sbd/Backup.msf")).unwrap();
    assert_eq!((server.as_str(), folder.as_str()), ("Feeds", "Backup"));
    // The profile folder added as the source itself: its files sit at `/`.
    let at_root = [
        "/prefs.js",
        "/Mail/Local Folders/Inbox",
        "/ImapMail/imap.x.org/INBOX.msf",
    ];
    let roots = crate::mail::profile_roots(at_root);
    assert_eq!(roots, ["/".to_string()].into());
    for (path, role) in at_root
        .iter()
        .zip([Role::Settings, Role::Mailbox, Role::FolderIndex])
    {
        let l = crate::mail::locate_in(path, &roots).unwrap();
        assert_eq!((l.role, l.profile_root.as_str()), (role, "/"), "{path}");
    }
    // A directory that isn't a `.sbd` container breaks the chain.
    assert_eq!(located(&format!("{p}/Mail/Local Folders/Misc/Inbox")), None);
    // Maildir: the message files of cur/ and new/.
    let (role, _, server, folder) = located(&format!(
        "{p}/Mail/pop.example.org/Inbox/cur/1700000000.M1.host"
    ))
    .unwrap();
    assert_eq!(role, Role::MaildirMessage);
    assert_eq!(
        (server.as_str(), folder.as_str()),
        ("pop.example.org", "Inbox")
    );
    assert_eq!(
        located(&format!("{p}/Mail/pop.example.org/Inbox/tmp/x")),
        None
    );
    // Linux, snap, and a Mail folder that is not Thunderbird's.
    assert!(located("/home/ann/.thunderbird/x1y2z3w4.default/Mail/Local Folders/Inbox").is_some());
    assert!(
        located("/home/ann/snap/thunderbird/common/.thunderbird/q1.default/ImapMail/h/INBOX")
            .is_some()
    );
    assert_eq!(located("/Users/ann/Library/Mail/V10/Inbox"), None);
    assert_eq!(located("/home/ann/Mail/Local Folders/Inbox"), None);
    assert_eq!(
        located("/home/ann/.thunderbird/profiles.ini").map(|l| l.0),
        Some(Role::ProfileList)
    );
}

const PREFS: &str = r#"
// Mozilla User Preferences
user_pref("mail.accountmanager.accounts", "account1,account2");
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account2.server", "server2");
user_pref("mail.identity.id1.fullName", "Ann Example \u00e9");
user_pref("mail.identity.id1.useremail", "ann@example.org");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.server.server1.directory-rel", "[ProfD]ImapMail/imap.example.org");
user_pref("mail.server.server1.hostname", "imap.example.org");
user_pref("mail.server.server1.name", "Ann (work)");
user_pref("mail.server.server1.port", 993);
user_pref("mail.server.server1.socketType", 3);
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.userName", "ann");
user_pref("mail.server.server2.directory", "C:\\Users\\Ann\\AppData\\Roaming\\Thunderbird\\Profiles\\x.default\\Mail\\Local Folders");
user_pref("mail.server.server2.type", "none");
user_pref("mail.server.server2.storeContractID", "@mozilla.org/msgstore/maildirstore;1");
user_pref("mail.smtpserver.smtp1.hostname", "smtp.example.org");
user_pref("mail.smtpserver.smtp1.port", 587);
user_pref("mailnews.default_sort_order", 1);
"#;

#[test]
fn accounts_come_from_the_preferences() {
    let prefs = parse_prefs(PREFS);
    assert_eq!(prefs["mail.server.server1.port"], "993");
    assert_eq!(prefs["mail.identity.id1.fullName"], "Ann Example é");
    let a = accounts(&prefs);
    assert_eq!(a.len(), 2);
    let imap = &a[0];
    assert_eq!(
        (
            imap.name.as_str(),
            imap.kind.as_str(),
            imap.hostname.as_str(),
            imap.port
        ),
        ("Ann (work)", "imap", "imap.example.org", Some(993))
    );
    assert_eq!(imap.server_dir, "imap.example.org");
    assert_eq!(
        (imap.security.as_str(), imap.store.as_str()),
        ("ssl", "mbox")
    );
    assert_eq!(imap.identities[0].email, "ann@example.org");
    assert_eq!(imap.identities[0].smtp, "smtp.example.org:587");
    // The absolute directory of another machine still names the folder.
    let local = &a[1];
    assert_eq!(local.server_dir, "Local Folders");
    assert_eq!(local.store, "maildir");
    assert_eq!(imap.settings["userName"], "ann");
}

#[test]
fn profiles_ini_lists_the_profiles() {
    let ini = "[General]\nStartWithLastProfile=1\n\n[Profile1]\nName=default\nIsRelative=1\nPath=Profiles/aaaa1111.default\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles\\bbbb2222.default-release\nDefault=1\n";
    let p = parse_profiles_ini(ini);
    assert_eq!(p.len(), 2);
    assert_eq!(p[1].name, "default-release");
    assert_eq!(p[1].path, "Profiles/bbbb2222.default-release");
    assert!(p[1].is_default && !p[0].is_default);
}

#[test]
fn flags_and_special_folders() {
    use flags::*;
    assert_eq!(names(0x0009), ["read", "expunged"]);
    assert!(is_deleted(0x0008) && is_deleted(IMAP_DELETED) && !is_deleted(READ | MARKED));
    assert_eq!(special_folder("Envoyés"), Some("sent"));
    assert_eq!(special_folder("Inbox"), Some("inbox"));
    assert_eq!(special_folder("Projects"), None);
}

#[test]
fn saved_logins_and_outgoing_servers_are_read() {
    let l = parse_logins(
        r#"{"logins":[{"hostname":"imap://imap.x.org","encryptedUsername":"AA","timeCreated":1700000000000,
        "timeLastUsed":1700003600000,"timePasswordChanged":0,"timesUsed":12},{"hostname":"smtp://smtp.x.org"}]}"#,
    );
    assert_eq!(l.len(), 2);
    assert_eq!(l[0].hostname, "imap://imap.x.org");
    assert_eq!(l[0].created.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(l[0].last_used.as_deref(), Some("2023-11-14 23:13:20"));
    assert_eq!(
        (l[0].password_changed.clone(), l[0].times_used),
        (None, Some(12))
    );
    assert!(parse_logins("not json").is_empty());
    // An identity without an outgoing server uses the default one.
    let prefs = parse_prefs(
        r#"user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.server.server1.hostname", "imap.x.org");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.smtp.defaultserver", "smtp1");
user_pref("mail.smtpserver.smtp1.hostname", "smtp.x.org");
user_pref("mail.smtpserver.smtp1.port", 587);
user_pref("mail.smtpserver.smtp1.username", "ann");
"#,
    );
    let a = &accounts(&prefs)[0];
    let i = &a.identities[0];
    assert_eq!(i.smtp, "smtp.x.org:587");
    assert_eq!(
        i.smtp_settings.get("username").map(String::as_str),
        Some("ann")
    );
}

#[test]
fn the_calendar_databases_are_found_and_say_which_copy_they_are() {
    let p = "/home/marc/.thunderbird/abcd1234.default";
    for (file, copy) in [
        ("calendar-data/local.sqlite", "local"),
        ("calendar-data/cache.sqlite", "cache"),
        ("calendar-data/deleted.sqlite", "deleted"),
        ("calendar-data/backup/local.v22.sqlite", "backup"),
        ("calendar-data/backup/cache.v21.sqlite", "backup"),
    ] {
        let (role, root, _, folder) =
            located(&format!("{p}/{file}")).unwrap_or_else(|| panic!("{file}"));
        assert_eq!(role, Role::Calendar, "{file}");
        assert_eq!(root, p);
        assert_eq!(folder, copy, "{file}");
    }
    // Other databases of the profile, and the calendar elsewhere, are not.
    for file in [
        "places.sqlite",
        "calendar-data/other.sqlite",
        "calendar-data/deep/er/local.sqlite",
        "calendar-data/local.sqlite-wal",
    ] {
        assert!(located(&format!("{p}/{file}")).is_none(), "{file}");
    }
    assert!(located("/home/marc/Documents/calendar-data/local.sqlite").is_none());
    // A profile copied out of its place: the folder above says Thunderbird.
    let (role, root, _, copy) =
        located("/Users/a/Documents/Test_Thunderbird/Messagerie/calendar-data/deleted.sqlite")
            .unwrap();
    assert_eq!((role, copy.as_str()), (Role::Calendar, "deleted"));
    assert!(root.ends_with("/Test_Thunderbird/Messagerie"));
}

#[test]
fn the_openpgp_keyrings_of_a_profile_are_found() {
    let p = "/home/marc/.thunderbird/abcd1234.default";
    for (file, kind) in [
        ("secring.gpg", "secret"),
        ("secring.gpg.old", "secret"),
        ("pubring.gpg", "public"),
        ("pubring.gpg.old", "public"),
    ] {
        let (role, root, _, folder) =
            located(&format!("{p}/{file}")).unwrap_or_else(|| panic!("{file}"));
        assert_eq!((role, folder.as_str()), (Role::PgpKeys, kind), "{file}");
        assert_eq!(root, p);
    }
    // GnuPG's own folder is no Thunderbird profile.
    assert!(located("/home/marc/.gnupg/pubring.gpg").is_none());
}

/// A Firefox profile is named and filled like a Thunderbird one
/// (`ab12cd34.default-release`, `prefs.js`, `logins.json`, `key4.db`): its files
/// are not mail artefacts. Thunderbird's own, and a copy no path marks, are.
#[test]
fn another_mozilla_browsers_profile_is_not_a_mail_profile() {
    let firefox = [
        "C:/Users/Ann/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd34.default-release",
        "/home/ann/.mozilla/firefox/ab12cd34.default",
        "/Users/ann/Library/Application Support/Firefox/Profiles/ab12cd34.default",
        "/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default",
        "/Users/ann/AppData/Roaming/Waterfox/Profiles/ab12cd34.default",
    ];
    for profile in firefox {
        let roots = crate::mail::profile_roots([format!("{profile}/prefs.js").as_str()]);
        for file in [
            "prefs.js",
            "logins.json",
            "key4.db",
            "key3.db",
            "signons.sqlite",
        ] {
            assert_eq!(
                crate::mail::locate_in(&format!("{profile}/{file}"), &roots).map(|l| l.role),
                None,
                "{profile}/{file}"
            );
        }
    }
    // The same files under Thunderbird's folder are read, and a path that says
    // both keeps Thunderbird.
    for profile in [
        "C:/Users/Ann/AppData/Roaming/Thunderbird/Profiles/ab12cd34.default-release",
        "/home/ann/.thunderbird/ab12cd34.default",
        "/home/ann/.mozilla/thunderbird/ab12cd34.default",
    ] {
        assert_eq!(
            crate::mail::locate(&format!("{profile}/logins.json")).map(|l| l.role),
            Some(Role::Logins),
            "{profile}"
        );
    }
    // A profile with no marker in its path is a candidate (its prefs decide).
    assert_eq!(
        crate::mail::locate("/ab12cd34.default/key4.db").map(|l| l.role),
        Some(Role::KeyDb)
    );
    let firefox_prefs = "user_pref(\"browser.startup.homepage\", \"about:home\");\nuser_pref(\"network.cookie.cookieBehavior\", 1);";
    let mail_prefs = "user_pref(\"mail.account.account1.server\", \"server1\");\nuser_pref(\"browser.display.use_system_colors\", true);";
    assert!(prefs_are_a_browsers(firefox_prefs));
    assert!(!prefs_are_a_browsers(mail_prefs));
    assert!(!prefs_are_a_browsers("user_pref(\"network.x\", 1);"));
}
