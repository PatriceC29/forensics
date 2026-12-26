use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

fn rows_of(kind: Kind, path: &str, bytes: &[u8]) -> Vec<NewArtifact> {
    rows_with(kind, path, bytes, &[])
}

/// `beside`: the files of the same folder, by name.
fn rows_with(kind: Kind, path: &str, bytes: &[u8], beside: &[(&str, &str)]) -> Vec<NewArtifact> {
    let siblings: Vec<(String, Vec<u8>)> = beside
        .iter()
        .map(|(n, c)| (n.to_string(), c.as_bytes().to_vec()))
        .collect();
    let find = move |name: &str| -> Option<Arc<dyn DataSource>> {
        siblings
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| Arc::new(BytesSource::new(c.clone())) as Arc<dyn DataSource>)
    };
    let input = Input {
        path,
        source: Arc::new(BytesSource::new(bytes.to_vec())),
        sibling: &find,
    };
    read(kind, &input).unwrap()
}

fn text<'a>(a: &'a NewArtifact, k: &str) -> Option<&'a str> {
    a.data.get(k).and_then(|v| v.as_str())
}

#[test]
fn files_are_told_by_their_place_and_before_macos() {
    use super::super::{classify, Role};
    let linux = |p: &str| matches!(classify(p), Some(Role::Linux(k)) if Some(k) == identify(p));
    for p in [
        "/etc/passwd",
        "/var/lib/dpkg/status",
        "/var/log/auth.log.2.gz",
        "/var/log/apt/history.log",
        "/home/marc/.bash_history",
        "/root/.bash_history",
        "/home/marc/.local/share/recently-used.xbel.AB12CD",
        "/home/marc/.local/share/Trash/info/a.txt.trashinfo",
        "/etc/NetworkManager/system-connections/Freebox",
        "/etc/cron.d/anacron",
        "/var/spool/cron/crontabs/marc",
        "/var/log/wtmp.1",
    ] {
        assert!(linux(p), "{p}");
    }
    // macOS keeps its own: the same shell file under /Users.
    assert!(matches!(
        classify("/Users/ann/.zsh_history"),
        Some(Role::Macos(_))
    ));
    assert_eq!(identify("/etc/cron.d/.placeholder"), None);
    assert_eq!(identify("/home/marc/notes.txt"), None);
}

#[test]
fn accounts_gather_the_password_and_the_groups() {
    let passwd =
        "root:x:0:0:root:/root:/bin/bash\nmarc:x:1000:1000:Marc D,,,:/home/marc:/bin/bash\nbad\n";
    let shadow = "root:!:18000:0:99999:7:::\nmarc:$6$salt$hash:18500:0:99999:7:::19000:\n";
    let group = "root:x:0:\nadm:x:4:marc\nmarc:x:1000:\n";
    let rows = rows_with(
        Kind::Accounts,
        "/etc/passwd",
        passwd.as_bytes(),
        &[("shadow", shadow), ("group", group)],
    );
    assert_eq!(rows.len(), 2);
    let marc = &rows[1];
    assert_eq!(text(marc, "username"), Some("marc"));
    assert_eq!(text(marc, "full_name"), Some("Marc D"));
    assert_eq!(text(marc, "groups"), Some("marc, adm"));
    assert_eq!(text(marc, "password_state"), Some("set"));
    assert_eq!(text(marc, "password_algorithm"), Some("SHA-512"));
    assert_eq!(text(marc, "password_hash"), Some("$6$salt$hash"));
    assert_eq!(text(marc, "password_changed"), Some("2020-08-26 00:00:00"));
    assert_eq!(
        text(&rows[0], "password_state"),
        Some("locked, no password")
    );
    // Without shadow, the account is listed all the same.
    let alone = rows_of(Kind::Accounts, "/etc/passwd", passwd.as_bytes());
    assert_eq!(alone.len(), 2);
    assert_eq!(text(&alone[1], "password_state"), None);
}

#[test]
fn packages_keep_the_state_and_what_is_left_of_a_removed_one() {
    let status = "Package: foo\nStatus: install ok installed\nInstalled-Size: 120\nMaintainer: A <a@x>\nArchitecture: amd64\nVersion: 1.2-3\nDescription: A tool\n It does things.\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 0.1\n\n";
    let rows = rows_of(Kind::Packages, "/var/lib/dpkg/status", status.as_bytes());
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "package"), Some("foo"));
    assert_eq!(text(&rows[0], "status"), Some("installed"));
    assert_eq!(rows[0].data["installed_size_kb"], 120);
    assert_eq!(text(&rows[0], "description"), Some("A tool"));
    assert_eq!(text(&rows[1], "status"), Some("config-files"));
}

#[test]
fn package_logs_give_the_commands_and_the_actions() {
    let dpkg = "2021-03-04 10:11:12 install foo:amd64 <none> 1.0\n2021-03-04 10:11:13 status installed foo:amd64 1.0\n2021-03-05 08:00:00 upgrade foo:amd64 1.0 1.1\n";
    let rows = rows_of(Kind::PackageLog, "/var/log/dpkg.log", dpkg.as_bytes());
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "action"), Some("install"));
    assert_eq!(text(&rows[0], "old_version"), None);
    assert_eq!(text(&rows[1], "old_version"), Some("1.0"));
    assert_eq!(text(&rows[1], "package_version"), Some("1.1"));
    let apt = "Start-Date: 2021-03-04  10:11:12\nCommandline: apt install foo\nRequested-By: marc (1000)\nInstall: foo:amd64 (1.0), bar:amd64 (2, automatic)\nEnd-Date: 2021-03-04  10:11:20\n\nStart-Date: 2021-03-06  09:00:00\nCommandline: apt remove foo\nRemove: foo:amd64 (1.0)\nEnd-Date: 2021-03-06  09:00:05\n";
    let rows = rows_of(Kind::PackageLog, "/var/log/apt/history.log", apt.as_bytes());
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "command"), Some("apt install foo"));
    assert_eq!(text(&rows[0], "requested_by"), Some("marc (1000)"));
    assert_eq!(rows[0].occurred.as_deref(), Some("2021-03-04 10:11:12"));
    assert!(text(&rows[0], "packages").unwrap().contains("bar:amd64"));
    assert_eq!(text(&rows[1], "action"), Some("remove"));
    // ISO times west of Greenwich (a negative offset, no fraction) are read too.
    let pacman = "[2024-10-24T14:47:16-0500] [ALPM] installed foo (1.0-1)\n[2024-10-24T14:47:17+0200] [ALPM] upgraded bar (1.0-1 -> 1.1-1)\n";
    let rows = rows_of(Kind::PackageLog, "/var/log/pacman.log", pacman.as_bytes());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].occurred.as_deref(), Some("2024-10-24 14:47:16"));
    assert_eq!(rows[1].occurred.as_deref(), Some("2024-10-24 14:47:17"));
}

#[test]
fn an_apk_database_with_a_damaged_byte_is_read_not_panicked_on() {
    // `\xff` reads as U+FFFD (three bytes): a key that is no ASCII letter.
    let installed = b"P:busybox\nV:1.36.1-r2\nA:x86_64\n\n\xff:junk\nP:zlib\nV:1.3\nA:x86_64\n\n";
    let rows = rows_of(Kind::Packages, "/lib/apk/db/installed", installed);
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "package"), Some("busybox"));
    assert_eq!(text(&rows[1], "package"), Some("zlib"));
    assert_eq!(text(&rows[1], "architecture"), Some("x86_64"));
}

#[test]
fn a_network_connection_gives_its_ssid_and_pass_phrase() {
    let nm = "[connection]\nid=Freebox\nuuid=abc\ntype=802-11-wireless\ntimestamp=1600000000\n\n[802-11-wireless]\nssid=Freebox-000001\nmac-address=AA:BB:CC:DD:EE:FF\n\n[802-11-wireless-security]\nkey-mgmt=wpa-psk\npsk=secret phrase\n\n[ipv4]\nmethod=auto\n";
    let rows = rows_of(
        Kind::Network,
        "/etc/NetworkManager/system-connections/Freebox",
        nm.as_bytes(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "ssid"), Some("Freebox-000001"));
    assert_eq!(text(&rows[0], "password"), Some("secret phrase"));
    assert_eq!(text(&rows[0], "security"), Some("wpa-psk"));
    assert_eq!(rows[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
}

#[test]
fn cron_jobs_with_and_without_a_user_field() {
    let system = "SHELL=/bin/sh\n# m h dom mon dow user command\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n@reboot root /usr/bin/x\n";
    let rows = rows_of(Kind::Cron, "/etc/crontab", system.as_bytes());
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "user"), Some("root"));
    assert_eq!(
        text(&rows[0], "command"),
        Some("cd / && run-parts --report /etc/cron.hourly")
    );
    assert_eq!(text(&rows[1], "schedule"), Some("@reboot"));
    let user = "*/5 * * * * /home/marc/backup.sh\n";
    let rows = rows_of(Kind::Cron, "/var/spool/cron/crontabs/marc", user.as_bytes());
    assert_eq!(text(&rows[0], "user"), Some("marc"));
    assert_eq!(text(&rows[0], "command"), Some("/home/marc/backup.sh"));
}

fn utmp_record(
    kind: i16,
    pid: i32,
    line: &str,
    user: &str,
    host: &str,
    secs: i32,
    addr: [u32; 4],
) -> Vec<u8> {
    let mut r = vec![0u8; 384];
    r[0..2].copy_from_slice(&kind.to_le_bytes());
    r[4..8].copy_from_slice(&pid.to_le_bytes());
    r[8..8 + line.len()].copy_from_slice(line.as_bytes());
    r[44..44 + user.len()].copy_from_slice(user.as_bytes());
    r[76..76 + host.len()].copy_from_slice(host.as_bytes());
    r[340..344].copy_from_slice(&secs.to_le_bytes());
    for (i, w) in addr.iter().enumerate() {
        r[348 + i * 4..352 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    r
}

#[test]
fn wtmp_btmp_and_lastlog_are_read_as_the_c_library_writes_them() {
    let mut wtmp = utmp_record(2, 0, "~", "reboot", "5.4.0", 1_600_000_000, [0; 4]);
    wtmp.extend(utmp_record(
        7,
        1234,
        "pts/0",
        "marc",
        "10.0.0.5",
        1_600_000_100,
        [0x0500_000A, 0, 0, 0],
    ));
    wtmp.extend(utmp_record(8, 1234, "pts/0", "", "", 1_600_000_200, [0; 4]));
    wtmp.extend(utmp_record(99, 0, "", "", "", 1, [0; 4]));
    let rows = rows_of(Kind::Logins, "/var/log/wtmp", &wtmp);
    let records: Vec<_> = rows.iter().map(|r| text(r, "record").unwrap()).collect();
    assert_eq!(records, ["boot", "login", "logout"]);
    assert_eq!(text(&rows[1], "username"), Some("marc"));
    assert_eq!(text(&rows[1], "address"), Some("10.0.0.5"));
    assert_eq!(text(&rows[1], "terminal"), Some("pts/0"));
    assert_eq!(rows[1].occurred.as_deref(), Some("2020-09-13 12:28:20"));
    let btmp = utmp_record(
        6,
        5,
        "ssh:notty",
        "admin",
        "1.2.3.4",
        1_600_000_000,
        [0x0403_0201, 0, 0, 0],
    );
    let rows = rows_of(Kind::Logins, "/var/log/btmp", &btmp);
    assert_eq!(text(&rows[0], "record"), Some("failed login"));
    assert_eq!(text(&rows[0], "address"), Some("1.2.3.4"));
    // lastlog: 292 bytes per user id, the second one logged in.
    let mut last = vec![0u8; 292 * 2];
    last[292..296].copy_from_slice(&1_600_000_000u32.to_le_bytes());
    last[296..301].copy_from_slice(b"tty7\0");
    let rows = rows_of(Kind::Logins, "/var/log/lastlog", &last);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["uid"], 1);
}

#[test]
fn syslog_lines_get_their_year_from_the_last_write() {
    // A log written until 2021-01-10: December lines are 2020's.
    let log = "Dec 30 23:59:59 pc sshd[1]: Accepted password for marc from 10.0.0.2 port 22 ssh2\nJan  2 08:00:00 pc sudo:    marc : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update\nJan  9 09:00:00 pc CRON[2]: pam_unix(cron:session): session opened for user root by (uid=0)\n";
    let bytes = log.as_bytes().to_vec();
    let meta_source = Arc::new(BytesSource::new(bytes.clone()));
    // The file's last write comes with its source, as the volume's files have it.
    struct Dated(Arc<BytesSource>);
    impl DataSource for Dated {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(&self, o: u64, b: &mut [u8]) -> std::io::Result<usize> {
            self.0.read_at(o, b)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            &META
        }
    }
    static META: std::sync::LazyLock<crate::datasource::SourceMetadata> =
        std::sync::LazyLock::new(|| {
            let mut m = crate::datasource::SourceMetadata {
                display_name: "auth.log".into(),
                backend_kind: crate::datasource::BackendKind::FsFile,
                origin_path: None,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            };
            m.platform_attributes
                .insert("modified".into(), "2021-01-10 12:00:00".into());
            m
        });
    let none = |_: &str| None;
    let input = Input {
        path: "/var/log/auth.log",
        source: Arc::new(Dated(meta_source)),
        sibling: &none,
    };
    let rows = read(Kind::Auth, &input).unwrap();
    assert_eq!(rows.len(), 2, "the cron session is the system's routine");
    assert_eq!(rows[0].occurred.as_deref(), Some("2020-12-30 23:59:59"));
    assert_eq!(text(&rows[0], "event"), Some("ssh login"));
    assert_eq!(text(&rows[0], "username"), Some("marc"));
    assert_eq!(text(&rows[0], "source_address"), Some("10.0.0.2"));
    assert_eq!(rows[1].occurred.as_deref(), Some("2021-01-02 08:00:00"));
    assert_eq!(text(&rows[1], "event"), Some("sudo command"));
    assert_eq!(text(&rows[1], "username"), Some("marc"));
    // ... and with ISO timestamps no year is needed.
    let iso = "2022-05-06T07:08:09.123456+02:00 pc sshd[3]: Failed password for invalid user bob from 8.8.8.8 port 1 ssh2\n";
    let rows = rows_of(Kind::Auth, "/var/log/auth.log", iso.as_bytes());
    assert_eq!(rows[0].occurred.as_deref(), Some("2022-05-06 07:08:09"));
    assert_eq!(text(&rows[0], "event"), Some("ssh failure"));
    assert_eq!(text(&rows[0], "username"), Some("bob"));
}

#[test]
fn a_usb_device_gets_the_lines_the_kernel_wrote_about_it() {
    let log = "\
Mar  4 10:00:00 pc kernel: [  100.1] usb 1-1: new high-speed USB device number 5 using xhci_hcd\n\
Mar  4 10:00:00 pc kernel: [  100.2] usb 1-1: New USB device found, idVendor=0781, idProduct=5567\n\
Mar  4 10:00:00 pc kernel: [  100.3] usb 1-1: Product: Cruzer Blade\n\
Mar  4 10:00:00 pc kernel: [  100.4] usb 1-1: Manufacturer: SanDisk\n\
Mar  4 10:00:00 pc kernel: [  100.5] usb 1-1: SerialNumber: 4C530001\n\
Mar  4 10:05:00 pc kernel: [  400.5] usb 1-1: USB disconnect, device number 5\n";
    // Without a last-write date the time is unknown, not made up.
    let rows = rows_of(Kind::Usb, "/var/log/kern.log", log.as_bytes());
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "vendor_id"), Some("0781"));
    assert_eq!(text(&rows[0], "product"), Some("Cruzer Blade"));
    assert_eq!(text(&rows[0], "vendor_name"), Some("SanDisk"));
    assert_eq!(text(&rows[0], "serial"), Some("4C530001"));
    assert_eq!(rows[0].occurred, None);
}

#[test]
fn shell_histories_in_three_dialects() {
    let bash = "ls\n#1600000000\nsudo apt update\n";
    let rows = rows_of(
        Kind::ShellHistory,
        "/home/marc/.bash_history",
        bash.as_bytes(),
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].occurred, None);
    assert_eq!(text(&rows[1], "command"), Some("sudo apt update"));
    assert_eq!(rows[1].occurred.as_deref(), Some("2020-09-13 12:26:40"));
    let zsh = ": 1600000000:0;git status\n";
    let rows = rows_of(
        Kind::ShellHistory,
        "/home/marc/.zsh_history",
        zsh.as_bytes(),
    );
    assert_eq!(text(&rows[0], "shell"), Some("zsh"));
    assert_eq!(text(&rows[0], "command"), Some("git status"));
    let fish = "- cmd: ls -la\n  when: 1600000000\n- cmd: exit\n";
    let rows = rows_of(
        Kind::ShellHistory,
        "/home/marc/.local/share/fish/fish_history",
        fish.as_bytes(),
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
}

#[test]
fn recent_files_and_the_trash() {
    let xbel = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbel version="1.0" xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks" xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info">
  <bookmark href="file:///home/marc/Mes%20documents/a.pdf" added="2021-03-04T10:00:00Z" modified="2021-03-04T10:00:00Z" visited="2021-03-04T10:00:00Z">
    <info><metadata owner="http://freedesktop.org">
      <mime:mime-type type="application/pdf"/>
      <bookmark:applications><bookmark:application name="Evince" exec="'evince %u'" modified="2021-03-05T11:00:00Z" count="3"/></bookmark:applications>
    </metadata></info>
  </bookmark>
</xbel>"#;
    let rows = rows_of(
        Kind::RecentFiles,
        "/home/marc/.local/share/recently-used.xbel",
        xbel.as_bytes(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(
        text(&rows[0], "opened_path"),
        Some("/home/marc/Mes documents/a.pdf")
    );
    assert_eq!(text(&rows[0], "application"), Some("Evince"));
    assert_eq!(text(&rows[0], "mime_type"), Some("application/pdf"));
    assert_eq!(rows[0].data["count"], 3);
    assert_eq!(rows[0].occurred.as_deref(), Some("2021-03-05 11:00:00"));
    let info = "[Trash Info]\nPath=/home/marc/Mes%20documents/secret.txt\nDeletionDate=2021-03-04T10:11:12\n";
    let rows = rows_of(
        Kind::Trash,
        "/home/marc/.local/share/Trash/info/secret.txt.trashinfo",
        info.as_bytes(),
    );
    assert_eq!(
        text(&rows[0], "original_path"),
        Some("/home/marc/Mes documents/secret.txt")
    );
    assert_eq!(text(&rows[0], "deleted_local"), Some("2021-03-04 10:11:12"));
    assert_eq!(text(&rows[0], "trashed_as"), Some("secret.txt"));
}

#[test]
fn system_facts() {
    let rows = rows_of(
        Kind::System,
        "/etc/os-release",
        b"NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 16.04.7 LTS\"\nVERSION_CODENAME=xenial\nHOME_URL=x\n",
    );
    let items: Vec<_> = rows.iter().map(|r| text(r, "item").unwrap()).collect();
    assert_eq!(items, ["PRETTY_NAME", "VERSION_CODENAME"]);
    assert_eq!(text(&rows[0], "value"), Some("Ubuntu 16.04.7 LTS"));
    let rows = rows_of(Kind::System, "/etc/hostname", b"marc-pc\n");
    assert_eq!(text(&rows[0], "value"), Some("marc-pc"));
}

#[test]
fn damaged_files_never_panic() {
    for kind in [
        Kind::System,
        Kind::Accounts,
        Kind::Packages,
        Kind::PackageLog,
        Kind::Network,
        Kind::Cron,
        Kind::Logins,
        Kind::Auth,
        Kind::Usb,
        Kind::ShellHistory,
        Kind::RecentFiles,
        Kind::Trash,
        Kind::Thumbnails,
    ] {
        for size in [0usize, 1, 7, 383, 384, 385, 4096] {
            for seed in 0..8u8 {
                let bytes: Vec<u8> = (0..size)
                    .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
                    .collect();
                let _ = rows_of(kind, "/var/log/wtmp", &bytes);
                let _ = rows_of(kind, "/var/log/dpkg.log", &bytes);
                let _ = rows_of(kind, "/var/log/apt/history.log", &bytes);
            }
        }
    }
}

#[test]
fn timers_enabled_links_and_masked_units_are_startup_rows() {
    use super::super::{classify, Role};
    let timer = b"[Unit]\nDescription=Daily clean\n[Timer]\nOnCalendar=daily\nOnBootSec=15min\nPersistent=true\n";
    let path = "/etc/systemd/system/clean.timer";
    assert!(matches!(classify(path), Some(Role::Linux(Kind::Startup))));
    let r = rows_of(Kind::Startup, path, timer);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].data["type"], "systemd timer");
    assert_eq!(r[0].data["command"], "clean.service");
    let schedule = r[0].data["schedule"].as_str().unwrap();
    assert!(schedule.contains("OnCalendar=daily") && schedule.contains("OnBootSec=15min"));

    // `systemctl enable`: a link in a `.wants` folder; its text is the unit.
    let link = "/etc/systemd/system/multi-user.target.wants/backdoor.service";
    assert!(matches!(classify(link), Some(Role::Linux(Kind::Startup))));
    let r = rows_of(Kind::Startup, link, b"/etc/systemd/system/backdoor.service");
    assert_eq!(r[0].data["type"], "systemd unit enabled");
    assert_eq!(r[0].data["command"], "/etc/systemd/system/backdoor.service");
    assert_eq!(r[0].data["description"], "enabled for multi-user.target");

    // A user's unit enabled, a unit masked.
    let r = rows_of(
        Kind::Startup,
        "/home/a/.config/systemd/user/default.target.wants/x.service",
        b"/home/a/.config/systemd/user/x.service",
    );
    assert_eq!(r[0].data["type"], "systemd unit enabled (user)");
    let r = rows_of(
        Kind::Startup,
        "/etc/systemd/system/apt-daily.service",
        b"/dev/null",
    );
    assert_eq!(r[0].data["type"], "systemd unit masked");
    // A timer without [Timer] gives nothing.
    assert!(rows_of(Kind::Startup, path, b"hello").is_empty());
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = (data.len() as u32).to_be_bytes().to_vec();
    c.extend_from_slice(kind);
    c.extend_from_slice(data);
    c.extend_from_slice(&[0, 0, 0, 0]); // the checksum is not read
    c
}

fn thumbnail_png(text: &[(&str, &str)]) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = 128u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&96u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    b.extend(png_chunk(b"IHDR", &ihdr));
    for (k, v) in text {
        let mut d = k.as_bytes().to_vec();
        d.push(0);
        d.extend_from_slice(v.as_bytes());
        b.extend(png_chunk(b"tEXt", &d));
    }
    b.extend(png_chunk(b"IDAT", &[1, 2, 3]));
    b.extend(png_chunk(b"IEND", &[]));
    b
}

#[test]
fn a_thumbnail_names_the_file_it_showed() {
    use super::super::{classify, Role};
    let path = "/home/anna/.cache/thumbnails/large/0123456789abcdef.png";
    assert!(matches!(
        classify(path),
        Some(Role::Linux(Kind::Thumbnails))
    ));
    assert!(classify("/home/anna/Pictures/photo.png").is_none());
    let png = thumbnail_png(&[
        (
            "Thumb::URI",
            "file:///home/anna/Pictures/holiday%20photo.jpg",
        ),
        ("Thumb::MTime", "1600000000"),
        ("Thumb::Size", "123456"),
        ("Thumb::Mimetype", "image/jpeg"),
        ("Software", "GNOME::ThumbnailFactory"),
    ]);
    let r = rows_of(Kind::Thumbnails, path, &png);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].data["source_path"],
        "/home/anna/Pictures/holiday photo.jpg"
    );
    assert_eq!(r[0].data["file_modified"], "2020-09-13 12:26:40");
    assert_eq!(r[0].data["source_size"], 123456);
    assert_eq!(r[0].data["thumbnail_kind"], "large");
    assert_eq!(r[0].data["dimensions"], "128 x 96");
    // A PNG without a Thumb::URI is just a picture.
    assert!(rows_of(Kind::Thumbnails, path, &thumbnail_png(&[])).is_empty());
    // Damaged: cut anywhere, never a panic.
    for n in 0..png.len() {
        let _ = rows_of(Kind::Thumbnails, path, &png[..n]);
    }
}

#[test]
fn wpa_supplicant_and_iwd_networks_give_their_keys() {
    use super::super::{classify, Role};
    let conf = "ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev\nupdate_config=1\n\
        network={\n    ssid=\"Home Wifi\"\n    psk=\"correct horse\"\n    key_mgmt=WPA-PSK\n    id_str=\"home\"\n}\n\
        # network={ ssid=\"commented\" }\n\
        network={\n    ssid=486f7473706f74\n    psk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n    disabled=1\n}\n\
        network={\n    ssid=\"Corp\"\n    key_mgmt=WPA-EAP\n    identity=\"anna\"\n    password=\"s3cret\"\n}\n";
    let path = "/etc/wpa_supplicant/wpa_supplicant.conf";
    assert!(matches!(classify(path), Some(Role::Linux(Kind::Network))));
    assert!(matches!(
        classify("/boot/wpa_supplicant.conf"),
        Some(Role::Linux(Kind::Network))
    ));
    let r = rows_of(Kind::Network, path, conf.as_bytes());
    assert_eq!(r.len(), 3);
    assert_eq!(r[0].data["connection"], "home");
    assert_eq!(r[0].data["ssid"], "Home Wifi");
    assert_eq!(r[0].data["password"], "correct horse");
    assert_eq!(r[1].data["ssid"], "Hotspot");
    assert!(!r[1].data.contains_key("password"));
    assert_eq!(r[1].data["derived_key"].as_str().unwrap().len(), 64);
    assert_eq!(r[1].data["autoconnect"], "no");
    assert_eq!(r[2].data["identity"], "anna");
    assert_eq!(r[2].data["password"], "s3cret");

    // What `wpa_passphrase` really writes: the pass phrase stays in a comment.
    let made = "network={\n\tssid=\"Maison WiFi\"\n\t#psk=\"un mot de passe\"\n\tpsk=937785f3413338f9d6d3e6911d548135cb879995413a12c6b8edee59c7a3190a\n}\n";
    let r = rows_of(Kind::Network, path, made.as_bytes());
    assert_eq!(r[0].data["password"], "un mot de passe");
    assert_eq!(r[0].data["derived_key"].as_str().unwrap().len(), 64);

    let iwd = "[Security]\nPreSharedKey=aa\nPassphrase=hunter2\n\n[Settings]\nAutoConnect=true\n";
    let path = "/var/lib/iwd/Cafe.psk";
    assert!(matches!(classify(path), Some(Role::Linux(Kind::Network))));
    let r = rows_of(Kind::Network, path, iwd.as_bytes());
    assert_eq!(r[0].data["ssid"], "Cafe");
    assert_eq!(r[0].data["password"], "hunter2");
    // An SSID that is not plain text is `=` and its hex.
    let r = rows_of(
        Kind::Network,
        "/var/lib/iwd/=486f7473706f74.psk",
        iwd.as_bytes(),
    );
    assert_eq!(r[0].data["ssid"], "Hotspot");
}

/// A real Linux image: `FORENSICS_LINUX_IMG=<image.E01>` (a bare ext4 volume).
/// Reads every Linux file under the usual folders through the same path the
/// treatment takes and prints what each kind gives.
#[test]
#[ignore]
fn real_linux_image() {
    use super::super::{classify, read as read_file, EventFilter, Role};
    use crate::datasource::ewf_image::EwfDataSource;
    use crate::filesystem::{FileSystem, FileSystemRegistry};
    let Ok(path) = std::env::var("FORENSICS_LINUX_IMG") else {
        return;
    };
    // An E01, or any virtual disk (qcow2, VMDK, VHD...).
    let image: Arc<dyn DataSource> = if path.to_lowercase().ends_with(".e01") {
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap())
    } else {
        Arc::from(
            crate::datasource::vdisk::open(std::path::Path::new(&path))
                .unwrap()
                .expect("not a virtual disk"),
        )
    };
    // A whole disk: the biggest partition a filesystem is found in (root, in
    // practice); a bare volume is mounted as it is.
    let volume: Arc<dyn DataSource> =
        match crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .ok()
            .flatten()
        {
            Some((scheme, parts)) => {
                for p in &parts {
                    let magic = image.read_range(p.start + 1080..p.start + 1082).ok();
                    println!(
                        "partition {:?} type {:?} start {} {} bytes {:?} ext magic {:02x?}",
                        p.name, p.partition_type, p.start, p.size, p.detected_filesystem, magic
                    );
                }
                println!("scheme {scheme}");
                // The biggest thing a filesystem is in: a partition, or a logical volume
                // of an LVM physical volume (not the swap).
                let mut best: Option<(u64, Arc<dyn DataSource>)> = None;
                for p in parts.iter().filter(|p| p.size > 0) {
                    let candidate: Vec<(u64, Arc<dyn DataSource>)> = if p
                        .detected_filesystem
                        .as_deref()
                        .is_some_and(|f| f.starts_with("ext") || f == "XFS" || f == "Btrfs")
                    {
                        vec![(
                            p.size,
                            Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                                Arc::clone(&image),
                                p.start,
                                p.size,
                                "root".into(),
                            )),
                        )]
                    } else if let Ok(pv) = crate::lvm::read_pv(image.as_ref(), p.start) {
                        pv.logical_volumes()
                            .into_iter()
                            .filter(|lv| !lv.name.contains("swap"))
                            .filter_map(|lv| {
                                println!("logical volume {} {} bytes", lv.name, lv.size_bytes);
                                let src = crate::lvm::LvSource::new(
                                    Arc::clone(&image),
                                    p.start,
                                    &lv.uuid,
                                    lv.name.clone(),
                                )
                                .ok()?;
                                Some((lv.size_bytes, Arc::new(src) as Arc<dyn DataSource>))
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    for (size, src) in candidate {
                        if best.as_ref().is_none_or(|(b, _)| size > *b) {
                            best = Some((size, src));
                        }
                    }
                }
                best.map_or_else(|| Arc::clone(&image), |b| b.1)
            }
            None => image,
        };
    let fs = FileSystemRegistry::with_defaults()
        .mount(volume)
        .unwrap()
        .unwrap();
    let mut files = Vec::new();
    fn walk(fs: &dyn FileSystem, dir: &str, depth: usize, out: &mut Vec<String>) {
        let Ok(entries) = fs.read_dir(dir) else {
            return;
        };
        for e in entries {
            if e.name == "." || e.name == ".." || e.virtual_file {
                continue;
            }
            let p = crate::filesystem::join_path(dir, &e.name);
            if e.is_dir {
                if depth < 12
                    && !p.starts_with("/proc")
                    && !p.starts_with("/sys")
                    && !p.starts_with("/usr")
                    && !p.starts_with("/lib")
                    && !p.starts_with("/snap")
                    && !p.starts_with("/dev")
                {
                    walk(fs, &p, depth + 1, out);
                }
            } else {
                out.push(p);
            }
        }
    }
    // A Btrfs volume with a `root` subvolume (Fedora) shows the system under it.
    let layout = fs.read_dir("/root/etc").is_ok();
    let prefixes: &[&str] = if layout { &["/root"] } else { &[""] };
    if layout {
        walk(fs.as_ref(), "/home", 0, &mut files);
    }
    for prefix in prefixes {
        for root in [
            "/etc",
            "/var/log",
            "/var/lib/dpkg",
            "/var/lib/rpm",
            "/usr/lib/sysimage/rpm",
            "/var/lib/dnf",
            "/var/lib/pacman/local",
            "/lib/apk/db",
            "/var/lib/NetworkManager",
            "/var/lib/dhcp",
            "/var/spool",
            "/home",
            "/root",
        ] {
            let root = format!("{prefix}{root}");
            walk(fs.as_ref(), &root, 0, &mut files);
        }
    }
    println!("{} files under the usual folders", files.len());
    let wanted: std::collections::HashSet<&str> = Kind::kinds_all().iter().copied().collect();
    let mut per_kind: std::collections::BTreeMap<String, (usize, usize, usize)> =
        Default::default();
    let mut shown: HashMap<String, usize> = HashMap::new();
    let mut flags: std::collections::BTreeMap<u32, usize> = Default::default();
    // What the other families would take among these files (the browsers', ssh...).
    let mut others: std::collections::BTreeMap<String, usize> = Default::default();
    for p in &files {
        match classify(p) {
            Some(Role::Linux(_)) | None => {}
            Some(role) => *others.entry(format!("{role:?}")).or_default() += 1,
        }
    }
    println!("other roles: {others:?}");
    for p in &files {
        let Some(Role::Linux(kind)) = classify(p) else {
            continue;
        };
        let Ok(source) = fs.open_file(p) else {
            continue;
        };
        let dir = p
            .rsplit_once('/')
            .map_or("/", |(d, _)| if d.is_empty() { "/" } else { d })
            .to_string();
        let find = |name: &str| -> Option<Arc<dyn DataSource>> {
            fs.open_file(&crate::filesystem::join_path(&dir, name))
                .ok()
                .map(Arc::from)
        };
        if kind == Kind::Journal {
            let mut head = [0u8; 16];
            let _ = source.read_at(0, &mut head);
            let incompatible = u32::from_le_bytes(head[12..16].try_into().unwrap());
            *flags.entry(incompatible).or_default() += 1;
        }
        let input = Input {
            path: p,
            source: Arc::from(source),
            sibling: &find,
        };
        let started = std::time::Instant::now();
        let rows = read_file(Role::Linux(kind), &input, &wanted, &EventFilter::default());
        let _ = started;
        let entry = per_kind.entry(format!("{kind:?}")).or_default();
        entry.0 += 1;
        match &rows {
            Ok(r) => {
                entry.1 += r.len();
                // `FORENSICS_LINUX_PACKAGES=<file>`: the packages read, to compare with the system's own list.
                if kind == Kind::Packages {
                    if let Ok(out) = std::env::var("FORENSICS_LINUX_PACKAGES") {
                        use std::io::Write;
                        let mut f = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(out)
                            .unwrap();
                        for a in r {
                            let get = |k: &str| {
                                a.data
                                    .get(k)
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string()
                            };
                            writeln!(
                                f,
                                "{}\t{}\t{}\t{}",
                                get("package"),
                                get("package_version"),
                                get("architecture"),
                                get("installed_at")
                            )
                            .unwrap();
                        }
                    }
                }
                let n = shown.entry(format!("{kind:?}")).or_default();
                if *n < 3 && !r.is_empty() {
                    *n += 1;
                    println!(
                        "--- {p}: {} rows; first {:?} {:?} {:?}",
                        r.len(),
                        r[0].occurred,
                        r[0].title,
                        r[0].data
                    );
                }
            }
            Err(e) => {
                entry.2 += 1;
                println!("ERROR {p}: {e}");
            }
        }
    }
    println!("journal incompatible flags: {flags:?}");
    for (k, (files, rows, errors)) in per_kind {
        println!("{k}: {files} files, {rows} rows, {errors} errors");
    }
}

/// A journal file with `entries` (realtime in microseconds, its `FIELD=value`
/// items), each value stored as `how` says: 0 plain, 2 LZ4.
fn journal(entries: &[(u64, &[&str])], how: u8, compact: bool) -> Vec<u8> {
    let mut f = vec![0u8; 240];
    f[0..8].copy_from_slice(b"LPKSHHRH");
    let incompatible: u32 = if compact { 16 } else { 0 } | if how == 2 { 2 } else { 0 };
    f[12..16].copy_from_slice(&incompatible.to_le_bytes());
    f[88..96].copy_from_slice(&240u64.to_le_bytes());
    let pad = |f: &mut Vec<u8>| {
        while !f.len().is_multiple_of(8) {
            f.push(0);
        }
    };
    let mut entry_objects = Vec::new();
    for (realtime, items) in entries {
        let mut offsets = Vec::new();
        for item in *items {
            let at = f.len() as u64;
            offsets.push(at);
            let payload: Vec<u8> = if how == 2 && item.len() > 8 {
                let mut p = (item.len() as u64).to_le_bytes().to_vec();
                p.extend(lz4_flex::block::compress(item.as_bytes()));
                p
            } else {
                item.as_bytes().to_vec()
            };
            let head = if compact { 72 } else { 64 };
            let size = head + payload.len();
            let mut o = vec![0u8; head];
            o[0] = 1;
            o[1] = if how == 2 && item.len() > 8 { 2 } else { 0 };
            o[8..16].copy_from_slice(&(size as u64).to_le_bytes());
            f.extend(o);
            f.extend(payload);
            pad(&mut f);
        }
        entry_objects.push((*realtime, offsets));
    }
    for (realtime, offsets) in entry_objects {
        let item = if compact { 4 } else { 16 };
        let size = 64 + offsets.len() * item;
        let mut o = vec![0u8; 64];
        o[0] = 3;
        o[8..16].copy_from_slice(&(size as u64).to_le_bytes());
        o[24..32].copy_from_slice(&realtime.to_le_bytes());
        for off in offsets {
            if compact {
                o.extend((off as u32).to_le_bytes());
            } else {
                o.extend(off.to_le_bytes());
                o.extend(0u64.to_le_bytes());
            }
        }
        f.extend(o);
        pad(&mut f);
    }
    f
}

#[test]
fn a_journal_gives_the_logins_and_the_usb_devices_whatever_its_storage() {
    let entries: &[(u64, &[&str])] = &[
        (
            1_600_000_000_000_000,
            &[
                "MESSAGE=Accepted password for marc from 10.0.0.2 port 22 ssh2",
                "SYSLOG_IDENTIFIER=sshd",
                "_TRANSPORT=syslog",
                "_HOSTNAME=pc",
            ],
        ),
        (
            1_600_000_100_000_000,
            &[
                "MESSAGE=nothing worth a row",
                "SYSLOG_IDENTIFIER=gnome-shell",
                "_TRANSPORT=journal",
            ],
        ),
        (
            1_600_000_200_000_000,
            &[
                "MESSAGE=usb 2-1: New USB device found, idVendor=0781, idProduct=5567",
                "_TRANSPORT=kernel",
                "SYSLOG_IDENTIFIER=kernel",
            ],
        ),
        (
            1_600_000_201_000_000,
            &[
                "MESSAGE=usb 2-1: Product: Cruzer Blade",
                "_TRANSPORT=kernel",
                "SYSLOG_IDENTIFIER=kernel",
            ],
        ),
        (
            1_600_000_300_000_000,
            &[
                "MESSAGE=Mounted /dev/sdb1 at /media/marc/KEY on behalf of uid 1000",
                "SYSLOG_IDENTIFIER=udisksd",
                "_TRANSPORT=journal",
            ],
        ),
    ];
    for (how, compact) in [(0u8, false), (2, false), (0, true), (2, true)] {
        let file = journal(entries, how, compact);
        let rows = rows_of(Kind::Journal, "/var/log/journal/abc/system.journal", &file);
        let kinds: Vec<_> = rows
            .iter()
            .map(|r| (r.kind.as_str(), text(r, "event").unwrap_or("")))
            .collect();
        assert_eq!(
            kinds,
            [
                ("linux.auth", "ssh login"),
                ("linux.usb", "device"),
                ("linux.usb", "volume")
            ],
            "storage {how}, compact {compact}"
        );
        assert_eq!(rows[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&rows[0], "username"), Some("marc"));
        assert_eq!(text(&rows[0], "source_address"), Some("10.0.0.2"));
        assert_eq!(text(&rows[1], "product"), Some("Cruzer Blade"));
        assert!(text(&rows[2], "details")
            .unwrap()
            .contains("/media/marc/KEY"));
        // A run that asks for the USB rows only does not get the logins.
        let input = Input {
            path: "/var/log/journal/abc/system.journal",
            source: Arc::new(BytesSource::new(file.clone())),
            sibling: &|_| None,
        };
        let usb_only = read_parts(Kind::Journal, &input, &["linux.usb"].into()).unwrap();
        assert!(usb_only.iter().all(|r| r.kind == "linux.usb"));
        assert_eq!(usb_only.len(), 2);
    }
}

#[test]
fn a_journal_cut_short_or_damaged_never_panics() {
    let good = journal(
        &[(
            1,
            &[
                "MESSAGE=Accepted password for a from 1.1.1.1 port 1",
                "SYSLOG_IDENTIFIER=sshd",
            ][..],
        )],
        2,
        false,
    );
    for cut in 0..good.len() {
        let _ = rows_of(
            Kind::Journal,
            "/var/log/journal/x/system.journal",
            &good[..cut],
        );
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0xFF;
        let _ = rows_of(Kind::Journal, "/var/log/journal/x/system.journal", &bad);
    }
}

fn sqlite(sql: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    std::fs::read(path).unwrap()
}

fn bencode_dict(pairs: &[(&str, String)]) -> String {
    let mut keys: Vec<_> = pairs.to_vec();
    keys.sort_by(|a, b| a.0.cmp(b.0));
    let body: String = keys
        .iter()
        .map(|(k, v)| format!("{}:{k}{v}", k.len()))
        .collect();
    format!("d{body}e")
}

fn bstr(s: &str) -> String {
    format!("{}:{s}", s.len())
}

#[test]
fn transmission_resume_and_torrent_files() {
    let resume = bencode_dict(&[
        ("name", bstr("Film.2021.mkv")),
        ("destination", bstr("/home/marc/Téléchargements")),
        ("added-date", "i1600000000e".into()),
        ("done-date", "i1600003000e".into()),
        ("activity-date", "i1600004000e".into()),
        ("downloaded", "i1000e".into()),
        ("uploaded", "i50e".into()),
        ("paused", "i0e".into()),
        ("progress", bencode_dict(&[("have", bstr("all"))])),
    ]);
    let rows = rows_of(
        Kind::Torrents,
        "/home/marc/.config/transmission/resume/x.resume",
        resume.as_bytes(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "torrent_name"), Some("Film.2021.mkv"));
    assert_eq!(text(&rows[0], "progress"), Some("complete"));
    assert_eq!(text(&rows[0], "added"), Some("2020-09-13 12:26:40"));
    assert_eq!(rows[0].data["downloaded_bytes"], 1000);
    // Not finished: the blocks held say how far.
    let partial = bencode_dict(&[
        ("name", bstr("Part.mkv")),
        ("added-date", "i1600000000e".into()),
        ("done-date", "i0e".into()),
        ("paused", "i1e".into()),
        ("progress", bencode_dict(&[("blocks", bstr("\u{f}\0\0\0"))])),
    ]);
    let rows = rows_of(
        Kind::Torrents,
        "/home/marc/.config/transmission/resume/y.resume",
        partial.as_bytes(),
    );
    assert_eq!(text(&rows[0], "paused"), Some("yes"));
    assert!(text(&rows[0], "progress").unwrap().starts_with("12.5 %"));
    // The torrent: size, trackers, and the hash of its `info`.
    let info = bencode_dict(&[
        ("length", "i2000e".into()),
        ("name", bstr("Film.2021.mkv")),
        ("piece length", "i4096e".into()),
    ]);
    let torrent = bencode_dict(&[
        ("announce", bstr("udp://t.example:80/announce")),
        (
            "announce-list",
            format!(
                "ll{}el{}ee",
                bstr("udp://t.example:80/announce"),
                bstr("udp://u.example:81")
            ),
        ),
        ("comment", bstr("from a site")),
        ("created by", bstr("mktorrent")),
        ("creation date", "i1600000000e".into()),
        ("info", info.clone()),
    ]);
    let rows = rows_of(
        Kind::Torrents,
        "/home/marc/.config/transmission/torrents/x.torrent",
        torrent.as_bytes(),
    );
    assert_eq!(rows[0].data["torrent_size"], 2000);
    assert_eq!(
        text(&rows[0], "trackers"),
        Some("udp://t.example:80/announce\nudp://u.example:81")
    );
    assert_eq!(text(&rows[0], "created_by"), Some("mktorrent"));
    use sha1::{Digest, Sha1};
    let expected: String = Sha1::digest(info.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(text(&rows[0], "info_hash"), Some(expected.as_str()));
    // Hostile bencode: nesting, lengths, cut.
    for bad in [
        "l".repeat(1000),
        "d1:a".into(),
        "i99999999999999999999e".into(),
        "9999999999:x".into(),
        torrent[..40].to_string(),
    ] {
        let _ = rows_of(
            Kind::Torrents,
            "/home/marc/.config/transmission/resume/z.resume",
            bad.as_bytes(),
        );
        let _ = rows_of(
            Kind::Torrents,
            "/home/marc/.config/transmission/torrents/z.torrent",
            bad.as_bytes(),
        );
    }
}

#[test]
fn zeitgeist_and_kde_activity_give_the_files_programs_touched() {
    let db = sqlite(
        "CREATE TABLE uri (id INTEGER PRIMARY KEY, value TEXT);
         CREATE TABLE interpretation (id INTEGER PRIMARY KEY, value TEXT);
         CREATE TABLE actor (id INTEGER PRIMARY KEY, value TEXT);
         CREATE TABLE mimetype (id INTEGER PRIMARY KEY, value TEXT);
         CREATE TABLE event (id INTEGER PRIMARY KEY, timestamp INTEGER, interpretation INTEGER, actor INTEGER,
            subj_id INTEGER, subj_id_current INTEGER, subj_origin INTEGER, subj_mimetype INTEGER);
         INSERT INTO uri VALUES (1, 'file:///home/marc/Mes%20documents/a.txt'), (2, 'file:///home/marc/.local/share/Trash/files/a.txt'), (3, 'file:///home/marc/Mes%20documents');
         INSERT INTO interpretation VALUES (1, 'http://www.zeitgeist-project.com/ontologies/2010/01/27/zg#MoveEvent');
         INSERT INTO actor VALUES (1, 'application://nautilus.desktop');
         INSERT INTO mimetype VALUES (1, 'text/plain');
         INSERT INTO event VALUES (1, 1600000000000, 1, 1, 1, 2, 3, 1);",
    );
    let rows = rows_of(
        Kind::FileActivity,
        "/home/marc/.local/share/zeitgeist/activity.sqlite",
        &db,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "event"), Some("move"));
    assert_eq!(
        text(&rows[0], "file_path"),
        Some("/home/marc/Mes documents/a.txt")
    );
    assert_eq!(
        text(&rows[0], "current_path"),
        Some("/home/marc/.local/share/Trash/files/a.txt")
    );
    assert_eq!(text(&rows[0], "application"), Some("nautilus"));
    assert_eq!(rows[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
    let kde = sqlite(
        "CREATE TABLE ResourceEvent (usedActivity TEXT, initiatingAgent TEXT, targettedResource TEXT, start INTEGER, end INTEGER);
         INSERT INTO ResourceEvent VALUES ('a', 'gwenview', '/home/marc/Desktop/x.jpg', 1600000000, 1600000022);",
    );
    let rows = rows_of(
        Kind::FileActivity,
        "/home/marc/.local/share/kactivitymanagerd/resources/database",
        &kde,
    );
    assert_eq!(text(&rows[0], "application"), Some("gwenview"));
    assert_eq!(rows[0].data["duration_s"], 22);
    assert_eq!(text(&rows[0], "event"), Some("opened"));
}

#[test]
fn a_cleaning_tools_choices_and_the_kde_recent_link() {
    let ini = "\u{feff}[bleachbit]\nshred = True\nversion = 4.0.0\n\n[list/shred_drives]\n0 = /home/marc/.cache\n\n[tree]\nbash.history = True\nfirefox.cache = False\nfirefox.passwords = True\n";
    let rows = rows_of(
        Kind::Cleaners,
        "/home/marc/.config/bleachbit/bleachbit.ini",
        ini.as_bytes(),
    );
    let options: Vec<_> = rows.iter().map(|r| text(r, "option").unwrap()).collect();
    assert_eq!(
        options,
        [
            "shred files",
            "/home/marc/.cache",
            "bash.history",
            "firefox.passwords"
        ]
    );
    assert_eq!(text(&rows[2], "cleaner"), Some("bash"));
    assert_eq!(text(&rows[0], "state"), Some("yes"));
    let link = "[Desktop Entry]\nIcon=image-jpeg\nName=a.jpg\nType=Link\nURL[$e]=file:///home/marc/Mes%20images/a.jpg\nX-KDE-LastOpenedWith=gimp\n";
    let rows = rows_of(
        Kind::RecentFiles,
        "/home/marc/.local/share/RecentDocuments/a.jpg.desktop",
        link.as_bytes(),
    );
    assert_eq!(
        text(&rows[0], "opened_path"),
        Some("/home/marc/Mes images/a.jpg")
    );
    assert_eq!(text(&rows[0], "application"), Some("gimp"));
}

#[test]
fn network_manager_remembers_connections_access_points_and_leases() {
    let ts = "[timestamps]\n00000001-0000-4000-8000-000000000001=1600000000\n00000002-0000-4000-8000-000000000002=0\n";
    let rows = rows_of(
        Kind::NetworkHistory,
        "/var/lib/NetworkManager/timestamps",
        ts.as_bytes(),
    );
    assert_eq!(rows.len(), 1, "a connection never used has no time");
    assert_eq!(rows[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
    assert_eq!(
        text(&rows[0], "connection_uuid"),
        Some("00000001-0000-4000-8000-000000000001")
    );
    let seen = "[seen-bssids]\n00000003-0000-4000-8000-000000000003=02:00:00:00:00:0A,AA:BB:CC:DD:EE:FF,\n";
    let rows = rows_of(
        Kind::NetworkHistory,
        "/var/lib/NetworkManager/seen-bssids",
        seen.as_bytes(),
    );
    let bssids: Vec<_> = rows.iter().map(|r| text(r, "bssid").unwrap()).collect();
    assert_eq!(bssids, ["02:00:00:00:00:0A", "AA:BB:CC:DD:EE:FF"]);
    let lease = "lease {\n  interface \"wlo1\";\n  fixed-address 172.20.10.4;\n  server-name \"iPhone\";\n  option routers 172.20.10.1;\n  option domain-name-servers 172.20.10.1;\n  option dhcp-server-identifier 172.20.10.1;\n  renew 6 2021/01/02 02:00:00;\n  expire 6 2021/01/02 14:00:00;\n}\nlease {\n  interface \"wlo1\";\n  fixed-address 172.20.10.5;\n}\n";
    let rows = rows_of(
        Kind::NetworkHistory,
        "/var/lib/NetworkManager/dhclient-00000004-0000-4000-8000-000000000004-wlo1.lease",
        lease.as_bytes(),
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].occurred.as_deref(), Some("2021-01-02 02:00:00"));
    assert_eq!(text(&rows[0], "lease_expires"), Some("2021-01-02 14:00:00"));
    assert_eq!(text(&rows[0], "lease_network"), Some("iPhone"));
    assert_eq!(
        text(&rows[0], "connection_uuid"),
        Some("00000004-0000-4000-8000-000000000004")
    );
    assert_eq!(text(&rows[0], "gateway"), Some("172.20.10.1"));
    // The IPv6 file holds a DUID, not a lease.
    let rows = rows_of(
        Kind::NetworkHistory,
        "/var/lib/NetworkManager/dhclient6-x.lease",
        b"default-duid \"\\000\";\n",
    );
    assert!(rows.is_empty());
}

#[test]
fn what_starts_by_itself() {
    let desktop =
        "[Desktop Entry]\nName=OpenPGP Applet\nExec=/usr/bin/openpgp-applet\nHidden=true\n";
    let rows = rows_of(
        Kind::Startup,
        "/home/marc/.config/autostart/openpgp-applet.desktop",
        desktop.as_bytes(),
    );
    assert_eq!(text(&rows[0], "type"), Some("user autostart"));
    assert_eq!(text(&rows[0], "command"), Some("/usr/bin/openpgp-applet"));
    assert_eq!(text(&rows[0], "disabled"), Some("yes"));
    let unit = "[Unit]\nDescription=Backdoor\n\n[Service]\nUser=root\nExecStart=/tmp/.x/run\n\n[Install]\nWantedBy=multi-user.target\n";
    let rows = rows_of(
        Kind::Startup,
        "/etc/systemd/system/backdoor.service",
        unit.as_bytes(),
    );
    assert_eq!(text(&rows[0], "type"), Some("systemd unit"));
    assert_eq!(text(&rows[0], "command"), Some("/tmp/.x/run"));
    assert_eq!(text(&rows[0], "user"), Some("root"));
    // A link to a package's unit has no body here.
    assert!(rows_of(
        Kind::Startup,
        "/etc/systemd/system/x.service",
        b"/lib/systemd/system/x.service"
    )
    .is_empty());
    let rc = "#!/bin/sh -e\n# comment\n/opt/agent --daemon &\nexit 0\n";
    let rows = rows_of(Kind::Startup, "/etc/rc.local", rc.as_bytes());
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "command"), Some("/opt/agent --daemon &"));
}

#[test]
fn ssh_files_of_a_linux_user_are_the_linux_treatments() {
    use super::super::{classify, Role};
    assert!(matches!(
        classify("/home/marc/.ssh/authorized_keys"),
        Some(Role::Linux(Kind::Ssh))
    ));
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMuJzoMiZHoBHULE4+Hx0jGGfoZVpnMq7VeXS6cXuEEp marc@pc\n";
    let rows = rows_of(Kind::Ssh, "/home/marc/.ssh/authorized_keys", key.as_bytes());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "linux.ssh");
    assert!(text(&rows[0], "fingerprint")
        .unwrap()
        .starts_with("SHA256:"));
}

/// `FORENSICS_JOURNAL=<file.journal>`: every message the reader finds, as
/// `realtime<TAB>program<TAB>message` (newlines and tabs escaped) to
/// `FORENSICS_JOURNAL_OUT`, to be compared with `journalctl --file ... -o json`
/// (`scripts/journal-compare.py`).
#[test]
#[ignore]
fn real_journal_file() {
    let Ok(path) = std::env::var("FORENSICS_JOURNAL") else {
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let all = super::journal::messages(&bytes, &|_| true);
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('\t', "\\t")
    };
    let mut lines: Vec<String> = all
        .iter()
        .map(|m| format!("{}\t{}\t{}", m.realtime, esc(&m.program), esc(&m.text)))
        .collect();
    lines.sort();
    println!("{} messages", lines.len());
    if let Ok(out) = std::env::var("FORENSICS_JOURNAL_OUT") {
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
    }
}

/// `FORENSICS_THUMBS=<a ~/.cache/thumbnails copy>`: what the reader finds in each
/// thumbnail, `kind/name<TAB>source path<TAB>source mtime<TAB>size<TAB>WxH`, sorted,
/// to `FORENSICS_THUMBS_OUT`; compare with `scripts/thumbnail-compare.py`.
#[test]
#[ignore]
fn real_linux_thumbnail_dir() {
    let Ok(dir) = std::env::var("FORENSICS_THUMBS") else {
        return;
    };
    let mut lines = Vec::new();
    for kind in std::fs::read_dir(&dir).unwrap().flatten() {
        if !kind.path().is_dir() {
            continue;
        }
        let k = kind.file_name().to_string_lossy().into_owned();
        let mut stack = vec![kind.path()];
        while let Some(d) = stack.pop() {
            for f in std::fs::read_dir(d).unwrap().flatten() {
                let p = f.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let name = p.strip_prefix(&dir).unwrap().to_string_lossy().into_owned();
                let virt = format!("/home/u/.cache/thumbnails/{name}");
                let bytes = std::fs::read(&p).unwrap();
                for r in rows_of(Kind::Thumbnails, &virt, &bytes) {
                    let g = |c: &str| {
                        r.data
                            .get(c)
                            .map(|v| v.to_string().trim_matches('"').to_string())
                            .unwrap_or_default()
                    };
                    lines.push(format!(
                        "{k}/{}\t{}\t{}\t{}\t{}",
                        p.file_name().unwrap().to_string_lossy(),
                        g("source_path"),
                        g("file_modified"),
                        g("source_size"),
                        g("dimensions")
                    ));
                }
            }
        }
    }
    lines.sort();
    println!("{} thumbnails", lines.len());
    if let Ok(out) = std::env::var("FORENSICS_THUMBS_OUT") {
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
    }
}

/// `FORENSICS_DOCKER=<a copy of /var/lib/docker with containers/ and image/>`: what the
/// reader finds in each container and image, as TSV to `FORENSICS_DOCKER_OUT`;
/// compare with `scripts/docker-compare.py` (against `docker inspect`).
#[test]
#[ignore]
fn real_linux_docker_dir() {
    let Ok(dir) = std::env::var("FORENSICS_DOCKER") else {
        return;
    };
    let root = std::path::PathBuf::from(&dir);
    let mut lines = Vec::new();
    let g = |r: &NewArtifact, c: &str| {
        r.data
            .get(c)
            .map(|v| match v.as_str() {
                Some(s) => s.replace('\n', "|"),
                None => v.to_string(),
            })
            .unwrap_or_default()
    };
    let mut files = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(d) = stack.pop() {
        for f in std::fs::read_dir(d).unwrap().flatten() {
            let p = f.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    for p in files {
        let virt = format!(
            "/var/lib/docker/{}",
            p.strip_prefix(&root).unwrap().to_string_lossy()
        );
        let Some(super::super::Role::Linux(kind)) = super::super::classify(&virt) else {
            continue;
        };
        if !matches!(kind, Kind::Docker | Kind::DockerImages | Kind::DockerLogs) {
            continue;
        }
        let base = root.clone();
        let here = p.parent().unwrap().to_path_buf();
        let find = move |name: &str| -> Option<Arc<dyn DataSource>> {
            let path = match name.strip_prefix("/var/lib/docker/") {
                Some(rest) => base.join(rest),
                None => here.join(name),
            };
            std::fs::read(path)
                .ok()
                .map(|b| Arc::new(BytesSource::new(b)) as Arc<dyn DataSource>)
        };
        let input = Input {
            path: &virt,
            source: Arc::new(BytesSource::new(std::fs::read(&p).unwrap())),
            sibling: &find,
        };
        for r in read(kind, &input).unwrap() {
            if kind == Kind::Docker {
                lines.push(format!(
                    "C\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    g(&r, "container"),
                    g(&r, "container_id"),
                    g(&r, "image"),
                    g(&r, "command"),
                    g(&r, "created"),
                    g(&r, "started_at"),
                    g(&r, "finished_at"),
                    g(&r, "status"),
                    g(&r, "user"),
                    g(&r, "password"),
                    g(&r, "ports"),
                    g(&r, "mounts"),
                    g(&r, "privileged")
                ));
            } else if kind == Kind::DockerLogs {
                lines.push(format!(
                    "L\t{}\t{}\t{}\t{}",
                    g(&r, "container"),
                    g(&r, "time"),
                    g(&r, "stream"),
                    g(&r, "message")
                ));
            } else {
                lines.push(format!(
                    "I\t{}\t{}\t{}\t{}",
                    g(&r, "image_id"),
                    g(&r, "tags"),
                    g(&r, "created"),
                    g(&r, "platform")
                ));
            }
        }
    }
    lines.sort();
    println!("{} rows", lines.len());
    if let Ok(out) = std::env::var("FORENSICS_DOCKER_OUT") {
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
    }
}

/// `FORENSICS_SNAP=<state.json>`: the snaps the reader finds, `name<TAB>version<TAB>status`
/// (to `FORENSICS_SNAP_OUT`), to compare with `snap list --all`.
#[test]
#[ignore]
fn real_snapd_state() {
    let Ok(path) = std::env::var("FORENSICS_SNAP") else {
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let mut lines: Vec<String> = rows_of(Kind::Snap, "/var/lib/snapd/state.json", &bytes)
        .iter()
        .filter(|r| r.kind == "linux.packages")
        .map(|r| {
            format!(
                "{}\t{}\t{}\t{}",
                r.data["package"].as_str().unwrap_or(""),
                r.data["package_version"].as_str().unwrap_or(""),
                r.data["status"].as_str().unwrap_or(""),
                r.data["installed_at"].as_str().unwrap_or("")
            )
        })
        .collect();
    lines.sort();
    println!("{} snaps", lines.len());
    if let Ok(out) = std::env::var("FORENSICS_SNAP_OUT") {
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
    }
}

/// A date with its offset gives the writer's wall clock and the instant in
/// UTC; `Z` gives only UTC (the machine's zone is not said); none, only the
/// local time. dnf writes UTC: its rows fill the UTC column, never `… LT`.
#[test]
fn a_logged_date_keeps_the_basis_it_states() {
    let s = |t: &str| super::stamp(t).unwrap();
    assert_eq!(
        s("2026-07-14T10:00:00+02:00"),
        super::Stamp {
            local: Some("2026-07-14 10:00:00".into()),
            utc: Some("2026-07-14 08:00:00".into())
        }
    );
    assert_eq!(
        s("2021-03-04T10:11:12+0100").utc.as_deref(),
        Some("2021-03-04 09:11:12")
    );
    assert_eq!(
        s("2026-07-14T10:00:00.123456Z"),
        super::Stamp {
            local: None,
            utc: Some("2026-07-14 10:00:00".into())
        }
    );
    assert_eq!(
        s("2026-07-14 10:00:00"),
        super::Stamp {
            local: Some("2026-07-14 10:00:00".into()),
            utc: None
        }
    );
    let rows = super::rpm::dnf_rpm_log(
        "2023-01-15T14:23:45+0000 SUBDEBUG Installed: vim-2:9.0-1.x86_64\n",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["time"], "2023-01-15 14:23:45");
    assert!(!rows[0].data.contains_key("time_local"));
}
