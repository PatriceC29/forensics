//! The machine's and the user's own settings: language and region, time zone,
//! keyboard and clock (`.GlobalPreferences.plist`, `com.apple.HIToolbox.plist`,
//! `com.apple.menuextra.clock.plist`, `com.apple.timezone.auto.plist`), the system updates (`com.apple.SoftwareUpdate.plist`) and
//! the first setup (`com.apple.SetupAssistant.plist`: when the account was made, the
//! system it began with, the panes seen). Each is a list of settings, the files'
//! own words kept where they say more than a translation would.

use super::*;

/// The scope of a settings file: the user's (under `/Users/`) or the system's.
fn scope_of(input: &Input) -> &'static str {
    if input
        .path
        .to_lowercase()
        .replace('\\', "/")
        .contains("/users/")
    {
        "user"
    } else {
        "system"
    }
}

/// The text of a value, the way a setting says it: a list is its elements.
fn say(v: Option<&Plist>) -> Option<String> {
    show(v)
}

// --- Language, region, time zone, keyboard, clock ----------------------------------------

/// A setting of the regional list.
fn setting(rows: &mut Vec<NewArtifact>, scope: &str, category: &str, name: &str, value: String) {
    let mut a = row("macos.regional");
    a.title = Some(format!("{name}: {value}"));
    put(&mut a, "scope", Some(scope.into()));
    put(&mut a, "category", Some(category.into()));
    put(&mut a, "setting", Some(name.into()));
    put(&mut a, "value", Some(value));
    rows.push(a);
}

/// An input source of `HIToolbox` (`AppleEnabledInputSources`...): a keyboard layout
/// by its name, an input method or a mode by its identifier.
fn input_source(d: &plist::Dictionary) -> Option<String> {
    show(d.get("KeyboardLayout Name"))
        .or_else(|| show(d.get("Bundle ID")))
        .or_else(|| show(d.get("Input Mode")))
        .map(|name| match show(d.get("InputSourceKind")) {
            Some(kind) if kind != "Keyboard Layout" => format!("{name} ({kind})"),
            _ => name,
        })
}

fn input_sources(v: Option<&Plist>) -> Option<String> {
    let list: Vec<String> = v?
        .as_array()?
        .iter()
        .filter_map(Plist::as_dictionary)
        .filter_map(input_source)
        .collect();
    (!list.is_empty()).then(|| list.join(", "))
}

/// The regional settings of one of the files named above.
pub(super) fn regional(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let lower = input.path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let scope = scope_of(input);
    let mut rows = Vec::new();
    let Some(doc) = parse_plist(input) else {
        return Ok(rows);
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(rows);
    };
    let mut add = |category: &str, label: &str, value: Option<String>| {
        if let Some(v) = value {
            setting(&mut rows, scope, category, label, v);
        }
    };
    if name.starts_with(".globalpreferences") || name == "com.apple.international.plist" {
        add(
            "language",
            "languages (in order)",
            say(d.get("AppleLanguages")),
        );
        add("language", "locale", say(d.get("AppleLocale")));
        // An iPhone's keyboards, by language and layout (`fr_FR@sw=AZERTY-French;...`).
        add("keyboard", "keyboards", say(d.get("AppleKeyboards")));
        add(
            "language",
            "applications with their own language",
            say(d.get("ApplePerAppLanguageSelectionBundleIdentifiers")),
        );
        add("language", "country", say(d.get("Country")));
        add(
            "language",
            "locale of the Apple ID",
            say(d.get("AKLastLocale")),
        );
        add(
            "language",
            "languages the spell checker was asked for",
            say(d.get("NSLinguisticDataAssetsRequestedByChecker"))
                .or_else(|| say(d.get("NSLinguisticDataAssetsRequested"))),
        );
        add(
            "language",
            "last country of the modem tool",
            say(d.get("com.apple.AppleModemSettingTool.LastCountryCode")),
        );
        add(
            "region",
            "measurement units",
            say(d.get("AppleMeasurementUnits")),
        );
        add("region", "metric units", say(d.get("AppleMetricUnits")));
        add(
            "region",
            "temperature unit",
            say(d.get("AppleTemperatureUnit")),
        );
        add(
            "region",
            "first day of the week",
            say(d.get("AppleFirstWeekday")),
        );
        add(
            "region",
            "24-hour time forced",
            say(d.get("AppleICUForce24HourTime")),
        );
        add(
            "appearance",
            "interface style",
            say(d.get("AppleInterfaceStyle")),
        );
        // The city picked in the date and time settings.
        if let Some(city) = d
            .get("com.apple.preferences.timezone.selected_city")
            .and_then(Plist::as_dictionary)
        {
            add("time zone", "time zone", say(city.get("TimeZoneName")));
            add("time zone", "city", say(city.get("Name")));
            add(
                "time zone",
                "country of the city",
                say(city.get("CountryCode")).or_else(|| say(city.get("Country"))),
            );
            let place = match (say(city.get("Latitude")), say(city.get("Longitude"))) {
                (Some(la), Some(lo)) => Some(format!("{la}, {lo}")),
                _ => None,
            };
            add("time zone", "position of the city", place);
        } else if let Some(last) = d
            .get("com.apple.TimeZonePref.Last_Selected_City")
            .and_then(Plist::as_array)
        {
            // Older systems: latitude, longitude, ?, zone, country code, city, country...
            let words: Vec<String> = last.iter().filter_map(|v| show(Some(v))).collect();
            add("time zone", "time zone", words.get(3).cloned());
            add("time zone", "city", words.get(5).cloned());
        }
    } else if name == "com.apple.hitoolbox.plist" {
        add(
            "keyboard",
            "enabled input sources",
            input_sources(d.get("AppleEnabledInputSources")),
        );
        add(
            "keyboard",
            "selected input sources",
            input_sources(d.get("AppleSelectedInputSources")),
        );
        add(
            "keyboard",
            "current keyboard layout",
            say(d.get("AppleCurrentKeyboardLayoutInputSourceID")),
        );
        add(
            "keyboard",
            "default ASCII input source",
            d.get("AppleDefaultAsciiInputSource")
                .and_then(Plist::as_dictionary)
                .and_then(input_source),
        );
        add(
            "keyboard",
            "dictation turned on automatically",
            say(d.get("AppleDictationAutoEnable")),
        );
    } else if name == "com.apple.menuextra.clock.plist" {
        add("clock", "24-hour clock", say(d.get("Show24Hour")));
        add(
            "clock",
            "shows the day of the week",
            say(d.get("ShowDayOfWeek")),
        );
        add("clock", "shows the date", say(d.get("ShowDate")));
        add("clock", "analog clock", say(d.get("IsAnalog")));
        add(
            "clock",
            "announces the time",
            say(d.get("TimeAnnouncementsEnabled")),
        );
    } else if name == "com.apple.preferences.datetime.plist" {
        // An iPhone's: the city chosen, and whether it was set by hand.
        add("time zone", "time zone", say(d.get("timezone")));
        add("time zone", "set by hand", say(d.get("timezoneset")));
    } else if name == "com.apple.timezone.auto.plist" {
        add(
            "time zone",
            "time zone set automatically",
            say(d.get("Active")),
        );
    }
    Ok(rows)
}

// --- Software updates ---------------------------------------------------------------------

fn software_update_row(setting: &str, value: String, date: Option<String>) -> NewArtifact {
    let mut a = row("macos.software_update");
    a.occurred = date.clone();
    a.title = Some(format!("{setting}: {value}"));
    put(&mut a, "setting", Some(setting.into()));
    put(&mut a, "value", Some(value));
    put(&mut a, "date", date);
    a
}

/// `/Library/Preferences/com.apple.SoftwareUpdate.plist`: when the system last looked
/// for updates and installed them, what it offered, and how it is set.
pub(super) fn software_update(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (key, v) in d {
        match v {
            Plist::Date(_) => {
                if let Some(date) = plist_date(Some(v)) {
                    rows.push(software_update_row(key, date.clone(), Some(date)));
                }
            }
            // What the system offered: one row an update.
            Plist::Array(list) if key == "RecommendedUpdates" => {
                for u in list.iter().filter_map(Plist::as_dictionary) {
                    let name = show(u.get("Display Name")).or_else(|| show(u.get("Identifier")));
                    let version = show(u.get("Display Version"));
                    let id = show(u.get("Product Key"));
                    let value = [name, version, id.map(|i| format!("[{i}]"))]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !value.is_empty() {
                        rows.push(software_update_row("update offered", value, None));
                    }
                }
            }
            // `{update: date}` -- when an update was first offered, first installed.
            Plist::Dictionary(dates)
                if key == "FirstOfferDateDictionary"
                    || key == "FirstInstallTonightDateDictionary" =>
            {
                let what = if key == "FirstOfferDateDictionary" {
                    "update first offered"
                } else {
                    "update first scheduled for the night"
                };
                for (update, when) in dates {
                    if let Some(date) = plist_date(Some(when)) {
                        rows.push(software_update_row(what, update.clone(), Some(date)));
                    }
                }
            }
            Plist::Array(_) | Plist::Dictionary(_) | Plist::Data(_) | Plist::Uid(_) => {
                // A short list of words (`PrimaryLanguages`) is still a setting.
                if let Some(s) = show(Some(v)).filter(|s| s.len() <= 200) {
                    rows.push(software_update_row(key, s, None));
                }
            }
            other => {
                if let Some(s) = show(Some(other)) {
                    rows.push(software_update_row(key, s, None));
                }
            }
        }
        if !room(rows.len(), MAX_ROWS, "settings") {
            break;
        }
    }
    Ok(rows)
}

// --- The first setup -----------------------------------------------------------------------

/// `com.apple.SetupAssistant.plist` (the system's and each user's): when the account's
/// setup was done, with which version of the system, which panes were shown, what
/// the user chose for FileVault.
pub(super) fn setup(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let scope = scope_of(input);
    let mut rows = Vec::new();
    for (key, v) in d {
        // Window rectangles and key lists say nothing of the setup.
        if matches!(
            v,
            Plist::Array(_) | Plist::Dictionary(_) | Plist::Data(_) | Plist::Uid(_)
        ) || key.starts_with("kAOSUI")
            || key.starts_with("NS")
        {
            continue;
        }
        let Some(value) = show(Some(v)) else {
            continue;
        };
        let date = plist_date(Some(v));
        let mut a = row("macos.setup");
        a.occurred = date.clone();
        a.title = Some(format!("{key}: {value}"));
        put(&mut a, "scope", Some(scope.into()));
        put(&mut a, "setting", Some(key.clone()));
        put(&mut a, "value", Some(value));
        put(&mut a, "date", date);
        rows.push(a);
        if !room(rows.len(), MAX_ROWS, "settings") {
            break;
        }
    }
    Ok(rows)
}
