//! Wi-Fi profiles of Windows (`ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\
//! {adapter}\{profile}.xml`, Vista and later): one `WLANProfile` per network the
//! machine joined, in the folder of the adapter that joined it. The profile says
//! the network's name, how it is secured and whether the machine joins it by
//! itself. A pass phrase is kept encrypted with DPAPI (`protected` = true) under
//! a master key of `SYSTEM`: it is **decrypted** with the chain the volume holds
//! (SYSTEM's boot key -> SECURITY's LSA key -> the `DPAPI_SYSTEM` secret -> the
//! master key file in `Windows\System32\Microsoft\Protect\S-1-5-18`), see
//! [`crate::crypto::lsa`]. A profile that holds its key in the clear (an exported
//! one) shows it as it is. The profile has no date of its own: the file's times
//! are in the file table.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::crypto::dpapi::{Blob, MasterKeyFile};
use crate::viewer::xml;

/// A profile is a page of XML; this much is read at most.
const MAX_BYTES: u64 = 1 << 20;

/// Whether `lower` (a lower-case path) is a profile.
pub fn is_profile(lower: &str) -> bool {
    lower.ends_with(".xml") && lower.contains("/wlansvc/profiles/interfaces/")
}

/// The machine's master keys found so far, by GUID (`None`: not found), so the
/// hives are read once for the dozens of profiles of a machine. A master-key
/// GUID is a per-machine random value, so a cached key never belongs to another
/// machine; **only a success is cached** -- caching a failure would let a source
/// without hives (a `ProgramData` folder added alone) block a GUID that a later,
/// complete image of the same machine could unlock.
fn master_keys() -> &'static Mutex<HashMap<String, Vec<u8>>> {
    static KEYS: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    KEYS.get_or_init(Default::default)
}

/// The master key `guid` of the machine, from the hives and the key file.
pub(super) fn system_master_key(input: &Input, guid: &str) -> Option<Vec<u8>> {
    if let Some(known) = master_keys()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(guid)
    {
        return Some(known.clone());
    }
    let system = super::hives::open_sibling_hive(input, "/Windows/System32/config/SYSTEM")?;
    let security = super::hives::open_sibling_hive(input, "/Windows/System32/config/SECURITY")?;
    let (machine, user) = crate::crypto::lsa::dpapi_system(&system, &security)?;
    let found = ["User/", ""].iter().find_map(|folder| {
        let file = (input.sibling)(&format!(
            "/Windows/System32/Microsoft/Protect/S-1-5-18/{folder}{guid}"
        ))?;
        let bytes = file.read_range(0..file.len().min(1 << 16)).ok()?;
        MasterKeyFile::parse(&bytes)?.unlock_system(&machine, &user)
    })?;
    master_keys()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(guid.to_string(), found.clone());
    Some(found)
}

/// A pass phrase `keyMaterial` (hexadecimal DPAPI blob) holds, decrypted.
fn decrypt_key(input: &Input, material: &str) -> Option<String> {
    let bytes: Vec<u8> = (0..material.len() / 2)
        .map(|i| u8::from_str_radix(material.get(2 * i..2 * i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    let blob = Blob::parse(&bytes)?;
    let master = system_master_key(input, &blob.master_key)?;
    let clear = blob.decrypt(&master, None)?;
    // Text, ended by a NUL.
    let end = clear.iter().position(|&b| b == 0).unwrap_or(clear.len());
    let text = String::from_utf8(clear[..end].to_vec()).ok()?;
    (!text.is_empty() && !text.chars().any(char::is_control)).then_some(text)
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    // A profile saved by Windows is UTF-8; a BOM or UTF-16 is handled by the parser
    // or refused.
    let Ok(root) = xml::parse(&bytes) else {
        return Ok(Vec::new());
    };
    // `WLANAPProfile` is a network the machine hosts (Wi-Fi Direct, mobile hotspot).
    let hosted = root.name == "WLANAPProfile";
    if root.name != "WLANProfile" && !hosted {
        return Ok(Vec::new());
    }
    let child_text = |el: Option<&xml::El>, name: &str| {
        el.and_then(|e| e.find(name))
            .map(|e| e.text().trim().to_string())
            .filter(|t| !t.is_empty())
    };
    let ssid_el = root.find("SSIDConfig").and_then(|c| c.find("SSID"));
    // The name, else the hexadecimal bytes of an SSID that is not text.
    let ssid = child_text(ssid_el, "name").or_else(|| {
        let hex = child_text(ssid_el, "hex")?;
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
            .collect();
        Some(String::from_utf8_lossy(&bytes).into_owned())
    });
    let profile_name = root
        .child("name")
        .map(|n| n.text().trim().to_string())
        .filter(|n| !n.is_empty());
    let security = root.find("MSM").and_then(|m| m.find("security"));
    let auth = security.and_then(|s| s.find("authEncryption"));
    let shared = security.and_then(|s| s.find("sharedKey"));
    let protected = child_text(shared, "protected");
    let mut a = NewArtifact {
        kind: "wifi_profiles".into(),
        ..Default::default()
    };
    a.title = ssid.clone().or_else(|| profile_name.clone());
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            a.data.insert(k.into(), v.into());
        }
    };
    put("profile_name", profile_name);
    put("ssid", ssid);
    put(
        "connection_type",
        child_text(Some(&root), "connectionType").or(hosted.then(|| "hosted (AP)".to_string())),
    );
    put("connection_mode", child_text(Some(&root), "connectionMode"));
    put("authentication", child_text(auth, "authentication"));
    put("encryption", child_text(auth, "encryption"));
    put("key_type", child_text(shared, "keyType"));
    put(
        "hidden",
        child_text(root.find("SSIDConfig"), "nonBroadcast")
            .filter(|v| v == "true")
            .map(|_| "yes".to_string()),
    );
    let material = child_text(shared, "keyMaterial");
    let decrypted = (protected.as_deref() == Some("true"))
        .then(|| material.as_deref().and_then(|m| decrypt_key(input, m)))
        .flatten();
    put(
        "key_protected",
        protected.clone().map(|p| match (p == "true", &decrypted) {
            (false, _) => "no".to_string(),
            (true, Some(_)) => "yes (decrypted)".to_string(),
            (true, None) => "yes".to_string(),
        }),
    );
    // The key the profile holds in the clear, or the one decrypted.
    if protected.as_deref() == Some("false") {
        put("wifi_key", material);
    } else {
        put("wifi_key", decrypted);
    }
    put(
        "mac_randomization",
        child_text(root.find("MacRandomization"), "enableRandomization")
            .map(|v| if v == "true" { "yes" } else { "no" }.to_string()),
    );
    // Folders: `.../Interfaces/{adapter}/{profile}.xml`.
    let mut names = input.path.rsplit(['/', '\\']);
    let file = names.next().unwrap_or("");
    put(
        "profile_guid",
        file.strip_suffix(".xml")
            .or_else(|| file.strip_suffix(".XML"))
            .map(String::from),
    );
    put("adapter_guid", names.next().map(String::from));
    Ok(vec![a])
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    fn rows(path: &str, xml: &str) -> Vec<NewArtifact> {
        let none = |_: &str| None;
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(xml.as_bytes().to_vec())),
            sibling: &none,
        };
        read(&input).unwrap()
    }

    const PROFILE: &str = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Livebox-1A2B</name>
  <SSIDConfig><SSID><hex>4C697665626F782D31413242</hex><name>Livebox-1A2B</name></SSID><nonBroadcast>true</nonBroadcast></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF</keyMaterial></sharedKey>
  </security></MSM>
  <MacRandomization xmlns="http://www.microsoft.com/networking/WLAN/profile/v3"><enableRandomization>false</enableRandomization></MacRandomization>
</WLANProfile>"#;

    #[test]
    fn a_profile_says_how_the_network_is_secured() {
        let path = "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{AD}/{PR}.xml";
        assert!(is_profile(&path.to_lowercase()));
        let r = rows(path, PROFILE);
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["ssid"], "Livebox-1A2B");
        assert_eq!(d["authentication"], "WPA2PSK");
        assert_eq!(d["connection_mode"], "auto");
        assert_eq!(d["hidden"], "yes");
        assert_eq!(d["key_protected"], "yes");
        assert_eq!(d["mac_randomization"], "no");
        assert_eq!(d["adapter_guid"], "{AD}");
        assert_eq!(d["profile_guid"], "{PR}");
        // The volume holds no hives here: the key stays encrypted and unshown.
        assert!(!d.contains_key("wifi_key"));
        // A profile exported in the clear shows it.
        let clear = PROFILE.replace(
            "<protected>true</protected><keyMaterial>01000000D08C9DDF",
            "<protected>false</protected><keyMaterial>secret",
        );
        assert_eq!(rows(path, &clear)[0].data["wifi_key"], "secret");
    }

    #[test]
    fn what_is_not_a_profile_says_nothing_and_damage_never_panics() {
        let path = "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{AD}/{PR}.xml";
        assert!(rows(path, "<other/>").is_empty());
        // A network the machine hosts.
        let ap = r#"<WLANAPProfile><name>WFD</name><SSIDConfig><SSID><name>DIRECT-X</name></SSID></SSIDConfig><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption><sharedKey><keyType>networkKey</keyType><protected>false</protected><keyMaterial>abcd</keyMaterial></sharedKey></security></MSM></WLANAPProfile>"#;
        let r = rows(path, ap);
        assert_eq!(r[0].data["connection_type"], "hosted (AP)");
        assert_eq!(r[0].data["wifi_key"], "abcd");
        assert!(rows(path, "").is_empty());
        let cut = &PROFILE[..PROFILE.len() / 2];
        let _ = rows(path, cut);
        assert!(!is_profile(
            "/programdata/microsoft/wlansvc/profiles/interfaces/{a}/b.txt"
        ));
    }
}
