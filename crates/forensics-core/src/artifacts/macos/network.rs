//! The machine's network and wireless past: the Wi-Fi networks it joined
//! (`com.apple.airport.preferences.plist`, and the newer
//! `com.apple.wifi.known-networks.plist`), the Bluetooth devices it saw
//! (`com.apple.Bluetooth.plist`) and its interfaces (`NetworkInterfaces.plist`).

use super::*;

/// A network name: the readable string, else the bytes of the `SSID` as text.
fn ssid(n: &plist::Dictionary) -> Option<String> {
    show(n.get("SSIDString")).or_else(|| {
        let bytes = n.get("SSID").and_then(Plist::as_data)?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    })
}

pub(super) fn known_networks(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    // `KnownNetworks`, keyed by `wifi.ssid.<...>`, or (macOS 12+) the file's own keys,
    // `wifi.network.ssid.<name>`.
    let networks: Vec<(&String, &plist::Dictionary)> =
        match root.get("KnownNetworks").and_then(Plist::as_dictionary) {
            Some(known) => known
                .iter()
                .filter_map(|(k, v)| Some((k, v.as_dictionary()?)))
                .collect(),
            None => root
                .iter()
                .filter(|(k, _)| k.starts_with("wifi.network"))
                .filter_map(|(k, v)| Some((k, v.as_dictionary()?)))
                .collect(),
        };
    let order: Vec<&str> = root
        .get("PreferredOrder")
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_string)
        .collect();
    let mut rows = Vec::new();
    for (key, n) in networks {
        let name = ssid(n);
        let mut a = row("macos.wifi_networks");
        let last = plist_date(n.get("LastConnected"));
        let by_user = plist_date(n.get("JoinedByUserAt"));
        let by_system = plist_date(n.get("JoinedBySystemAt"));
        let added = plist_date(n.get("AddedAt"));
        a.occurred = last
            .clone()
            .or_else(|| by_user.clone())
            .or_else(|| by_system.clone())
            .or_else(|| added.clone());
        a.title = name.clone();
        put(&mut a, "ssid", name);
        put(
            &mut a,
            "security",
            show(n.get("SecurityType")).or_else(|| show(n.get("SupportedSecurityTypes"))),
        );
        put(&mut a, "added", added);
        put(&mut a, "last_connected", last);
        put(&mut a, "joined_by_user", by_user);
        put(&mut a, "joined_by_system", by_system);
        put(&mut a, "updated", plist_date(n.get("UpdatedAt")));
        put(
            &mut a,
            "last_discovered",
            plist_date(n.get("LastDiscoveredAt")),
        );
        let flag = |k: &str| {
            matches!(n.get(k), Some(Plist::Boolean(true))) || plist_int(n.get(k)) == Some(1)
        };
        put(
            &mut a,
            "hotspot",
            flag("PersonalHotspot").then(|| "yes".into()),
        );
        put(
            &mut a,
            "hidden",
            (flag("Closed") || flag("PossiblyHiddenNetwork")).then(|| "yes".into()),
        );
        put(
            &mut a,
            "disabled",
            (flag("Disabled") || flag("TemporarilyDisabled")).then(|| "yes".into()),
        );
        put_number(
            &mut a,
            "order",
            order
                .iter()
                .position(|o| *o == key.as_str())
                .map(|i| i as i64 + 1),
        );
        rows.push(a);
    }
    Ok(rows)
}

/// The devices of `DeviceCache` (every one the controller met), with those paired.
pub(super) fn bluetooth(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let paired: Vec<String> = root
        .get("PairedDevices")
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_string)
        .map(|s| s.to_lowercase().replace('-', ":"))
        .collect();
    let mut rows = Vec::new();
    for (address, d) in root
        .get("DeviceCache")
        .and_then(Plist::as_dictionary)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k, v.as_dictionary()?)))
    {
        let address = address.to_lowercase().replace('-', ":");
        let seen = plist_date(d.get("LastInquiryUpdate"));
        let named = plist_date(d.get("LastNameUpdate"));
        let mut a = row("macos.bluetooth");
        a.occurred = seen.clone().or_else(|| named.clone());
        let name = show(d.get("Name")).or_else(|| show(d.get("DefaultName")));
        a.title = name.clone().or_else(|| Some(address.clone()));
        put(&mut a, "name", name);
        put(&mut a, "address", Some(address.clone()));
        put(&mut a, "last_seen", seen);
        put(&mut a, "name_updated", named);
        put(
            &mut a,
            "paired",
            Some(
                if paired.contains(&address) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            ),
        );
        put_number(&mut a, "rssi", plist_int(d.get("InquiryRSSI")));
        put_number(&mut a, "vendor_id", plist_int(d.get("VendorID")));
        put_number(&mut a, "product_id", plist_int(d.get("ProductID")));
        put(&mut a, "services", show(d.get("Services")));
        rows.push(a);
    }
    Ok(rows)
}

/// `NetworkInterfaces.plist`: each interface with its hardware address.
pub(super) fn interfaces(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for i in doc
        .as_dictionary()
        .and_then(|d| d.get("Interfaces"))
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
    {
        let mut a = row("macos.network_interfaces");
        let bsd = show(i.get("BSD Name"));
        let label = i
            .get("SCNetworkInterfaceInfo")
            .and_then(Plist::as_dictionary)
            .and_then(|d| show(d.get("UserDefinedName")));
        a.title = label.clone().or_else(|| bsd.clone());
        put(&mut a, "interface", bsd);
        put(&mut a, "name", label);
        put(&mut a, "type", show(i.get("SCNetworkInterfaceType")));
        put(
            &mut a,
            "mac_address",
            i.get("IOMACAddress").and_then(Plist::as_data).and_then(mac),
        );
        put(&mut a, "built_in", show(i.get("IOBuiltin")));
        put(&mut a, "active", show(i.get("Active")));
        put(&mut a, "hardware_path", show(i.get("IOPathMatch")));
        rows.push(a);
    }
    Ok(rows)
}

// --- network services (SystemConfiguration/preferences.plist) --------------------------

/// A dated key (`2017-1-25 7:57:53 : NetworkServices`): the date and the key. The
/// file keeps, beside each setting, a copy named with the time it was made --
/// the machine's first configuration, in local time.
fn dated_key(key: &str) -> Option<(String, &str)> {
    let (date, name) = key.split_once(" : ")?;
    let (day, time) = date.split_once(' ')?;
    let mut d = day.split('-').map(|p| p.parse::<u32>().ok());
    let mut t = time.split(':').map(|p| p.parse::<u32>().ok());
    let (y, mo, da) = (d.next()??, d.next()??, d.next()??);
    let (h, mi, s) = (t.next()??, t.next()??, t.next()??);
    Some((
        format!("{y:04}-{mo:02}-{da:02} {h:02}:{mi:02}:{s:02}"),
        name,
    ))
}

/// The value of `name` in the root: the plain key, else its dated copy (with its date).
fn setting<'a>(root: &'a plist::Dictionary, name: &str) -> (Option<&'a Plist>, Option<String>) {
    let dated = root.iter().find_map(|(k, v)| match dated_key(k) {
        Some((when, n)) if n == name => Some((v, when)),
        _ => None,
    });
    match (root.get(name), dated) {
        (Some(v), d) => (Some(v), d.map(|(_, w)| w)),
        (None, Some((v, w))) => (Some(v), Some(w)),
        (None, None) => (None, None),
    }
}

fn strings(v: Option<&Plist>) -> Vec<String> {
    v.and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| show(Some(x)))
        .collect()
}

/// `preferences.plist` (and `.old`): the network services (Wi-Fi, Ethernet,
/// Bluetooth PAN, an iPhone, VPN...) with their address settings, and the
/// names the machine gave itself.
pub(super) fn network_services(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let (services, configured) = setting(root, "NetworkServices");
    for (id, s) in services
        .and_then(Plist::as_dictionary)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k, v.as_dictionary()?)))
    {
        let mut a = row("macos.network_services");
        let name = show(s.get("UserDefinedName"));
        a.title = name.clone();
        let interface = s.get("Interface").and_then(Plist::as_dictionary);
        let ipv4 = s.get("IPv4").and_then(Plist::as_dictionary);
        let dns = s.get("DNS").and_then(Plist::as_dictionary);
        let proxies = s.get("Proxies").and_then(Plist::as_dictionary);
        put(&mut a, "scope", Some("service".into()));
        put(&mut a, "name", name);
        put(
            &mut a,
            "interface",
            interface.and_then(|i| show(i.get("DeviceName"))),
        );
        put(
            &mut a,
            "hardware",
            interface.and_then(|i| show(i.get("Hardware"))),
        );
        put(&mut a, "type", interface.and_then(|i| show(i.get("Type"))));
        put(
            &mut a,
            "ipv4_method",
            ipv4.and_then(|i| show(i.get("ConfigMethod"))),
        );
        for (key, field) in [("addresses", "ip_addresses"), ("router", "router")] {
            let v = ipv4.and_then(|i| match key {
                "addresses" => show(i.get("Addresses")),
                _ => show(i.get("Router")),
            });
            put(&mut a, field, v);
        }
        let servers = strings(dns.and_then(|d| d.get("ServerAddresses")));
        if !servers.is_empty() {
            a.data.insert("dns_servers".into(), servers.into());
        }
        let search = strings(dns.and_then(|d| d.get("SearchDomains")));
        if !search.is_empty() {
            a.data.insert("search_domains".into(), search.into());
        }
        // A proxy is a setting someone made: said when one is on.
        let on: Vec<String> = proxies
            .into_iter()
            .flatten()
            .filter(|(k, v)| {
                k.ends_with("Enable") && matches!(v, Plist::Integer(i) if i.as_signed() == Some(1))
            })
            .map(|(k, _)| k.trim_end_matches("Enable").to_string())
            .collect();
        if !on.is_empty() {
            put(&mut a, "proxies", Some(on.join(", ")));
        }
        put(&mut a, "service_id", Some(id.clone()));
        put(&mut a, "configured", configured.clone());
        rows.push(a);
    }
    // The machine's own names.
    let (system, when) = setting(root, "System");
    let system = system.and_then(Plist::as_dictionary);
    let names = system
        .and_then(|s| s.get("System"))
        .and_then(Plist::as_dictionary);
    let hosts = system
        .and_then(|s| s.get("Network"))
        .and_then(Plist::as_dictionary)
        .and_then(|n| n.get("HostNames"))
        .and_then(Plist::as_dictionary);
    let computer = names.and_then(|n| show(n.get("ComputerName")));
    let local = hosts.and_then(|h| show(h.get("LocalHostName")));
    let host = names.and_then(|n| show(n.get("HostName")));
    let (model, _) = setting(root, "Model");
    if computer.is_some() || local.is_some() || host.is_some() {
        let mut a = row("macos.network_services");
        a.title = computer.clone().or_else(|| local.clone());
        put(&mut a, "scope", Some("machine".into()));
        put(&mut a, "name", computer);
        put(&mut a, "local_host_name", local);
        put(&mut a, "host_name", host);
        put(&mut a, "model", show(model));
        put(&mut a, "configured", when);
        rows.push(a);
    }
    Ok(rows)
}

// --- DHCP leases -------------------------------------------------------------------------

/// Options of a DHCP reply (`PacketData`: the BOOTP header, the cookie, then
/// code/length/value): the DNS servers (6), host name (12), domain (15) and
/// the server (54).
fn dhcp_options(packet: &[u8]) -> BTreeMap<u8, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Some(mut p) = (packet.get(236..240) == Some(&[0x63, 0x82, 0x53, 0x63])).then_some(240usize)
    else {
        return out;
    };
    while let Some(&code) = packet.get(p) {
        match code {
            0 => p += 1,
            255 => break,
            _ => {
                let Some(&len) = packet.get(p + 1) else { break };
                let Some(v) = packet.get(p + 2..p + 2 + len as usize) else {
                    break;
                };
                out.entry(code).or_insert_with(|| v.to_vec());
                p += 2 + len as usize;
            }
        }
    }
    out
}

fn ipv4_list(v: &[u8]) -> Vec<String> {
    v.chunks_exact(4)
        .map(|c| format!("{}.{}.{}.{}", c[0], c[1], c[2], c[3]))
        .collect()
}

/// `/private/var/db/dhcpclient/leases/<interface>-<...>`: a property list with
/// the address a network gave, when the lease started, for how long, the
/// router (address and MAC) and, on Wi-Fi, the network's name.
pub(super) fn dhcp_lease(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut a = row("macos.dhcp_leases");
    let start = plist_date(d.get("LeaseStartDate"));
    a.occurred = start.clone();
    let ssid = show(d.get("SSID"));
    a.title = ssid.clone().or_else(|| show(d.get("IPAddress")));
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    put(&mut a, "lease_start", start);
    put(
        &mut a,
        "interface",
        file.split(['-', ',']).next().map(String::from),
    );
    put(&mut a, "ssid", ssid);
    put(&mut a, "ip_address", show(d.get("IPAddress")));
    put_number(
        &mut a,
        "lease_seconds",
        match d.get("LeaseLength") {
            Some(Plist::Integer(i)) => i.as_signed(),
            _ => None,
        },
    );
    put(&mut a, "router", show(d.get("RouterIPAddress")));
    put(
        &mut a,
        "router_mac",
        d.get("RouterHardwareAddress")
            .and_then(Plist::as_data)
            .and_then(mac),
    );
    if let Some(packet) = d.get("PacketData").and_then(Plist::as_data) {
        let options = dhcp_options(packet);
        let dns = options.get(&6).map(|v| ipv4_list(v)).unwrap_or_default();
        if !dns.is_empty() {
            a.data.insert("dns_servers".into(), dns.into());
        }
        put(
            &mut a,
            "domain",
            options.get(&15).map(|v| {
                String::from_utf8_lossy(v)
                    .trim_end_matches('\0')
                    .to_string()
            }),
        );
        put(
            &mut a,
            "dhcp_server",
            options.get(&54).map(|v| ipv4_list(v).join(", ")),
        );
    }
    Ok(vec![a])
}

// --- Network use by process ----------------------------------------------------------

/// `netusage.sqlite` (`/private/var/networkd/`): for each process that used the
/// network, when it was first and last seen and what it exchanged -- the totals of
/// `ZLIVEUSAGE` by network (Wi-Fi, wired, cellular), in bytes.
pub(super) fn net_usage(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut totals: std::collections::HashMap<i64, [f64; 6]> = Default::default();
    for u in table_rows(&db, "ZLIVEUSAGE", Some("z_pk")) {
        let Some(process) = int_of(&u, "zhasprocess") else {
            continue;
        };
        let t = totals.entry(process).or_default();
        for (i, col) in [
            "zwifiin",
            "zwifiout",
            "zwiredin",
            "zwiredout",
            "zwwanin",
            "zwwanout",
        ]
        .iter()
        .enumerate()
        {
            t[i] += real_of(&u, col)
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(0.0);
        }
    }
    let mut rows = Vec::new();
    for p in table_rows(&db, "ZPROCESS", Some("z_pk")) {
        let pk = int_of(&p, "z_pk").unwrap_or(0);
        let mut a = row("macos.network_usage");
        let first = real_of(&p, "zfirsttimestamp").and_then(cocoa);
        let last = real_of(&p, "ztimestamp").and_then(cocoa);
        let name = text_of(&p, "zprocname");
        a.occurred = last.clone().or_else(|| first.clone());
        a.title = name.clone().or_else(|| text_of(&p, "zbundlename"));
        put(&mut a, "process", name);
        put(&mut a, "bundle", text_of(&p, "zbundlename"));
        put(&mut a, "first_seen", first);
        put(&mut a, "last_seen", last);
        if let Some(t) = totals.get(&pk) {
            for (i, key) in [
                "wifi_in",
                "wifi_out",
                "wired_in",
                "wired_out",
                "cellular_in",
                "cellular_out",
            ]
            .iter()
            .enumerate()
            {
                if t[i] >= 1.0 {
                    a.data
                        .insert((*key).into(), (t[i].min(9.0e18) as i64).into());
                }
            }
        }
        rows.push(a);
    }
    Ok(rows)
}
