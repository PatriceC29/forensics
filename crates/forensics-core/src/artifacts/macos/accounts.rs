//! The users of the machine: a record of the local directory
//! (`/private/var/db/dslocal/nodes/Default/users/<name>.plist`) each -- name,
//! numbers, home, shell, the password hint, when the account was made and its
//! password last set, how many logins failed. The hashes are not read (the record
//! says only which kinds of authentication the account has).

use super::*;

/// `/Users/Deleted Users/<name>.dmg`: the home of an account deleted from System
/// Settings ("save the home folder in a disk image"). Its name is the account's;
/// the date it was deleted is the file's own (its modification time).
fn deleted(input: &Input) -> Vec<NewArtifact> {
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let name = file
        .strip_suffix(".dmg")
        .or_else(|| file.strip_suffix(".DMG"));
    let Some(name) = name.filter(|n| !n.is_empty()) else {
        return Vec::new();
    };
    let mut a = row("macos.accounts");
    a.title = Some(name.to_string());
    put(&mut a, "name", Some(name.into()));
    put(&mut a, "account_type", Some("deleted".into()));
    put(&mut a, "home", Some(input.path.to_string()));
    vec![a]
}

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    if input
        .path
        .to_lowercase()
        .replace('\\', "/")
        .contains("/users/deleted users/")
    {
        return Ok(deleted(input));
    }
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(r) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    // Every attribute of a record is a list of values; the first is the value.
    let first = |k: &str| -> Option<String> {
        r.get(k)
            .and_then(Plist::as_array)
            .and_then(|a| a.first())
            .and_then(|v| show(Some(v)))
    };
    let Some(name) = first("name") else {
        return Ok(Vec::new());
    };
    let uid: Option<i64> = first("uid").and_then(|u| u.parse().ok());
    // The policy, itself a property list (`accountPolicyData`).
    let policy = r
        .get("accountPolicyData")
        .and_then(Plist::as_array)
        .and_then(|a| a.first())
        .and_then(Plist::as_data)
        .and_then(|d| crate::util::plist_value(d).ok());
    let seconds = |k: &str| {
        policy
            .as_ref()
            .and_then(Plist::as_dictionary)
            .and_then(|p| p.get(k))
            .and_then(|v| match v {
                Plist::Real(f) => Some(*f as i64),
                Plist::Integer(i) => i.as_signed(),
                _ => None,
            })
            .and_then(unix_text)
    };
    let failed = policy
        .as_ref()
        .and_then(Plist::as_dictionary)
        .and_then(|p| p.get("failedLoginCount"))
        .and_then(|v| plist_int(Some(v)));
    let mut a = row("macos.accounts");
    a.occurred = seconds("creationTime");
    a.title = Some(name.clone());
    put(&mut a, "name", Some(name));
    put(&mut a, "real_name", first("realname"));
    put_number(&mut a, "uid", uid);
    // The system's own accounts (`_www`, `daemon`...) are not people.
    put(
        &mut a,
        "account_type",
        Some(
            if uid.is_some_and(|u| u >= 500) {
                "user"
            } else {
                "system"
            }
            .into(),
        ),
    );
    put_number(&mut a, "gid", first("gid").and_then(|g| g.parse().ok()));
    put(&mut a, "home", first("home"));
    put(&mut a, "shell", first("shell"));
    put(&mut a, "hint", first("hint"));
    put(&mut a, "picture", first("picture"));
    put(&mut a, "uuid", first("generateduid"));
    put(&mut a, "created", seconds("creationTime"));
    put(&mut a, "password_set", seconds("passwordLastSetTime"));
    put_number(&mut a, "failed_logins", failed);
    put(&mut a, "last_failed_login", seconds("failedLoginTimestamp"));
    // Which ways of authenticating it has, never the secrets.
    let kinds: Vec<String> = r
        .get("authentication_authority")
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| show(Some(v)))
        .filter_map(|s| {
            s.trim_start_matches(';')
                .split(';')
                .next()
                .map(String::from)
        })
        .filter(|s| !s.is_empty())
        .collect();
    put(&mut a, "authentication", Some(kinds.join(", ")));
    Ok(vec![a])
}
