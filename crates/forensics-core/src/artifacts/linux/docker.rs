//! Docker's data folder (`/var/lib/docker`): the containers that were run
//! (`containers/<id>/config.v2.json` and `hostconfig.json`: name, image, command,
//! when it was created, started and finished, the environment, ports, mounts,
//! privileges) and the images it holds (`image/<driver>/imagedb/content/sha256/<id>`:
//! when and how each layer was built, with the tags from `repositories.json`).
//! A container's environment often carries the credentials it was given.

use serde_json::Value;

use crate::artifacts::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;

/// An RFC 3339 time (`2026-11-12T20:30:00.123456789Z`) as a UTC date; the zero time
/// Docker writes for "never" is nothing.
fn when(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    if s.starts_with("0001-01-01") {
        return None;
    }
    crate::dates::utc(s)
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn json_of(input: &Input) -> Option<Value> {
    let len = input.source.len().min(32 << 20);
    serde_json::from_slice(&input.source.read_range(0..len).ok()?).ok()
}

/// A container's `config.v2.json`, with the `hostconfig.json` beside it.
pub(super) fn container(input: &Input) -> Vec<NewArtifact> {
    let Some(c) = json_of(input) else {
        return Vec::new();
    };
    let Some(id) = c.get("ID").and_then(Value::as_str) else {
        return Vec::new();
    };
    let host = (input.sibling)("hostconfig.json")
        .and_then(|s| s.read_range(0..s.len().min(4 << 20)).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let config = c.get("Config");
    let state = c.get("State");
    let name = c
        .get("Name")
        .and_then(Value::as_str)
        .map(|n| n.trim_start_matches('/').to_string());
    let mut command = vec![c
        .get("Path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()];
    command.extend(strings(c.get("Args")));
    let env = strings(config.and_then(|c| c.get("Env")));
    // The variables that are passwords (`MYSQL_ROOT_PASSWORD=...`): the
    // first is shown, all of them join the case's secrets (`passwords`).
    let mut passwords: Vec<String> = Vec::new();
    for e in &env {
        let Some((k, v)) = e.split_once('=') else {
            continue;
        };
        let k = k.to_uppercase();
        if (k.contains("PASSWORD") || k.contains("PASSWD"))
            && !v.is_empty()
            && !v.contains('\n')
            && !passwords.iter().any(|p| p == v)
        {
            passwords.push(v.to_string());
        }
    }
    let password = passwords.first().cloned();
    let mut a = row("linux.docker");
    let created = when(c.get("Created"));
    let started = when(state.and_then(|s| s.get("StartedAt")));
    a.occurred = started.clone().or_else(|| created.clone());
    a.title = name.clone().or_else(|| Some(id.chars().take(12).collect()));
    put(&mut a, "container", name);
    put(&mut a, "container_id", Some(id.to_string()));
    put(
        &mut a,
        "image",
        config
            .and_then(|c| c.get("Image"))
            .and_then(Value::as_str)
            .map(String::from),
    );
    put(
        &mut a,
        "command",
        Some(command.join(" ").trim().to_string()).filter(|s| !s.is_empty()),
    );
    put(&mut a, "created", created);
    put(&mut a, "started_at", started);
    put(
        &mut a,
        "finished_at",
        when(state.and_then(|s| s.get("FinishedAt"))),
    );
    let running = state
        .and_then(|s| s.get("Running"))
        .and_then(Value::as_bool)
        == Some(true);
    let exit = state
        .and_then(|s| s.get("ExitCode"))
        .and_then(Value::as_i64);
    put(
        &mut a,
        "status",
        Some(if running {
            "running".to_string()
        } else if c.get("HasBeenStartedBefore").and_then(Value::as_bool) == Some(false) {
            "created".to_string()
        } else {
            format!("exited ({})", exit.unwrap_or(0))
        }),
    );
    put_number(&mut a, "exit_code", exit.filter(|_| !running));
    put(
        &mut a,
        "user",
        config
            .and_then(|c| c.get("User"))
            .and_then(Value::as_str)
            .filter(|u| !u.is_empty())
            .map(String::from),
    );
    put(&mut a, "password", password);
    // Every one, a line each, for the case's secrets (not a column).
    put(
        &mut a,
        "passwords",
        (passwords.len() > 1).then(|| passwords.join("\n")),
    );
    put(
        &mut a,
        "environment",
        Some(env.join("\n")).filter(|s| !s.is_empty()),
    );
    put(
        &mut a,
        "hostname",
        config
            .and_then(|c| c.get("Hostname"))
            .and_then(Value::as_str)
            .map(String::from),
    );
    put(
        &mut a,
        "log_path",
        c.get("LogPath").and_then(Value::as_str).map(String::from),
    );
    put_number(
        &mut a,
        "restart_count",
        c.get("RestartCount").and_then(Value::as_i64),
    );
    if let Some(h) = &host {
        let mut ports = Vec::new();
        if let Some(map) = h.get("PortBindings").and_then(Value::as_object) {
            for (inner, binds) in map {
                for b in binds.as_array().into_iter().flatten() {
                    let ip = b.get("HostIp").and_then(Value::as_str).unwrap_or("");
                    let port = b.get("HostPort").and_then(Value::as_str).unwrap_or("");
                    ports.push(format!(
                        "{}{}->{inner}",
                        if ip.is_empty() {
                            String::new()
                        } else {
                            format!("{ip}:")
                        },
                        port
                    ));
                }
            }
        }
        ports.sort();
        put(
            &mut a,
            "ports",
            Some(ports.join("\n")).filter(|s| !s.is_empty()),
        );
        put(
            &mut a,
            "mounts",
            Some(strings(h.get("Binds")).join("\n")).filter(|s| !s.is_empty()),
        );
        put(
            &mut a,
            "privileged",
            Some("yes".to_string())
                .filter(|_| h.get("Privileged").and_then(Value::as_bool) == Some(true)),
        );
        put(
            &mut a,
            "network_mode",
            h.get("NetworkMode")
                .and_then(Value::as_str)
                .map(String::from),
        );
        put(
            &mut a,
            "restart_policy",
            h.get("RestartPolicy")
                .and_then(|r| r.get("Name"))
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .map(String::from),
        );
    }
    vec![a]
}

/// An image's configuration (`imagedb/content/sha256/<id>`).
pub(super) fn image(input: &Input) -> Vec<NewArtifact> {
    let Some(c) = json_of(input) else {
        return Vec::new();
    };
    let Some(config_created) = c.get("created") else {
        return Vec::new();
    };
    let id = input
        .path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    // The names this image carries: `repositories.json`, one folder up from `imagedb`.
    let tags: Vec<String> = input
        .path
        .split_once("/imagedb/")
        .and_then(|(base, _)| (input.sibling)(&format!("{base}/repositories.json")))
        .and_then(|s| s.read_range(0..s.len().min(4 << 20)).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|r| {
            let want = format!("sha256:{id}");
            let mut out = Vec::new();
            for tags in r
                .get("Repositories")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|m| m.iter())
            {
                for (tag, target) in tags.1.as_object().into_iter().flatten() {
                    // `name:tag` and `name@sha256:...` both name the image.
                    if target.as_str() == Some(want.as_str()) && !tag.contains('@') {
                        out.push(tag.clone());
                    }
                }
            }
            out.sort();
            out
        })
        .unwrap_or_default();
    let created = when(Some(config_created));
    let mut a = row("linux.docker_images");
    a.occurred = created.clone();
    a.title = Some(
        tags.first()
            .cloned()
            .unwrap_or_else(|| id.chars().take(12).collect()),
    );
    put(&mut a, "image_id", Some(id));
    put(
        &mut a,
        "tags",
        Some(tags.join("\n")).filter(|s| !s.is_empty()),
    );
    put(&mut a, "created", created);
    let os = c.get("os").and_then(Value::as_str).unwrap_or("");
    let arch = c.get("architecture").and_then(Value::as_str).unwrap_or("");
    put(
        &mut a,
        "platform",
        Some(format!("{os}/{arch}")).filter(|_| !os.is_empty()),
    );
    let config = c.get("config");
    let mut cmd = strings(config.and_then(|c| c.get("Entrypoint")));
    cmd.extend(strings(config.and_then(|c| c.get("Cmd"))));
    put(
        &mut a,
        "command",
        Some(cmd.join(" ")).filter(|s| !s.is_empty()),
    );
    put(
        &mut a,
        "environment",
        Some(strings(config.and_then(|c| c.get("Env"))).join("\n")).filter(|s| !s.is_empty()),
    );
    put(
        &mut a,
        "author",
        c.get("author")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from),
    );
    // How it was built: each layer's command (the `#(nop)` prefix is Docker's own).
    let history: Vec<String> = c
        .get("history")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| h.get("created_by").and_then(Value::as_str))
        .map(|s| {
            s.trim_start_matches("/bin/sh -c #(nop) ")
                .trim()
                .to_string()
        })
        .take(200)
        .collect();
    put(
        &mut a,
        "build_history",
        Some(history.join("\n")).filter(|s| !s.is_empty()),
    );
    vec![a]
}

/// Lines of one log kept at most (a busy container writes millions).
const MAX_LOG_LINES: usize = 200_000;

/// A container's output, `<id>-json.log` (and its rotations): one JSON object per
/// line -- `{"log":"text\n","stream":"stdout","time":"..."}` -- everything the
/// container's processes wrote, with the time of each line.
pub(super) fn logs(input: &Input) -> Vec<NewArtifact> {
    let len = input.source.len().min(256 << 20);
    let Ok(bytes) = input.source.read_range(0..len) else {
        return Vec::new();
    };
    // The container's name, from its configuration beside the log.
    let name = (input.sibling)("config.v2.json")
        .and_then(|s| s.read_range(0..s.len().min(4 << 20)).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|c| {
            c.get("Name")
                .and_then(Value::as_str)
                .map(|n| n.trim_start_matches('/').to_string())
        });
    let id = input
        .path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .split('-')
        .next()
        .unwrap_or_default()
        .chars()
        .take(12)
        .collect::<String>();
    let mut rows = Vec::new();
    for line in bytes.split(|&b| b == b'\n') {
        if rows.len() >= MAX_LOG_LINES {
            break;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let Some(text) = v.get("log").and_then(Value::as_str) else {
            continue;
        };
        let mut a = row("linux.docker_logs");
        let time = when(v.get("time"));
        a.occurred = time.clone();
        let message = text.trim_end_matches(['\n', '\r']).to_string();
        a.title = Some(message.chars().take(120).collect());
        put(&mut a, "time", time);
        put(
            &mut a,
            "container",
            name.clone().or_else(|| Some(id.clone())),
        );
        put(
            &mut a,
            "stream",
            v.get("stream").and_then(Value::as_str).map(String::from),
        );
        put(&mut a, "message", Some(message));
        rows.push(a);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;
    use std::sync::Arc;

    fn input<'a>(
        path: &'a str,
        body: &str,
        beside: &'a (dyn Fn(&str) -> Option<Arc<dyn DataSource>> + 'a),
    ) -> Input<'a> {
        Input {
            path,
            source: Arc::new(BytesSource::new(body.as_bytes().to_vec())),
            sibling: beside,
        }
    }

    #[test]
    fn a_container_gives_its_command_environment_ports_and_password() {
        let config = r#"{"ID":"abc123def4567890","Created":"2026-11-12T20:30:00.5Z","Path":"nginx","Args":["-g","daemon off;"],
          "State":{"Running":false,"ExitCode":3,"StartedAt":"2026-11-12T20:30:01Z","FinishedAt":"2026-11-12T20:31:00Z"},
          "Name":"/web","HasBeenStartedBefore":true,
          "Config":{"Image":"nginx:alpine","Hostname":"abc","User":"","Env":["PATH=/bin","MYSQL_ROOT_PASSWORD=s3cr3t"]}}"#;
        let host = r#"{"Binds":["/tmp:/data:ro"],"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]},"Privileged":true,"NetworkMode":"default","RestartPolicy":{"Name":"always"}}"#;
        let beside = move |n: &str| -> Option<Arc<dyn DataSource>> {
            (n == "hostconfig.json").then(|| {
                Arc::new(BytesSource::new(host.as_bytes().to_vec())) as Arc<dyn DataSource>
            })
        };
        let r = container(&input(
            "/var/lib/docker/containers/abc/config.v2.json",
            config,
            &beside,
        ));
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["container"], "web");
        assert_eq!(d["command"], "nginx -g daemon off;");
        assert_eq!(d["created"], "2026-11-12 20:30:00");
        assert_eq!(d["status"], "exited (3)");
        assert_eq!(d["password"], "s3cr3t");
        assert_eq!(d["ports"], "8080->80/tcp");
        assert_eq!(d["mounts"], "/tmp:/data:ro");
        assert_eq!(d["privileged"], "yes");
        assert_eq!(d["restart_policy"], "always");
        assert!(container(&input("/x/config.v2.json", "not json", &beside)).is_empty());
    }

    #[test]
    fn a_container_log_gives_each_line_with_its_time_and_stream() {
        let log = "{\"log\":\"hello\\n\",\"stream\":\"stdout\",\"time\":\"2026-11-12T21:24:19.059800236Z\"}\n\
                   {\"log\":\"oops\\n\",\"stream\":\"stderr\",\"time\":\"2026-11-12T21:24:20Z\"}\n\
                   not json\n";
        let beside = |n: &str| -> Option<Arc<dyn DataSource>> {
            (n == "config.v2.json").then(|| {
                Arc::new(BytesSource::new(br#"{"Name":"/web"}"#.to_vec())) as Arc<dyn DataSource>
            })
        };
        let r = logs(&input(
            "/var/lib/docker/containers/abcdef123456/abcdef123456-json.log",
            log,
            &beside,
        ));
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].data["message"], "hello");
        assert_eq!(r[0].data["container"], "web");
        assert_eq!(r[1].data["stream"], "stderr");
        assert_eq!(r[1].data["time"], "2026-11-12 21:24:20");
    }

    #[test]
    fn an_image_gives_its_tags_and_how_it_was_built() {
        let id = "ab".repeat(32);
        let cfg = r#"{"created":"2026-01-02T03:04:05Z","architecture":"arm64","os":"linux",
          "config":{"Cmd":["/bin/sh"],"Env":["PATH=/bin"]},
          "history":[{"created_by":"/bin/sh -c #(nop) ADD file:1 in / "},{"created_by":"CMD [\"/bin/sh\"]"}]}"#;
        let repos = format!(
            r#"{{"Repositories":{{"alpine":{{"alpine:latest":"sha256:{id}","alpine@sha256:ff":"sha256:{id}"}}}}}}"#
        );
        let beside = move |n: &str| -> Option<Arc<dyn DataSource>> {
            n.ends_with("repositories.json").then(|| {
                Arc::new(BytesSource::new(repos.as_bytes().to_vec())) as Arc<dyn DataSource>
            })
        };
        let path = format!("/var/lib/docker/image/overlay2/imagedb/content/sha256/{id}");
        let r = image(&input(&path, cfg, &beside));
        assert_eq!(r[0].data["tags"], "alpine:latest");
        assert_eq!(r[0].data["platform"], "linux/arm64");
        assert!(r[0].data["build_history"]
            .as_str()
            .unwrap()
            .starts_with("ADD file:1 in /"));
    }
}
