//! The commands typed in a terminal: `.zsh_history`, `.bash_history` and the
//! `.zsh_sessions` / `.bash_sessions` files Terminal keeps for each window.
//! zsh's extended format dates a line (`: 1600000000:0;ls`); bash's has no dates
//! unless `HISTTIMEFORMAT` was set (a `#<seconds>` line before the command).

use super::*;

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_PLIST))
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let lower = input.path.to_lowercase();
    let shell = if lower.contains("zsh") { "zsh" } else { "bash" };
    let mut rows = Vec::new();
    let mut pending_time: Option<i64> = None;
    let mut continued: Option<(NewArtifact, String)> = None;
    for (n, line) in text.lines().enumerate() {
        // A command that goes on over several lines ends each with a backslash (zsh).
        if let Some((mut a, mut cmd)) = continued.take() {
            cmd.push('\n');
            cmd.push_str(line);
            if line.ends_with('\\') {
                continued = Some((a, cmd));
            } else {
                a.title = Some(cmd.clone());
                put(&mut a, "command", Some(cmd));
                rows.push(a);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        // bash with `HISTTIMEFORMAT`: `#1600000000`.
        if let Some(t) = line
            .strip_prefix('#')
            .and_then(|t| t.trim().parse::<i64>().ok())
        {
            pending_time = Some(t);
            continue;
        }
        let (when, command) = match line.strip_prefix(": ") {
            // `: <seconds>:<duration>;<command>`
            Some(rest) => match rest.split_once(';') {
                Some((meta, cmd)) => (
                    meta.split(':')
                        .next()
                        .and_then(|t| t.trim().parse::<i64>().ok()),
                    cmd,
                ),
                None => (None, line),
            },
            None => (pending_time.take(), line),
        };
        let mut a = row("macos.shell_history");
        a.occurred = when.and_then(unix_text);
        let when = a.occurred.clone();
        put(&mut a, "timestamp", when);
        put(&mut a, "shell", Some(shell.into()));
        put_number(&mut a, "line", Some(n as i64 + 1));
        put(&mut a, "file", Some(file.clone()));
        if command.ends_with('\\') && line.starts_with(": ") {
            continued = Some((a, command.to_string()));
        } else {
            a.title = Some(command.to_string());
            put(&mut a, "command", Some(command.to_string()));
            rows.push(a);
        }
        if !room(rows.len(), MAX_ROWS, "commands") {
            break;
        }
    }
    if let Some((mut a, cmd)) = continued {
        a.title = Some(cmd.clone());
        put(&mut a, "command", Some(cmd));
        rows.push(a);
    }
    Ok(rows)
}
