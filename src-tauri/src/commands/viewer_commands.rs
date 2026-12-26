//! The file viewer (§12, `forensics_core::viewer`): the "Aperçu" tab of a
//! file previewed in the browser.

use std::sync::OnceLock;

use std::sync::Arc;

use forensics_core::datasource::DataSource;
use forensics_core::viewer::{Siblings, ViewOptions, ViewerRegistry};
use tauri::State;

use crate::state::{AppState, SourceId};

fn registry() -> &'static ViewerRegistry {
    static REGISTRY: OnceLock<ViewerRegistry> = OnceLock::new();
    REGISTRY.get_or_init(ViewerRegistry::with_defaults)
}

/// What a viewer may open beside the file `path` of volume `volume`: a name in
/// its folder, or -- starting with `/` -- a path of the volume. Nothing when
/// the file is not known to be one of a volume (or the volume does not mount).
pub(crate) fn siblings_of(
    state: &AppState,
    volume: Option<SourceId>,
    path: Option<&str>,
) -> Siblings {
    let (Some(volume), Some(path)) = (volume, path) else {
        return Siblings::default();
    };
    let Ok(fs) = crate::commands::filesystem_commands::mount_volume(state, volume) else {
        return Siblings::default();
    };
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d).to_string();
    Siblings::new(move |name| {
        let at = if name.starts_with('/') {
            name.to_string()
        } else {
            format!("{dir}/{name}")
        };
        fs.open_file(&at)
            .ok()
            .map(|f| Arc::from(f) as Arc<dyn DataSource>)
    })
}

/// The rendering of the file open as `source_id` (named `name`) -- page
/// `page` (from 0) of a document --, binary:
/// a little-endian `u32` length, that many bytes of JSON describing it
/// (`ViewerOutput`, or `null` when no viewer shows this content), then the
/// rendering itself (a PNG for a picture) -- a picture is megabytes, never
/// sent as JSON. Text, documents, sheets and listings travel in the JSON
/// (`content`), with no picture after it. `encoding`: decode text with it.
#[tauri::command]
pub async fn view_file(
    state: State<'_, AppState>,
    source_id: SourceId,
    name: String,
    page: Option<u32>,
    encoding: Option<String>,
    volume_source_id: Option<SourceId>,
    volume_path: Option<String>,
) -> Result<tauri::ipc::Response, String> {
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let siblings = siblings_of(&owned_state, volume_source_id, volume_path.as_deref());
        let output = registry()
            .render(
                &source,
                &name,
                &ViewOptions {
                    page: page.unwrap_or(0),
                    encoding,
                    siblings,
                },
            )
            .map_err(|e| e.to_string())?;
        let meta = serde_json::to_vec(&output).map_err(|e| e.to_string())?;
        let data = output.map(|o| o.data).unwrap_or_default();
        let mut body = Vec::with_capacity(4 + meta.len() + data.len());
        body.extend_from_slice(&(meta.len() as u32).to_le_bytes());
        body.extend_from_slice(&meta);
        body.extend_from_slice(&data);
        Ok(tauri::ipc::Response::new(body))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A picture of the media a memory image holds (a result of "Artefacts mémoire"):
/// `size` bytes at `offset` of the file at `address` in the source `source_row_id`
/// of the case -- cut from the file, never copied --, drawn by the viewers like any
/// file named `name`. The PNG, or nothing (no picture for it: a sound without a
/// cover, a damaged file).
#[tauri::command]
pub async fn preview_memory_media(
    state: State<'_, AppState>,
    source_row_id: i64,
    address: String,
    offset: u64,
    size: u64,
    name: String,
) -> Result<tauri::ipc::Response, String> {
    // What a viewer is handed is bounded, whatever the row says.
    if size == 0 || size > 256 << 20 {
        return Ok(tauri::ipc::Response::new(Vec::<u8>::new()));
    }
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = owned_state
            .sources_of_row(source_row_id)
            .into_iter()
            .find_map(|id| {
                crate::commands::filesystem_commands::mount_volume(&owned_state, id).ok()
            })
            .ok_or_else(|| "open the source first".to_string())?;
        let file: Arc<dyn DataSource> = Arc::from(
            fs.open_entry("/__preview__", Some(&address))
                .map_err(|e| e.to_string())?,
        );
        let part: Arc<dyn DataSource> = Arc::new(
            forensics_core::datasource::partition_view::PartitionViewSource::new(
                file,
                offset,
                size,
                name.clone(),
            ),
        );
        let picture = registry()
            .picture(&part, &name)
            .map_err(|e| e.to_string())?;
        Ok(tauri::ipc::Response::new(
            picture.map(|p| p.data).unwrap_or_default(),
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use forensics_core::datasource::memory::BytesSource;
    use forensics_core::datasource::DataSource;

    /// A JSON forged to nest past its reader's limit (RUSTSEC-2026-0650): shown, it ended the
    /// application -- whose build alone has that way in (`raw_value`, asked for by Tauri).
    #[test]
    fn a_json_forged_to_overflow_the_stack_is_refused() {
        let mut text = "1".to_string();
        for _ in 0..100 {
            let inner = format!("{}{text}{}", "[".repeat(120), "]".repeat(120));
            let inner = inner.replace('\\', "\\u005c").replace('"', "\\u0022");
            text = format!(r#"{{"$serde_json::private::RawValue":"{inner}"}}"#);
        }
        // On the stack the commands have.
        let read = move || {
            assert!(serde_json::from_str::<serde_json::Value>(&text).is_err());
            let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(text.into_bytes()));
            let viewers = forensics_core::viewer::ViewerRegistry::with_defaults();
            let _ = viewers.render(&source, "a.json", &Default::default());
        };
        let thread = std::thread::Builder::new().stack_size(2 << 20);
        thread.spawn(read).unwrap().join().unwrap();
    }
}
