use super::*;
use forensics_core::case::file_thumbnails::{self, ThumbState};
use forensics_core::thumbnail::{self, Outcome};

// --- Miniatures -------------------------------------------------------------

/// "Générer les miniatures": the small pictures of the browser's thumbnail
/// view, made ahead so the view fills at once. Stored in the case
/// (`file_thumbnail`); a file with nothing to draw, or that could not be
/// drawn, is recorded too and not retried.
pub(super) struct Thumbnails;

pub(super) enum ThumbOutcome {
    Made {
        width: u32,
        height: u32,
        jpeg: Vec<u8>,
    },
    Nothing,
    Failed,
}

impl Treatment for Thumbnails {
    type Out = ThumbOutcome;
    fn name(&self) -> &'static str {
        "thumbnails"
    }
    /// The viewers' decoders (PDF layout, AV1...) recurse deeply.
    fn stack_size(&self) -> usize {
        forensics_core::thumbnail::VIEWER_STACK_SIZE
    }
    fn buffer_len(&self) -> usize {
        1
    }
    /// By extension, from the row alone: a renamed picture is still drawn by
    /// the view when it is shown.
    fn wanted(&self, file: &FileForTreatment) -> bool {
        thumbnail::probably_picture(&file.name)
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        _cancel: &CancellationToken,
        _on_bytes: &mut dyn FnMut(u64),
    ) -> ThumbOutcome {
        let Ok(source) = fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) else {
            return ThumbOutcome::Failed;
        };
        let source: std::sync::Arc<dyn forensics_core::datasource::DataSource> = source.into();
        match thumbnail::make(&source, &file.name, thumbnail::SIDE) {
            Outcome::Made(t) => ThumbOutcome::Made {
                width: t.width,
                height: t.height,
                jpeg: t.jpeg,
            },
            Outcome::Unsupported => ThumbOutcome::Nothing,
            Outcome::Failed(why) => {
                tracing::warn!(file = %file.path, "miniature not made: {why}");
                ThumbOutcome::Failed
            }
        }
    }
    fn store(&self, case: &Case, file_id: i64, out: &ThumbOutcome) -> Result<(), CaseError> {
        let conn = case.connection();
        match out {
            ThumbOutcome::Made {
                width,
                height,
                jpeg,
            } => file_thumbnails::store(conn, file_id, ThumbState::Ok, *width, *height, jpeg),
            ThumbOutcome::Nothing => {
                file_thumbnails::store(conn, file_id, ThumbState::None, 0, 0, &[])
            }
            ThumbOutcome::Failed => {
                file_thumbnails::store(conn, file_id, ThumbState::Failed, 0, 0, &[])
            }
        }
    }
    fn tally(&self, out: &ThumbOutcome) -> String {
        match out {
            ThumbOutcome::Made { .. } => "made",
            ThumbOutcome::Nothing => "nothing",
            ThumbOutcome::Failed => "failed",
        }
        .into()
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        file_thumbnails::files_with_thumbnail(case, source_row)
    }
}
