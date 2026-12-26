use super::*;
use forensics_core::case::perceptual as stored;
use forensics_core::perceptual::{self, source, Algorithm};

// --- Perceptual hashes ---------------------------------------------------------

/// "Empreintes perceptuelles": a hash of what each picture shows -- the
/// images the viewers read and the recordings the media helper decodes -- by
/// the algorithms chosen, kept in the case (`case::perceptual`) for
/// [`PerceptualComparison`] to look up in the perceptual bases. The settings
/// are the examiner's: which algorithms, whether images and recordings, how
/// many pictures of a recording, whether the mirrored and turned versions are
/// hashed too, the smallest picture, and (as for every treatment that reads
/// whole files) a size limit. A file already hashed with settings that cover
/// these is skipped unless the run recomputes.
pub(super) struct PerceptualHashing {
    pub(super) settings: stored::Settings,
    pub(super) algorithms: Vec<Algorithm>,
    pub(super) images: bool,
    pub(super) videos: bool,
    pub(super) max_size: Option<u64>,
}

pub(super) struct PerceptualOutcome {
    pub(super) state: stored::State,
    pub(super) hashes: Vec<stored::NewHash>,
    /// A recording: the settings' number of frames applies to it only.
    pub(super) video: bool,
}

impl PerceptualOutcome {
    fn none(state: stored::State, video: bool) -> Self {
        Self {
            state,
            hashes: Vec::new(),
            video,
        }
    }
}

impl Treatment for PerceptualHashing {
    type Out = PerceptualOutcome;
    fn name(&self) -> &'static str {
        "perceptual_hashing"
    }
    /// The viewers' decoders (PDF layout, AV1...) recurse deeply.
    fn stack_size(&self) -> usize {
        forensics_core::thumbnail::VIEWER_STACK_SIZE
    }
    fn buffer_len(&self) -> usize {
        1
    }
    fn reads_whole_content(&self) -> bool {
        true
    }
    fn size_limit(&self) -> Option<u64> {
        self.max_size
    }
    /// By extension, from the row alone: what the settings ask for.
    fn wanted(&self, file: &FileForTreatment) -> bool {
        match source::kind(&file.name) {
            Some(source::Kind::Image) => self.images,
            Some(source::Kind::Video) => self.videos,
            None => false,
        }
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        _on_bytes: &mut dyn FnMut(u64),
    ) -> PerceptualOutcome {
        let video = source::kind(&file.name) == Some(source::Kind::Video);
        let Ok(opened) = fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) else {
            return PerceptualOutcome::none(stored::State::Failed, video);
        };
        let opened: Arc<dyn forensics_core::datasource::DataSource> = opened.into();
        let min_side = self.settings.min_side;
        let native_pdq = self.algorithms.contains(&Algorithm::Pdq);
        let pictures = if video {
            source::recording(
                &opened,
                &file.name,
                self.settings.frames,
                min_side,
                native_pdq,
                cancel,
            )
        } else {
            source::image(&opened, &file.name, min_side, native_pdq)
        };
        let pictures = match pictures {
            source::Outcome::Made(p) => p,
            source::Outcome::Unsupported | source::Outcome::TooSmall => {
                return PerceptualOutcome::none(stored::State::None, video)
            }
            source::Outcome::Failed(_) => {
                return PerceptualOutcome::none(stored::State::Failed, video)
            }
        };
        let orientations = self.settings.orientations > 1;
        let mut out = Vec::new();
        for (frame, base) in &pictures {
            let hashed = perceptual::hash(base, &self.algorithms, orientations);
            for (algorithm, variants) in hashed.hashes {
                out.push(stored::NewHash {
                    algorithm: algorithm.name().to_string(),
                    frame: *frame,
                    quality: hashed.quality,
                    variants,
                });
            }
        }
        PerceptualOutcome {
            state: stored::State::Ok,
            hashes: out,
            video,
        }
    }
    fn store(&self, case: &Case, file_id: i64, out: &PerceptualOutcome) -> Result<(), CaseError> {
        // An image has one picture whatever the number of frames asked: its
        // state covers any.
        let mut settings = self.settings.clone();
        if !out.video {
            settings.frames = source::MAX_FRAMES;
        }
        stored::store(
            case.connection(),
            file_id,
            out.state,
            &settings,
            &out.hashes,
        )
    }
    fn tally(&self, out: &PerceptualOutcome) -> String {
        match out.state {
            stored::State::Ok => "hashed",
            stored::State::None => "nothing",
            stored::State::Failed => "failed",
        }
        .into()
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "algorithms": self.settings.algorithms,
            "images": self.images,
            "videos": self.videos,
            "frames": self.settings.frames,
            "orientations": self.settings.orientations,
            "min_side": self.settings.min_side,
            "max_size": self.max_size,
        })
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        stored::files_done(case, source_row, &self.settings)
    }
}

// --- Perceptual comparison -----------------------------------------------------

/// "Comparaison d'empreintes perceptuelles": the hashes already made for the
/// case's pictures looked up, by distance, in the chosen perceptual bases
/// (application data, `forensics_core::hashdb`). Each base is searched with
/// its algorithm's threshold (the examiner's, PDQ's own 31 of 256 and 10 of 64
/// by default); a picture of a recording counts by its best frame; pictures
/// of a quality under the minimum are left out (a flat picture is near
/// everything flat). A file's match in a base keeps the entry that matched,
/// the distance and the orientation, in `file_hash_match` beside the exact
/// matches -- so the browser's hash set and category columns show both -- and
/// a run supersedes only the perceptual ones of the compared sources.
///
/// The lookups are in [`Treatment::store`] (they need the case, for the
/// hashes), on the writer's thread: a scan of a base is a few XORs an entry.
pub(super) struct PerceptualComparison {
    pub(super) bases: Vec<forensics_core::hashdb::HashDb>,
    /// Every algorithm of the chosen bases.
    pub(super) algorithms: Vec<String>,
    /// Bits that may differ, per algorithm name.
    pub(super) thresholds: std::collections::HashMap<String, u32>,
    pub(super) min_quality: u8,
    /// Keeps the bases from being deleted or re-imported meanwhile.
    pub(super) _busy: Option<crate::commands::hashdb_commands::BusyGuard>,
}

impl Treatment for PerceptualComparison {
    type Out = ();
    fn name(&self) -> &'static str {
        "perceptual_comparison"
    }
    fn buffer_len(&self) -> usize {
        0
    }
    fn needs_volume(&self) -> bool {
        false
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        stored::clear_matches_without_hashes(case, source_row, &self.algorithms)
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        stored::files_with(case, source_row, &self.algorithms).map(Some)
    }
    fn process(
        &self,
        _fs: &dyn FileSystem,
        _file: &FileForTreatment,
        _buf: &mut [u8],
        _cancel: &CancellationToken,
        _on_bytes: &mut dyn FnMut(u64),
    ) {
    }
    fn store(&self, case: &Case, file_id: i64, _out: &()) -> Result<(), CaseError> {
        let conn = case.connection();
        let hashes = stored::hashes_of(conn, file_id)?;
        let mut matches = Vec::new();
        for base in &self.bases {
            let Some(algorithm) = base.perceptual() else {
                continue;
            };
            let threshold = self
                .thresholds
                .get(algorithm.name())
                .copied()
                .unwrap_or_else(|| algorithm.default_threshold());
            // The best frame of the file against this base.
            let mut best: Option<forensics_core::hashdb::Similar> = None;
            for h in hashes
                .iter()
                .filter(|h| h.algorithm == algorithm.name() && h.quality >= self.min_quality)
            {
                match base.find_similar(&h.variants, threshold) {
                    Ok(Some(s)) if best.as_ref().is_none_or(|b| s.distance < b.distance) => {
                        best = Some(s)
                    }
                    Ok(_) => {}
                    Err(e) => {
                        log::warn!("perceptual comparison: base {}: {e}", base.info.name);
                        break;
                    }
                }
            }
            if let Some(s) = best {
                matches.push(hash_matches::NewMatch {
                    base_id: base.info.id.clone(),
                    base_name: base.info.name.clone(),
                    category: base.info.category.as_str().to_string(),
                    algorithm: algorithm.name().to_string(),
                    digest: perceptual::to_hex(&s.hash),
                    distance: Some(s.distance),
                    orientation: Some(s.orientation as u32),
                });
            }
        }
        hash_matches::clear_file_perceptual(conn, file_id)?;
        hash_matches::store_matches(conn, file_id, &matches)
    }
    fn tally(&self, _out: &()) -> String {
        "compared".into()
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "bases": self.bases.iter().map(|b| &b.info.name).collect::<Vec<_>>(),
            "thresholds": self.thresholds,
            "min_quality": self.min_quality,
        })
    }
}
