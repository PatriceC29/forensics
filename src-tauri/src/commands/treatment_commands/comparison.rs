use super::*;

// --- Hash comparison ------------------------------------------------------------

/// "Comparaison de hash": the digests already computed for the files
/// ("Calcul des hashs des fichiers") looked up in the chosen hash bases
/// (application data, `forensics_core::hashdb`, searched through their
/// in-memory index). Every match is kept -- a file can be in several bases
/// -- with the base's name and category and the digest that matched
/// (`case::hash_matches`). A run replaces the compared sources' previous
/// matches: what the browser shows is the last comparison's result.
///
/// The work is in [`Treatment::store`] (it needs the case, for the
/// digests): a lookup is microseconds, so the writer keeps up; `process`
/// only paces the run.
pub(super) struct HashComparison {
    pub(super) bases: Vec<forensics_core::hashdb::HashDb>,
    /// Every algorithm of the chosen bases.
    pub(super) algorithms: Vec<String>,
    /// Keeps the bases from being deleted or re-imported meanwhile; freed
    /// with the treatment, at the run's end.
    pub(super) _busy: Option<crate::commands::hashdb_commands::BusyGuard>,
}

impl Treatment for HashComparison {
    type Out = ();
    fn name(&self) -> &'static str {
        "hash_comparison"
    }
    fn buffer_len(&self) -> usize {
        0
    }
    fn needs_volume(&self) -> bool {
        false
    }
    /// Files no longer having a usable digest lose their matches up front;
    /// every other one is replaced as it's compared ([`Self::store`]) -- a
    /// comparison cut short leaves each file with its old or its new result.
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        hash_matches::clear_without_digests(case, source_row, &self.algorithms)
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        hash_matches::files_with_digests(case, source_row, &self.algorithms).map(Some)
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
        let digests = hash_matches::digests_of(conn, file_id, &self.algorithms)?;
        let mut matches = Vec::new();
        for base in &self.bases {
            match base.find(&digests) {
                Ok(Some((algorithm, digest))) => matches.push(hash_matches::NewMatch {
                    base_id: base.info.id.clone(),
                    base_name: base.info.name.clone(),
                    category: base.info.category.as_str().to_string(),
                    algorithm,
                    digest,
                    distance: None,
                    orientation: None,
                }),
                Ok(None) => {}
                Err(e) => log::warn!("hash comparison: base {}: {e}", base.info.name),
            }
        }
        hash_matches::clear_file(conn, file_id)?;
        hash_matches::store_matches(conn, file_id, &matches)
    }
    fn tally(&self, _out: &()) -> String {
        "compared".into()
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "bases": self.bases.iter().map(|b| &b.info.name).collect::<Vec<_>>(),
        })
    }
}
