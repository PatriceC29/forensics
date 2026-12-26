use super::*;

// --- File-type identification -----------------------------------------------

pub(super) struct TypeIdentification;

impl Treatment for TypeIdentification {
    type Out = TypeInfo;
    fn name(&self) -> &'static str {
        "file_type_identification"
    }
    fn stack_size(&self) -> usize {
        magic::MAGIC_STACK_SIZE
    }
    fn buffer_len(&self) -> usize {
        // One read covers both passes: the catalog's signatures look at the
        // first HEADER_READ_LEN bytes, file(1)'s rules further.
        magic::MAGIC_READ_LEN
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        _on_bytes: &mut dyn FnMut(u64),
    ) -> TypeInfo {
        // A link is not read: its content is where it points.
        if file.symlink {
            return typeid::symlink_type();
        }
        let src = fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)).ok();
        let n = src
            .as_ref()
            .and_then(|src| src.read_at(0, buf).ok())
            .unwrap_or(0);
        let head = &buf[..n.min(HEADER_READ_LEN)];
        // A header of zeros says nothing about the rest of the file: only
        // a file that is zeros to its end is "zero-filled".
        let zero_ok = match &src {
            Some(src) if !head.is_empty() && head.iter().all(|&b| b == 0) => {
                buf[..n].iter().all(|&b| b == 0)
                    && (src.len() <= n as u64
                        || typeid::content_is_zero(
                            src.as_ref(),
                            !file.address.contains('!'),
                            &|| cancel.is_cancelled(),
                        ))
            }
            _ => true,
        };
        let info = typeid::identify_checked(&file.name, head, zero_ok);
        magic::refine(&file.name, info, &buf[..n])
    }
    fn store(&self, case: &Case, file_id: i64, out: &TypeInfo) -> Result<(), CaseError> {
        file_types::store_type(case.connection(), file_id, out)
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        file_types::files_with_type(case, source_row)
    }
    fn tally(&self, out: &TypeInfo) -> String {
        serde_json::to_value(out.status)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default()
    }
}
