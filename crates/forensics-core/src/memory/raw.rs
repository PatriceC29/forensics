//! A **raw** physical memory of a Windows x64 machine (WinPmem, DumpIt, a hypervisor's
//! snapshot written as is): no header, the file *is* the address space. It is
//! recognised by what Windows leaves in the first megabyte of every x64 machine,
//! the *low stub* the processors start from (`PROCESSOR_START_BLOCK`, physical page
//! 1): a `jmp` at its start, the kernel's entry address at 0x70 and the kernel's
//! page-table root (`CR3`) at 0xa0 -- the root being checked to be the top of real
//! page tables of the image, so that a file merely starting with the same byte is
//! not taken for one.
//!
//! What a header would have said is learned: the architecture is AMD64, the root is
//! `CR3`, the kernel's entry point is kept (`PsLoadedModuleList` is found from it
//! when the modules are asked for, [`super::kernel::find_module_list`]).

use std::sync::Arc;

use super::vm::{Arch, Space};
use super::{u64le, Format, Image, Run, Value};
use crate::datasource::DataSource;

/// Smaller than this is not a machine's memory.
const MIN_LEN: u64 = 16 << 20;

/// What the low stub gives: the kernel's entry point and `CR3`.
pub fn low_stub(source: &dyn DataSource) -> Option<(u64, u64)> {
    if source.len() < MIN_LEN {
        return None;
    }
    let page = source.read_range(0x1000..0x10c0).ok()?;
    if page.len() < 0xc0 || page[0] != 0xe9 {
        return None;
    }
    let entry = u64le(&page, 0x70)?;
    let cr3 = u64le(&page, 0xa0)? & 0x000f_ffff_ffff_f000;
    // A kernel address, and a root that is one.
    if entry >> 47 != 0x1ffff || cr3 == 0 || cr3 >= source.len() {
        return None;
    }
    let mut space = Space::new(source, Arch::X64, cr3);
    space.is_root(cr3).then_some((entry, cr3))
}

pub fn open(source: &Arc<dyn DataSource>) -> Option<Image> {
    let (entry, cr3) = low_stub(source.as_ref())?;
    let mut image = Image::new(Format::RawWindows);
    image.fact(
        "memoryArchitecture",
        "Architecture",
        Value::Text("AMD64".into()),
    );
    image.fact(
        "memoryDirectoryBase",
        "Directory table base",
        Value::Text(format!("{cr3:#x}")),
    );
    image.fact(
        "memoryKernelEntry",
        "Kernel entry point",
        Value::Text(format!("{entry:#x}")),
    );
    image.fact(
        "memoryCaptured",
        "Memory in the file",
        Value::Bytes(source.len()),
    );
    image.runs.push(Run {
        address: 0,
        len: source.len(),
        offset: 0,
    });
    image.warn("A raw image has no header: the file is the address space, and the page-table root comes from the processor start block.");
    Some(image)
}

/// A memory the examiner said is one, with no header and no processor start block to
/// tell what system it came from: the file is the address space and nothing more is
/// claimed. What does not need the system -- strings, URLs, addresses, media,
/// executables, `$MFT` records, the symbols of loaded modules -- is searched; the
/// structures of an operating system (processes, handles...) are not.
pub fn open_unknown(source: &Arc<dyn DataSource>) -> Image {
    let mut image = Image::new(Format::RawUnknown);
    image.fact(
        "memoryCaptured",
        "Memory in the file",
        Value::Bytes(source.len()),
    );
    image.runs.push(Run {
        address: 0,
        len: source.len(),
        offset: 0,
    });
    image.warn("A raw image of a system that is not told: the file is the address space; what is searched is what needs no system (strings, URLs, addresses, media, executables).");
    image
}
