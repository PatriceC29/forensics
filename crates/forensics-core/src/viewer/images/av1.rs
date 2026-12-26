//! AV1 still pictures (an AVIF item), decoded by `rav1d` -- the Rust port
//! of dav1d, built without its assembly. Its API is dav1d's C one, so this
//! is the one place of the viewer with `unsafe`: every call is to a
//! function documented by rav1d, with the pointers it asks for (a settings
//! struct, a context, a data buffer and a picture it owns), and every
//! picture is released before returning.

use std::ptr::NonNull;

use rav1d::include::dav1d::data::Dav1dData;
use rav1d::include::dav1d::dav1d::{Dav1dContext, Dav1dSettings};
use rav1d::include::dav1d::headers::{
    DAV1D_PIXEL_LAYOUT_I400, DAV1D_PIXEL_LAYOUT_I420, DAV1D_PIXEL_LAYOUT_I422,
};
use rav1d::include::dav1d::picture::Dav1dPicture;
use rav1d::src::lib::{
    dav1d_close, dav1d_data_create, dav1d_default_settings, dav1d_get_picture, dav1d_open,
    dav1d_picture_unref, dav1d_send_data,
};

use super::yuv::{Layout, Yuv};
use crate::error::ForensicsError;

fn err(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("AV1 : {what}"))
}

/// Pixels a picture may have (rav1d refuses larger ones before allocating).
const FRAME_SIZE_LIMIT: u32 = 64 * 1024 * 1024;

/// A decoder context, closed when dropped.
struct Context(Option<Dav1dContext>);

impl Drop for Context {
    fn drop(&mut self) {
        // Unwinding from a decoder panic: its state can't be trusted to
        // close cleanly (a second panic would abort) -- leaked instead.
        if self.0.is_some() && !std::thread::panicking() {
            // SAFETY: `self.0` came from `dav1d_open` and is closed once.
            unsafe { dav1d_close(Some(NonNull::from(&mut self.0))) };
        }
    }
}

/// A decoded picture, released when dropped.
struct Picture(Dav1dPicture);

impl Drop for Picture {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        // SAFETY: a picture `dav1d_get_picture` filled in (or a zeroed one,
        // which unref ignores), released once.
        unsafe { dav1d_picture_unref(Some(NonNull::from(&mut self.0))) };
    }
}

/// Decodes the AV1 bitstream `obus` (a sequence header and one frame) to
/// its planes. rav1d asserts its way through some damaged streams: a panic
/// is an error here (the vendored copy declares its functions `C-unwind`,
/// so it reaches this `catch_unwind` instead of aborting the process --
/// `vendor/rav1d/NOTICE.md`).
pub(super) fn decode(obus: &[u8]) -> Result<Yuv, ForensicsError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode_unguarded(obus)))
        .unwrap_or_else(|_| Err(err("flux AV1 endommagé (décodage interrompu)")))
}

fn decode_unguarded(obus: &[u8]) -> Result<Yuv, ForensicsError> {
    if obus.is_empty() {
        return Err(err("aucune donnée"));
    }
    let mut settings = std::mem::MaybeUninit::<Dav1dSettings>::uninit();
    // SAFETY: `dav1d_default_settings` initializes the whole struct.
    let mut settings = unsafe {
        dav1d_default_settings(NonNull::new_unchecked(settings.as_mut_ptr()));
        settings.assume_init()
    };
    settings.n_threads = 1;
    settings.max_frame_delay = 1;
    settings.frame_size_limit = FRAME_SIZE_LIMIT;
    let mut context = Context(None);
    // SAFETY: both pointers are to live locals of the right types.
    let opened = unsafe {
        dav1d_open(
            Some(NonNull::from(&mut context.0)),
            Some(NonNull::from(&mut settings)),
        )
    };
    if opened.0 != 0 || context.0.is_none() {
        return Err(err("décodeur indisponible"));
    }
    let mut data = Dav1dData::default();
    // SAFETY: `data` is a live, default (empty) `Dav1dData`; the buffer it
    // returns has `obus.len()` bytes, owned by `data` from here on.
    let buffer = unsafe { dav1d_data_create(Some(NonNull::from(&mut data)), obus.len()) };
    if buffer.is_null() {
        return Err(err("mémoire insuffisante"));
    }
    // SAFETY: `buffer` has room for `obus.len()` bytes (just created).
    unsafe { std::ptr::copy_nonoverlapping(obus.as_ptr(), buffer, obus.len()) };

    let mut picture = Picture(Dav1dPicture::default());
    let mut got = false;
    // Feed the data, taking the picture as soon as there is one; bounded:
    // a damaged stream must not spin.
    for _ in 0..64 {
        if data.sz > 0 {
            // SAFETY: a context from `dav1d_open`, `data` from
            // `dav1d_data_create` (consumed in part or whole).
            let sent = unsafe { dav1d_send_data(context.0, Some(NonNull::from(&mut data))) };
            if sent.0 != 0 && sent.0 != again() {
                break;
            }
        }
        // SAFETY: same context; `picture.0` is ours to fill.
        let r = unsafe { dav1d_get_picture(context.0, Some(NonNull::from(&mut picture.0))) };
        if r.0 == 0 {
            got = true;
            break;
        }
        if r.0 != again() {
            break;
        }
    }
    // Whatever wasn't consumed is released with `data`.
    if data.sz > 0 {
        // SAFETY: `data` still owns its buffer; unref frees it once.
        unsafe {
            rav1d::src::lib::dav1d_data_unref(Some(NonNull::from(&mut data)));
        }
    }
    if !got {
        return Err(err("flux AV1 endommagé ou incomplet"));
    }
    planes(&picture.0)
}

/// dav1d's "try again" result (`-EAGAIN`).
fn again() -> i32 {
    -libc::EAGAIN
}

/// The picture's planes, copied out.
fn planes(p: &Dav1dPicture) -> Result<Yuv, ForensicsError> {
    let (width, height) = (p.p.w, p.p.h);
    if width <= 0 || height <= 0 {
        return Err(err("taille invalide"));
    }
    let (width, height) = (width as usize, height as usize);
    let layout = match p.p.layout {
        DAV1D_PIXEL_LAYOUT_I400 => Layout::Mono,
        DAV1D_PIXEL_LAYOUT_I420 => Layout::I420,
        DAV1D_PIXEL_LAYOUT_I422 => Layout::I422,
        _ => Layout::I444,
    };
    let bit_depth = p.p.bpc as u8;
    let wide = bit_depth > 8;
    let (cw, ch) = layout.chroma_size(width, height);
    let copy =
        |plane: usize, w: usize, h: usize, stride: isize| -> Result<Vec<u16>, ForensicsError> {
            let ptr = p.data[plane]
                .ok_or_else(|| err("plan absent"))?
                .as_ptr()
                .cast::<u8>();
            let mut out = Vec::with_capacity(w * h);
            for y in 0..h {
                // SAFETY: rav1d's picture holds `h` rows of at least `w`
                // samples, `stride` bytes apart, alive until `p` is released.
                let row = unsafe { ptr.offset(y as isize * stride) };
                if wide {
                    let row = unsafe { std::slice::from_raw_parts(row.cast::<u16>(), w) };
                    out.extend_from_slice(row);
                } else {
                    let row = unsafe { std::slice::from_raw_parts(row, w) };
                    out.extend(row.iter().map(|&v| u16::from(v)));
                }
            }
            Ok(out)
        };
    let y = copy(0, width, height, p.stride[0])?;
    let (u, v) = if layout == Layout::Mono {
        (Vec::new(), Vec::new())
    } else {
        (copy(1, cw, ch, p.stride[1])?, copy(2, cw, ch, p.stride[1])?)
    };
    // SAFETY: `seq_hdr`, when set, points into the picture's own reference.
    let (matrix, full_range) = p
        .seq_hdr
        .map(|h| unsafe {
            let h = h.as_ref();
            (h.mtrx as u16, h.color_range != 0)
        })
        .unwrap_or((2, false));
    Ok(Yuv {
        width: width as u32,
        height: height as u32,
        bit_depth,
        layout,
        planes: [y, u, v],
        matrix,
        full_range,
    })
}
