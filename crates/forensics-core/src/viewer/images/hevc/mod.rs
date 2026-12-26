//! HEVC (H.265) intra decoder -- what a HEIC picture is coded with.
//! Hand-written from the published standard (ITU-T H.265), since no
//! decoder in Rust alone exists: an HEIC item is a still picture, so only
//! intra (I) slices are decoded -- the Main, Main 10 and Main Still Picture
//! profiles, 4:2:0 or monochrome, up to 12 bits. Whatever this decoder
//! doesn't implement is refused by name, never decoded wrongly.
//!
//! Everything read comes from untrusted bytes: sizes are bounded before
//! allocating, every syntax element range-checked, and a stream that runs
//! out ends the decoding with an error -- never a panic (the viewer
//! catches one anyway).

mod bits;
mod cabac;
mod filter;
mod intra;
mod params;
mod picture;
mod slice;
mod transform;

use super::yuv::{Layout, Yuv};
use crate::error::ForensicsError;

type Result<T> = std::result::Result<T, ForensicsError>;

fn bad(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("HEVC : {what}"))
}

fn unsupported(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("HEVC : non pris en charge ({what})"))
}

/// Luma samples a picture may have (a HEIC tile is 512x512 to 1024x1024;
/// a whole HEVC picture this big is already unusual).
const MAX_PIXELS: u64 = 64 * 1024 * 1024;

/// Decodes the first picture of `nals` (NAL units without start codes or
/// length prefixes, parameter sets first) to its planes.
pub(crate) fn decode(nals: &[&[u8]]) -> Result<Yuv> {
    let mut spss = Vec::new();
    let mut ppss: Vec<params::Pps> = Vec::new();
    let mut pic: Option<picture::Picture> = None;
    let mut previous: Option<slice::SliceHeader> = None;
    let mut saved = slice::Saved::default();
    let mut slices = 0;
    for nal in nals {
        if nal.len() < 3 {
            continue;
        }
        let kind = (nal[0] >> 1) & 0x3F;
        let layer = ((nal[0] & 1) << 5) | (nal[1] >> 3);
        if layer != 0 {
            continue;
        }
        match kind {
            33 => {
                let sps = params::parse_sps(&bits::unescape(nal))?;
                spss.retain(|s: &params::Sps| s.id != sps.id);
                spss.push(sps);
            }
            34 => {
                let pps = params::parse_pps(&bits::unescape(nal), &spss)?;
                ppss.retain(|p| p.id != pps.id);
                ppss.push(pps);
            }
            0..=21 => {
                let rbsp = bits::unescape(nal);
                let header = slice::parse_header(&rbsp, kind, &spss, &ppss, previous.as_ref())?;
                if header.first_in_picture {
                    if pic.is_some() {
                        break; // the next picture: only the first is shown
                    }
                    let pps = ppss
                        .iter()
                        .find(|p| p.id == header.pps_id)
                        .ok_or_else(|| bad("PPS absent"))?;
                    let sps = spss
                        .iter()
                        .find(|s| s.id == pps.sps_id)
                        .ok_or_else(|| bad("SPS absent"))?;
                    if u64::from(sps.width) * u64::from(sps.height) > MAX_PIXELS {
                        return Err(unsupported("image trop grande"));
                    }
                    pic = Some(picture::Picture::new(sps, pps));
                }
                let Some(p) = pic.as_mut() else {
                    // A slice before the picture's first: skipped.
                    continue;
                };
                if p.pps.id != header.pps_id {
                    return Err(unsupported("plusieurs PPS dans une image"));
                }
                if !header.dependent {
                    previous = Some(header.clone());
                }
                slice::decode_data(p, &header, &rbsp, &mut saved)?;
                slices += 1;
            }
            _ => {}
        }
    }
    let mut pic = pic.ok_or_else(|| bad("aucune image dans le flux"))?;
    if slices == 0 {
        return Err(bad("aucune tranche décodée"));
    }
    filter::deblock(&mut pic);
    filter::sao(&mut pic);
    Ok(output(pic))
}

/// The picture's planes, cropped to its conformance window.
fn output(pic: picture::Picture) -> Yuv {
    let sps = &pic.sps;
    let [left, right, top, bottom] = sps.crop;
    let (w, h) = (sps.width as usize, sps.height as usize);
    let (cw, ch) = (
        w.saturating_sub((left + right) as usize).max(1),
        h.saturating_sub((top + bottom) as usize).max(1),
    );
    let crop = |plane: &[u16], pw: usize, x0: usize, y0: usize, ow: usize, oh: usize| {
        let mut out = Vec::with_capacity(ow * oh);
        for y in 0..oh {
            let row = (y0 + y) * pw + x0;
            out.extend_from_slice(&plane[row..row + ow]);
        }
        out
    };
    let mono = sps.chroma_format_idc == 0;
    let y_plane = crop(&pic.planes[0], w, left as usize, top as usize, cw, ch);
    let (u, v) = if mono {
        (Vec::new(), Vec::new())
    } else {
        let (pw, _) = pic.plane_size[1];
        let (ow, oh) = (cw.div_ceil(2), ch.div_ceil(2));
        let (x0, y0) = (left as usize / 2, top as usize / 2);
        (
            crop(&pic.planes[1], pw, x0, y0, ow, oh),
            crop(&pic.planes[2], pw, x0, y0, ow, oh),
        )
    };
    Yuv {
        width: cw as u32,
        height: ch as u32,
        bit_depth: sps.bit_depth_luma as u8,
        layout: if mono { Layout::Mono } else { Layout::I420 },
        planes: [y_plane, u, v],
        matrix: sps.matrix,
        full_range: sps.full_range,
    }
}

#[cfg(test)]
mod tests;
