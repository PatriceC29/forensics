//! The picture being decoded: its sample planes, and what the decoding and
//! the in-loop filters need to know of every 4x4 luma unit and every CTB.

use super::params::{Pps, Sps};

/// Per-CTB parameters of the slice it belongs to, for the in-loop filters.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct CtbInfo {
    /// `SliceAddrRs` of its slice (`u32::MAX`: not decoded).
    pub slice: u32,
    pub tile: u32,
    pub deblocking_disabled: bool,
    pub beta_offset_div2: i32,
    pub tc_offset_div2: i32,
    pub loop_filter_across_slices: bool,
    pub sao_luma: bool,
    pub sao_chroma: bool,
    pub sao: [Sao; 3],
}

/// SAO parameters of one CTB and component (7.4.9.3).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Sao {
    /// 0: none, 1: band offset, 2: edge offset.
    pub kind: u8,
    pub band_position: u8,
    pub eo_class: u8,
    /// `SaoOffsetVal[1..=4]`.
    pub offsets: [i16; 4],
}

pub(super) struct Picture {
    pub sps: Sps,
    pub pps: Pps,
    /// Y, Cb, Cr (Cb/Cr empty for 4:0:0).
    pub planes: [Vec<u16>; 3],
    /// Width and height of each plane, in its own samples.
    pub plane_size: [(usize, usize); 3],
    /// 4x4 luma units across and down.
    pub units_w: usize,
    pub decoded: Vec<bool>,
    pub intra_mode: Vec<u8>,
    pub ct_depth: Vec<u8>,
    pub qp: Vec<i8>,
    /// Samples the in-loop filters must leave alone (PCM with its loop
    /// filter disabled, or transquant bypass).
    pub no_filter: Vec<bool>,
    /// A transform or prediction block's left / top edge starts here.
    pub edge_v: Vec<bool>,
    pub edge_h: Vec<bool>,
    pub ctbs: Vec<CtbInfo>,
    /// CTB raster address to tile scan, and back; tile id of each CTB.
    pub rs_to_ts: Vec<u32>,
    pub ts_to_rs: Vec<u32>,
    pub tile_id: Vec<u32>,
}

impl Picture {
    pub(super) fn new(sps: &Sps, pps: &Pps) -> Self {
        let (w, h) = (sps.width as usize, sps.height as usize);
        let chroma = if sps.chroma_format_idc == 0 {
            (0, 0)
        } else {
            (w.div_ceil(2), h.div_ceil(2))
        };
        let mid = |depth: u32| 1u16 << (depth - 1);
        let units_w = w.div_ceil(4);
        let units = units_w * h.div_ceil(4);
        let (cw, ch) = (sps.width_in_ctbs() as usize, sps.height_in_ctbs() as usize);
        // Tile scan (6.5.1).
        let mut tile_id = vec![0u32; cw * ch];
        let mut rs_to_ts = vec![0u32; cw * ch];
        let column_of = |x: u32| {
            pps.column_bounds
                .windows(2)
                .position(|b| x >= b[0] && x < b[1])
                .unwrap_or(0)
        };
        let row_of = |y: u32| {
            pps.row_bounds
                .windows(2)
                .position(|b| y >= b[0] && y < b[1])
                .unwrap_or(0)
        };
        for rs in 0..cw * ch {
            let (x, y) = ((rs % cw) as u32, (rs / cw) as u32);
            let (tx, ty) = (column_of(x), row_of(y));
            let mut ts = 0u32;
            for i in 0..tx {
                ts += (pps.row_bounds[ty + 1] - pps.row_bounds[ty])
                    * (pps.column_bounds[i + 1] - pps.column_bounds[i]);
            }
            for j in 0..ty {
                ts += cw as u32 * (pps.row_bounds[j + 1] - pps.row_bounds[j]);
            }
            ts += (y - pps.row_bounds[ty]) * (pps.column_bounds[tx + 1] - pps.column_bounds[tx])
                + x
                - pps.column_bounds[tx];
            rs_to_ts[rs] = ts;
            tile_id[rs] = (ty * (pps.column_bounds.len() - 1) + tx) as u32;
        }
        let mut ts_to_rs = vec![0u32; cw * ch];
        for (rs, &ts) in rs_to_ts.iter().enumerate() {
            ts_to_rs[ts as usize] = rs as u32;
        }
        Self {
            sps: sps.clone(),
            pps: pps.clone(),
            planes: [
                vec![mid(sps.bit_depth_luma); w * h],
                vec![mid(sps.bit_depth_chroma); chroma.0 * chroma.1],
                vec![mid(sps.bit_depth_chroma); chroma.0 * chroma.1],
            ],
            plane_size: [(w, h), chroma, chroma],
            units_w,
            decoded: vec![false; units],
            intra_mode: vec![1; units],
            ct_depth: vec![0; units],
            qp: vec![0; units],
            no_filter: vec![false; units],
            edge_v: vec![false; units],
            edge_h: vec![false; units],
            ctbs: vec![
                CtbInfo {
                    slice: u32::MAX,
                    ..Default::default()
                };
                cw * ch
            ],
            rs_to_ts,
            ts_to_rs,
            tile_id,
        }
    }

    pub(super) fn unit(&self, x: usize, y: usize) -> usize {
        (y >> 2) * self.units_w + (x >> 2)
    }

    /// Fills per-unit `values` over the luma rectangle.
    pub(super) fn fill<T: Copy>(
        units: &mut [T],
        units_w: usize,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        value: T,
    ) {
        for uy in (y >> 2)..((y + h).div_ceil(4)) {
            for ux in (x >> 2)..((x + w).div_ceil(4)) {
                if let Some(u) = units.get_mut(uy * units_w + ux) {
                    *u = value;
                }
            }
        }
    }

    pub(super) fn ctb_of(&self, x: usize, y: usize) -> usize {
        let log2 = self.sps.log2_ctb;
        (y >> log2) * self.sps.width_in_ctbs() as usize + (x >> log2)
    }

    /// Whether luma position `(xn, yn)` is available to the block at
    /// `(xc, yc)` (6.4.1, z-scan order): inside the picture, earlier in
    /// decoding order (CTB tile-scan address, then z-order of the 4x4 units
    /// inside the CTB), and in the same slice and tile. Not "already
    /// reconstructed": the four partitions of an NxN intra CU are earlier
    /// than each other this way while their modes are still being parsed.
    pub(super) fn available(&self, xn: isize, yn: isize, xc: usize, yc: usize) -> bool {
        if xn < 0 || yn < 0 {
            return false;
        }
        let (xn, yn) = (xn as usize, yn as usize);
        if xn >= self.sps.width as usize || yn >= self.sps.height as usize {
            return false;
        }
        let (a, b) = (self.ctb_of(xn, yn), self.ctb_of(xc, yc));
        if self.ctbs[a].slice == u32::MAX
            || self.ctbs[a].slice != self.ctbs[b].slice
            || self.tile_id[a] != self.tile_id[b]
        {
            return false;
        }
        let (ta, tb) = (self.rs_to_ts[a], self.rs_to_ts[b]);
        if ta != tb {
            return ta < tb;
        }
        self.z_order(xn, yn) < self.z_order(xc, yc)
    }

    /// Z-order index of the 4x4 unit holding `(x, y)` within its CTB.
    fn z_order(&self, x: usize, y: usize) -> u32 {
        let mask = (1usize << self.sps.log2_ctb) - 1;
        let (ux, uy) = (((x & mask) >> 2) as u32, ((y & mask) >> 2) as u32);
        let mut z = 0;
        for bit in 0..4 {
            z |= ((ux >> bit) & 1) << (2 * bit);
            z |= ((uy >> bit) & 1) << (2 * bit + 1);
        }
        z
    }

    pub(super) fn bit_depth(&self, c: usize) -> u32 {
        if c == 0 {
            self.sps.bit_depth_luma
        } else {
            self.sps.bit_depth_chroma
        }
    }
}
