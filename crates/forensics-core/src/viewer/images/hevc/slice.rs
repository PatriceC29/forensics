//! A slice segment: its header (H.265 7.3.6) and its data -- coding tree
//! units parsed (7.3.8) and reconstructed as they go (intra prediction,
//! scaling, inverse transform), for intra (I) slices.

use super::bits::Bits;
use super::cabac::{self, Cabac, Contexts};
use super::params::{diagonal_scan, slice_st_ref_pic_set, Pps, Sps};
use super::picture::{Picture, Sao};
use super::{bad, intra, transform, unsupported, Result};

#[derive(Debug, Clone)]
pub(super) struct SliceHeader {
    pub pps_id: u32,
    pub first_in_picture: bool,
    pub dependent: bool,
    /// `slice_segment_address` (CTB raster address).
    pub address: u32,
    /// `SliceAddrRs`: the address of the independent slice segment.
    pub slice_addr: u32,
    pub sao_luma: bool,
    pub sao_chroma: bool,
    pub qp: i32,
    pub cb_qp_offset: i32,
    pub cr_qp_offset: i32,
    pub deblocking_disabled: bool,
    pub beta_offset_div2: i32,
    pub tc_offset_div2: i32,
    pub loop_filter_across_slices: bool,
    /// Byte where the slice data starts, in the RBSP.
    pub data_offset: usize,
}

/// Parses a slice segment header; `previous`: the last independent slice
/// segment's header of this picture (a dependent one copies it).
pub(super) fn parse_header(
    rbsp: &[u8],
    nal_type: u8,
    spss: &[Sps],
    ppss: &[Pps],
    previous: Option<&SliceHeader>,
) -> Result<SliceHeader> {
    let mut b = Bits::new(rbsp);
    b.skip(16)?;
    let first_in_picture = b.flag()?;
    if (16..=23).contains(&nal_type) {
        b.skip(1)?; // no_output_of_prior_pics_flag
    }
    let pps_id = b.ue()?;
    let pps = ppss
        .iter()
        .find(|p| p.id == pps_id)
        .ok_or_else(|| bad("PPS absent"))?;
    let sps = spss
        .iter()
        .find(|s| s.id == pps.sps_id)
        .ok_or_else(|| bad("SPS absent"))?;
    let mut dependent = false;
    let mut address = 0;
    if !first_in_picture {
        if pps.dependent_slice_segments {
            dependent = b.flag()?;
        }
        let ctbs = sps.width_in_ctbs() * sps.height_in_ctbs();
        let bits = 32 - (ctbs - 1).leading_zeros();
        address = b.u(bits)?;
        if address >= ctbs {
            return Err(bad("adresse de tranche invalide"));
        }
    }
    let mut h = if dependent {
        let mut h = previous
            .cloned()
            .ok_or_else(|| bad("tranche dépendante sans tranche d'origine"))?;
        h.dependent = true;
        h
    } else {
        b.skip(pps.num_extra_slice_header_bits as usize)?;
        let slice_type = b.ue()?;
        if slice_type != 2 {
            return Err(unsupported("tranche HEVC inter (P/B)"));
        }
        if pps.output_flag_present {
            b.skip(1)?;
        }
        // (separate_colour_plane_flag is only possible in 4:4:4.)
        if nal_type != 19 && nal_type != 20 {
            b.skip(sps.log2_max_poc_lsb as usize)?;
            if !b.flag()? {
                slice_st_ref_pic_set(&mut b, sps)?;
            } else if sps.st_rps_delta_pocs.len() > 1 {
                let n = sps.st_rps_delta_pocs.len() as u32;
                b.skip((32 - (n - 1).leading_zeros()) as usize)?;
            }
            if sps.long_term_refs {
                let mut count = 0;
                if sps.num_long_term_ref_pics_sps > 0 {
                    count += b.ue()?;
                }
                count += b.ue()?;
                if count > 32 {
                    return Err(bad("en-tête de tranche invalide"));
                }
                for _ in 0..count {
                    // lt_idx_sps or poc_lsb_lt + used_by_curr_pic_lt_flag
                    // -- an I picture uses none; the widths are what count.
                    if sps.num_long_term_ref_pics_sps > 1 {
                        let n = sps.num_long_term_ref_pics_sps;
                        b.skip((32 - (n - 1).leading_zeros()) as usize)?;
                    } else {
                        b.skip(sps.log2_max_poc_lsb as usize + 1)?;
                    }
                    if b.flag()? {
                        b.ue()?;
                    }
                }
            }
            if sps.temporal_mvp {
                b.skip(1)?;
            }
        }
        let (mut sao_luma, mut sao_chroma) = (false, false);
        if sps.sao {
            sao_luma = b.flag()?;
            if sps.chroma_format_idc != 0 {
                sao_chroma = b.flag()?;
            }
        }
        let qp = pps.init_qp + b.se()?;
        let (mut cb, mut cr) = (0, 0);
        if pps.slice_chroma_qp_offsets_present {
            cb = b.se()?;
            cr = b.se()?;
        }
        let mut deblocking_disabled = pps.deblocking_disabled;
        let (mut beta, mut tc) = (pps.beta_offset_div2, pps.tc_offset_div2);
        if pps.deblocking_override_enabled && b.flag()? {
            deblocking_disabled = b.flag()?;
            if !deblocking_disabled {
                beta = b.se()?;
                tc = b.se()?;
            }
        }
        let mut across = pps.loop_filter_across_slices;
        if pps.loop_filter_across_slices && (sao_luma || sao_chroma || !deblocking_disabled) {
            across = b.flag()?;
        }
        SliceHeader {
            pps_id,
            first_in_picture,
            dependent: false,
            address,
            slice_addr: address,
            sao_luma,
            sao_chroma,
            qp,
            cb_qp_offset: cb,
            cr_qp_offset: cr,
            deblocking_disabled,
            beta_offset_div2: beta,
            tc_offset_div2: tc,
            loop_filter_across_slices: across,
            data_offset: 0,
        }
    };
    h.first_in_picture = first_in_picture;
    h.address = address;
    if pps.tiles || pps.entropy_coding_sync {
        let count = b.ue()?;
        if count > 0 {
            let bits = b.ue()? + 1;
            if bits > 32 {
                return Err(bad("en-tête de tranche invalide"));
            }
            b.skip(count as usize * bits as usize)?;
        }
    }
    if pps.slice_header_extension {
        let len = b.ue()?;
        b.skip(len as usize * 8)?;
    }
    // byte_alignment(): a one, then zeros.
    if b.bit()? != 1 {
        return Err(bad("en-tête de tranche invalide"));
    }
    while !b.is_aligned() {
        b.skip(1)?;
    }
    h.data_offset = b.byte_pos();
    Ok(h)
}

/// Contexts kept between the slice segments of a picture: at the end of
/// the last one (for a dependent segment), and after the 2nd CTB of the
/// last CTB row (WPP).
#[derive(Default)]
pub(super) struct Saved {
    pub dependent: Option<Contexts>,
    pub wpp: Option<Contexts>,
}

/// What the decoding of a slice carries from CTU to CTU.
pub(super) struct SliceDecoder<'a, 'p> {
    pic: &'p mut Picture,
    h: &'a SliceHeader,
    cabac: Cabac<'a>,
    ctx: Contexts,
    qp_y: i32,
    /// `qPY_PREV`: QpY of the last coding unit of the previous quantization
    /// group.
    qp_prev: i32,
    qg_pred: i32,
    cu_qp_delta: i32,
    cu_qp_delta_coded: bool,
    cu_transquant_bypass: bool,
    /// The current CU's luma intra modes (one, or four for NxN) and
    /// chroma mode.
    luma_modes: [u32; 4],
    chroma_mode: u32,
    coeffs: Vec<i32>,
}

/// Decodes a slice segment's data into `pic`, carrying `saved` from and to
/// the picture's other segments.
pub(super) fn decode_data(
    pic: &mut Picture,
    h: &SliceHeader,
    rbsp: &[u8],
    saved: &mut Saved,
) -> Result<()> {
    let sps_qp_bd = 6 * (pic.sps.bit_depth_luma as i32 - 8);
    if h.qp < -sps_qp_bd || h.qp > 51 {
        return Err(bad("QP de tranche invalide"));
    }
    let mut d = SliceDecoder {
        cabac: Cabac::new(rbsp, h.data_offset)?,
        ctx: Contexts::new(h.qp),
        qp_y: h.qp,
        qp_prev: h.qp,
        qg_pred: h.qp,
        cu_qp_delta: 0,
        cu_qp_delta_coded: false,
        cu_transquant_bypass: false,
        luma_modes: [1; 4],
        chroma_mode: 1,
        coeffs: vec![0; 32 * 32],
        h,
        pic,
    };
    d.run(saved)
}

impl SliceDecoder<'_, '_> {
    fn sps(&self) -> &Sps {
        &self.pic.sps
    }
    fn pps(&self) -> &Pps {
        &self.pic.pps
    }

    fn run(&mut self, saved: &mut Saved) -> Result<()> {
        let w = self.sps().width_in_ctbs() as usize;
        let total = self.pic.rs_to_ts.len();
        let mut ts = self.pic.rs_to_ts[self.h.address as usize] as usize;
        let log2 = self.sps().log2_ctb;
        let wpp = self.pps().entropy_coding_sync;
        let columns = self.pps().column_bounds.len() - 1;
        let tile_x0 = |pic: &Picture, rs: usize| {
            pic.pps.column_bounds[pic.tile_id[rs] as usize % columns] as usize
        };
        let mut first = true;
        loop {
            let rs = self.pic.ts_to_rs[ts] as usize;
            let (cx, cy) = (rs % w, rs / w);
            let tile = self.pic.tile_id[rs];
            let x0 = tile_x0(self.pic, rs);
            let tile_start =
                ts == 0 || self.pic.tile_id[self.pic.ts_to_rs[ts - 1] as usize] != tile;
            let row_start = wpp && cx == x0;
            // Context initialization at this CTB (9.3.1), in the standard's
            // order: a tile's first CTB, a row's first under WPP (from the
            // CTB above-right when available), a dependent segment's first.
            if tile_start {
                self.ctx = Contexts::new(self.h.qp);
            } else if row_start {
                let above_right = (cy > 0 && cx + 1 < w).then(|| (cy - 1) * w + cx + 1);
                let available = above_right.is_some_and(|t| {
                    self.pic.tile_id[t] == tile
                        && self.pic.ctbs[t].slice == self.h.slice_addr
                        && self.pic.decoded[self.pic.unit((cx + 1) << log2, (cy - 1) << log2)]
                });
                self.ctx = match (&saved.wpp, available) {
                    (Some(c), true) => c.clone(),
                    _ => Contexts::new(self.h.qp),
                };
            } else if first && self.h.dependent {
                if let Some(c) = &saved.dependent {
                    self.ctx = c.clone();
                }
            }
            // qPY_PREV restarts at a slice's (not a dependent segment's), a
            // tile's, or a WPP row's first quantization group.
            if tile_start || row_start || (first && !self.h.dependent) {
                self.qp_prev = self.h.qp;
            }
            first = false;
            self.ctb(rs, cx, cy)?;
            if self.cabac.exhausted() {
                return Err(bad("données de tranche tronquées"));
            }
            if wpp && cx == x0 + 1 {
                saved.wpp = Some(self.ctx.clone());
            }
            let end = self.cabac.terminate() == 1;
            ts += 1;
            if end {
                saved.dependent = Some(self.ctx.clone());
                return Ok(());
            }
            if ts >= total {
                return Err(bad("tranche au-delà de l'image"));
            }
            let next = self.pic.ts_to_rs[ts] as usize;
            if self.pic.tile_id[next] != tile || (wpp && next % w == tile_x0(self.pic, next)) {
                // end_of_subset_one_bit, then a new substream.
                if self.cabac.terminate() != 1 {
                    return Err(bad("fin de sous-flux attendue"));
                }
                let start = self.cabac.aligned_byte();
                self.cabac = Cabac::new(self.cabac.data(), start)?;
            }
        }
    }

    fn ctb(&mut self, rs: usize, cx: usize, cy: usize) -> Result<()> {
        let h = self.h;
        let info = &mut self.pic.ctbs[rs];
        info.slice = h.slice_addr;
        info.tile = self.pic.tile_id[rs];
        info.deblocking_disabled = h.deblocking_disabled;
        info.beta_offset_div2 = h.beta_offset_div2;
        info.tc_offset_div2 = h.tc_offset_div2;
        info.loop_filter_across_slices = h.loop_filter_across_slices;
        info.sao_luma = h.sao_luma;
        info.sao_chroma = h.sao_chroma;
        if h.sao_luma || h.sao_chroma {
            self.sao(rs, cx, cy)?;
        }
        let log2 = self.sps().log2_ctb;
        self.coding_quadtree(cx << log2, cy << log2, log2, 0)
    }

    // --- SAO syntax (7.3.8.3) ---------------------------------------------

    fn sao(&mut self, rs: usize, cx: usize, cy: usize) -> Result<()> {
        let w = self.sps().width_in_ctbs() as usize;
        let same = |pic: &Picture, other: usize| {
            pic.ctbs[other].slice == pic.ctbs[rs].slice && pic.tile_id[other] == pic.tile_id[rs]
        };
        if cx > 0 && same(self.pic, rs - 1) {
            let merge = self.cabac.decision(&mut self.ctx.0[cabac::SAO_MERGE]) == 1;
            if merge {
                self.pic.ctbs[rs].sao = self.pic.ctbs[rs - 1].sao;
                return Ok(());
            }
        }
        if cy > 0 && same(self.pic, rs - w) {
            let merge = self.cabac.decision(&mut self.ctx.0[cabac::SAO_MERGE]) == 1;
            if merge {
                self.pic.ctbs[rs].sao = self.pic.ctbs[rs - w].sao;
                return Ok(());
            }
        }
        let components = if self.sps().chroma_format_idc == 0 {
            1
        } else {
            3
        };
        let mut sao = [Sao::default(); 3];
        for c in 0..components {
            let enabled = if c == 0 {
                self.h.sao_luma
            } else {
                self.h.sao_chroma
            };
            if !enabled {
                continue;
            }
            if c == 2 {
                sao[2].kind = sao[1].kind;
                sao[2].eo_class = sao[1].eo_class;
            } else {
                // sao_type_idx: TR, cMax 2, first bin context-coded.
                sao[c].kind = if self.cabac.decision(&mut self.ctx.0[cabac::SAO_TYPE]) == 0 {
                    0
                } else if self.cabac.bypass() == 0 {
                    1
                } else {
                    2
                };
            }
            if sao[c].kind == 0 {
                continue;
            }
            let bit_depth = self.pic.bit_depth(c);
            let c_max = (1u32 << (bit_depth.min(10) - 5)) - 1;
            let mut abs = [0i16; 4];
            for a in abs.iter_mut() {
                let mut v = 0;
                while v < c_max && self.cabac.bypass() == 1 {
                    v += 1;
                }
                *a = v as i16;
            }
            let scale = if c == 0 {
                self.pps().log2_sao_offset_scale_luma
            } else {
                self.pps().log2_sao_offset_scale_chroma
            };
            if sao[c].kind == 1 {
                for a in abs.iter_mut() {
                    if *a != 0 && self.cabac.bypass() == 1 {
                        *a = -*a;
                    }
                }
                sao[c].band_position = self.cabac.bypass_bits(5) as u8;
                sao[c].offsets = abs.map(|a| a << scale);
            } else {
                sao[c].offsets = [abs[0], abs[1], -abs[2], -abs[3]].map(|a| a << scale);
                if c == 0 || c == 1 {
                    sao[c].eo_class = self.cabac.bypass_bits(2) as u8;
                }
                if c == 2 {
                    sao[2].eo_class = sao[1].eo_class;
                }
            }
        }
        self.pic.ctbs[rs].sao = sao;
        Ok(())
    }

    // --- Coding quadtree and coding unit (7.3.8.4, 7.3.8.5) ---------------

    fn coding_quadtree(&mut self, x0: usize, y0: usize, log2: u32, depth: u32) -> Result<()> {
        let (w, h) = (self.sps().width as usize, self.sps().height as usize);
        let size = 1usize << log2;
        let min_cb = self.sps().log2_min_cb;
        let split = if x0 + size <= w && y0 + size <= h && log2 > min_cb {
            let mut inc = 0;
            for (xn, yn) in [
                (x0 as isize - 1, y0 as isize),
                (x0 as isize, y0 as isize - 1),
            ] {
                if self.pic.available(xn, yn, x0, y0)
                    && u32::from(self.pic.ct_depth[self.pic.unit(xn as usize, yn as usize)]) > depth
                {
                    inc += 1;
                }
            }
            self.cabac.decision(&mut self.ctx.0[cabac::SPLIT_CU + inc]) == 1
        } else {
            log2 > min_cb
        };
        let qg_log2 = self.sps().log2_ctb - self.pps().diff_cu_qp_delta_depth;
        if self.pps().cu_qp_delta && log2 >= qg_log2 {
            self.cu_qp_delta_coded = false;
            self.cu_qp_delta = 0;
            self.start_quantization_group(x0, y0);
        } else if !self.pps().cu_qp_delta && log2 >= qg_log2 {
            self.start_quantization_group(x0, y0);
        }
        if split {
            let half = size / 2;
            for (dx, dy) in [(0, 0), (half, 0), (0, half), (half, half)] {
                if x0 + dx < w && y0 + dy < h {
                    self.coding_quadtree(x0 + dx, y0 + dy, log2 - 1, depth + 1)?;
                }
            }
            Ok(())
        } else {
            self.coding_unit(x0, y0, log2, depth)
        }
    }

    /// `qPY_PRED` of the quantization group starting at `(x, y)` (8.6.1).
    fn start_quantization_group(&mut self, x: usize, y: usize) {
        let prev = self.qp_prev;
        let ctb = self.pic.ctb_of(x, y);
        let neighbor = |dx: isize, dy: isize, pic: &Picture| -> i32 {
            let (xn, yn) = (x as isize + dx, y as isize + dy);
            if pic.available(xn, yn, x, y) && pic.ctb_of(xn as usize, yn as usize) == ctb {
                i32::from(pic.qp[pic.unit(xn as usize, yn as usize)])
            } else {
                prev
            }
        };
        let a = neighbor(-1, 0, self.pic);
        let b = neighbor(0, -1, self.pic);
        self.qg_pred = (a + b + 1) >> 1;
        self.qp_y = self.qg_pred;
    }

    fn update_qp(&mut self) {
        let offset = 6 * (self.sps().bit_depth_luma as i32 - 8);
        self.qp_y = ((self.qg_pred + self.cu_qp_delta + 52 + 2 * offset) % (52 + offset)) - offset;
    }

    fn coding_unit(&mut self, x0: usize, y0: usize, log2: u32, depth: u32) -> Result<()> {
        let size = 1usize << log2;
        let units_w = self.pic.units_w;
        self.cu_transquant_bypass = self.pps().transquant_bypass
            && self
                .cabac
                .decision(&mut self.ctx.0[cabac::TRANSQUANT_BYPASS])
                == 1;
        let nxn = log2 == self.sps().log2_min_cb
            && self.cabac.decision(&mut self.ctx.0[cabac::PART_MODE]) == 0;
        if nxn && log2 == 3 && self.sps().log2_min_tb > 2 {
            return Err(bad("partition intra NxN impossible"));
        }
        Picture::fill(
            &mut self.pic.ct_depth,
            units_w,
            x0,
            y0,
            size,
            size,
            depth as u8,
        );
        let pcm = !nxn
            && self
                .sps()
                .pcm
                .is_some_and(|p| log2 >= p.log2_min && log2 <= p.log2_max)
            && self.cabac.terminate() == 1;
        if pcm {
            return self.pcm_samples(x0, y0, log2);
        }
        let parts = if nxn { 4 } else { 1 };
        let part = if nxn { size / 2 } else { size };
        let mut prev_flags = [false; 4];
        for f in prev_flags.iter_mut().take(parts) {
            *f = self.cabac.decision(&mut self.ctx.0[cabac::PREV_INTRA_LUMA]) == 1;
        }
        for (j, &prev) in prev_flags.iter().enumerate().take(parts) {
            let (px, py) = (x0 + (j % 2) * part, y0 + (j / 2) * part);
            let candidates = self.mpm(px, py);
            let mode = if prev {
                let idx = if self.cabac.bypass() == 0 {
                    0
                } else if self.cabac.bypass() == 0 {
                    1
                } else {
                    2
                };
                candidates[idx]
            } else {
                let mut sorted = candidates;
                sorted.sort_unstable();
                let mut mode = self.cabac.bypass_bits(5);
                for c in sorted {
                    if mode >= c {
                        mode += 1;
                    }
                }
                mode
            };
            self.luma_modes[j] = mode;
            Picture::fill(
                &mut self.pic.intra_mode,
                units_w,
                px,
                py,
                part,
                part,
                mode as u8,
            );
        }
        if self.sps().chroma_format_idc != 0 {
            let chroma = if self.cabac.decision(&mut self.ctx.0[cabac::INTRA_CHROMA]) == 0 {
                4
            } else {
                self.cabac.bypass_bits(2)
            };
            let luma = self.luma_modes[0];
            self.chroma_mode = if chroma == 4 {
                luma
            } else {
                let m = [0, 26, 10, 1][chroma as usize];
                if m == luma {
                    34
                } else {
                    m
                }
            };
        }
        let max_depth = self.sps().max_transform_hierarchy_depth_intra + u32::from(nxn);
        self.transform_tree(x0, y0, x0, y0, log2, 0, 0, max_depth, nxn, [true, true])?;
        // Without any residual, the QP is the group's prediction.
        self.update_qp();
        let qp = self.qp_y as i8;
        Picture::fill(&mut self.pic.qp, units_w, x0, y0, size, size, qp);
        if self.cu_transquant_bypass {
            Picture::fill(&mut self.pic.no_filter, units_w, x0, y0, size, size, true);
        }
        self.qp_prev = self.qp_y;
        Ok(())
    }

    /// The three most probable modes of the prediction block at `(x, y)`
    /// (8.4.2).
    fn mpm(&self, x: usize, y: usize) -> [u32; 3] {
        let log2_ctb = self.sps().log2_ctb;
        let candidate = |xn: isize, yn: isize, above: bool| -> u32 {
            if !self.pic.available(xn, yn, x, y) {
                return 1;
            }
            if above && ((yn as usize) >> log2_ctb) < (y >> log2_ctb) {
                return 1;
            }
            u32::from(self.pic.intra_mode[self.pic.unit(xn as usize, yn as usize)])
        };
        let a = candidate(x as isize - 1, y as isize, false);
        let b = candidate(x as isize, y as isize - 1, true);
        if a == b {
            if a < 2 {
                [0, 1, 26]
            } else {
                [a, 2 + ((a + 29) % 32), 2 + ((a - 2 + 1) % 32)]
            }
        } else {
            let c = if a != 0 && b != 0 {
                0
            } else if a != 1 && b != 1 {
                1
            } else {
                26
            };
            [a, b, c]
        }
    }

    fn pcm_samples(&mut self, x0: usize, y0: usize, log2: u32) -> Result<()> {
        let pcm = self.sps().pcm.ok_or_else(|| bad("PCM"))?;
        let size = 1usize << log2;
        let mut bit = self.cabac.aligned_byte() * 8;
        for c in 0..if self.sps().chroma_format_idc == 0 {
            1
        } else {
            3
        } {
            let (n, depth, pcm_depth) = if c == 0 {
                (size, self.sps().bit_depth_luma, pcm.bit_depth_luma)
            } else {
                (size / 2, self.sps().bit_depth_chroma, pcm.bit_depth_chroma)
            };
            let (px, py) = if c == 0 { (x0, y0) } else { (x0 / 2, y0 / 2) };
            let pw = self.pic.plane_size[c].0;
            for y in 0..n {
                for x in 0..n {
                    let v = self.cabac.raw_bits_at(bit, pcm_depth);
                    bit += pcm_depth as usize;
                    if let Some(s) = self.pic.planes[c].get_mut((py + y) * pw + px + x) {
                        *s = (v << (depth - pcm_depth)) as u16;
                    }
                }
            }
        }
        let units_w = self.pic.units_w;
        Picture::fill(&mut self.pic.decoded, units_w, x0, y0, size, size, true);
        Picture::fill(&mut self.pic.intra_mode, units_w, x0, y0, size, size, 1);
        self.mark_edges(x0, y0, size);
        if pcm.loop_filter_disabled {
            Picture::fill(&mut self.pic.no_filter, units_w, x0, y0, size, size, true);
        }
        self.update_qp();
        let qp = self.qp_y as i8;
        Picture::fill(&mut self.pic.qp, units_w, x0, y0, size, size, qp);
        self.qp_prev = self.qp_y;
        self.cabac = Cabac::new(self.cabac.data(), bit.div_ceil(8))?;
        Ok(())
    }

    fn mark_edges(&mut self, x0: usize, y0: usize, size: usize) {
        for i in (0..size).step_by(4) {
            if y0 + i < self.sps().height as usize {
                let u = self.pic.unit(x0, y0 + i);
                self.pic.edge_v[u] = true;
            }
            if x0 + i < self.sps().width as usize {
                let u = self.pic.unit(x0 + i, y0);
                self.pic.edge_h[u] = true;
            }
        }
    }

    // --- Transform tree and unit (7.3.8.8, 7.3.8.10) ----------------------

    #[allow(clippy::too_many_arguments)]
    fn transform_tree(
        &mut self,
        x0: usize,
        y0: usize,
        x_base: usize,
        y_base: usize,
        log2: u32,
        depth: u32,
        blk: usize,
        max_depth: u32,
        nxn: bool,
        parent_cbf: [bool; 2],
    ) -> Result<()> {
        let (min_tb, max_tb) = (self.sps().log2_min_tb, self.sps().log2_max_tb);
        let split = if log2 <= max_tb && log2 > min_tb && depth < max_depth && !(nxn && depth == 0)
        {
            self.cabac
                .decision(&mut self.ctx.0[cabac::SPLIT_TRANSFORM + (5 - log2 as usize)])
                == 1
        } else {
            log2 > max_tb || (nxn && depth == 0)
        };
        let chroma = self.sps().chroma_format_idc != 0;
        let mut cbf = [false; 2];
        if log2 > 2 && chroma {
            for (k, c) in cbf.iter_mut().enumerate() {
                if depth == 0 || parent_cbf[k] {
                    *c = self
                        .cabac
                        .decision(&mut self.ctx.0[cabac::CBF_CHROMA + depth as usize])
                        == 1;
                }
            }
        } else if chroma {
            // 4x4 luma: chroma belongs to the parent (coded at blkIdx 3).
            cbf = parent_cbf;
        }
        if split {
            let half = 1usize << (log2 - 1);
            for (i, (dx, dy)) in [(0, 0), (half, 0), (0, half), (half, half)]
                .into_iter()
                .enumerate()
            {
                self.transform_tree(
                    x0 + dx,
                    y0 + dy,
                    x0,
                    y0,
                    log2 - 1,
                    depth + 1,
                    i,
                    max_depth,
                    nxn,
                    cbf,
                )?;
            }
            return Ok(());
        }
        let cbf_luma = self
            .cabac
            .decision(&mut self.ctx.0[cabac::CBF_LUMA + usize::from(depth == 0)])
            == 1;
        self.transform_unit(x0, y0, x_base, y_base, log2, blk, cbf_luma, cbf)
    }

    #[allow(clippy::too_many_arguments)]
    fn transform_unit(
        &mut self,
        x0: usize,
        y0: usize,
        x_base: usize,
        y_base: usize,
        log2: u32,
        blk: usize,
        cbf_luma: bool,
        cbf_chroma: [bool; 2],
    ) -> Result<()> {
        let chroma = self.sps().chroma_format_idc != 0;
        if (cbf_luma || cbf_chroma[0] || cbf_chroma[1])
            && self.pps().cu_qp_delta
            && !self.cu_qp_delta_coded
        {
            // cu_qp_delta_abs: TU prefix (cMax 5; first bin ctx 0, others
            // ctx 1) then EG0 suffix.
            let mut abs = 0;
            while abs < 5 {
                let ctx = cabac::CU_QP_DELTA + usize::from(abs > 0);
                if self.cabac.decision(&mut self.ctx.0[ctx]) == 0 {
                    break;
                }
                abs += 1;
            }
            if abs == 5 {
                let mut k = 0;
                while self.cabac.bypass() == 1 {
                    abs += 1 << k;
                    k += 1;
                    if k > 30 {
                        return Err(bad("cu_qp_delta invalide"));
                    }
                }
                abs += self.cabac.bypass_bits(k) as i32;
            }
            let sign = abs > 0 && self.cabac.bypass() == 1;
            self.cu_qp_delta = if sign { -abs } else { abs };
            self.cu_qp_delta_coded = true;
            let offset = 6 * (self.sps().bit_depth_luma as i32 - 8);
            if self.cu_qp_delta < -(26 + offset / 2) || self.cu_qp_delta > 25 + offset / 2 {
                return Err(bad("cu_qp_delta hors limites"));
            }
            self.update_qp();
        }
        let size = 1usize << log2;
        // Luma: predict, then add the residual.
        let mode = self.luma_mode_at(x0, y0);
        intra::predict(self.pic, 0, x0, y0, size, mode);
        if cbf_luma {
            self.residual(x0, y0, log2, 0, mode)?;
        }
        let units_w = self.pic.units_w;
        Picture::fill(&mut self.pic.decoded, units_w, x0, y0, size, size, true);
        self.mark_edges(x0, y0, size);
        if !chroma {
            return Ok(());
        }
        if log2 > 2 {
            let n = size / 2;
            for c in 1..3 {
                intra::predict(self.pic, c, x0 / 2, y0 / 2, n, self.chroma_mode);
                if cbf_chroma[c - 1] {
                    self.residual(x0 / 2, y0 / 2, log2 - 1, c, self.chroma_mode)?;
                }
            }
        } else if blk == 3 {
            for c in 1..3 {
                intra::predict(self.pic, c, x_base / 2, y_base / 2, 4, self.chroma_mode);
                if cbf_chroma[c - 1] {
                    self.residual(x_base / 2, y_base / 2, 2, c, self.chroma_mode)?;
                }
            }
        }
        Ok(())
    }

    fn luma_mode_at(&self, x: usize, y: usize) -> u32 {
        u32::from(self.pic.intra_mode[self.pic.unit(x, y)])
    }

    // --- Residual coding (7.3.8.11) ---------------------------------------

    fn residual(
        &mut self,
        x0: usize,
        y0: usize,
        log2: u32,
        c: usize,
        pred_mode: u32,
    ) -> Result<()> {
        let n = 1usize << log2;
        let max_skip = self.pps().log2_max_transform_skip.unwrap_or(2);
        let skip = self.pps().transform_skip
            && !self.cu_transquant_bypass
            && log2 <= max_skip
            && self
                .cabac
                .decision(&mut self.ctx.0[cabac::TRANSFORM_SKIP + usize::from(c > 0)])
                == 1;
        // last_sig_coeff_x/y_prefix and suffix.
        let (offset, shift) = if c == 0 {
            (
                3 * (log2 as usize - 2) + ((log2 as usize - 1) >> 2),
                (log2 as usize + 1) >> 2,
            )
        } else {
            (15, log2 as usize - 2)
        };
        let c_max = (log2 << 1) - 1;
        let mut prefix = [0u32; 2];
        for (k, base) in [cabac::LAST_X, cabac::LAST_Y].into_iter().enumerate() {
            let mut v = 0;
            while v < c_max
                && self
                    .cabac
                    .decision(&mut self.ctx.0[base + offset + (v as usize >> shift)])
                    == 1
            {
                v += 1;
            }
            prefix[k] = v;
        }
        let mut last = [0u32; 2];
        for k in 0..2 {
            last[k] = if prefix[k] > 3 {
                let bits = (prefix[k] >> 1) - 1;
                let suffix = self.cabac.bypass_bits(bits);
                (1 << bits) * (2 + (prefix[k] & 1)) + suffix
            } else {
                prefix[k]
            };
        }
        let scan_idx = if log2 == 2 || (log2 == 3 && c == 0) {
            match pred_mode {
                6..=14 => 2,
                22..=30 => 1,
                _ => 0,
            }
        } else {
            0
        };
        if scan_idx == 2 {
            last.swap(0, 1);
        }
        let (last_x, last_y) = (last[0] as usize, last[1] as usize);
        if last_x >= n || last_y >= n {
            return Err(bad("position du dernier coefficient invalide"));
        }
        let scans = scans();
        let sub_scan = &scans[scan_idx][log2 as usize - 2]; // sub-block positions
        let pos_scan = &scans[scan_idx][0]; // positions within a 4x4
        let sub_count = 1usize << (2 * (log2 - 2));
        // Locate the last coefficient's sub-block and position.
        let mut last_sub = 0;
        let mut last_pos = 0;
        for (i, &(sx, sy)) in sub_scan.iter().enumerate().take(sub_count) {
            if usize::from(sx) == last_x >> 2 && usize::from(sy) == last_y >> 2 {
                last_sub = i;
                for (p, &(px, py)) in pos_scan.iter().enumerate() {
                    if (usize::from(sx) << 2) + usize::from(px) == last_x
                        && (usize::from(sy) << 2) + usize::from(py) == last_y
                    {
                        last_pos = p;
                    }
                }
            }
        }
        // Taken out while parsing (the decoder itself is borrowed by every
        // bin), put back for `reconstruct`.
        let mut coeffs = std::mem::take(&mut self.coeffs);
        coeffs[..n * n].fill(0);
        let blocks = n >> 2;
        let mut csbf = [false; 64];
        let mut greater1_ctx_state = 1u32; // HM's `c1`, carried between sub-blocks
        let sign_hiding = self.pic.pps.sign_data_hiding;
        for i in (0..=last_sub).rev() {
            let (xs, ys) = (usize::from(sub_scan[i].0), usize::from(sub_scan[i].1));
            let mut infer_dc = false;
            if i < last_sub && i > 0 {
                let mut ctx = 0;
                if xs + 1 < blocks && csbf[ys * 8 + xs + 1] {
                    ctx = 1;
                }
                if ys + 1 < blocks && csbf[(ys + 1) * 8 + xs] {
                    ctx = 1;
                }
                let idx = cabac::CODED_SUB_BLOCK + ctx + if c > 0 { 2 } else { 0 };
                csbf[ys * 8 + xs] = self.cabac.decision(&mut self.ctx.0[idx]) == 1;
                infer_dc = true;
            } else {
                csbf[ys * 8 + xs] = true;
            }
            let prev_csbf = u32::from(xs + 1 < blocks && csbf[ys * 8 + xs + 1])
                | (u32::from(ys + 1 < blocks && csbf[(ys + 1) * 8 + xs]) << 1);
            // sig_coeff_flag
            let mut sig = [false; 16];
            let start = if i == last_sub {
                sig[last_pos] = true;
                last_pos as isize - 1
            } else {
                15
            };
            if csbf[ys * 8 + xs] {
                let mut p = start;
                while p >= 0 {
                    let (px, py) = (
                        usize::from(pos_scan[p as usize].0),
                        usize::from(pos_scan[p as usize].1),
                    );
                    let (xc, yc) = ((xs << 2) + px, (ys << 2) + py);
                    if p > 0 || !infer_dc {
                        let ctx = sig_ctx(log2, c, xc, yc, px, py, prev_csbf, scan_idx, xs, ys);
                        sig[p as usize] =
                            self.cabac.decision(&mut self.ctx.0[cabac::SIG_COEFF + ctx]) == 1;
                        if sig[p as usize] {
                            infer_dc = false;
                        }
                    } else {
                        // p == 0 with every other flag 0: inferred 1.
                        sig[0] = true;
                    }
                    p -= 1;
                }
            }
            let positions: Vec<usize> = (0..16).rev().filter(|&p| sig[p]).collect();
            if positions.is_empty() {
                continue;
            }
            // coeff_abs_level_greater1_flag (first 8), greater2 (first 1).
            let mut ctx_set = if i == 0 || c > 0 { 0 } else { 2 };
            if greater1_ctx_state == 0 {
                ctx_set += 1;
            }
            greater1_ctx_state = 1;
            let mut greater1 = [false; 16];
            let mut last_greater1 = None;
            for &p in positions.iter().take(8) {
                let idx = cabac::GREATER1
                    + ctx_set * 4
                    + greater1_ctx_state as usize
                    + if c > 0 { 16 } else { 0 };
                greater1[p] = self.cabac.decision(&mut self.ctx.0[idx]) == 1;
                if greater1[p] {
                    greater1_ctx_state = 0;
                    if last_greater1.is_none() {
                        last_greater1 = Some(p);
                    }
                } else if greater1_ctx_state > 0 && greater1_ctx_state < 3 {
                    greater1_ctx_state += 1;
                }
            }
            let mut greater2 = [false; 16];
            if let Some(p) = last_greater1 {
                let idx = cabac::GREATER2 + ctx_set + if c > 0 { 4 } else { 0 };
                greater2[p] = self.cabac.decision(&mut self.ctx.0[idx]) == 1;
            }
            let first_sig = *positions.last().unwrap_or(&0);
            let last_sig = positions[0];
            let hidden = sign_hiding && !self.cu_transquant_bypass && last_sig - first_sig > 3;
            let mut signs = [false; 16];
            for &p in &positions {
                if !hidden || p != first_sig {
                    signs[p] = self.cabac.bypass() == 1;
                }
            }
            // coeff_abs_level_remaining.
            let mut rice = 0u32;
            let mut sum_abs = 0i64;
            for (count, &p) in positions.iter().enumerate() {
                let base = 1 + i32::from(greater1[p]) + i32::from(greater2[p]);
                let threshold = if count < 8 {
                    if Some(p) == last_greater1 {
                        3
                    } else {
                        2
                    }
                } else {
                    1
                };
                let mut level = base;
                if base == threshold {
                    let remaining = self.level_remaining(rice)?;
                    level = base + remaining;
                    if level > 3 * (1 << rice) {
                        rice = (rice + 1).min(4);
                    }
                }
                sum_abs += i64::from(level);
                let mut value = if signs[p] { -level } else { level };
                if hidden && p == first_sig && sum_abs % 2 == 1 {
                    value = -value;
                }
                let (px, py) = (usize::from(pos_scan[p].0), usize::from(pos_scan[p].1));
                coeffs[((ys << 2) + py) * n + (xs << 2) + px] = value;
            }
        }
        self.coeffs = coeffs;
        self.reconstruct(x0, y0, n, c, pred_mode, skip)
    }

    fn level_remaining(&mut self, rice: u32) -> Result<i32> {
        let mut prefix = 0u32;
        while self.cabac.bypass() == 1 {
            prefix += 1;
            if prefix > 32 {
                return Err(bad("coefficient invalide"));
            }
        }
        Ok(if prefix < 3 {
            ((prefix << rice) + self.cabac.bypass_bits(rice)) as i32
        } else {
            let extra = prefix - 3 + rice;
            if extra > 31 {
                return Err(bad("coefficient invalide"));
            }
            let v =
                (((1u64 << (prefix - 3)) + 2) << rice) + u64::from(self.cabac.bypass_bits(extra));
            v.min(i32::MAX as u64 / 2) as i32
        })
    }

    /// Dequantizes and inverse-transforms the coefficients just parsed and
    /// adds them to the prediction already in the plane.
    fn reconstruct(
        &mut self,
        x0: usize,
        y0: usize,
        n: usize,
        c: usize,
        pred_mode: u32,
        skip: bool,
    ) -> Result<()> {
        let bit_depth = self.pic.bit_depth(c);
        let qp = self.component_qp(c);
        let coeffs = &mut self.coeffs[..n * n];
        if !self.cu_transquant_bypass {
            let factors = self
                .pic
                .pps
                .scaling_list
                .as_ref()
                .or(self.pic.sps.scaling_list.as_ref());
            let use_list = factors.is_some() && !(skip && n > 4);
            let size_id = n.trailing_zeros() as usize - 2;
            // Intra matrices: 0 (Y), 1 (Cb), 2 (Cr); 32x32 has only Y here.
            let list = factors
                .filter(|_| use_list)
                .map(|f| f.factors[size_id][c].as_slice());
            transform::dequantize(coeffs, n, qp, bit_depth, list);
            let dst = c == 0 && n == 4;
            transform::inverse(coeffs, n, bit_depth, dst, skip);
        }
        let _ = pred_mode;
        let (pw, ph) = self.pic.plane_size[c];
        let max = (1i32 << bit_depth) - 1;
        let plane = &mut self.pic.planes[c];
        for y in 0..n {
            if y0 + y >= ph {
                break;
            }
            for x in 0..n {
                if x0 + x >= pw {
                    break;
                }
                let s = &mut plane[(y0 + y) * pw + x0 + x];
                *s = (i32::from(*s) + coeffs[y * n + x]).clamp(0, max) as u16;
            }
        }
        Ok(())
    }

    /// `Qp'` of component `c` for scaling (8.6.1).
    fn component_qp(&self, c: usize) -> i32 {
        let offset_y = 6 * (self.sps().bit_depth_luma as i32 - 8);
        if c == 0 {
            return self.qp_y + offset_y;
        }
        let offset_c = 6 * (self.sps().bit_depth_chroma as i32 - 8);
        let pps_offset = if c == 1 {
            self.pps().cb_qp_offset
        } else {
            self.pps().cr_qp_offset
        };
        let slice_offset = if c == 1 {
            self.h.cb_qp_offset
        } else {
            self.h.cr_qp_offset
        };
        let qpi = (self.qp_y + pps_offset + slice_offset).clamp(-offset_c, 57);
        chroma_qp(qpi) + offset_c
    }
}

/// `QpC` from `qPi` for 4:2:0 (Table 8-10).
pub(super) fn chroma_qp(qpi: i32) -> i32 {
    const TABLE: [i32; 14] = [29, 30, 31, 32, 33, 33, 34, 34, 35, 35, 36, 36, 37, 37];
    match qpi {
        i32::MIN..=29 => qpi,
        30..=43 => TABLE[(qpi - 30) as usize],
        _ => qpi - 6,
    }
}

/// `sig_coeff_flag`'s context increment (9.3.4.2.5).
#[allow(clippy::too_many_arguments)]
fn sig_ctx(
    log2: u32,
    c: usize,
    xc: usize,
    yc: usize,
    xp: usize,
    yp: usize,
    prev_csbf: u32,
    scan_idx: usize,
    xs: usize,
    ys: usize,
) -> usize {
    const CTX_IDX_MAP: [usize; 16] = [0, 1, 4, 5, 2, 3, 4, 5, 6, 6, 8, 8, 7, 7, 8, 8];
    let sig = if log2 == 2 {
        CTX_IDX_MAP[(yc << 2) + xc]
    } else if xc + yc == 0 {
        0
    } else {
        let mut s = match prev_csbf {
            0 => {
                if xp + yp == 0 {
                    2
                } else if xp + yp < 3 {
                    1
                } else {
                    0
                }
            }
            1 => match yp {
                0 => 2,
                1 => 1,
                _ => 0,
            },
            2 => match xp {
                0 => 2,
                1 => 1,
                _ => 0,
            },
            _ => 2,
        };
        if c == 0 && (xs > 0 || ys > 0) {
            s += 3;
        }
        if log2 == 3 {
            s += if scan_idx == 0 { 9 } else { 15 };
        } else {
            s += if c == 0 { 21 } else { 12 };
        }
        s
    };
    if c == 0 {
        sig
    } else {
        27 + sig
    }
}

/// Scan orders: `[scanIdx][size index]` -> positions.
type Scans = [[Vec<(u8, u8)>; 4]; 3];

/// Scan orders: `[scanIdx][log2 size - 2]` = (x, y) per position, for
/// 4x4 (positions in a sub-block) to 32x32 / 4 (sub-blocks of a 32x32).
fn scans() -> &'static Scans {
    static SCANS: std::sync::OnceLock<Scans> = std::sync::OnceLock::new();
    SCANS.get_or_init(|| {
        let horizontal = |n: usize| {
            (0..n * n)
                .map(|i| ((i % n) as u8, (i / n) as u8))
                .collect::<Vec<_>>()
        };
        let vertical = |n: usize| {
            (0..n * n)
                .map(|i| ((i / n) as u8, (i % n) as u8))
                .collect::<Vec<_>>()
        };
        [
            [
                diagonal_scan(4),
                diagonal_scan(2),
                diagonal_scan(4),
                diagonal_scan(8),
            ],
            [horizontal(4), horizontal(2), horizontal(4), horizontal(8)],
            [vertical(4), vertical(2), vertical(4), vertical(8)],
        ]
    })
}
