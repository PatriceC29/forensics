//! Sequence and picture parameter sets (H.265 7.3.2.2, 7.3.2.3), with the
//! parts of the VUI that say how to show the picture (range, matrix) and
//! the scaling lists (7.3.4). Only what an intra picture of the Main,
//! Main 10, Main Still Picture or a compatible format-range profile needs
//! is kept; anything the decoder can't honor is refused here, by name.

use super::bits::Bits;
use super::{bad, unsupported, Result};

/// A sequence parameter set.
#[derive(Debug, Clone)]
pub(super) struct Sps {
    pub id: u32,
    pub chroma_format_idc: u32,
    pub width: u32,
    pub height: u32,
    /// Conformance window, in luma samples: left, right, top, bottom.
    pub crop: [u32; 4],
    pub bit_depth_luma: u32,
    pub bit_depth_chroma: u32,
    pub log2_max_poc_lsb: u32,
    pub log2_min_cb: u32,
    pub log2_ctb: u32,
    pub log2_min_tb: u32,
    pub log2_max_tb: u32,
    pub max_transform_hierarchy_depth_intra: u32,
    pub scaling_list: Option<ScalingList>,
    pub sao: bool,
    pub pcm: Option<Pcm>,
    /// `NumDeltaPocs` of each short-term reference picture set.
    pub st_rps_delta_pocs: Vec<u32>,
    pub long_term_refs: bool,
    pub num_long_term_ref_pics_sps: u32,
    pub temporal_mvp: bool,
    pub strong_intra_smoothing: bool,
    pub full_range: bool,
    /// H.273 matrix coefficients (2: unspecified).
    pub matrix: u16,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Pcm {
    pub bit_depth_luma: u32,
    pub bit_depth_chroma: u32,
    pub log2_min: u32,
    pub log2_max: u32,
    pub loop_filter_disabled: bool,
}

impl Sps {
    pub(super) fn width_in_ctbs(&self) -> u32 {
        self.width.div_ceil(1 << self.log2_ctb)
    }
    pub(super) fn height_in_ctbs(&self) -> u32 {
        self.height.div_ceil(1 << self.log2_ctb)
    }
}

/// A picture parameter set.
#[derive(Debug, Clone)]
pub(super) struct Pps {
    pub id: u32,
    pub sps_id: u32,
    pub dependent_slice_segments: bool,
    pub output_flag_present: bool,
    pub num_extra_slice_header_bits: u32,
    pub sign_data_hiding: bool,
    pub init_qp: i32,
    pub transform_skip: bool,
    pub cu_qp_delta: bool,
    pub diff_cu_qp_delta_depth: u32,
    pub cb_qp_offset: i32,
    pub cr_qp_offset: i32,
    pub slice_chroma_qp_offsets_present: bool,
    pub transquant_bypass: bool,
    pub tiles: bool,
    pub entropy_coding_sync: bool,
    /// Tile column and row boundaries, in CTBs (`n + 1` values each).
    pub column_bounds: Vec<u32>,
    pub row_bounds: Vec<u32>,
    pub loop_filter_across_tiles: bool,
    pub loop_filter_across_slices: bool,
    pub deblocking_override_enabled: bool,
    pub deblocking_disabled: bool,
    pub beta_offset_div2: i32,
    pub tc_offset_div2: i32,
    pub scaling_list: Option<ScalingList>,
    pub slice_header_extension: bool,
    pub log2_max_transform_skip: Option<u32>,
    pub log2_sao_offset_scale_luma: u32,
    pub log2_sao_offset_scale_chroma: u32,
}

/// `ScalingFactor` of every size and matrix: `[sizeId][matrixId]`, each
/// the factor of every coefficient, row-major (`y * n + x`).
#[derive(Debug, Clone)]
pub(super) struct ScalingList {
    pub factors: [[Vec<u8>; 6]; 4],
}

// Default 8x8 scaling lists (Table 7-6), row-major.
const DEFAULT_INTRA_8X8: [u8; 64] = [
    16, 16, 16, 16, 17, 18, 21, 24, 16, 16, 16, 16, 17, 19, 22, 25, 16, 16, 17, 18, 20, 22, 25, 29,
    16, 16, 18, 21, 24, 27, 31, 36, 17, 17, 20, 24, 30, 35, 41, 47, 18, 19, 22, 27, 35, 44, 54, 65,
    21, 22, 25, 31, 41, 54, 70, 88, 24, 25, 29, 36, 47, 65, 88, 115,
];
const DEFAULT_INTER_8X8: [u8; 64] = [
    16, 16, 16, 16, 17, 18, 20, 24, 16, 16, 16, 17, 18, 20, 24, 25, 16, 16, 17, 18, 20, 24, 25, 28,
    16, 17, 18, 20, 24, 25, 28, 33, 17, 18, 20, 24, 25, 28, 33, 41, 18, 20, 24, 25, 28, 33, 41, 54,
    20, 24, 25, 28, 33, 41, 54, 71, 24, 25, 28, 33, 41, 54, 71, 91,
];

/// Up-right diagonal scan of an `n` x `n` block (6.5.3): `(x, y)` per
/// scan position.
pub(super) fn diagonal_scan(n: usize) -> Vec<(u8, u8)> {
    let mut out = Vec::with_capacity(n * n);
    let (mut x, mut y) = (0i32, 0i32);
    while out.len() < n * n {
        while y >= 0 {
            if (x as usize) < n && (y as usize) < n {
                out.push((x as u8, y as u8));
            }
            y -= 1;
            x += 1;
        }
        y = x;
        x = 0;
    }
    out
}

impl ScalingList {
    /// The default lists (scaling_list_enabled without explicit data).
    fn default_lists() -> Self {
        let mut coefs: [[Vec<u8>; 6]; 4] = Default::default();
        for (size_id, lists) in coefs.iter_mut().enumerate() {
            for (matrix_id, list) in lists.iter_mut().enumerate() {
                *list = default_coefficients(size_id, matrix_id);
            }
        }
        let dc = [[16u8; 6]; 4];
        Self::from_coefficients(&coefs, &dc)
    }

    /// Scan-order coefficients (and DC values of 16x16 / 32x32) to factors.
    fn from_coefficients(coefs: &[[Vec<u8>; 6]; 4], dc: &[[u8; 6]; 4]) -> Self {
        let scan4 = diagonal_scan(4);
        let scan8 = diagonal_scan(8);
        let mut factors: [[Vec<u8>; 6]; 4] = Default::default();
        for size_id in 0..4 {
            let n = 4usize << size_id;
            for matrix_id in 0..6 {
                let list = &coefs[size_id][matrix_id];
                let mut f = vec![16u8; n * n];
                if size_id == 0 {
                    for (i, &(x, y)) in scan4.iter().enumerate() {
                        f[y as usize * 4 + x as usize] = list[i];
                    }
                } else {
                    let ratio = n / 8;
                    for (i, &(x, y)) in scan8.iter().enumerate() {
                        for dy in 0..ratio {
                            for dx in 0..ratio {
                                f[(y as usize * ratio + dy) * n + x as usize * ratio + dx] =
                                    list[i];
                            }
                        }
                    }
                    if size_id >= 2 {
                        f[0] = dc[size_id][matrix_id];
                    }
                }
                factors[size_id][matrix_id] = f;
            }
        }
        Self { factors }
    }

    /// `scaling_list_data()` (7.3.4).
    fn parse(b: &mut Bits) -> Result<Self> {
        let mut coefs: [[Vec<u8>; 6]; 4] = Default::default();
        let mut dc = [[16u8; 6]; 4];
        for size_id in 0..4 {
            let step = if size_id == 3 { 3 } else { 1 };
            let count = (1usize << (4 + (size_id << 1))).min(64);
            let mut matrix_id = 0;
            while matrix_id < 6 {
                let pred_mode = b.flag()?;
                if !pred_mode {
                    let delta = b.ue()? as usize * step;
                    if delta == 0 {
                        coefs[size_id][matrix_id] = default_coefficients(size_id, matrix_id);
                        dc[size_id][matrix_id] = 16;
                    } else {
                        let reference = matrix_id
                            .checked_sub(delta)
                            .ok_or_else(|| bad("liste de quantification invalide"))?;
                        coefs[size_id][matrix_id] = coefs[size_id][reference].clone();
                        dc[size_id][matrix_id] = dc[size_id][reference];
                    }
                } else {
                    let mut next = 8i32;
                    if size_id > 1 {
                        next = b.se()? + 8;
                        dc[size_id][matrix_id] = next as u8;
                    }
                    let mut list = Vec::with_capacity(count);
                    for _ in 0..count {
                        let delta = b.se()?;
                        next = (next + delta + 256).rem_euclid(256);
                        list.push(next as u8);
                    }
                    coefs[size_id][matrix_id] = list;
                }
                matrix_id += step;
            }
            if size_id == 3 {
                // 32x32 chroma lists (4:4:4 only) follow their 16x16 ones.
                for m in [1, 2, 4, 5] {
                    coefs[3][m] = coefs[2][m].clone();
                    dc[3][m] = dc[2][m];
                }
            }
        }
        Ok(Self::from_coefficients(&coefs, &dc))
    }
}

/// A default list in up-right diagonal scan order.
fn default_coefficients(size_id: usize, matrix_id: usize) -> Vec<u8> {
    if size_id == 0 {
        return vec![16; 16];
    }
    let table = if matrix_id < 3 {
        &DEFAULT_INTRA_8X8
    } else {
        &DEFAULT_INTER_8X8
    };
    diagonal_scan(8)
        .iter()
        .map(|&(x, y)| table[y as usize * 8 + x as usize])
        .collect()
}

fn profile_tier_level(b: &mut Bits, max_sub_layers_minus1: u32) -> Result<u32> {
    b.skip(2)?; // general_profile_space
    b.skip(1)?; // general_tier_flag
    let profile = b.u(5)?;
    let compatibility = b.u(32)?;
    b.skip(4 + 43 + 1)?;
    b.skip(8)?; // general_level_idc
    let mut profile_present = Vec::new();
    let mut level_present = Vec::new();
    for _ in 0..max_sub_layers_minus1 {
        profile_present.push(b.flag()?);
        level_present.push(b.flag()?);
    }
    if max_sub_layers_minus1 > 0 {
        b.skip(2 * (8 - max_sub_layers_minus1 as usize))?;
    }
    for i in 0..max_sub_layers_minus1 as usize {
        if profile_present[i] {
            b.skip(88)?;
        }
        if level_present[i] {
            b.skip(8)?;
        }
    }
    // A profile this decoder is written for: Main (1), Main 10 (2), Main
    // Still Picture (3), or a format range extension (4) -- checked
    // further by the SPS's own extension flags. A stream may signal
    // compatibility rather than its own profile index.
    if (1..=4).contains(&profile) || compatibility & 0b0111_1000_0000_0000_0000_0000_0000_0000 != 0
    {
        Ok(profile)
    } else {
        Err(unsupported(&format!("profil HEVC {profile}")))
    }
}

fn st_ref_pic_set(b: &mut Bits, idx: usize, num_sets: usize, delta_pocs: &[u32]) -> Result<u32> {
    let inter = idx != 0 && b.flag()?;
    if inter {
        let delta_idx = if idx == num_sets {
            b.ue()? as usize + 1
        } else {
            1
        };
        b.skip(1)?; // delta_rps_sign
        b.ue()?; // abs_delta_rps_minus1
        let reference = idx
            .checked_sub(delta_idx)
            .ok_or_else(|| bad("ensemble d'images de référence invalide"))?;
        let ref_count = *delta_pocs
            .get(reference)
            .ok_or_else(|| bad("ensemble d'images de référence invalide"))?;
        let mut count = 0;
        for _ in 0..=ref_count {
            let used = b.flag()?;
            let use_delta = if used { true } else { b.flag()? };
            if use_delta {
                count += 1;
            }
        }
        Ok(count)
    } else {
        let negative = b.ue()?;
        let positive = b.ue()?;
        if negative > 16 || positive > 16 {
            return Err(bad("ensemble d'images de référence invalide"));
        }
        for _ in 0..negative + positive {
            b.ue()?;
            b.skip(1)?;
        }
        Ok(negative + positive)
    }
}

/// Parses a short-term reference picture set coded in a slice header.
pub(super) fn slice_st_ref_pic_set(b: &mut Bits, sps: &Sps) -> Result<()> {
    let n = sps.st_rps_delta_pocs.len();
    st_ref_pic_set(b, n, n, &sps.st_rps_delta_pocs).map(|_| ())
}

fn hrd_parameters(b: &mut Bits, common: bool, max_sub_layers_minus1: u32) -> Result<()> {
    let (mut nal, mut vcl, mut sub_pic) = (false, false, false);
    if common {
        nal = b.flag()?;
        vcl = b.flag()?;
        if nal || vcl {
            sub_pic = b.flag()?;
            if sub_pic {
                b.skip(8 + 5 + 1 + 5)?;
            }
            b.skip(4 + 4)?;
            if sub_pic {
                b.skip(4)?;
            }
            b.skip(5 + 5 + 5)?;
        }
    }
    for _ in 0..=max_sub_layers_minus1 {
        let general = b.flag()?;
        let within = if general { true } else { b.flag()? };
        let low_delay = if within {
            b.ue()?;
            false
        } else {
            b.flag()?
        };
        let cpb_cnt = if low_delay { 0 } else { b.ue()? };
        if cpb_cnt > 31 {
            return Err(bad("paramètres HRD invalides"));
        }
        for present in [nal, vcl] {
            if present {
                for _ in 0..=cpb_cnt {
                    b.ue()?;
                    b.ue()?;
                    if sub_pic {
                        b.ue()?;
                        b.ue()?;
                    }
                    b.skip(1)?;
                }
            }
        }
    }
    Ok(())
}

/// The VUI: `(full range, matrix coefficients)`.
fn vui(b: &mut Bits, max_sub_layers_minus1: u32) -> Result<(bool, u16)> {
    let (mut full_range, mut matrix) = (false, 2u16);
    if b.flag()? && b.u(8)? == 255 {
        b.skip(32)?;
    }
    if b.flag()? {
        b.skip(1)?;
    }
    if b.flag()? {
        b.skip(3)?;
        full_range = b.flag()?;
        if b.flag()? {
            b.skip(16)?;
            matrix = b.u(8)? as u16;
        }
    }
    if b.flag()? {
        b.ue()?;
        b.ue()?;
    }
    b.skip(3)?; // neutral chroma, field seq, frame field info
    if b.flag()? {
        for _ in 0..4 {
            b.ue()?;
        }
    }
    if b.flag()? {
        b.skip(64)?;
        if b.flag()? {
            b.ue()?;
        }
        if b.flag()? {
            hrd_parameters(b, true, max_sub_layers_minus1)?;
        }
    }
    if b.flag()? {
        b.skip(3)?;
        for _ in 0..5 {
            b.ue()?;
        }
    }
    Ok((full_range, matrix))
}

pub(super) fn parse_sps(rbsp: &[u8]) -> Result<Sps> {
    let mut b = Bits::new(rbsp);
    b.skip(16)?; // NAL header
    b.skip(4)?; // sps_video_parameter_set_id
    let max_sub_layers_minus1 = b.u(3)?;
    b.skip(1)?;
    profile_tier_level(&mut b, max_sub_layers_minus1)?;
    let id = b.ue()?;
    let chroma_format_idc = b.ue()?;
    if chroma_format_idc > 1 {
        return Err(unsupported("échantillonnage de chrominance 4:2:2 / 4:4:4"));
    }
    let width = b.ue()?;
    let height = b.ue()?;
    if width == 0 || height == 0 || width > 16_888 || height > 16_888 {
        return Err(bad("taille d'image invalide"));
    }
    let mut crop = [0; 4];
    if b.flag()? {
        let (sub_w, sub_h) = if chroma_format_idc == 1 {
            (2, 2)
        } else {
            (1, 1)
        };
        crop = [
            b.ue()? * sub_w,
            b.ue()? * sub_w,
            b.ue()? * sub_h,
            b.ue()? * sub_h,
        ];
    }
    let bit_depth_luma = b.ue()? + 8;
    let bit_depth_chroma = b.ue()? + 8;
    if bit_depth_luma > 12 || bit_depth_chroma > 12 {
        return Err(unsupported("profondeur de plus de 12 bits"));
    }
    let log2_max_poc_lsb = b.ue()? + 4;
    if log2_max_poc_lsb > 16 {
        return Err(bad("SPS invalide"));
    }
    let ordering_all = b.flag()?;
    let first = if ordering_all {
        0
    } else {
        max_sub_layers_minus1
    };
    for _ in first..=max_sub_layers_minus1 {
        b.ue()?;
        b.ue()?;
        b.ue()?;
    }
    let log2_min_cb = b.ue()? + 3;
    let log2_ctb = log2_min_cb + b.ue()?;
    let log2_min_tb = b.ue()? + 2;
    let log2_max_tb = log2_min_tb + b.ue()?;
    if !(3..=6).contains(&log2_min_cb)
        || !(4..=6).contains(&log2_ctb)
        || log2_min_tb >= log2_min_cb
        || log2_max_tb > 5.min(log2_ctb)
    {
        return Err(bad("tailles de blocs invalides"));
    }
    // A picture is whole coding blocks: every block then lies inside it.
    if width % (1 << log2_min_cb) != 0 || height % (1 << log2_min_cb) != 0 {
        return Err(bad("taille d'image non multiple des blocs"));
    }
    b.ue()?; // max_transform_hierarchy_depth_inter
    let max_transform_hierarchy_depth_intra = b.ue()?;
    let scaling_list = if b.flag()? {
        Some(if b.flag()? {
            ScalingList::parse(&mut b)?
        } else {
            ScalingList::default_lists()
        })
    } else {
        None
    };
    b.skip(1)?; // amp_enabled_flag
    let sao = b.flag()?;
    let pcm = if b.flag()? {
        let bit_depth_luma = b.u(4)? + 1;
        let bit_depth_chroma = b.u(4)? + 1;
        let log2_min = b.ue()? + 3;
        let log2_max = log2_min + b.ue()?;
        Some(Pcm {
            bit_depth_luma,
            bit_depth_chroma,
            log2_min,
            log2_max,
            loop_filter_disabled: b.flag()?,
        })
    } else {
        None
    };
    let num_sets = b.ue()? as usize;
    if num_sets > 64 {
        return Err(bad("SPS invalide"));
    }
    let mut st_rps_delta_pocs = Vec::with_capacity(num_sets);
    for i in 0..num_sets {
        let n = st_ref_pic_set(&mut b, i, num_sets, &st_rps_delta_pocs)?;
        st_rps_delta_pocs.push(n);
    }
    let long_term_refs = b.flag()?;
    let mut num_long_term_ref_pics_sps = 0;
    if long_term_refs {
        num_long_term_ref_pics_sps = b.ue()?;
        if num_long_term_ref_pics_sps > 32 {
            return Err(bad("SPS invalide"));
        }
        for _ in 0..num_long_term_ref_pics_sps {
            b.skip(log2_max_poc_lsb as usize + 1)?;
        }
    }
    let temporal_mvp = b.flag()?;
    let strong_intra_smoothing = b.flag()?;
    let (full_range, matrix) = if b.flag()? {
        vui(&mut b, max_sub_layers_minus1)?
    } else {
        (false, 2)
    };
    if b.flag()? {
        let range = b.flag()?;
        b.skip(4)?; // multilayer, 3D, SCC, 4 bits
        if range {
            let flags: Vec<bool> = (0..9).map(|_| b.flag()).collect::<Result<_>>()?;
            // Tools of the format range extensions this decoder doesn't
            // implement: refused rather than decoded wrongly.
            let names = [
                "transform_skip_rotation",
                "transform_skip_context",
                "implicit_rdpcm",
                "explicit_rdpcm",
                "extended_precision_processing",
                "intra_smoothing_disabled",
                "",
                "persistent_rice_adaptation",
                "cabac_bypass_alignment",
            ];
            if let Some((name, _)) = names
                .iter()
                .zip(&flags)
                .find(|(name, &on)| on && !name.is_empty())
            {
                return Err(unsupported(&format!("outil HEVC {name}")));
            }
        }
    }
    Ok(Sps {
        id,
        chroma_format_idc,
        width,
        height,
        crop,
        bit_depth_luma,
        bit_depth_chroma,
        log2_max_poc_lsb,
        log2_min_cb,
        log2_ctb,
        log2_min_tb,
        log2_max_tb,
        max_transform_hierarchy_depth_intra,
        scaling_list,
        sao,
        pcm,
        st_rps_delta_pocs,
        long_term_refs,
        num_long_term_ref_pics_sps,
        temporal_mvp,
        strong_intra_smoothing,
        full_range,
        matrix,
    })
}

pub(super) fn parse_pps(rbsp: &[u8], spss: &[Sps]) -> Result<Pps> {
    let mut b = Bits::new(rbsp);
    b.skip(16)?;
    let id = b.ue()?;
    let sps_id = b.ue()?;
    let sps = spss
        .iter()
        .find(|s| s.id == sps_id)
        .ok_or_else(|| bad("SPS absent"))?;
    let dependent_slice_segments = b.flag()?;
    let output_flag_present = b.flag()?;
    let num_extra_slice_header_bits = b.u(3)?;
    let sign_data_hiding = b.flag()?;
    b.skip(1)?; // cabac_init_present_flag
    b.ue()?;
    b.ue()?;
    let init_qp = 26 + b.se()?;
    b.skip(1)?; // constrained_intra_pred_flag
    let transform_skip = b.flag()?;
    let cu_qp_delta = b.flag()?;
    let diff_cu_qp_delta_depth = if cu_qp_delta { b.ue()? } else { 0 };
    if diff_cu_qp_delta_depth > sps.log2_ctb - sps.log2_min_cb {
        return Err(bad("PPS invalide"));
    }
    let cb_qp_offset = b.se()?;
    let cr_qp_offset = b.se()?;
    let slice_chroma_qp_offsets_present = b.flag()?;
    b.skip(2)?; // weighted prediction
    let transquant_bypass = b.flag()?;
    let tiles = b.flag()?;
    let entropy_coding_sync = b.flag()?;
    let (w, h) = (sps.width_in_ctbs(), sps.height_in_ctbs());
    let mut column_bounds = vec![0, w];
    let mut row_bounds = vec![0, h];
    let mut loop_filter_across_tiles = true;
    if tiles {
        let columns = b.ue()? + 1;
        let rows = b.ue()? + 1;
        if columns > w || rows > h {
            return Err(bad("tuiles HEVC invalides"));
        }
        let uniform = b.flag()?;
        let bounds = |b: &mut Bits, n: u32, total: u32| -> Result<Vec<u32>> {
            let mut v = vec![0];
            if uniform {
                for i in 1..=n {
                    v.push(i * total / n);
                }
            } else {
                let mut at = 0;
                for _ in 0..n - 1 {
                    at += b.ue()? + 1;
                    v.push(at);
                }
                if at >= total {
                    return Err(bad("tuiles HEVC invalides"));
                }
                v.push(total);
            }
            Ok(v)
        };
        column_bounds = bounds(&mut b, columns, w)?;
        row_bounds = bounds(&mut b, rows, h)?;
        loop_filter_across_tiles = b.flag()?;
    }
    let loop_filter_across_slices = b.flag()?;
    let (mut deblocking_override_enabled, mut deblocking_disabled) = (false, false);
    let (mut beta_offset_div2, mut tc_offset_div2) = (0, 0);
    if b.flag()? {
        deblocking_override_enabled = b.flag()?;
        deblocking_disabled = b.flag()?;
        if !deblocking_disabled {
            beta_offset_div2 = b.se()?;
            tc_offset_div2 = b.se()?;
        }
    }
    let scaling_list = if b.flag()? {
        Some(ScalingList::parse(&mut b)?)
    } else {
        None
    };
    b.skip(1)?; // lists_modification_present_flag
    b.ue()?; // log2_parallel_merge_level_minus2
    let slice_header_extension = b.flag()?;
    let mut log2_max_transform_skip = None;
    let (mut sao_scale_luma, mut sao_scale_chroma) = (0, 0);
    if b.flag()? {
        let range = b.flag()?;
        b.skip(7)?;
        if range {
            if transform_skip {
                log2_max_transform_skip = Some(b.ue()? + 2);
            }
            if b.flag()? {
                return Err(unsupported("outil HEVC cross_component_prediction"));
            }
            if b.flag()? {
                return Err(unsupported("outil HEVC chroma_qp_offset_list"));
            }
            sao_scale_luma = b.ue()?;
            sao_scale_chroma = b.ue()?;
        }
    }
    Ok(Pps {
        id,
        sps_id,
        dependent_slice_segments,
        output_flag_present,
        num_extra_slice_header_bits,
        sign_data_hiding,
        init_qp,
        transform_skip,
        cu_qp_delta,
        diff_cu_qp_delta_depth,
        cb_qp_offset,
        cr_qp_offset,
        slice_chroma_qp_offsets_present,
        transquant_bypass,
        tiles,
        entropy_coding_sync,
        column_bounds,
        row_bounds,
        loop_filter_across_tiles,
        loop_filter_across_slices,
        deblocking_override_enabled,
        deblocking_disabled,
        beta_offset_div2,
        tc_offset_div2,
        scaling_list,
        slice_header_extension,
        log2_max_transform_skip,
        log2_sao_offset_scale_luma: sao_scale_luma,
        log2_sao_offset_scale_chroma: sao_scale_chroma,
    })
}
