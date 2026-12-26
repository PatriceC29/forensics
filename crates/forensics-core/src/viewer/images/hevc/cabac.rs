//! CABAC (H.265 9.3): the arithmetic decoding engine (9.3.4.3) and the
//! context variables of an intra slice, initialized from the standard's
//! tables (9.3.2.2, Tables 9-5 to 9-37, `initType` 0).

use super::{bad, Result};

// Context indexes: each syntax element's first context in `Contexts`.
pub(super) const SAO_MERGE: usize = 0;
pub(super) const SAO_TYPE: usize = 1;
pub(super) const SPLIT_CU: usize = 2; // 3
pub(super) const TRANSQUANT_BYPASS: usize = 5;
pub(super) const PART_MODE: usize = 6;
pub(super) const PREV_INTRA_LUMA: usize = 7;
pub(super) const INTRA_CHROMA: usize = 8;
pub(super) const SPLIT_TRANSFORM: usize = 9; // 3
pub(super) const CBF_LUMA: usize = 12; // 2
pub(super) const CBF_CHROMA: usize = 14; // 5
pub(super) const CU_QP_DELTA: usize = 19; // 2
pub(super) const TRANSFORM_SKIP: usize = 21; // 2: luma, chroma
pub(super) const LAST_X: usize = 23; // 18
pub(super) const LAST_Y: usize = 41; // 18
pub(super) const CODED_SUB_BLOCK: usize = 59; // 4
pub(super) const SIG_COEFF: usize = 63; // 42
pub(super) const GREATER1: usize = 105; // 24
pub(super) const GREATER2: usize = 129; // 6
const COUNT: usize = 135;

/// Initialization values of an I slice, in the order of the indexes above.
#[rustfmt::skip]
const INIT_VALUES: [u8; COUNT] = [
    153,                                    // sao_merge_left/up_flag
    200,                                    // sao_type_idx
    139, 141, 157,                          // split_cu_flag
    154,                                    // cu_transquant_bypass_flag
    184,                                    // part_mode
    184,                                    // prev_intra_luma_pred_flag
    63,                                     // intra_chroma_pred_mode
    153, 138, 138,                          // split_transform_flag
    111, 141,                               // cbf_luma
    94, 138, 182, 154, 154,                 // cbf_cb, cbf_cr
    154, 154,                               // cu_qp_delta_abs
    139, 139,                               // transform_skip_flag
    110, 110, 124, 125, 140, 153, 125, 127, 140, 109, 111, 143, 127, 111,
    79, 108, 123, 63,                       // last_sig_coeff_x_prefix
    110, 110, 124, 125, 140, 153, 125, 127, 140, 109, 111, 143, 127, 111,
    79, 108, 123, 63,                       // last_sig_coeff_y_prefix
    91, 171, 134, 141,                      // coded_sub_block_flag
    111, 111, 125, 110, 110, 94, 124, 108, 124, 107, 125, 141, 179, 153,
    125, 107, 125, 141, 179, 153, 125, 107, 125, 141, 179, 153, 125, 140,
    139, 182, 182, 152, 136, 152, 136, 153, 136, 139, 111, 136, 139, 111,
                                            // sig_coeff_flag
    140, 92, 137, 138, 140, 152, 138, 139, 153, 74, 149, 92, 139, 107,
    122, 152, 140, 179, 166, 182, 140, 227, 122, 197,
                                            // coeff_abs_level_greater1_flag
    138, 153, 136, 167, 152, 152,           // coeff_abs_level_greater2_flag
];

#[rustfmt::skip]
const RANGE_TAB_LPS: [[u8; 4]; 64] = [
    [128, 176, 208, 240], [128, 167, 197, 227], [128, 158, 187, 216], [123, 150, 178, 205],
    [116, 142, 169, 195], [111, 135, 160, 185], [105, 128, 152, 175], [100, 122, 144, 166],
    [95, 116, 137, 158], [90, 110, 130, 150], [85, 104, 123, 142], [81, 99, 117, 135],
    [77, 94, 111, 128], [73, 89, 105, 122], [69, 85, 100, 116], [66, 80, 95, 110],
    [62, 76, 90, 104], [59, 72, 86, 99], [56, 69, 81, 94], [53, 65, 77, 89],
    [51, 62, 73, 85], [48, 59, 69, 80], [46, 56, 66, 76], [43, 53, 63, 72],
    [41, 50, 59, 69], [39, 48, 56, 65], [37, 45, 54, 62], [35, 43, 51, 59],
    [33, 41, 48, 56], [32, 39, 46, 53], [30, 37, 43, 50], [29, 35, 41, 48],
    [27, 33, 39, 45], [26, 31, 37, 43], [24, 30, 35, 41], [23, 28, 33, 39],
    [22, 27, 32, 37], [21, 26, 30, 35], [20, 24, 29, 33], [19, 23, 27, 31],
    [18, 22, 26, 30], [17, 21, 25, 28], [16, 20, 23, 27], [15, 19, 22, 25],
    [14, 18, 21, 24], [14, 17, 20, 23], [13, 16, 19, 22], [12, 15, 18, 21],
    [12, 14, 17, 20], [11, 14, 16, 19], [11, 13, 15, 18], [10, 12, 15, 17],
    [10, 12, 14, 16], [9, 11, 13, 15], [9, 11, 12, 14], [8, 10, 12, 14],
    [8, 9, 11, 13], [7, 9, 11, 12], [7, 9, 10, 12], [7, 8, 10, 11],
    [6, 8, 9, 11], [6, 7, 9, 10], [6, 7, 8, 9], [2, 2, 2, 2],
];

#[rustfmt::skip]
const TRANS_IDX_LPS: [u8; 64] = [
    0, 0, 1, 2, 2, 4, 4, 5, 6, 7, 8, 9, 9, 11, 11, 12, 13, 13, 15, 15, 16, 16, 18, 18,
    19, 19, 21, 21, 22, 22, 23, 24, 24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32,
    32, 33, 33, 33, 34, 34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63,
];

/// One context variable: probability state and most probable symbol.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Context {
    state: u8,
    mps: u8,
}

#[derive(Debug, Clone)]
pub(super) struct Contexts(pub [Context; COUNT]);

impl Contexts {
    /// Every context initialized for slice QP `qp` (9.3.2.2).
    pub(super) fn new(qp: i32) -> Self {
        let qp = qp.clamp(0, 51);
        let mut c = [Context::default(); COUNT];
        for (ctx, &init) in c.iter_mut().zip(INIT_VALUES.iter()) {
            let slope = i32::from(init >> 4) * 5 - 45;
            let offset = (i32::from(init & 15) << 3) - 16;
            let pre = (((slope * qp) >> 4) + offset).clamp(1, 126);
            *ctx = if pre <= 63 {
                Context {
                    state: (63 - pre) as u8,
                    mps: 0,
                }
            } else {
                Context {
                    state: (pre - 64) as u8,
                    mps: 1,
                }
            };
        }
        Self(c)
    }
}

/// The arithmetic decoder over one substream of slice data.
pub(super) struct Cabac<'a> {
    data: &'a [u8],
    /// Next bit to read.
    pos: usize,
    range: u32,
    offset: u32,
}

impl<'a> Cabac<'a> {
    /// Starts decoding at byte `start` of `data` (9.3.2.5).
    pub(super) fn new(data: &'a [u8], start: usize) -> Result<Self> {
        let mut c = Self {
            data,
            pos: start * 8,
            range: 510,
            offset: 0,
        };
        c.offset = c.bits(9);
        if c.pos > data.len() * 8 + 64 {
            return Err(bad("données de tranche absentes"));
        }
        Ok(c)
    }

    /// One bit of the stream; past its end, zeros (a truncated slice
    /// decodes as far as its data went, then fails a later check).
    fn bit(&mut self) -> u32 {
        let byte = self.data.get(self.pos >> 3).copied().unwrap_or(0);
        self.pos += 1;
        u32::from((byte >> (7 - ((self.pos - 1) & 7))) & 1)
    }

    fn bits(&mut self, n: u32) -> u32 {
        (0..n).fold(0, |v, _| (v << 1) | self.bit())
    }

    /// Whether reading has run more than a few bytes past the data (a
    /// damaged or truncated stream).
    pub(super) fn exhausted(&self) -> bool {
        self.pos > self.data.len() * 8 + 64
    }

    pub(super) fn decision(&mut self, ctx: &mut Context) -> u32 {
        let lps = u32::from(RANGE_TAB_LPS[ctx.state as usize][((self.range >> 6) & 3) as usize]);
        self.range -= lps;
        let bin;
        if self.offset >= self.range {
            bin = u32::from(1 - ctx.mps);
            self.offset -= self.range;
            self.range = lps;
            if ctx.state == 0 {
                ctx.mps = 1 - ctx.mps;
            }
            ctx.state = TRANS_IDX_LPS[ctx.state as usize];
        } else {
            bin = u32::from(ctx.mps);
            if ctx.state < 62 {
                ctx.state += 1;
            }
        }
        while self.range < 256 {
            self.range <<= 1;
            self.offset = (self.offset << 1) | self.bit();
        }
        bin
    }

    pub(super) fn bypass(&mut self) -> u32 {
        self.offset = (self.offset << 1) | self.bit();
        if self.offset >= self.range {
            self.offset -= self.range;
            1
        } else {
            0
        }
    }

    /// `n` bypass bins, most significant first.
    pub(super) fn bypass_bits(&mut self, n: u32) -> u32 {
        (0..n).fold(0, |v, _| (v << 1) | self.bypass())
    }

    pub(super) fn terminate(&mut self) -> u32 {
        self.range -= 2;
        if self.offset >= self.range {
            1
        } else {
            while self.range < 256 {
                self.range <<= 1;
                self.offset = (self.offset << 1) | self.bit();
            }
            0
        }
    }

    /// After a terminating bin of 1: the next byte-aligned position (the
    /// last bit read was the stop/alignment bit).
    pub(super) fn aligned_byte(&self) -> usize {
        self.pos.div_ceil(8)
    }

    /// Raw bits after a PCM flag (`pcm_sample`): read from `pos`.
    pub(super) fn raw_bits_at(&self, bit: usize, n: u32) -> u32 {
        (0..n).fold(0, |v, i| {
            let p = bit + i as usize;
            let byte = self.data.get(p >> 3).copied().unwrap_or(0);
            (v << 1) | u32::from((byte >> (7 - (p & 7))) & 1)
        })
    }

    pub(super) fn data(&self) -> &'a [u8] {
        self.data
    }
}
