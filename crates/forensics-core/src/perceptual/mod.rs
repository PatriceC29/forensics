//! Perceptual hashes ("empreintes perceptuelles"): a short bit string that
//! stays close, in Hamming distance, when a picture is resized, recompressed,
//! slightly edited -- so two files can be compared by what they *show*, not by
//! their bytes (`hash` does that).
//!
//! Four algorithms behind one shape ([`Algorithm`]). pHash, dHash and aHash are
//! computed from one 512 x 512 grey picture ([`Base`], the picture stretched to
//! a square) so that every orientation of it can be hashed too:
//! - **PDQ** (Meta's, 256 bits): box-blurred (Jarosz) and decimated to 64 x 64,
//!   a 2-D DCT, the 16 x 16 lowest frequencies (DC excluded) against their
//!   median. **Checked against Meta's reference**: identical hashes and
//!   qualities, identical orientations (`pdq_gives_what_metas_reference_gives`).
//!   Made at the picture's own resolution up to 16 megapixels, as the
//!   reference does, from the 512 x 512 picture above that; the orientations
//!   come from the DCT coefficients, a mirror negating the odd frequencies;
//! - **pHash** (64 bits): 32 x 32, DCT, the 8 x 8 lowest frequencies against
//!   their median;
//! - **dHash** (64 bits): 9 x 8, each pixel against its left neighbour;
//! - **aHash** (64 bits): 8 x 8 against the mean.
//!
//! The last three are this application's own (the resizing filters of the
//! tools that share their names differ): good for comparing files of one case
//! or against a base built here, not against another tool's.
//!
//! A hash is kept as bytes, the way its hexadecimal text reads (first digit =
//! first bit), so a base's CSV is the hex text. The **eight orientations**
//! (the dihedral group: mirrors and rotations) of a picture can be hashed
//! with it: a copy turned or mirrored is then found by the smallest distance
//! over them ([`nearest`]).

pub mod source;

#[cfg(test)]
mod tests;

use std::sync::OnceLock;

/// Side of the grey picture every hash starts from.
pub const BASE: usize = 512;
/// Orientations of a picture: the identity, then mirrors and rotations.
pub const ORIENTATIONS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Pdq,
    PHash,
    DHash,
    AHash,
}

impl Algorithm {
    pub const ALL: [Algorithm; 4] = [
        Algorithm::Pdq,
        Algorithm::PHash,
        Algorithm::DHash,
        Algorithm::AHash,
    ];

    /// Its name in a base and in the case.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Pdq => "PDQ",
            Algorithm::PHash => "pHash",
            Algorithm::DHash => "dHash",
            Algorithm::AHash => "aHash",
        }
    }

    pub fn parse(name: &str) -> Option<Algorithm> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    pub fn bits(self) -> usize {
        match self {
            Algorithm::Pdq => 256,
            _ => 64,
        }
    }

    pub fn bytes(self) -> usize {
        self.bits() / 8
    }

    /// The distance up to which two pictures are called alike: PDQ's own
    /// recommendation (31 of 256), a tenth of the bits for the others.
    pub fn default_threshold(self) -> u32 {
        match self {
            Algorithm::Pdq => 31,
            _ => 10,
        }
    }
}

/// The perceptual algorithm named `name` -- what makes a hash base's
/// algorithm one of these rather than a digest of the bytes.
pub fn algorithm(name: &str) -> Option<Algorithm> {
    Algorithm::parse(name)
}

/// Pictures up to this many pixels have PDQ computed at their own resolution
/// (a float per pixel while it is: 64 MB at the limit); bigger ones from the
/// `BASE` x `BASE` picture.
const NATIVE_PDQ_MAX_PIXELS: usize = 16_000_000;

/// A picture as `BASE` x `BASE` grey levels (0 to 255), row by row -- and, for
/// PDQ, its 64 x 64 reduction made at the picture's own resolution when it was
/// asked for and the picture is not too big.
pub struct Base {
    grey: Vec<f32>,
    pdq: Option<Vec<f32>>,
}

impl Base {
    /// [`Self::from_rgba8_pdq`] without PDQ's reduction at the picture's own
    /// resolution.
    pub fn from_rgba8(width: usize, height: usize, rgba: &[u8]) -> Option<Base> {
        Self::from_rgba8_pdq(width, height, rgba, false)
    }

    /// From `rgba` (`width` x `height`, 8 bits per channel): transparency over
    /// white, then Rec. 601 luma, each target pixel the exact mean of the
    /// source area it covers (a picture smaller than `BASE` is enlarged
    /// without smoothing). One pass over the source, `BASE`² floats of memory
    /// whatever its size. `None` for an empty picture. `native_pdq`: PDQ's
    /// 64 x 64 reduction is also made from the picture itself, as Meta's
    /// reference does (see [`hash`]) -- measured, the 512 x 512 step between
    /// costs 8.6 bits on average (22 at most) against the reference.
    pub fn from_rgba8_pdq(
        width: usize,
        height: usize,
        rgba: &[u8],
        native_pdq: bool,
    ) -> Option<Base> {
        if width == 0 || height == 0 || rgba.len() < width * height * 4 {
            return None;
        }
        let columns = spans(width, BASE);
        let rows = spans(height, BASE);
        // For each source row, the target rows it feeds and with what weight.
        let mut feeds: Vec<Vec<(usize, f32)>> = vec![Vec::new(); height];
        for (k, (start, weights)) in rows.iter().enumerate() {
            for (n, w) in weights.iter().enumerate() {
                feeds[start + n].push((k, *w));
            }
        }
        let mut out = vec![0f32; BASE * BASE];
        let mut line = vec![0f32; width];
        for (y, feed) in feeds.iter().enumerate() {
            for (x, l) in line.iter_mut().enumerate() {
                let p = &rgba[(y * width + x) * 4..][..4];
                let a = f32::from(p[3]) / 255.0;
                let over = |c: u8| f32::from(c) * a + 255.0 * (1.0 - a);
                *l = 0.299 * over(p[0]) + 0.587 * over(p[1]) + 0.114 * over(p[2]);
            }
            let mut reduced = [0f32; BASE];
            for (i, (start, weights)) in columns.iter().enumerate() {
                reduced[i] = weights
                    .iter()
                    .enumerate()
                    .map(|(n, w)| line[start + n] * w)
                    .sum();
            }
            for &(k, w) in feed {
                let target = &mut out[k * BASE..][..BASE];
                for (t, r) in target.iter_mut().zip(&reduced) {
                    *t += r * w;
                }
            }
        }
        let pdq = (native_pdq && width * height <= NATIVE_PDQ_MAX_PIXELS)
            .then(|| pdq_native(width, height, rgba));
        Some(Base { grey: out, pdq })
    }

    /// The picture in orientation `o` (0 to 7): bit 0 mirrors left-right,
    /// bit 1 top-bottom, bit 2 transposes -- the eight of them are distinct.
    fn oriented(&self, o: usize) -> Vec<f32> {
        let n = BASE;
        let mut out = vec![0f32; n * n];
        for y in 0..n {
            for x in 0..n {
                let (mut u, mut v) = (x, y);
                if o & 4 != 0 {
                    std::mem::swap(&mut u, &mut v);
                }
                if o & 1 != 0 {
                    u = n - 1 - u;
                }
                if o & 2 != 0 {
                    v = n - 1 - v;
                }
                out[y * n + x] = self.grey[v * n + u];
            }
        }
        out
    }
}

/// For each of `dst` target cells, the first source cell it covers and the
/// weights (summing to 1) of the cells from there: the exact area overlap of
/// `src` cells stretched over `dst`.
fn spans(src: usize, dst: usize) -> Vec<(usize, Vec<f32>)> {
    let scale = src as f64 / dst as f64;
    (0..dst)
        .map(|i| {
            let (from, to) = (i as f64 * scale, (i + 1) as f64 * scale);
            let first = from.floor() as usize;
            let last = ((to.ceil() as usize).max(first + 1) - 1).min(src - 1);
            let mut weights: Vec<f32> = (first..=last)
                .map(|j| {
                    let overlap = (to.min((j + 1) as f64) - from.max(j as f64)).max(0.0);
                    overlap as f32
                })
                .collect();
            let total: f32 = weights.iter().sum();
            if total <= 0.0 {
                weights = vec![1.0];
            } else {
                weights.iter_mut().for_each(|w| *w /= total);
            }
            (first, weights)
        })
        .collect()
}

/// `src` (`n` x `n`) averaged down to `w` x `h`.
fn reduce(src: &[f32], n: usize, w: usize, h: usize) -> Vec<f32> {
    let (columns, rows) = (spans(n, w), spans(n, h));
    let mut wide = vec![0f32; n * h];
    // Rows first: each source column against each target row.
    for (k, (start, weights)) in rows.iter().enumerate() {
        for x in 0..n {
            wide[k * n + x] = weights
                .iter()
                .enumerate()
                .map(|(i, wt)| src[(start + i) * n + x] * wt)
                .sum();
        }
    }
    let mut out = vec![0f32; w * h];
    for k in 0..h {
        for (i, (start, weights)) in columns.iter().enumerate() {
            out[k * w + i] = weights
                .iter()
                .enumerate()
                .map(|(j, wt)| wide[k * n + start + j] * wt)
                .sum();
        }
    }
    out
}

/// A box filter of `window` cells along `line` (cells past the ends left out
/// of the mean), PDQ's: the window reaches `window - half` cells before and
/// `half - 1` after, `half` being `(window + 2) / 2`.
fn box_line(line: &[f32], out: &mut [f32], window: usize) {
    let n = line.len();
    let half = (window + 2) / 2;
    let (left, right) = (window - half, half - 1);
    let mut prefix = Vec::with_capacity(n + 1);
    prefix.push(0f32);
    for v in line {
        prefix.push(prefix.last().unwrap() + v);
    }
    for (i, o) in out.iter_mut().enumerate() {
        let from = i.saturating_sub(left);
        let to = (i + right + 1).min(n);
        *o = (prefix[to] - prefix[from]) / (to - from) as f32;
    }
}

/// Columns filtered together by [`jarosz`]: a tile of them is read and
/// written a row at a time, not a cell at a time down a long column.
const TILE: usize = 32;

/// Jarosz's filter: two box passes along each axis of a `rows` x `cols`
/// picture, `window_cols` along a row and `window_rows` along a column.
fn jarosz(buf: &mut [f32], rows: usize, cols: usize, window_rows: usize, window_cols: usize) {
    let mut out_row = vec![0f32; cols];
    let mut out_col = vec![0f32; rows];
    let mut tile = vec![0f32; rows * TILE];
    for _ in 0..2 {
        for y in 0..rows {
            box_line(&buf[y * cols..(y + 1) * cols], &mut out_row, window_cols);
            buf[y * cols..(y + 1) * cols].copy_from_slice(&out_row);
        }
        for x0 in (0..cols).step_by(TILE) {
            let width = TILE.min(cols - x0);
            for y in 0..rows {
                tile[y * TILE..y * TILE + width]
                    .copy_from_slice(&buf[y * cols + x0..y * cols + x0 + width]);
            }
            let mut column = vec![0f32; rows];
            for c in 0..width {
                for y in 0..rows {
                    column[y] = tile[y * TILE + c];
                }
                box_line(&column, &mut out_col, window_rows);
                for y in 0..rows {
                    tile[y * TILE + c] = out_col[y];
                }
            }
            for y in 0..rows {
                buf[y * cols + x0..y * cols + x0 + width]
                    .copy_from_slice(&tile[y * TILE..y * TILE + width]);
            }
        }
    }
}

/// PDQ's window for reducing `old` cells to `new`: `ceil(old / (2 * new))`.
fn window_for(old: usize, new: usize) -> usize {
    old.div_ceil(2 * new).max(1)
}

/// PDQ's 64 x 64 reduction of a `BASE` x `BASE` picture: Jarosz, then the
/// cell at the middle of each 8 x 8 block.
fn pdq_buffer(base: &[f32]) -> Vec<f32> {
    let mut blurred = base.to_vec();
    let window = window_for(BASE, 64);
    jarosz(&mut blurred, BASE, BASE, window, window);
    let step = BASE / 64;
    let mut out = vec![0f32; 64 * 64];
    for i in 0..64 {
        for j in 0..64 {
            out[i * 64 + j] = blurred[(i * step + step / 2) * BASE + j * step + step / 2];
        }
    }
    out
}

/// PDQ's 64 x 64 reduction of the picture itself, as Meta's reference makes
/// it: luma, Jarosz with a window of each axis's own size, then the cell
/// `(i + 0.5) * size / 64` of each of the 64.
fn pdq_native(width: usize, height: usize, rgba: &[u8]) -> Vec<f32> {
    let mut luma = vec![0f32; width * height];
    for (l, p) in luma.iter_mut().zip(rgba.chunks_exact(4)) {
        let a = f32::from(p[3]) / 255.0;
        let over = |c: u8| f32::from(c) * a + 255.0 * (1.0 - a);
        *l = 0.299 * over(p[0]) + 0.587 * over(p[1]) + 0.114 * over(p[2]);
    }
    jarosz(
        &mut luma,
        height,
        width,
        window_for(height, 64),
        window_for(width, 64),
    );
    let mut out = vec![0f32; 64 * 64];
    for i in 0..64 {
        let y = (((i as f64 + 0.5) * height as f64) / 64.0) as usize;
        for j in 0..64 {
            let x = (((j as f64 + 0.5) * width as f64) / 64.0) as usize;
            out[i * 64 + j] = luma[y.min(height - 1) * width + x.min(width - 1)];
        }
    }
    out
}

/// PDQ's quality, 0 to 100: how much gradient the 64 x 64 picture has. A flat
/// or nearly empty picture scores low, and its hash says little -- near
/// anything flat.
fn pdq_quality(buf: &[f32]) -> u8 {
    let term = |a: f32, b: f32| ((a - b).abs() * 100.0 / 255.0) as i32;
    let mut sum = 0i32;
    for i in 0..63 {
        for j in 0..64 {
            sum += term(buf[(i + 1) * 64 + j], buf[i * 64 + j]);
        }
    }
    for i in 0..64 {
        for j in 0..63 {
            sum += term(buf[i * 64 + j + 1], buf[i * 64 + j]);
        }
    }
    (sum / 90).min(100) as u8
}

/// The rows of the DCT-II matrix of order `n`, `from..from + count`
/// (orthonormal: the `from` row is DC when 0).
fn dct_matrix(n: usize, from: usize, count: usize) -> Vec<f32> {
    let scale = (2.0 / n as f64).sqrt();
    let mut m = vec![0f32; count * n];
    for i in 0..count {
        for j in 0..n {
            let angle = std::f64::consts::PI / (2.0 * n as f64) * ((from + i) * (2 * j + 1)) as f64;
            let k = if from + i == 0 {
                (1.0 / n as f64).sqrt()
            } else {
                scale
            };
            m[i * n + j] = (k * angle.cos()) as f32;
        }
    }
    m
}

/// `count` x `count` DCT coefficients of an `n` x `n` picture, the
/// frequencies `from..from + count` along each axis.
fn dct_block(buf: &[f32], n: usize, matrix: &[f32], count: usize) -> Vec<f32> {
    // matrix (count x n) * buf (n x n) -> count x n
    let mut half = vec![0f32; count * n];
    for i in 0..count {
        for k in 0..n {
            let m = matrix[i * n + k];
            for j in 0..n {
                half[i * n + j] += m * buf[k * n + j];
            }
        }
    }
    // (count x n) * matrix^T (n x count) -> count x count
    let mut out = vec![0f32; count * count];
    for i in 0..count {
        for j in 0..count {
            out[i * count + j] = (0..n).map(|k| half[i * n + k] * matrix[j * n + k]).sum();
        }
    }
    out
}

fn pdq_matrix() -> &'static [f32] {
    static M: OnceLock<Vec<f32>> = OnceLock::new();
    M.get_or_init(|| dct_matrix(64, 1, 16))
}

fn phash_matrix() -> &'static [f32] {
    static M: OnceLock<Vec<f32>> = OnceLock::new();
    M.get_or_init(|| dct_matrix(32, 0, 8))
}

/// A bit string, the first bit the top bit of the first byte.
struct Bits {
    bytes: Vec<u8>,
}

impl Bits {
    fn new(bits: usize) -> Bits {
        Bits {
            bytes: vec![0; bits / 8],
        }
    }

    fn set(&mut self, position: usize) {
        self.bytes[position / 8] |= 0x80 >> (position % 8);
    }
}

/// The lower of the two middle values, PDQ's median.
fn lower_median(values: &[f32]) -> f32 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[(sorted.len() - 1) / 2]
}

/// PDQ's 16 x 16 lowest frequencies (DC excluded: row `i` is frequency
/// `i + 1`) of the 64 x 64 picture.
fn pdq_block(buf: &[f32]) -> Vec<f32> {
    dct_block(buf, 64, pdq_matrix(), 16)
}

/// The coefficients of the picture in orientation `o` (see [`Base::oriented`]),
/// made from those of the picture as it is, as Meta's reference does: a mirror
/// negates the odd frequencies along its axis -- frequency `i + 1` is odd for an
/// even `i` -- and a transposition swaps the axes. Mirrors first, then the
/// transposition: the same picture as `Base::oriented`'s, without filtering it
/// again.
fn pdq_oriented_block(block: &[f32], o: usize) -> Vec<f32> {
    let mut b = block.to_vec();
    if o & 2 != 0 {
        for i in (0..16).step_by(2) {
            b[i * 16..(i + 1) * 16].iter_mut().for_each(|v| *v = -*v);
        }
    }
    if o & 1 != 0 {
        for j in (0..16).step_by(2) {
            for i in 0..16 {
                b[i * 16 + j] = -b[i * 16 + j];
            }
        }
    }
    if o & 4 != 0 {
        for i in 0..16 {
            for j in i + 1..16 {
                b.swap(i * 16 + j, j * 16 + i);
            }
        }
    }
    b
}

fn pdq_hash(block: &[f32]) -> Vec<u8> {
    let median = lower_median(block);
    let mut bits = Bits::new(256);
    for (k, v) in block.iter().enumerate() {
        if *v > median {
            // PDQ's text starts with its highest bit.
            bits.set(255 - k);
        }
    }
    bits.bytes
}

fn phash_hash(oriented: &[f32]) -> Vec<u8> {
    let small = reduce(oriented, BASE, 32, 32);
    let block = dct_block(&small, 32, phash_matrix(), 8);
    let mut sorted = block.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = (sorted[31] + sorted[32]) / 2.0;
    let mut bits = Bits::new(64);
    for (k, v) in block.iter().enumerate() {
        if *v > median {
            bits.set(k);
        }
    }
    bits.bytes
}

fn dhash_hash(oriented: &[f32]) -> Vec<u8> {
    let small = reduce(oriented, BASE, 9, 8);
    let mut bits = Bits::new(64);
    for y in 0..8 {
        for x in 0..8 {
            if small[y * 9 + x + 1] > small[y * 9 + x] {
                bits.set(y * 8 + x);
            }
        }
    }
    bits.bytes
}

fn ahash_hash(oriented: &[f32]) -> Vec<u8> {
    let small = reduce(oriented, BASE, 8, 8);
    let mean = small.iter().sum::<f32>() / 64.0;
    let mut bits = Bits::new(64);
    for (k, v) in small.iter().enumerate() {
        if *v > mean {
            bits.set(k);
        }
    }
    bits.bytes
}

/// What [`hash`] makes of one picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashed {
    /// PDQ's quality of the picture, 0 to 100 -- the same for every
    /// algorithm: it is a property of the picture.
    pub quality: u8,
    /// Per algorithm asked, its hash in each orientation (one, or
    /// [`ORIENTATIONS`]; index 0 is the picture as it is).
    pub hashes: Vec<(Algorithm, Vec<Vec<u8>>)>,
}

/// The hashes of `base` by `algorithms`, in every orientation when
/// `orientations` is set, the picture as it is alone otherwise.
pub fn hash(base: &Base, algorithms: &[Algorithm], orientations: bool) -> Hashed {
    let count = if orientations { ORIENTATIONS } else { 1 };
    // PDQ's 64 x 64 picture as it is, from its own resolution when that was
    // kept: its quality, and the coefficients every orientation's hash is
    // made from.
    let buffer = match &base.pdq {
        Some(native) => native.clone(),
        None => pdq_buffer(&base.grey),
    };
    let quality = pdq_quality(&buffer);
    let block = algorithms
        .contains(&Algorithm::Pdq)
        .then(|| pdq_block(&buffer));
    let mut hashes: Vec<(Algorithm, Vec<Vec<u8>>)> =
        algorithms.iter().map(|a| (*a, Vec::new())).collect();
    let others = algorithms.iter().any(|a| *a != Algorithm::Pdq);
    for o in 0..count {
        // The 512 x 512 picture turned, only for the algorithms that hash it.
        let oriented = if !others {
            std::borrow::Cow::Borrowed(&[][..])
        } else if o == 0 {
            std::borrow::Cow::Borrowed(&base.grey[..])
        } else {
            std::borrow::Cow::Owned(base.oriented(o))
        };
        for (algorithm, out) in hashes.iter_mut() {
            out.push(match algorithm {
                Algorithm::Pdq => pdq_hash(&pdq_oriented_block(block.as_deref().unwrap_or(&[]), o)),
                Algorithm::PHash => phash_hash(&oriented),
                Algorithm::DHash => dhash_hash(&oriented),
                Algorithm::AHash => ahash_hash(&oriented),
            });
        }
    }
    Hashed { quality, hashes }
}

/// The number of bits that differ between `a` and `b` (the shorter's length
/// counted).
pub fn hamming(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

/// The hash as hexadecimal text, the way a base's CSV writes it.
pub fn to_hex(hash: &[u8]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// The closest entry to any of `variants` (a file's hash in each orientation)
/// among `entries` -- records of `variants[0].len()` bytes, laid end to end --
/// within `max` bits: `(entry index, distance, orientation)`. The scan stops
/// at an identical entry; it is linear (an entry costs a few XORs), which a
/// base of a few million entries bears, one file at a time.
pub fn nearest(entries: &[u8], variants: &[Vec<u8>], max: u32) -> Option<(usize, u32, usize)> {
    let len = variants.first()?.len();
    if len == 0 || variants.iter().any(|v| v.len() != len) {
        return None;
    }
    let mut best: Option<(usize, u32, usize)> = None;
    let mut limit = max;
    for (i, entry) in entries.chunks_exact(len).enumerate() {
        for (o, variant) in variants.iter().enumerate() {
            let d = hamming(entry, variant);
            if d <= limit && best.is_none_or(|(_, bd, _)| d < bd) {
                best = Some((i, d, o));
                limit = d;
                if d == 0 {
                    return best;
                }
            }
        }
    }
    best
}
