//! Scaling (dequantization) and the inverse transforms (H.265 8.6.2-8.6.4):
//! the 4x4 DST of intra luma, the 4- to 32-point DCT, transform skip.

/// Magnitudes of the 32-point DCT's cosines, by multiple of pi/64
/// (`T[m]` ~ 64 * sqrt(2) * cos(m * pi / 64), the standard's integers).
const COS: [i32; 33] = [
    64, 90, 90, 90, 89, 88, 87, 85, 83, 82, 80, 78, 75, 73, 70, 67, 64, 61, 57, 54, 50, 46, 43, 38,
    36, 31, 25, 22, 18, 13, 9, 4, 0,
];

/// The 32 x 32 DCT matrix (`[frequency][sample]`), built from `COS`.
fn dct32() -> &'static [[i32; 32]; 32] {
    static MATRIX: std::sync::OnceLock<[[i32; 32]; 32]> = std::sync::OnceLock::new();
    MATRIX.get_or_init(|| {
        let mut m = [[0i32; 32]; 32];
        for (k, row) in m.iter_mut().enumerate() {
            for (n, v) in row.iter_mut().enumerate() {
                if k == 0 {
                    *v = 64;
                    continue;
                }
                let a = ((2 * n + 1) * k) % 128;
                *v = match a {
                    0..=32 => COS[a],
                    33..=64 => -COS[64 - a],
                    65..=96 => -COS[a - 64],
                    _ => COS[128 - a],
                };
            }
        }
        m
    })
}

const DST4: [[i32; 4]; 4] = [
    [29, 55, 74, 84],
    [74, 74, 0, -74],
    [84, -29, -74, 55],
    [55, -84, 74, -29],
];

const LEVEL_SCALE: [i32; 6] = [40, 45, 51, 57, 64, 72];

/// Dequantizes `coeffs` (`n` x `n`, row-major) in place (8.6.3).
/// `factors`: the scaling list's factors for this block (16 everywhere
/// without scaling lists).
pub(super) fn dequantize(
    coeffs: &mut [i32],
    n: usize,
    qp: i32,
    bit_depth: u32,
    factors: Option<&[u8]>,
) {
    let log2 = n.trailing_zeros() as i32;
    let bd_shift = bit_depth as i32 + log2 - 5;
    let scale = i64::from(LEVEL_SCALE[(qp % 6) as usize]) << (qp / 6);
    let round = 1i64 << (bd_shift - 1);
    for (i, c) in coeffs.iter_mut().enumerate().take(n * n) {
        if *c == 0 {
            continue;
        }
        let m = factors.map_or(16, |f| i64::from(f[i]));
        let v = (i64::from(*c) * m * scale + round) >> bd_shift;
        *c = v.clamp(-32768, 32767) as i32;
    }
}

/// Turns dequantized `coeffs` into residuals in place (8.6.4.2).
pub(super) fn inverse(coeffs: &mut [i32], n: usize, bit_depth: u32, dst: bool, skip: bool) {
    let bd_shift = 20 - bit_depth as i32;
    let round = 1 << (bd_shift - 1);
    if skip {
        let ts_shift = 5 + n.trailing_zeros() as i32;
        for c in coeffs.iter_mut().take(n * n) {
            *c = ((*c << ts_shift) + round) >> bd_shift;
        }
        return;
    }
    // Rows and columns past the last non-zero coefficient contribute
    // nothing: skipped.
    let (mut max_x, mut max_y) = (0, 0);
    for y in 0..n {
        for x in 0..n {
            if coeffs[y * n + x] != 0 {
                max_x = max_x.max(x + 1);
                max_y = max_y.max(y + 1);
            }
        }
    }
    if max_x == 0 {
        return;
    }
    let basis = |k: usize, s: usize| -> i32 {
        if dst {
            DST4[k][s]
        } else {
            dct32()[k * (32 / n)][s]
        }
    };
    // Columns first (vertical), clipped to 16 bits; then rows.
    let mut tmp = [0i32; 32 * 32];
    for x in 0..max_x {
        for y in 0..n {
            let mut sum = 0i64;
            for k in 0..max_y {
                sum += i64::from(basis(k, y)) * i64::from(coeffs[k * n + x]);
            }
            tmp[y * n + x] = ((sum + 64) >> 7).clamp(-32768, 32767) as i32;
        }
    }
    for y in 0..n {
        for x in 0..n {
            let mut sum = 0i64;
            for k in 0..max_x {
                sum += i64::from(basis(k, x)) * i64::from(tmp[y * n + k]);
            }
            coeffs[y * n + x] = ((sum + round as i64) >> bd_shift) as i32;
        }
    }
}
