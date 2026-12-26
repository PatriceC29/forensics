//! Intra sample prediction (H.265 8.4.4.2): reference samples gathered and
//! substituted, filtered, then planar, DC or one of 33 angular modes.

use super::picture::Picture;

const ANGLE: [i32; 35] = [
    0, 0, 32, 26, 21, 17, 13, 9, 5, 2, 0, -2, -5, -9, -13, -17, -21, -26, -32, -26, -21, -17, -13,
    -9, -5, -2, 0, 2, 5, 9, 13, 17, 21, 26, 32,
];

/// `invAngle` of modes 11..=25.
fn inv_angle(mode: u32) -> i32 {
    const INV: [i32; 15] = [
        -4096, -1638, -910, -630, -482, -390, -315, -256, -315, -390, -482, -630, -910, -1638,
        -4096,
    ];
    INV[(mode - 11) as usize]
}

/// Predicts the `n` x `n` block of component `c` at `(x0, y0)` (in its own
/// samples) with intra mode `mode`, writing the prediction into the plane.
pub(super) fn predict(pic: &mut Picture, c: usize, x0: usize, y0: usize, n: usize, mode: u32) {
    let shift = usize::from(c > 0); // 4:2:0 chroma: half resolution
    let bit_depth = pic.bit_depth(c);
    let (pw, _) = pic.plane_size[c];
    // Reference samples in one line: index 0 = p[-1][2n-1] (bottom of the
    // left column) up to 2n-1 = p[-1][0], 2n = p[-1][-1], then 2n+1.. =
    // p[0..2n-1][-1] (the row above, left to right).
    let len = 4 * n + 1;
    let mut line = [0i32; 4 * 64 + 1];
    let mut ok = [false; 4 * 64 + 1];
    let (xl, yl) = (x0 << shift, y0 << shift);
    let mut any = false;
    for (i, slot) in ok.iter_mut().enumerate().take(len) {
        let (dx, dy): (isize, isize) = if i < 2 * n {
            (-1, (2 * n - 1 - i) as isize)
        } else if i == 2 * n {
            (-1, -1)
        } else {
            ((i - 2 * n - 1) as isize, -1)
        };
        let (sx, sy) = (x0 as isize + dx, y0 as isize + dy);
        let avail = pic.available(sx << shift, sy << shift, xl, yl);
        if avail {
            line[i] = i32::from(pic.planes[c][sy as usize * pw + sx as usize]);
            *slot = true;
            any = true;
        }
    }
    if !any {
        line[..len].fill(1 << (bit_depth - 1));
    } else {
        // Substitution (8.4.4.2.2): from the bottom of the left column up,
        // then along the top row; a missing sample takes the previous one.
        if !ok[0] {
            let first = (0..len).find(|&i| ok[i]).unwrap_or(0);
            line[0] = line[first];
        }
        for i in 1..len {
            if !ok[i] {
                line[i] = line[i - 1];
            }
        }
    }
    let left = |line: &[i32], y: isize| line[(2 * n as isize - 1 - y) as usize]; // p[-1][y], y >= -1
    let top = |line: &[i32], x: isize| line[(2 * n as isize + 1 + x) as usize]; // p[x][-1], x >= -1

    // Filtering (8.4.4.2.3), luma only for 4:2:0.
    let mut filtered = line;
    if c == 0 && mode != 1 && n != 4 {
        let dist = (mode as i32 - 26).abs().min((mode as i32 - 10).abs());
        let threshold = match n {
            8 => 7,
            16 => 1,
            _ => 0,
        };
        if dist > threshold {
            let corner = top(&line, -1);
            let bottom = left(&line, 2 * n as isize - 1);
            let right = top(&line, 2 * n as isize - 1);
            let strong = pic.sps.strong_intra_smoothing
                && n == 32
                && (corner + right - 2 * top(&line, n as isize - 1)).abs() < (1 << (bit_depth - 5))
                && (corner + bottom - 2 * left(&line, n as isize - 1)).abs()
                    < (1 << (bit_depth - 5));
            if strong {
                for y in 0..63isize {
                    filtered[(2 * n as isize - 1 - y) as usize] =
                        ((63 - y as i32) * corner + (y as i32 + 1) * bottom + 32) >> 6;
                }
                for x in 0..63isize {
                    filtered[(2 * n as isize + 1 + x) as usize] =
                        ((63 - x as i32) * corner + (x as i32 + 1) * right + 32) >> 6;
                }
            } else {
                for i in 1..len - 1 {
                    filtered[i] = (line[i - 1] + 2 * line[i] + line[i + 1] + 2) >> 2;
                }
            }
        }
    }
    let p = &filtered;
    let max = (1i32 << bit_depth) - 1;
    let plane = &mut pic.planes[c];
    let mut put = |x: usize, y: usize, v: i32| {
        plane[(y0 + y) * pw + x0 + x] = v.clamp(0, max) as u16;
    };
    let log2 = n.trailing_zeros();
    match mode {
        0 => {
            // Planar.
            let tr = top(p, n as isize);
            let bl = left(p, n as isize);
            for y in 0..n {
                for x in 0..n {
                    let v = ((n - 1 - x) as i32 * left(p, y as isize)
                        + (x + 1) as i32 * tr
                        + (n - 1 - y) as i32 * top(p, x as isize)
                        + (y + 1) as i32 * bl
                        + n as i32)
                        >> (log2 + 1);
                    put(x, y, v);
                }
            }
        }
        1 => {
            // DC.
            let sum: i32 = (0..n as isize).map(|i| top(p, i) + left(p, i)).sum();
            let dc = (sum + n as i32) >> (log2 + 1);
            for y in 0..n {
                for x in 0..n {
                    put(x, y, dc);
                }
            }
            if c == 0 && n < 32 {
                put(0, 0, (left(p, 0) + 2 * dc + top(p, 0) + 2) >> 2);
                for x in 1..n {
                    put(x, 0, (top(p, x as isize) + 3 * dc + 2) >> 2);
                }
                for y in 1..n {
                    put(0, y, (left(p, y as isize) + 3 * dc + 2) >> 2);
                }
            }
        }
        _ => {
            let angle = ANGLE[mode as usize];
            // ref[k] for k in -n..=2n, stored at k + n.
            let mut reference = [0i32; 3 * 64 + 1];
            let at = |k: i32| (k + n as i32) as usize;
            let vertical = mode >= 18;
            let main = |k: isize| if vertical { top(p, k) } else { left(p, k) };
            let side = |k: isize| if vertical { left(p, k) } else { top(p, k) };
            for k in 0..=n as i32 {
                reference[at(k)] = main(k as isize - 1);
            }
            if angle < 0 {
                let last = (n as i32 * angle) >> 5;
                if last < -1 {
                    let inv = inv_angle(mode);
                    for k in last..=-1 {
                        reference[at(k)] = side(((k * inv + 128) >> 8) as isize - 1);
                    }
                }
            } else {
                for k in n as i32 + 1..=2 * n as i32 {
                    reference[at(k)] = main(k as isize - 1);
                }
            }
            for j in 0..n {
                let pos = (j as i32 + 1) * angle;
                let (idx, fact) = (pos >> 5, pos & 31);
                for i in 0..n {
                    let k = i as i32 + idx + 1;
                    let v = if fact != 0 {
                        ((32 - fact) * reference[at(k)] + fact * reference[at(k + 1)] + 16) >> 5
                    } else {
                        reference[at(k)]
                    };
                    if vertical {
                        put(i, j, v);
                    } else {
                        put(j, i, v);
                    }
                }
            }
            if c == 0 && n < 32 {
                // Boundary smoothing of the pure vertical/horizontal modes.
                let corner = top(&line, -1);
                if mode == 26 {
                    for y in 0..n {
                        put(
                            0,
                            y,
                            top(&line, 0) + ((left(&line, y as isize) - corner) >> 1),
                        );
                    }
                } else if mode == 10 {
                    for x in 0..n {
                        put(
                            x,
                            0,
                            left(&line, 0) + ((top(&line, x as isize) - corner) >> 1),
                        );
                    }
                }
            }
        }
    }
}
