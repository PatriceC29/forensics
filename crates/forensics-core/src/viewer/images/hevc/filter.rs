//! In-loop filters (H.265 8.7), once the whole picture is decoded:
//! deblocking (all vertical edges, then all horizontal ones), then sample
//! adaptive offset on the deblocked picture.

use super::picture::Picture;
use super::slice::chroma_qp;

/// β' (Table 8-11), by Q.
const BETA: [i32; 52] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64,
];

/// tC' (Table 8-11), by Q.
const TC: [i32; 54] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 3,
    3, 3, 3, 4, 4, 4, 5, 5, 6, 6, 7, 8, 9, 10, 11, 13, 14, 16, 18, 20, 22, 24,
];

/// Whether the edge between the block holding luma `(xp, yp)` and the one
/// holding `(xq, yq)` (the current one) is filtered across: the current
/// slice's deblocking must be on, and a slice or tile boundary allowed.
fn edge_allowed(pic: &Picture, xp: usize, yp: usize, xq: usize, yq: usize) -> bool {
    let (p, q) = (pic.ctb_of(xp, yp), pic.ctb_of(xq, yq));
    let cq = &pic.ctbs[q];
    if cq.slice == u32::MAX || cq.deblocking_disabled {
        return false;
    }
    if pic.ctbs[p].slice != cq.slice && !cq.loop_filter_across_slices {
        return false;
    }
    if pic.tile_id[p] != pic.tile_id[q] && !pic.pps.loop_filter_across_tiles {
        return false;
    }
    true
}

/// Deblocking filter (8.7.2): every transform-block edge on the 8x8 grid
/// is an intra edge (bS 2).
pub(super) fn deblock(pic: &mut Picture) {
    if pic
        .ctbs
        .iter()
        .all(|c| c.deblocking_disabled || c.slice == u32::MAX)
    {
        return;
    }
    for vertical in [true, false] {
        luma_edges(pic, vertical);
        if pic.sps.chroma_format_idc != 0 {
            chroma_edges(pic, vertical);
        }
    }
}

/// The samples across an edge, line `k` of a segment: `p[i]` / `q[i]`
/// index into the plane.
fn line_indexes(
    stride: usize,
    x: usize,
    y: usize,
    k: usize,
    vertical: bool,
) -> ([usize; 4], [usize; 4]) {
    let mut p = [0; 4];
    let mut q = [0; 4];
    for i in 0..4 {
        if vertical {
            p[i] = (y + k) * stride + x - 1 - i;
            q[i] = (y + k) * stride + x + i;
        } else {
            p[i] = (y - 1 - i) * stride + x + k;
            q[i] = (y + i) * stride + x + k;
        }
    }
    (p, q)
}

fn luma_edges(pic: &mut Picture, vertical: bool) {
    let (w, h) = pic.plane_size[0];
    let bit_depth = pic.sps.bit_depth_luma;
    let max = (1i32 << bit_depth) - 1;
    let scale = 1 << (bit_depth - 8);
    // Edges every 8 samples along their axis, in 4-sample segments.
    let (outer, inner) = if vertical { (w, h) } else { (h, w) };
    for e in (8..outer).step_by(8) {
        for s in (0..inner).step_by(4) {
            let (x, y) = if vertical { (e, s) } else { (s, e) };
            let unit = pic.unit(x, y);
            let is_edge = if vertical {
                pic.edge_v[unit]
            } else {
                pic.edge_h[unit]
            };
            let (xp, yp) = if vertical { (x - 1, y) } else { (x, y - 1) };
            if !is_edge || !edge_allowed(pic, xp, yp, x, y) {
                continue;
            }
            let qp_q = i32::from(pic.qp[unit]);
            let qp_p = i32::from(pic.qp[pic.unit(xp, yp)]);
            let ctb = &pic.ctbs[pic.ctb_of(x, y)];
            let qpl = (qp_q + qp_p + 1) >> 1;
            let beta = BETA[(qpl + (ctb.beta_offset_div2 << 1)).clamp(0, 51) as usize] * scale;
            let tc = TC[(qpl + 2 + (ctb.tc_offset_div2 << 1)).clamp(0, 53) as usize] * scale;
            let no_p = pic.no_filter[pic.unit(xp, yp)];
            let no_q = pic.no_filter[unit];
            let lines = 4.min(inner - s);
            if lines < 4 {
                continue;
            }
            let plane = &mut pic.planes[0];
            let get = |plane: &[u16], i: usize| i32::from(plane[i]);
            let (p0l, q0l) = line_indexes(w, x, y, 0, vertical);
            let (p3l, q3l) = line_indexes(w, x, y, 3, vertical);
            let d2 = |p: &[usize; 4], plane: &[u16]| {
                (get(plane, p[2]) - 2 * get(plane, p[1]) + get(plane, p[0])).abs()
            };
            let (dp0, dp3) = (d2(&p0l, plane), d2(&p3l, plane));
            let (dq0, dq3) = (d2(&q0l, plane), d2(&q3l, plane));
            let (dpq0, dpq3) = (dp0 + dq0, dp3 + dq3);
            let (dp, dq) = (dp0 + dp3, dq0 + dq3);
            let d = dpq0 + dpq3;
            if d >= beta {
                continue;
            }
            let strong_line = |p: &[usize; 4], q: &[usize; 4], dpq: i32, plane: &[u16]| {
                2 * dpq < (beta >> 2)
                    && (get(plane, p[3]) - get(plane, p[0])).abs()
                        + (get(plane, q[0]) - get(plane, q[3])).abs()
                        < (beta >> 3)
                    && (get(plane, p[0]) - get(plane, q[0])).abs() < ((5 * tc + 1) >> 1)
            };
            let strong =
                strong_line(&p0l, &q0l, dpq0, plane) && strong_line(&p3l, &q3l, dpq3, plane);
            let de_p = dp < ((beta + (beta >> 1)) >> 3);
            let de_q = dq < ((beta + (beta >> 1)) >> 3);
            for k in 0..4 {
                let (pi, qi) = line_indexes(w, x, y, k, vertical);
                let p: [i32; 4] = pi.map(|i| get(plane, i));
                let q: [i32; 4] = qi.map(|i| get(plane, i));
                let mut np = p;
                let mut nq = q;
                if strong {
                    let c = |v: i32, base: i32| v.clamp(base - 2 * tc, base + 2 * tc);
                    np[0] = c(
                        (p[2] + 2 * p[1] + 2 * p[0] + 2 * q[0] + q[1] + 4) >> 3,
                        p[0],
                    );
                    np[1] = c((p[2] + p[1] + p[0] + q[0] + 2) >> 2, p[1]);
                    np[2] = c((2 * p[3] + 3 * p[2] + p[1] + p[0] + q[0] + 4) >> 3, p[2]);
                    nq[0] = c(
                        (p[1] + 2 * p[0] + 2 * q[0] + 2 * q[1] + q[2] + 4) >> 3,
                        q[0],
                    );
                    nq[1] = c((p[0] + q[0] + q[1] + q[2] + 2) >> 2, q[1]);
                    nq[2] = c((p[0] + q[0] + q[1] + 3 * q[2] + 2 * q[3] + 4) >> 3, q[2]);
                } else {
                    let mut delta = (9 * (q[0] - p[0]) - 3 * (q[1] - p[1]) + 8) >> 4;
                    if delta.abs() >= tc * 10 {
                        continue;
                    }
                    delta = delta.clamp(-tc, tc);
                    np[0] = (p[0] + delta).clamp(0, max);
                    nq[0] = (q[0] - delta).clamp(0, max);
                    if de_p {
                        let dp = ((((p[2] + p[0] + 1) >> 1) - p[1] + delta) >> 1)
                            .clamp(-(tc >> 1), tc >> 1);
                        np[1] = (p[1] + dp).clamp(0, max);
                    }
                    if de_q {
                        let dq = ((((q[2] + q[0] + 1) >> 1) - q[1] - delta) >> 1)
                            .clamp(-(tc >> 1), tc >> 1);
                        nq[1] = (q[1] + dq).clamp(0, max);
                    }
                }
                if !no_p {
                    for i in 0..3 {
                        plane[pi[i]] = np[i] as u16;
                    }
                }
                if !no_q {
                    for i in 0..3 {
                        plane[qi[i]] = nq[i] as u16;
                    }
                }
            }
        }
    }
}

fn chroma_edges(pic: &mut Picture, vertical: bool) {
    let (w, h) = pic.plane_size[1];
    let bit_depth = pic.sps.bit_depth_chroma;
    let max = (1i32 << bit_depth) - 1;
    let scale = 1 << (bit_depth - 8);
    let (outer, inner) = if vertical { (w, h) } else { (h, w) };
    // Chroma edges every 8 chroma samples (16 luma), 4-sample segments.
    for e in (8..outer).step_by(8) {
        for s in (0..inner).step_by(4) {
            let (x, y) = if vertical { (e, s) } else { (s, e) };
            let (xl, yl) = (x * 2, y * 2);
            let unit = pic.unit(xl, yl);
            let is_edge = if vertical {
                pic.edge_v[unit]
            } else {
                pic.edge_h[unit]
            };
            let (xp, yp) = if vertical { (xl - 1, yl) } else { (xl, yl - 1) };
            if !is_edge || !edge_allowed(pic, xp, yp, xl, yl) {
                continue;
            }
            let qp_q = i32::from(pic.qp[unit]);
            let qp_p = i32::from(pic.qp[pic.unit(xp, yp)]);
            let ctb = &pic.ctbs[pic.ctb_of(xl, yl)];
            let no_p = pic.no_filter[pic.unit(xp, yp)];
            let no_q = pic.no_filter[unit];
            let tc_offset = ctb.tc_offset_div2 << 1;
            let lines = 4.min(inner - s);
            for c in 1..3 {
                let offset = if c == 1 {
                    pic.pps.cb_qp_offset
                } else {
                    pic.pps.cr_qp_offset
                };
                let qpc = chroma_qp(((qp_q + qp_p + 1) >> 1) + offset);
                let tc = TC[(qpc + 2 + tc_offset).clamp(0, 53) as usize] * scale;
                let plane = &mut pic.planes[c];
                for k in 0..lines {
                    let (pi, qi) = line_indexes(w, x, y, k, vertical);
                    let (p0, p1) = (i32::from(plane[pi[0]]), i32::from(plane[pi[1]]));
                    let (q0, q1) = (i32::from(plane[qi[0]]), i32::from(plane[qi[1]]));
                    let delta = ((((q0 - p0) << 2) + p1 - q1 + 4) >> 3).clamp(-tc, tc);
                    if !no_p {
                        plane[pi[0]] = (p0 + delta).clamp(0, max) as u16;
                    }
                    if !no_q {
                        plane[qi[0]] = (q0 - delta).clamp(0, max) as u16;
                    }
                }
            }
        }
    }
}

/// Sample adaptive offset (8.7.3), CTB by CTB, from the deblocked picture.
pub(super) fn sao(pic: &mut Picture) {
    if !pic.sps.sao || pic.ctbs.iter().all(|c| !c.sao_luma && !c.sao_chroma) {
        return;
    }
    let deblocked = pic.planes.clone();
    let log2 = pic.sps.log2_ctb;
    let w_ctbs = pic.sps.width_in_ctbs() as usize;
    let components = if pic.sps.chroma_format_idc == 0 { 1 } else { 3 };
    for rs in 0..pic.ctbs.len() {
        let info = pic.ctbs[rs];
        if info.slice == u32::MAX {
            continue;
        }
        let (cx, cy) = (rs % w_ctbs, rs / w_ctbs);
        for (c, src) in deblocked.iter().enumerate().take(components) {
            let sao = info.sao[c];
            if sao.kind == 0 {
                continue;
            }
            let shift = usize::from(c > 0);
            let size = (1usize << log2) >> shift;
            let (pw, ph) = pic.plane_size[c];
            let (x0, y0) = ((cx << log2) >> shift, (cy << log2) >> shift);
            let bit_depth = pic.bit_depth(c);
            let max = (1i32 << bit_depth) - 1;
            for y in y0..(y0 + size).min(ph) {
                for x in x0..(x0 + size).min(pw) {
                    let (xl, yl) = (x << shift, y << shift);
                    if pic.no_filter[pic.unit(xl, yl)] {
                        continue;
                    }
                    let v = i32::from(src[y * pw + x]);
                    let offset = if sao.kind == 1 {
                        let band = (v >> (bit_depth - 5)) as u8;
                        let k = band.wrapping_sub(sao.band_position) & 31;
                        if k < 4 {
                            i32::from(sao.offsets[k as usize])
                        } else {
                            0
                        }
                    } else {
                        let (dx, dy): (isize, isize) = match sao.eo_class {
                            0 => (1, 0),
                            1 => (0, 1),
                            2 => (1, 1),
                            _ => (-1, 1),
                        };
                        let mut signs = 0;
                        let mut usable = true;
                        for (sx, sy) in [(-dx, -dy), (dx, dy)] {
                            let (xn, yn) = (x as isize + sx, y as isize + sy);
                            if xn < 0 || yn < 0 || xn as usize >= pw || yn as usize >= ph {
                                usable = false;
                                break;
                            }
                            let (xnl, ynl) = ((xn as usize) << shift, (yn as usize) << shift);
                            if !sao_neighbor_allowed(pic, xnl, ynl, xl, yl) {
                                usable = false;
                                break;
                            }
                            let n = i32::from(src[yn as usize * pw + xn as usize]);
                            signs += (v - n).signum();
                        }
                        if !usable {
                            continue;
                        }
                        match signs + 2 {
                            0 => i32::from(sao.offsets[0]),
                            1 => i32::from(sao.offsets[1]),
                            3 => i32::from(sao.offsets[2]),
                            4 => i32::from(sao.offsets[3]),
                            _ => 0,
                        }
                    };
                    pic.planes[c][y * pw + x] = (v + offset).clamp(0, max) as u16;
                }
            }
        }
    }
}

/// Whether SAO may look at the neighbor `(xn, yn)` of `(x, y)` (luma
/// positions): across a slice boundary only if the later of the two slices
/// allows it, across a tile boundary only if the PPS does.
fn sao_neighbor_allowed(pic: &Picture, xn: usize, yn: usize, x: usize, y: usize) -> bool {
    let (a, b) = (pic.ctb_of(xn, yn), pic.ctb_of(x, y));
    if a == b {
        return true;
    }
    let (na, nb) = (&pic.ctbs[a], &pic.ctbs[b]);
    if na.slice == u32::MAX {
        return false;
    }
    if na.slice != nb.slice {
        let neighbor_first = pic.rs_to_ts[a] < pic.rs_to_ts[b];
        let flag = if neighbor_first {
            nb.loop_filter_across_slices
        } else {
            na.loop_filter_across_slices
        };
        if !flag {
            return false;
        }
    }
    pic.tile_id[a] == pic.tile_id[b] || pic.pps.loop_filter_across_tiles
}
