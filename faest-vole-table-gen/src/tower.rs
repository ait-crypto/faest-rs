// SPDX-License-Identifier: MIT
//! Specialized degree-six/eight multiplication via F4 towers.

use crate::{
    Alg,
    gf4::Gf4,
    gf4_poly::Gf4Poly,
    poly::{Poly, bit, combine, degree, left_inverse, reduction, zero},
};

fn tuples(n: usize) -> Vec<Vec<Gf4>> {
    (0..4usize.pow(n as u32))
        .map(|i| {
            (0..n)
                .map(|j| Gf4::from_bits(((i >> (2 * (n - 1 - j))) & 3) as u8))
                .collect()
        })
        .collect()
}

fn irreducibles4(m: usize) -> Vec<Gf4Poly> {
    let quads = if m == 4 { irreducibles4(2) } else { Vec::new() };
    tuples(m)
        .into_iter()
        .filter_map(|mut p| {
            p.push(Gf4::ONE);
            let p = Gf4Poly::from(p);
            if p.has_root() || quads.iter().any(|q| (&p % q).is_zero()) {
                None
            } else {
                Some(p)
            }
        })
        .collect()
}

fn xcols(q: &Gf4Poly, n: usize) -> Vec<Vec<Gf4>> {
    let mut cur = Gf4Poly::from(vec![Gf4::ZERO; q.coefficients().len() - 1]);
    cur = cur + Gf4::ONE;
    (0..n)
        .map(|_| {
            let r = cur.clone().into_coefficients();
            cur = &cur.mul_x() % q;
            r
        })
        .collect()
}

fn inv4(m: &[Vec<Gf4>]) -> Vec<Vec<Gf4>> {
    let n = m.len();
    let mut a = m.to_vec();
    for (i, r) in a.iter_mut().enumerate() {
        r.resize(2 * n, Gf4::ZERO);
        r[n + i] = Gf4::ONE;
    }
    for c in 0..n {
        let p = (c..n)
            .find(|&i| a[i][c] != Gf4::ZERO)
            .expect("F4 matrix is singular");
        a.swap(c, p);
        let inv = a[c][c].inverse();
        for v in &mut a[c] {
            *v *= inv;
        }
        let pivot = a[c].clone();
        for (i, r) in a.iter_mut().enumerate() {
            if i != c {
                let factor = r[c];
                for j in 0..2 * n {
                    r[j] += factor * pivot[j];
                }
            }
        }
    }
    a.into_iter().map(|r| r[n..].to_vec()).collect()
}

fn full4(m: usize) -> (Vec<Vec<Gf4>>, Vec<Vec<Gf4>>) {
    let mut gates = Vec::new();
    let mut ev = Vec::new();
    let mut r4 = Vec::new();
    for &t in &Gf4::ELEMENTS[..if m == 2 { 2 } else { 4 }] {
        r4.push(vec![(gates.len(), Gf4::ONE)]);
        gates.push((0..m).map(|j| t.pow(j)).collect());
        ev.push((0..2 * m - 1).map(|j| t.pow(j)).collect());
    }
    r4.push(vec![(gates.len(), Gf4::ONE)]);
    let mut inf = vec![Gf4::ZERO; m];
    inf[m - 1] = Gf4::ONE;
    gates.push(inf);
    let mut inf = vec![Gf4::ZERO; 2 * m - 1];
    inf[2 * m - 2] = Gf4::ONE;
    ev.push(inf);
    if m == 4 {
        let q = irreducibles4(2).remove(0);
        let (beta, alpha) = (q.coefficients()[0], q.coefficients()[1]);
        let cols = xcols(&q, m);
        let ga = gates.len();
        gates.push(cols.iter().map(|c| c[0]).collect());
        gates.push(cols.iter().map(|c| c[1]).collect());
        gates.push(cols.iter().map(|c| c[0] + c[1]).collect());
        let cols = xcols(&q, 2 * m - 1);
        ev.push(cols.iter().map(|c| c[0]).collect());
        ev.push(cols.iter().map(|c| c[1]).collect());
        r4.push(vec![(ga, Gf4::ONE), (ga + 1, beta)]);
        r4.push(vec![
            (ga, Gf4::ONE),
            (ga + 1, Gf4::ONE + alpha),
            (ga + 2, Gf4::ONE),
        ]);
    }
    let inv = inv4(&ev);
    let mut w = vec![vec![Gf4::ZERO; gates.len()]; 2 * m - 1];
    for k in 0..2 * m - 1 {
        for (j, r) in r4.iter().enumerate() {
            for &(g, c) in r {
                w[k][g] += inv[k][j] * c;
            }
        }
    }
    (gates, w)
}

fn tbits(t: &Gf4Poly) -> Poly {
    t.coefficients()
        .iter()
        .enumerate()
        .fold(zero(), |r, (j, &c)| {
            r | Poly::from(c.to_bits()).mul_x_pow(2 * j)
        })
}

fn form(l: &[Gf4], rows: &[Poly]) -> (Poly, Poly) {
    let (mut p, mut r) = (zero(), zero());
    for (j, &c) in l.iter().enumerate() {
        let (pj, rj) = (&rows[2 * j], &rows[2 * j + 1]);
        if c.to_bits() & 1 != 0 {
            p += pj;
            r += rj;
        }
        if c.to_bits() & 2 != 0 {
            p += rj;
            r += pj + rj;
        }
    }
    (p, r)
}

pub fn tower(q: &Poly, na: usize, nb: usize) -> (Alg, Vec<Poly>) {
    let d = degree(q);
    let m = d / 2;
    let modulus = irreducibles4(m).remove(0);
    let (gates4, w4) = full4(m);
    let rq = xcols(&modulus, 2 * m - 1);
    let ng = gates4.len();
    let mut wm = vec![vec![Gf4::ZERO; ng]; m];
    for k in 0..m {
        for j in 0..2 * m - 1 {
            for g in 0..ng {
                wm[k][g] += rq[j][k] * w4[j][g];
            }
        }
    }
    let rho = tuples(m)
        .into_iter()
        .map(Gf4Poly::from)
        .find(|c| {
            let mut acc = Gf4Poly::default();
            for i in (0..=d).rev() {
                acc = &(&acc * c) % &modulus;
                if q.bit(i as u64) {
                    acc = acc + Gf4::ONE;
                }
            }
            acc.is_zero()
        })
        .expect("no root of q in F4 tower field");
    let mut power = Gf4Poly::from(vec![Gf4::ONE]);
    let cols: Vec<_> = (0..d)
        .map(|_| {
            let r = tbits(&power);
            power = &(&power * &rho) % &modulus;
            r
        })
        .collect();
    let rows: Vec<_> = (0..d)
        .map(|r| {
            cols.iter()
                .enumerate()
                .filter(|(_, c)| c.bit(r as u64))
                .fold(zero(), |a, (i, _)| a | bit(i))
        })
        .collect();
    let inv = left_inverse(&rows, d);
    let ra = reduction(q, na);
    let rb = reduction(q, nb);
    let ar: Vec<_> = rows.iter().map(|r| combine(r, &ra)).collect();
    let br: Vec<_> = rows.iter().map(|r| combine(r, &rb)).collect();
    let mut alg = Alg::default();
    let mut comp = Vec::new();
    for l in &gates4 {
        let (pa, ra) = form(l, &ar);
        let (pb, rb) = form(l, &br);
        let b = alg.gates.len();
        alg.gates.extend([
            (pa.clone(), pb.clone()),
            (ra.clone(), rb.clone()),
            (pa + ra, pb + rb),
        ]);
        comp.push((bit(b) | bit(b + 1), bit(b) | bit(b + 2)));
    }
    let mut out = vec![zero(); d];
    for k in 0..m {
        for g in 0..ng {
            let c = wm[k][g];
            let (g0, g1) = &comp[g];
            if c.to_bits() & 1 != 0 {
                out[2 * k] += g0;
                out[2 * k + 1] += g1;
            }
            if c.to_bits() & 2 != 0 {
                out[2 * k] += g1;
                out[2 * k + 1] += g0 + g1;
            }
        }
    }
    alg.w = inv.iter().map(|r| combine(r, &out)).collect();
    // The conversion above already precomposes the input reduction maps.
    (alg, reduction(q, na + nb - 1))
}
