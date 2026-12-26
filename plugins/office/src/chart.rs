//! DrawingML charts (`c:chartSpace` parts, in .pptx and .docx) drawn from their cached values:
//! column / bar (clustered, stacked, percent), line, area, pie / doughnut, scatter (radar is
//! drawn as lines). Title, legend, value axis with gridlines, category labels.
//! ponytail: no axis titles, data labels, markers, secondary axes, 3-D, trendlines.
use crate::color::{self, Theme};
use crate::paint::{self, Item, Rgb};
use crate::xml::{self, El, Zip};
use std::io::{Read, Seek};

const MAX_SERIES: usize = 64;
const MAX_POINTS: usize = 2_000;
const GRID: Rgb = [217, 217, 217];
const AXIS: Rgb = [134, 134, 134];
const LABEL: Rgb = [89, 89, 89];
const SIZE: f32 = 9.0;

/// x, y, w, h in points.
pub type Rect = (f32, f32, f32, f32);

fn text(x: f32, y: f32, size: f32, bold: bool, color: Rgb, s: String) -> Item {
    Item::Text {
        x,
        y,
        size,
        bold,
        italic: false,
        underline: false,
        color,
        text: paint::visual(s),
    }
}

fn rect(x: f32, y: f32, w: f32, h: f32, color: Rgb) -> Item {
    Item::Rect { x, y, w, h, color }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Column,
    Bar,
    Line,
    Area,
    Pie { hole: f32 },
    Scatter,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Group {
    Clustered,
    Stacked,
    Percent,
}

struct Series {
    name: String,
    color: Rgb,
    /// Per-point colors (pie slices, first series only), by index.
    point_colors: Vec<Option<Rgb>>,
    vals: Vec<Option<f64>>,
    /// Scatter x values.
    xs: Vec<Option<f64>>,
}

/// Point values of a `cat` / `val` / `xVal` / `yVal` element (cache or literal), by `idx`.
fn points(e: Option<&El>) -> Vec<Option<String>> {
    let Some(cache) = e.and_then(|e| {
        e.find("strCache")
            .or_else(|| e.find("numCache"))
            .or_else(|| e.find("strLit"))
            .or_else(|| e.find("numLit"))
    }) else {
        return Vec::new();
    };
    // sized by the points present, never by the declared ptCount
    let mut out = Vec::new();
    for pt in cache.els().filter(|p| p.name == "pt") {
        let Some(i) = pt
            .num("idx")
            .map(|v| v as usize)
            .filter(|&i| i < MAX_POINTS)
        else {
            continue;
        };
        if i >= out.len() {
            out.resize(i + 1, None);
        }
        out[i] = pt.child("v").map(El::text);
    }
    out
}

fn nums(e: Option<&El>) -> Vec<Option<f64>> {
    points(e)
        .into_iter()
        .map(|v| {
            v.and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
        })
        .collect()
}

/// Text of a `tx` / `title` (rich runs or a string reference).
fn title_text(e: &El) -> String {
    fn all(e: &El, out: &mut String) {
        for k in e.els() {
            match k.name.as_str() {
                "t" => out.push_str(&k.text()),
                "v" => out.push_str(&k.text()),
                "p" if !out.is_empty() => {
                    out.push(' ');
                    all(k, out);
                }
                _ => all(k, out),
            }
        }
    }
    let mut s = String::new();
    all(e, &mut s);
    s.chars().take(200).collect()
}

/// The chart part `path` drawn into `r`; a box with a note if it cannot be read.
pub fn draw<R: Read + Seek>(zip: &mut Zip<R>, path: &str, r: Rect, theme: &Theme) -> Vec<Item> {
    let parsed = xml::part(zip, path)
        .and_then(|x| x.ok_or_else(|| "chart missing".to_owned()))
        .and_then(|x| xml::parse(&x));
    let items = match parsed {
        Ok(root) => chart(&root, r, theme),
        Err(e) => return note(r, &format!("chart: {e}")),
    };
    // repeated references to one chart part cannot multiply the drawn items without bound
    if xml::take_items(items.len()) {
        items
    } else {
        note(r, "chart not drawn: too many drawn items in this document")
    }
}

fn note(r: Rect, msg: &str) -> Vec<Item> {
    let (x, y, w, h) = r;
    let mut out = Vec::new();
    crate::docx::frame(&mut out, x, y, w, h);
    out.push(text(
        x + 6.0,
        y + 16.0,
        SIZE,
        false,
        LABEL,
        paint::fit(msg, SIZE, false, w - 12.0),
    ));
    out
}

fn chart(root: &El, r: Rect, theme: &Theme) -> Vec<Item> {
    let Some(ch) = root.find("chart") else {
        return note(r, "chart: no chart element");
    };
    let Some(plot) = ch.child("plotArea") else {
        return note(r, "chart: no plot area");
    };
    let (x, mut y, mut w, mut h) = r;
    let mut out = Vec::new();
    // text size: the chart's own default (txPr), else Office's 10 pt
    let space = root.find("chartSpace").unwrap_or(root);
    let size = def_rpr(space.child("txPr"))
        .and_then(|d| d.num("sz"))
        .map_or(10.0, |v| (v / 100.0).clamp(4.0, 40.0));
    let line = size * 1.4;
    if let Some(bg) = space
        .child("spPr")
        .and_then(|s| color::fill(s, theme))
        .flatten()
    {
        out.push(rect(x, y, w, h, bg));
    }
    // the first chart group decides the kind; later groups (combo charts) add their series
    let groups: Vec<&El> = plot.els().filter(|e| e.name.ends_with("Chart")).collect();
    let Some(first) = groups.first() else {
        return note(r, "chart: empty");
    };
    let kind = match first.name.as_str() {
        "barChart" | "bar3DChart" => match first.child("barDir").and_then(|d| d.attr("val")) {
            Some("bar") => Kind::Bar,
            _ => Kind::Column,
        },
        "lineChart" | "line3DChart" | "radarChart" | "stockChart" => Kind::Line,
        "areaChart" | "area3DChart" => Kind::Area,
        "pieChart" | "pie3DChart" | "ofPieChart" => Kind::Pie { hole: 0.0 },
        "doughnutChart" => Kind::Pie {
            hole: first
                .child("holeSize")
                .and_then(|e| e.num("val"))
                .map_or(0.5, |v| (v / 100.0).clamp(0.1, 0.9)),
        },
        "scatterChart" | "bubbleChart" => Kind::Scatter,
        other => return note(r, &format!("chart type not shown: {other}")),
    };
    let group = match first.child("grouping").and_then(|g| g.attr("val")) {
        Some("stacked") => Group::Stacked,
        Some("percentStacked") => Group::Percent,
        _ => Group::Clustered,
    };
    let mut cats: Vec<String> = Vec::new();
    let mut series = Vec::new();
    for g in &groups {
        for s in g
            .els()
            .filter(|e| e.name == "ser")
            .take(MAX_SERIES - series.len().min(MAX_SERIES))
        {
            let i = series.len();
            let sp = s.child("spPr");
            let line_color = sp
                .and_then(|p| p.child("ln"))
                .and_then(|l| color::fill(l, theme))
                .flatten();
            let fill = sp.and_then(|p| color::fill(p, theme)).flatten();
            let color = match kind {
                Kind::Line | Kind::Scatter => line_color.or(fill),
                _ => fill.or(line_color),
            }
            .unwrap_or_else(|| theme.accent(i));
            let mut point_colors = Vec::new();
            if matches!(kind, Kind::Pie { .. }) && i == 0 {
                for d in s.els().filter(|e| e.name == "dPt") {
                    let Some(idx) = d
                        .child("idx")
                        .and_then(|x| x.num("val"))
                        .map(|v| v as usize)
                        .filter(|&i| i < MAX_POINTS)
                    else {
                        continue;
                    };
                    if let Some(c) = d
                        .child("spPr")
                        .and_then(|p| color::fill(p, theme))
                        .flatten()
                    {
                        if idx >= point_colors.len() {
                            point_colors.resize(idx + 1, None);
                        }
                        point_colors[idx] = Some(c);
                    }
                }
            }
            if cats.is_empty() {
                cats = points(s.child("cat").or_else(|| s.child("xVal")))
                    .into_iter()
                    .map(Option::unwrap_or_default)
                    .collect();
            }
            series.push(Series {
                name: s
                    .child("tx")
                    .map(title_text)
                    .unwrap_or_else(|| format!("Series {}", i + 1)),
                color,
                point_colors,
                vals: nums(s.child("val").or_else(|| s.child("yVal"))),
                xs: nums(s.child("xVal")),
            });
        }
    }
    let n = series
        .iter()
        .map(|s| s.vals.len())
        .max()
        .unwrap_or(0)
        .max(cats.len());
    if series.is_empty() || n == 0 {
        return note(r, "chart: no data");
    }
    cats.resize(n, String::new());
    // title
    let title = match ch.child("title") {
        Some(t) => Some(title_text(t)).filter(|s| !s.is_empty()).or_else(|| {
            // an auto title is the only series' name
            (series.len() == 1).then(|| series[0].name.clone())
        }),
        None => None,
    };
    if let Some(t) = title.filter(|_| {
        ch.child("autoTitleDeleted")
            .is_none_or(|a| !xml::on(a.attr("val")))
    }) {
        // the title's own size / weight, else 1.2 x the text size, bold
        let tp = def_rpr(ch.child("title"));
        let ts = tp
            .and_then(|d| d.num("sz"))
            .map_or(size * 1.2, |v| (v / 100.0).clamp(4.0, 60.0));
        let tb = tp
            .and_then(|d| d.attr("b"))
            .is_none_or(|b| xml::on(Some(b)));
        let s = paint::fit(&t, ts, tb, w - 8.0);
        let tw = paint::text_width(&s, ts, tb);
        out.push(text(
            x + (w - tw) / 2.0,
            y + ts * 1.3,
            ts,
            tb,
            [64, 64, 64],
            s,
        ));
        y += ts * 1.8;
        h -= ts * 1.8;
    }
    // legend: series names (pie: categories) down the right side
    let pie = matches!(kind, Kind::Pie { .. });
    if ch.child("legend").is_some() {
        let entries: Vec<(String, Rgb)> = if pie {
            let s = &series[0];
            cats.iter()
                .enumerate()
                .map(|(i, c)| (c.clone(), slice_color(s, i, theme)))
                .collect()
        } else {
            series.iter().map(|s| (s.name.clone(), s.color)).collect()
        };
        let lw = entries
            .iter()
            .map(|(n, _)| paint::text_width(n, size, false))
            .fold(0.0f32, f32::max)
            .min(w * 0.3)
            + size * 0.8
            + 10.0;
        let lx = x + w - lw;
        let mut ly = y + (h - entries.len() as f32 * line).max(0.0) / 2.0;
        let sw = size * 0.8;
        for (name, c) in entries.iter().take(((h / line) as usize).max(1)) {
            out.push(rect(lx, ly + (line - sw) / 2.0, sw, sw, *c));
            out.push(text(
                lx + sw + 4.0,
                ly + line / 2.0 + size * 0.35,
                size,
                false,
                LABEL,
                paint::fit(name, size, false, lw - sw - 6.0),
            ));
            ly += line;
        }
        w -= lw + 4.0;
    }
    if w < 20.0 || h < 20.0 {
        return out;
    }
    if let Kind::Pie { hole } = kind {
        pie_chart(&mut out, &series[0], (x, y, w, h), hole, theme);
        return out;
    }
    // a horizontal bar chart lists its first category at the bottom (unless the category
    // axis runs maxMin)
    let reversed = plot
        .child("catAx")
        .and_then(|a| a.at(&["scaling", "orientation"]))
        .and_then(|o| o.attr("val"))
        == Some("maxMin");
    let bottom_up = kind == Kind::Bar && !reversed;
    axes_chart(
        &mut out,
        kind,
        group,
        &series,
        &cats,
        (x, y, w, h),
        size,
        bottom_up,
    );
    out
}

/// The default run properties of a `txPr` / `title`.
fn def_rpr(e: Option<&El>) -> Option<&El> {
    e?.find("defRPr")
}

fn slice_color(s: &Series, i: usize, theme: &Theme) -> Rgb {
    s.point_colors
        .get(i)
        .copied()
        .flatten()
        .unwrap_or_else(|| theme.accent(i))
}

fn pie_chart(out: &mut Vec<Item>, s: &Series, (x, y, w, h): Rect, hole: f32, theme: &Theme) {
    let vals: Vec<f64> = s.vals.iter().map(|v| v.unwrap_or(0.0).max(0.0)).collect();
    let total: f64 = vals.iter().sum();
    if total <= 0.0 {
        return;
    }
    let rad = (w.min(h) / 2.0 - 4.0).max(1.0);
    let (cx, cy) = (x + w / 2.0, y + h / 2.0);
    // clockwise from 12 o'clock, like Office
    let mut a0 = -std::f32::consts::FRAC_PI_2;
    for (i, v) in vals.iter().enumerate() {
        let sweep = (*v / total) as f32 * std::f32::consts::TAU;
        if sweep <= 0.0 {
            continue;
        }
        let steps = ((sweep * 24.0) as usize).clamp(2, 200);
        let mut pts = vec![(cx, cy)];
        pts.extend((0..=steps).map(|k| {
            let a = a0 + sweep * k as f32 / steps as f32;
            (cx + rad * a.cos(), cy + rad * a.sin())
        }));
        out.push(Item::Poly {
            pts,
            color: slice_color(s, i, theme),
        });
        a0 += sweep;
    }
    if hole > 0.0 {
        let r2 = rad * hole;
        let pts = (0..64)
            .map(|k| {
                let a = std::f32::consts::TAU * k as f32 / 64.0;
                (cx + r2 * a.cos(), cy + r2 * a.sin())
            })
            .collect();
        out.push(Item::Poly {
            pts,
            color: [255, 255, 255],
        });
    }
}

/// A "nice" tick step for `range` split into about `n` parts.
fn nice_step(range: f64, n: f64) -> f64 {
    let raw = (range / n).max(f64::MIN_POSITIVE);
    let mag = 10f64.powf(raw.log10().floor());
    let f = raw / mag;
    mag * if f <= 1.0 {
        1.0
    } else if f <= 2.0 {
        2.0
    } else if f <= 5.0 {
        5.0
    } else {
        10.0
    }
}

// one caller; a struct for these would only be filled there
#[allow(clippy::too_many_arguments)]
fn axes_chart(
    out: &mut Vec<Item>,
    kind: Kind,
    group: Group,
    series: &[Series],
    cats: &[String],
    r: Rect,
    size: f32,
    bottom_up: bool,
) {
    let (x, y, w, h) = r;
    let n = cats.len();
    // the slot category `i` takes along the category axis
    let slot = |i: usize| if bottom_up { n - 1 - i } else { i } as f32;
    let stacked = group != Group::Clustered
        && matches!(kind, Kind::Column | Kind::Bar | Kind::Area | Kind::Line);
    // per-category totals for percent stacking
    let totals: Vec<f64> = (0..n)
        .map(|i| {
            series
                .iter()
                .map(|s| s.vals.get(i).copied().flatten().unwrap_or(0.0).abs())
                .sum()
        })
        .collect();
    let value = |s: usize, i: usize| -> f64 {
        let v = series[s].vals.get(i).copied().flatten().unwrap_or(0.0);
        match group {
            Group::Percent if totals[i] > 0.0 => v / totals[i] * 100.0,
            _ => v,
        }
    };
    // value range
    let (mut lo, mut hi) = (0.0f64, 0.0f64);
    for i in 0..n {
        if stacked {
            let (mut pos, mut neg) = (0.0, 0.0);
            for s in 0..series.len() {
                let v = value(s, i);
                if v >= 0.0 { pos += v } else { neg += v }
            }
            hi = hi.max(pos);
            lo = lo.min(neg);
        } else {
            for s in 0..series.len() {
                let v = value(s, i);
                hi = hi.max(v);
                lo = lo.min(v);
            }
        }
    }
    let scatter_x = matches!(kind, Kind::Scatter).then(|| {
        let xs: Vec<f64> = series
            .iter()
            .flat_map(|s| s.xs.iter().flatten().copied())
            .collect();
        let (a, b) = xs
            .iter()
            .fold((f64::MAX, f64::MIN), |(a, b), v| (a.min(*v), b.max(*v)));
        if xs.is_empty() {
            (0.0, n as f64)
        } else {
            (a.min(0.0), b)
        }
    });
    if hi <= lo {
        hi = lo + 1.0;
    }
    let step = nice_step(hi - lo, 5.0);
    let (lo, hi) = ((lo / step).floor() * step, (hi / step).ceil() * step);
    let ticks = (((hi - lo) / step).round() as usize).min(20);
    let label_w = (0..=ticks)
        .map(|k| paint::text_width(&crate::xlsx::num(lo + step * k as f64), size, false))
        .fold(0.0f32, f32::max);
    let horizontal = kind == Kind::Bar;
    // plot rect inside the axis labels
    let cat_label_h = size * 1.5;
    let (px, py, pw, ph) = if horizontal {
        let cw = cats
            .iter()
            .map(|c| paint::text_width(c, size, false))
            .fold(0.0f32, f32::max)
            .min(w * 0.3);
        (x + cw + 6.0, y + 4.0, w - cw - 10.0, h - cat_label_h - 4.0)
    } else {
        (
            x + label_w + 6.0,
            y + 6.0,
            w - label_w - 10.0,
            h - cat_label_h - 8.0,
        )
    };
    if pw < 10.0 || ph < 10.0 {
        return;
    }
    // value -> position along the value axis
    let along = |v: f64| ((v - lo) / (hi - lo)) as f32;
    // gridlines + value labels
    for k in 0..=ticks {
        let v = lo + step * k as f64;
        let s = crate::xlsx::num(v);
        let tw = paint::text_width(&s, size, false);
        if horizontal {
            let gx = px + pw * along(v);
            out.push(rect(gx, py, 0.5, ph, GRID));
            out.push(text(
                gx - tw / 2.0,
                py + ph + size * 1.2,
                size,
                false,
                LABEL,
                s,
            ));
        } else {
            let gy = py + ph - ph * along(v);
            out.push(rect(px, gy, pw, 0.5, GRID));
            out.push(text(px - tw - 4.0, gy + size * 0.35, size, false, LABEL, s));
        }
    }
    // category axis + labels (thinned to fit)
    let band = if horizontal { ph } else { pw } / n as f32;
    let zero = along(0.0);
    if horizontal {
        out.push(rect(px + pw * zero, py, 0.75, ph, AXIS));
    } else {
        out.push(rect(px, py + ph - ph * zero, pw, 0.75, AXIS));
    }
    if scatter_x.is_none() {
        let every = if horizontal {
            ((size * 1.4 / band).ceil() as usize).max(1)
        } else {
            let widest = cats
                .iter()
                .map(|c| paint::text_width(c, size, false))
                .fold(0.0f32, f32::max)
                + 6.0;
            ((widest / band).ceil() as usize).max(1)
        };
        for (i, c) in cats.iter().enumerate().step_by(every) {
            if c.is_empty() {
                continue;
            }
            if horizontal {
                let s = paint::fit(c, size, false, px - x - 6.0);
                let tw = paint::text_width(&s, size, false);
                out.push(text(
                    px - tw - 4.0,
                    py + band * (slot(i) + 0.5) + size * 0.35,
                    size,
                    false,
                    LABEL,
                    s,
                ));
            } else {
                let s = paint::fit(c, size, false, band * every as f32 - 2.0);
                let tw = paint::text_width(&s, size, false);
                out.push(text(
                    px + band * (i as f32 + 0.5) - tw / 2.0,
                    py + ph + size * 1.2,
                    size,
                    false,
                    LABEL,
                    s,
                ));
            }
        }
    }
    let vy = |v: f64| py + ph - ph * along(v);
    match kind {
        Kind::Column | Kind::Bar => {
            let slots = if stacked { 1 } else { series.len() };
            let bw = band * 0.7 / slots as f32;
            let mut base_pos = vec![0.0f64; n];
            let mut base_neg = vec![0.0f64; n];
            for (si, s) in series.iter().enumerate() {
                for i in 0..n {
                    if s.vals.get(i).copied().flatten().is_none() {
                        continue;
                    }
                    let v = value(si, i);
                    let (v0, v1) = if stacked {
                        let b = if v >= 0.0 {
                            &mut base_pos[i]
                        } else {
                            &mut base_neg[i]
                        };
                        let v0 = *b;
                        *b += v;
                        (v0, *b)
                    } else {
                        (0.0, v)
                    };
                    let k = if stacked { 0 } else { si };
                    // bottom-up bars also stack a cluster's series bottom-up
                    let k = if bottom_up { slots - 1 - k } else { k };
                    let off = band * (slot(i) + 0.15) + bw * k as f32;
                    let (a, b) = (along(v0.min(v1)), along(v0.max(v1)));
                    out.push(if horizontal {
                        rect(px + pw * a, py + off, pw * (b - a), bw, s.color)
                    } else {
                        rect(px + off, py + ph - ph * b, bw, ph * (b - a), s.color)
                    });
                }
            }
        }
        Kind::Line | Kind::Area => {
            let mut base = vec![0.0f64; n];
            let cx = |i: usize| px + band * (i as f32 + 0.5);
            for (si, s) in series.iter().enumerate() {
                let mut pts = Vec::new();
                let mut lows = Vec::new();
                for (i, b) in base.iter_mut().enumerate() {
                    let v = value(si, i);
                    let (v0, v1) = if stacked { (*b, *b + v) } else { (0.0, v) };
                    if stacked {
                        *b += v;
                    }
                    if s.vals.get(i).copied().flatten().is_some() || stacked {
                        pts.push((cx(i), vy(v1)));
                        lows.push((cx(i), vy(v0)));
                    }
                }
                if kind == Kind::Area && pts.len() > 1 {
                    let mut poly = pts.clone();
                    poly.extend(lows.into_iter().rev());
                    out.push(Item::Poly {
                        pts: poly,
                        color: s.color,
                    });
                } else if pts.len() > 1 {
                    out.push(Item::Line {
                        pts,
                        width: 2.0,
                        color: s.color,
                    });
                } else if let Some(&(px_, py_)) = pts.first() {
                    out.push(rect(px_ - 2.0, py_ - 2.0, 4.0, 4.0, s.color));
                }
            }
        }
        Kind::Scatter => {
            let (x0, x1) = scatter_x.unwrap_or((0.0, 1.0));
            let x1 = if x1 > x0 { x1 } else { x0 + 1.0 };
            let sx = |v: f64| px + pw * ((v - x0) / (x1 - x0)) as f32;
            for s in series {
                let pts: Vec<(f32, f32)> = s
                    .vals
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| {
                        let xv = s.xs.get(i).copied().flatten().unwrap_or((i + 1) as f64);
                        Some((sx(xv), vy((*v)?)))
                    })
                    .collect();
                for &(a, b) in &pts {
                    out.push(rect(a - 2.5, b - 2.5, 5.0, 5.0, s.color));
                }
            }
        }
        Kind::Pie { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nice_steps() {
        assert_eq!(nice_step(100.0, 5.0), 20.0);
        assert_eq!(nice_step(7.0, 5.0), 2.0);
        assert_eq!(nice_step(0.3, 5.0), 0.1);
    }
}
