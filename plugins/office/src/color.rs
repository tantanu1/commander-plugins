//! DrawingML colors: a theme's palette (`a:clrScheme` + the master's `p:clrMap`), color
//! choices (`srgbClr`, `schemeClr`, `sysClr`, `prstClr`, `scrgbClr`, `hslClr`) with the common
//! modifiers (lumMod / lumOff / tint / shade), and fills (solid, or a gradient's first stop).
use crate::paint::Rgb;
use crate::xml::El;

/// Office's default palette (2013+), used when a file has no theme.
const DEFAULT: [(&str, Rgb); 12] = [
    ("dk1", [0, 0, 0]),
    ("lt1", [255, 255, 255]),
    ("dk2", [0x44, 0x54, 0x6A]),
    ("lt2", [0xE7, 0xE6, 0xE6]),
    ("accent1", [0x44, 0x72, 0xC4]),
    ("accent2", [0xED, 0x7D, 0x31]),
    ("accent3", [0xA5, 0xA5, 0xA5]),
    ("accent4", [0xFF, 0xC0, 0x00]),
    ("accent5", [0x5B, 0x9B, 0xD5]),
    ("accent6", [0x70, 0xAD, 0x47]),
    ("hlink", [0x05, 0x63, 0xC1]),
    ("folHlink", [0x95, 0x4F, 0x72]),
];

#[derive(Debug, Clone)]
pub struct Theme {
    colors: Vec<(String, Rgb)>,
    /// tx1 / bg1 / tx2 / bg2 -> palette name (the master's clrMap).
    map: Vec<(String, String)>,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            colors: DEFAULT.iter().map(|(k, c)| ((*k).to_owned(), *c)).collect(),
            map: [
                ("tx1", "dk1"),
                ("bg1", "lt1"),
                ("tx2", "dk2"),
                ("bg2", "lt2"),
            ]
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect(),
        }
    }
}

impl Theme {
    /// The palette of a theme part's root (`a:theme`); missing entries keep the defaults.
    pub fn from_xml(root: &El) -> Self {
        let mut t = Self::default();
        if let Some(cs) = root.find("clrScheme") {
            for e in cs.els() {
                let c = e.els().find_map(|c| base(c, &t));
                if let (Some(c), Some(slot)) = (c, t.colors.iter_mut().find(|(k, _)| *k == e.name))
                {
                    slot.1 = c;
                }
            }
        }
        t
    }

    /// Apply a master's `clrMap` (attributes bg1="lt1" tx1="dk1" ...).
    pub fn with_map(mut self, clr_map: Option<&El>) -> Self {
        if let Some(m) = clr_map {
            for (k, v) in &mut self.map {
                if let Some(to) = m.attr(k) {
                    *v = to.to_owned();
                }
            }
        }
        self
    }

    /// A scheme color name (`accent1`, `tx1`, `bg2`, `phClr` -> None).
    pub fn scheme(&self, name: &str) -> Option<Rgb> {
        let name = self
            .map
            .iter()
            .find(|(k, _)| k == name)
            .map_or(name, |(_, v)| v.as_str());
        self.colors.iter().find(|(k, _)| k == name).map(|(_, c)| *c)
    }

    /// Chart series colors: accent1..6, then darker / lighter rounds.
    pub fn accent(&self, i: usize) -> Rgb {
        let c = self
            .scheme(&format!("accent{}", i % 6 + 1))
            .unwrap_or([0x44, 0x72, 0xC4]);
        match i / 6 % 3 {
            0 => c,
            1 => lum(c, 0.6, 0.0),
            _ => lum(c, 0.6, 0.4),
        }
    }
}

/// The color of a color-choice element itself (no modifiers).
fn base(c: &El, theme: &Theme) -> Option<Rgb> {
    match c.name.as_str() {
        "srgbClr" => crate::xml::hex(c.attr("val")?),
        "sysClr" => {
            c.attr("lastClr")
                .and_then(crate::xml::hex)
                .or_else(|| match c.attr("val")? {
                    "window" => Some([255, 255, 255]),
                    _ => Some([0, 0, 0]),
                })
        }
        "schemeClr" => theme.scheme(c.attr("val")?),
        "prstClr" => preset(c.attr("val")?),
        "scrgbClr" => {
            let p = |k| c.num(k).map(|v| (v / 100_000.0).clamp(0.0, 1.0));
            // linear -> sRGB, roughly
            let g = |v: f32| (v.powf(1.0 / 2.2) * 255.0).round() as u8;
            Some([g(p("r")?), g(p("g")?), g(p("b")?)])
        }
        "hslClr" => Some(from_hsl(
            c.num("hue")? / 3_600_000.0,
            c.num("sat")? / 100_000.0,
            c.num("lum")? / 100_000.0,
        )),
        _ => None,
    }
}

/// A color-choice element with its modifiers applied.
pub fn of(c: &El, theme: &Theme) -> Option<Rgb> {
    let mut rgb = base(c, theme)?;
    let pct = |m: &El| m.num("val").map(|v| (v / 100_000.0).clamp(0.0, 10.0));
    let (mut lm, mut lo) = (1.0, 0.0);
    for m in c.els() {
        match m.name.as_str() {
            "lumMod" => lm = pct(m).unwrap_or(1.0),
            "lumOff" => lo = pct(m).unwrap_or(0.0),
            // like Office, in linear light (a 75% tint of black is #898989, not #404040)
            "tint" => {
                rgb = tint(rgb, pct(m).unwrap_or(1.0));
            }
            "shade" => {
                let s = pct(m).unwrap_or(1.0).clamp(0.0, 1.0);
                rgb = rgb.map(|v| from_linear(to_linear(v) * s));
            }
            _ => {}
        }
    }
    if lm != 1.0 || lo != 0.0 {
        rgb = lum(rgb, lm, lo);
    }
    Some(rgb)
}

/// The first color choice among `parent`'s children.
pub fn child(parent: &El, theme: &Theme) -> Option<Rgb> {
    parent.els().find_map(|c| of(c, theme))
}

/// A fill in `parent` (spPr, tcPr, bgPr, ...): Some(Some(c)) solid (or a gradient's first
/// stop), Some(None) = explicitly none, None = not given.
pub fn fill(parent: &El, theme: &Theme) -> Option<Option<Rgb>> {
    for e in parent.els() {
        match e.name.as_str() {
            "noFill" => return Some(None),
            "solidFill" => return Some(child(e, theme)),
            "gradFill" => {
                return Some(e.find("gs").and_then(|gs| child(gs, theme)));
            }
            _ => {}
        }
    }
    None
}

/// Luminance modulate / offset in HSL (what PowerPoint does for lumMod / lumOff).
fn lum(c: Rgb, m: f32, o: f32) -> Rgb {
    let (h, s, l) = to_hsl(c);
    from_hsl(h, s, (l * m + o).clamp(0.0, 1.0))
}

/// RGB -> (hue in sextants 0..6, saturation, lightness).
fn to_hsl(c: Rgb) -> (f32, f32, f32) {
    let [r, g, b] = c.map(|v| f32::from(v) / 255.0);
    let (max, min) = (r.max(g).max(b), r.min(g).min(b));
    let l = (max + min) / 2.0;
    let d = max - min;
    if d == 0.0 {
        return (0.0, 0.0, l);
    }
    let s = d / (1.0 - (2.0 * l - 1.0).abs());
    let h = if max == r {
        ((g - b) / d).rem_euclid(6.0)
    } else if max == g {
        (b - r) / d + 2.0
    } else {
        (r - g) / d + 4.0
    };
    (h, s, l)
}

fn from_hsl(h: f32, s: f32, l: f32) -> Rgb {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s.clamp(0.0, 1.0);
    let h = h.rem_euclid(6.0);
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let (r, g, b) = match h as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    [r, g, b].map(|v| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8)
}

/// The common preset color names.
fn preset(name: &str) -> Option<Rgb> {
    Some(match name {
        "black" => [0, 0, 0],
        "white" => [255, 255, 255],
        "red" => [255, 0, 0],
        "green" => [0, 128, 0],
        "lime" => [0, 255, 0],
        "blue" => [0, 0, 255],
        "yellow" => [255, 255, 0],
        "orange" => [255, 165, 0],
        "gray" | "grey" => [128, 128, 128],
        "ltGray" | "lightGray" => [211, 211, 211],
        "dkGray" | "darkGray" => [169, 169, 169],
        "purple" => [128, 0, 128],
        "navy" => [0, 0, 128],
        "cyan" | "aqua" => [0, 255, 255],
        "magenta" | "fuchsia" => [255, 0, 255],
        _ => return None,
    })
}

/// `rgb` tinted toward white, keeping fraction `t` of it (DrawingML `tint`).
pub fn tint(rgb: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    rgb.map(|v| from_linear(1.0 - (1.0 - to_linear(v)) * t))
}

/// sRGB byte -> linear light 0..1.
fn to_linear(v: u8) -> f32 {
    let c = f32::from(v) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Linear light 0..1 -> sRGB byte.
fn from_linear(l: f32) -> u8 {
    let l = l.clamp(0.0, 1.0);
    let c = if l <= 0.003_130_8 {
        l * 12.92
    } else {
        1.055 * l.powf(1.0 / 2.4) - 0.055
    };
    (c * 255.0).round() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsl_round_trip_and_lum() {
        for c in [
            [0x44, 0x72, 0xC4],
            [255, 0, 0],
            [12, 200, 90],
            [128, 128, 128],
        ] {
            let (h, s, l) = to_hsl(c);
            let back = from_hsl(h, s, l);
            assert!(
                c.iter().zip(back).all(|(a, b)| a.abs_diff(b) <= 1),
                "{c:?} {back:?}"
            );
        }
        // "Lighter 40%" of accent1: lumMod 60000 lumOff 40000
        let l = lum([0x44, 0x72, 0xC4], 0.6, 0.4);
        assert!(l.iter().all(|&v| v > 0x80), "{l:?}");
        // hslClr hue is in 60000ths of a degree: 120 degrees is green
        let root =
            crate::xml::parse(br#"<a:hslClr hue="7200000" sat="100000" lum="50000"/>"#).unwrap();
        let c = root.els().next().unwrap();
        assert_eq!(of(c, &Theme::default()), Some([0, 255, 0]));
    }
}
