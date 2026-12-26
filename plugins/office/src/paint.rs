//! Page display list (layout in points), text layout and a tiny RGBA rasterizer.
//! Text: a system sans family (regular / bold / italic / bold italic; a missing style is faked
//! by drawing twice or slanting), plus a per-character fallback chain (CJK, Indic, Thai,
//! symbols, emoji: system fonts) loaded only when a character is missing from the main face.
//! Right-to-left text: `Item::Text` holds characters in display order (`wrap` and `visual`
//! reorder them), so the rasterizer always draws left to right.
use ab_glyph::{Font, FontArc, FontVec, GlyphId, PxScale, ScaleFont, point};
use std::sync::OnceLock;
use unicode_bidi::{BidiClass, BidiInfo, Level, bidi_class};

pub type Rgb = [u8; 3];
pub const BLACK: Rgb = [0, 0, 0];

/// One drawable thing, in page points (y down, text `y` = baseline).
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: Rgb,
    },
    Text {
        x: f32,
        y: f32,
        size: f32,
        bold: bool,
        italic: bool,
        underline: bool,
        color: Rgb,
        text: String,
    },
    /// `img` indexes `Doc::images` (encoded bytes, decoded at render time).
    Image {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        img: usize,
    },
    /// A filled polygon (non-zero winding; closed implicitly).
    Poly { pts: Vec<(f32, f32)>, color: Rgb },
    /// A polyline `width` points wide (at least one pixel).
    Line {
        pts: Vec<(f32, f32)>,
        width: f32,
        color: Rgb,
    },
}

impl Item {
    /// Move by (`dx`, `dy`) points.
    pub fn offset(&mut self, dx: f32, dy: f32) {
        match self {
            Item::Rect { x, y, .. } | Item::Text { x, y, .. } | Item::Image { x, y, .. } => {
                *x += dx;
                *y += dy;
            }
            Item::Poly { pts, .. } | Item::Line { pts, .. } => pts.iter_mut().for_each(|p| {
                p.0 += dx;
                p.1 += dy;
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub w: f32,
    pub h: f32,
    /// Items shared by many pages (a Word header / footer), drawn before `items`.
    pub shared: Option<std::sync::Arc<[Item]>>,
    pub items: Vec<Item>,
}

impl Page {
    pub fn new(w: f32, h: f32) -> Self {
        Self {
            w,
            h,
            shared: None,
            items: Vec::new(),
        }
    }
}

/// A loaded face; `fake_*`: the style is synthesized from another face.
struct Face {
    font: FontArc,
    fake_bold: bool,
    fake_italic: bool,
}

struct Fonts {
    /// regular, bold, italic, bold italic
    faces: [Face; 4],
    /// Paths tried in order when the main face lacks a character; loaded on first need.
    fallback: Vec<(String, OnceLock<Option<FontArc>>)>,
}

/// A font file (a .ttc: its first face).
fn load(path: &str) -> Option<FontArc> {
    let b = std::fs::read(path).ok()?;
    FontVec::try_from_vec_and_index(b, 0).ok().map(FontArc::new)
}

fn fonts() -> &'static Fonts {
    static F: OnceLock<Fonts> = OnceLock::new();
    F.get_or_init(|| {
        let win = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let wf = |n: &str| format!(r"{win}\Fonts\{n}");
        // (regular, bold, italic, bold italic)
        let families: [[String; 4]; 6] = [
            [
                "segoeui.ttf",
                "segoeuib.ttf",
                "segoeuii.ttf",
                "segoeuiz.ttf",
            ]
            .map(wf),
            ["arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf"].map(wf),
            [
                "DejaVuSans.ttf",
                "DejaVuSans-Bold.ttf",
                "DejaVuSans-Oblique.ttf",
                "DejaVuSans-BoldOblique.ttf",
            ]
            .map(|n| format!("/usr/share/fonts/truetype/dejavu/{n}")),
            [
                "DejaVuSans.ttf",
                "DejaVuSans-Bold.ttf",
                "DejaVuSans-Oblique.ttf",
                "DejaVuSans-BoldOblique.ttf",
            ]
            .map(|n| format!("/usr/share/fonts/TTF/{n}")),
            [
                "DejaVuSans.ttf",
                "DejaVuSans-Bold.ttf",
                "DejaVuSans-Oblique.ttf",
                "DejaVuSans-BoldOblique.ttf",
            ]
            .map(|n| format!("/usr/share/fonts/dejavu-sans-fonts/{n}")),
            [
                "Arial.ttf",
                "Arial Bold.ttf",
                "Arial Italic.ttf",
                "Arial Bold Italic.ttf",
            ]
            .map(|n| format!("/System/Library/Fonts/Supplemental/{n}")),
        ];
        let faces = families
            .iter()
            .find_map(|[r, b, i, bi]| {
                let (r, b) = (load(r)?, load(b)?);
                let i = load(i);
                let bi = load(bi);
                Some([
                    Face {
                        font: r.clone(),
                        fake_bold: false,
                        fake_italic: false,
                    },
                    Face {
                        font: b.clone(),
                        fake_bold: false,
                        fake_italic: false,
                    },
                    Face {
                        font: i.clone().unwrap_or_else(|| r.clone()),
                        fake_bold: false,
                        fake_italic: i.is_none(),
                    },
                    match (bi, i) {
                        (Some(bi), _) => Face {
                            font: bi,
                            fake_bold: false,
                            fake_italic: false,
                        },
                        (None, Some(i)) => Face {
                            font: i,
                            fake_bold: true,
                            fake_italic: false,
                        },
                        (None, None) => Face {
                            font: b,
                            fake_bold: false,
                            fake_italic: true,
                        },
                    },
                ])
            })
            .unwrap_or_else(|| {
                let f = FontArc::try_from_slice(epaint_default_fonts::UBUNTU_LIGHT)
                    .expect("bundled font parses");
                let face = |fake_bold, fake_italic| Face {
                    font: f.clone(),
                    fake_bold,
                    fake_italic,
                };
                [
                    face(false, false),
                    face(true, false),
                    face(false, true),
                    face(true, true),
                ]
            });
        let fallback = [
            // Windows: Chinese, Japanese, Korean, Indic, Thai, symbols, emoji
            wf("msyh.ttc"),
            wf("YuGothM.ttc"),
            wf("malgun.ttf"),
            wf("Nirmala.ttc"),
            wf("Nirmala.ttf"),
            wf("LeelawUI.ttf"),
            wf("seguisym.ttf"),
            wf("seguihis.ttf"),
            wf("seguiemj.ttf"),
            // Linux
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc".into(),
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc".into(),
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc".into(),
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc".into(),
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf".into(),
            "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf".into(),
            // macOS
            "/System/Library/Fonts/PingFang.ttc".into(),
            "/System/Library/Fonts/Hiragino Sans GB.ttc".into(),
            "/System/Library/Fonts/AppleSDGothicNeo.ttc".into(),
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf".into(),
            "/System/Library/Fonts/Apple Symbols.ttf".into(),
        ]
        .into_iter()
        .map(|p| (p, OnceLock::new()))
        .collect();
        Fonts { faces, fallback }
    })
}

/// The face drawing `c` in style (`bold`, `italic`): the style's face, else the first
/// fallback that has the glyph (bold / italic then faked), else the style's face (a box).
fn glyph(c: char, bold: bool, italic: bool) -> (&'static FontArc, GlyphId, bool, bool) {
    let fs = fonts();
    let face = &fs.faces[usize::from(bold) + 2 * usize::from(italic)];
    let id = face.font.glyph_id(c);
    if id.0 != 0 || c.is_control() || c.is_whitespace() || !worth_fallback(c) {
        return (&face.font, id, face.fake_bold, face.fake_italic);
    }
    // Segoe UI Italic has no Hebrew: slant the upright face
    if italic {
        let upright = &fs.faces[usize::from(bold)];
        let id = upright.font.glyph_id(c);
        if id.0 != 0 {
            return (&upright.font, id, upright.fake_bold, true);
        }
    }
    for (path, cell) in &fs.fallback {
        if let Some(f) = cell.get_or_init(|| load(path)) {
            let id = f.glyph_id(c);
            if id.0 != 0 {
                return (f, id, bold, italic);
            }
        }
    }
    (&face.font, id, face.fake_bold, face.fake_italic)
}

/// Private use (also our page-number placeholders), tags and noncharacters: no font has
/// them, so never load the fallback chain for them.
fn worth_fallback(c: char) -> bool {
    let u = c as u32;
    !(matches!(u, 0xE000..=0xF8FF | 0xFDD0..=0xFDEF | 0xE0000..) || u & 0xFFFE == 0xFFFE)
}

/// The scale drawing a `size`-unit em (sizes are points, laid out 1 point = 1 unit; ab_glyph's
/// `pt_to_px_scale` would add a 96 dpi factor).
fn px_scale(font: &FontArc, size: f32) -> PxScale {
    match font.units_per_em() {
        Some(em) => PxScale::from(size * font.height_unscaled() / em),
        None => PxScale::from(size),
    }
}

/// Advance of `c` (glyph `id`): Hebrew points sit on their letter, whatever the font says.
fn advance<F: Font>(f: &impl ScaleFont<F>, id: GlyphId, c: char) -> f32 {
    if hebrew_point(c) {
        0.0
    } else {
        f.h_advance(id)
    }
}

/// Advance of each char of `text` at `size`, with kerning between chars of one face.
fn char_advances(text: &str, size: f32, bold: bool, italic: bool) -> Vec<(usize, f32)> {
    let mut prev: Option<(*const FontArc, GlyphId)> = None;
    text.char_indices()
        .filter(|&(_, c)| !invisible(c))
        .map(|(i, c)| {
            let (font, id, ..) = glyph(c, bold, italic);
            let f = font.as_scaled(px_scale(font, size));
            let mut a = advance(&f, id, c);
            if let Some((pf, pid)) = prev
                && std::ptr::eq(pf, font)
            {
                a += f.kern(pid, id);
            }
            prev = Some((font, id));
            (i, a)
        })
        .collect()
}

/// Width of `text` at `size` points.
pub fn text_width(text: &str, size: f32, bold: bool) -> f32 {
    styled_width(text, size, bold, false)
}

fn styled_width(text: &str, size: f32, bold: bool, italic: bool) -> f32 {
    char_advances(text, size, bold, italic)
        .iter()
        .map(|a| a.1)
        .sum()
}

/// Ascent of a line at `size` points.
pub fn ascent(size: f32) -> f32 {
    let font = &fonts().faces[0].font;
    font.as_scaled(px_scale(font, size)).ascent()
}

/// Line height at `size` points: the face's ascent + descent, at least 1.2 x size.
fn line_h(size: f32) -> f32 {
    let font = &fonts().faces[0].font;
    let f = font.as_scaled(px_scale(font, size));
    (f.ascent() - f.descent()).max(size * 1.2)
}

/// `text` cut (with "...") to fit `max` points.
pub fn fit(text: &str, size: f32, bold: bool, max: f32) -> String {
    if text_width(text, size, bold) <= max {
        return text.to_owned();
    }
    let room = max - text_width("...", size, bold);
    let mut acc = 0.0;
    let end = char_advances(text, size, bold, false)
        .into_iter()
        .find(|&(_, a)| {
            acc += a;
            acc > room
        })
        .map_or(text.len(), |(i, _)| i);
    text[..end].to_owned() + "..."
}

/// A styled run of text.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Run {
    pub text: String,
    pub size: f32,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub color: Rgb,
    /// Marked right-to-left (Word's `w:rtl`): punctuation at its ends goes with Hebrew text.
    pub rtl: bool,
}

impl Run {
    fn same_style(&self, o: &Run) -> bool {
        self.size == o.size
            && self.bold == o.bold
            && self.italic == o.italic
            && self.underline == o.underline
            && self.color == o.color
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Align {
    #[default]
    Left,
    Center,
    Right,
}

/// A wrapped line: pieces at x offsets from the line start, plus its height.
pub struct Line {
    pub pieces: Vec<(f32, Run)>,
    pub width: f32,
    pub height: f32,
    pub ascent: f32,
}

/// Greedy word wrap of `runs` into lines no wider than `width` (a longer word is split by chars).
/// An empty paragraph is one empty line of the first run's (or `empty_size`) height.
/// Linear in the text length (each char is measured once). CJK text has no spaces: it breaks
/// between any two characters (each wide char is its own word).
/// The pieces come in display order for a paragraph of base direction `rtl`.
pub fn wrap(runs: &[Run], width: f32, empty_size: f32, rtl: bool) -> Vec<Line> {
    let mut lines = wrap_logical(runs, width, empty_size);
    if rtl || runs.iter().any(|r| has_rtl(&r.text)) {
        let mut levels = levels(runs, rtl).into_iter();
        for line in &mut lines {
            reorder(line, &mut levels, rtl);
        }
    }
    lines
}

/// Characters that only steer the layout: never drawn, no width (Segoe UI and Arial have
/// visible glyphs for some). ZWNJ / ZWJ, direction marks, embeddings, isolates, [`LABEL_END`].
fn invisible(c: char) -> bool {
    matches!(c, '\u{200C}'..='\u{200F}' | '\u{61C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | LABEL_END)
}

/// Ends a list label: the text after it is ordered on its own (a Unicode paragraph separator).
pub const LABEL_END: char = '\u{2029}';
/// Right-to-left / left-to-right marks: at the start of a text they set its direction.
pub const RLM: char = '\u{200F}';
pub const LRM: char = '\u{200E}';

/// Does `s` hold right-to-left characters?
pub fn has_rtl(s: &str) -> bool {
    use BidiClass::{AL, AN, R, RLE, RLI, RLO};
    // nothing below Hebrew is right-to-left
    s.chars()
        .any(|c| c >= '\u{590}' && matches!(bidi_class(c), R | AL | AN | RLE | RLI | RLO))
}

/// Does `s` start right-to-left (its first strong character)?
pub fn starts_rtl(s: &str) -> bool {
    has_rtl(s) && unicode_bidi::get_base_direction(s) == unicode_bidi::Direction::Rtl
}

fn base_level(rtl: bool) -> Level {
    if rtl { Level::rtl() } else { Level::ltr() }
}

/// Every character of the paragraph `runs` with its embedding level (UAX #9 up to rule I2).
fn levels(runs: &[Run], rtl: bool) -> Vec<(char, Level)> {
    let neutral = |c: Option<char>| c.is_some_and(|c| !c.is_alphanumeric());
    let mut text = String::new();
    let mut at = Vec::new();
    let mut prev: Option<&Run> = None;
    for run in runs.iter().filter(|r| !r.text.is_empty()) {
        // punctuation at the edge of a right-to-left run: a mark makes it right-to-left
        let edge = match prev {
            Some(p) if p.rtl && !run.rtl => neutral(p.text.chars().next_back()),
            p => run.rtl && !p.is_some_and(|p| p.rtl) && neutral(run.text.chars().next()),
        };
        if edge {
            text.push(RLM);
        }
        for c in run.text.chars() {
            at.push((c, text.len()));
            text.push(match c {
                // a line break does not end the paragraph
                '\n' => '\u{2028}',
                // page numbers are filled in later
                crate::docx::PAGE | crate::docx::PAGES => '0',
                c => c,
            });
        }
        prev = Some(run);
    }
    if prev.is_some_and(|p| p.rtl && neutral(p.text.chars().next_back())) {
        text.push(RLM);
    }
    let info = BidiInfo::new(&text, Some(base_level(rtl)));
    at.into_iter().map(|(c, i)| (c, info.levels[i])).collect()
}

/// One line's characters (level, and whatever belongs to each) from logical to display order:
/// rules L1 to L4, invisible characters dropped.
fn display_order<T: Copy>(line: Vec<(char, Level, T)>, rtl: bool) -> Vec<(char, T)> {
    // a character and the combining marks on it move as one
    let mut clusters: Vec<(Level, Vec<(char, T)>)> = Vec::new();
    for (c, level, t) in line {
        if invisible(c) {
            continue;
        }
        let c = if level.is_rtl() { mirrored(c) } else { c };
        match clusters.last_mut() {
            Some((_, cl)) if bidi_class(c) == BidiClass::NSM => cl.push((c, t)),
            _ => clusters.push((level, vec![(c, t)])),
        }
    }
    // spaces at the line end follow the paragraph
    for (level, cl) in clusters.iter_mut().rev() {
        if !cl[0].0.is_whitespace() {
            break;
        }
        *level = base_level(rtl);
    }
    let levels: Vec<Level> = clusters.iter().map(|c| c.0).collect();
    BidiInfo::reorder_visual(&levels)
        .into_iter()
        .flat_map(|i| std::mem::take(&mut clusters[i].1))
        .collect()
}

/// `line` from logical to display order; `levels` yields the paragraph's characters from this
/// line on.
fn reorder(line: &mut Line, levels: &mut impl Iterator<Item = (char, Level)>, rtl: bool) {
    let pieces = std::mem::take(&mut line.pieces);
    let chars = pieces
        .iter()
        .enumerate()
        .flat_map(|(i, (_, run))| run.text.chars().map(move |c| (c, i)))
        .filter_map(|(c, i)| {
            // the pieces may lack characters of the paragraph (line breaks): skip to this one
            let (_, level) = levels.find(|l| l.0 == c)?;
            Some((c, level, i))
        })
        .collect();
    let mut out: Vec<Run> = Vec::new();
    for (c, i) in display_order(chars, rtl) {
        let style = &pieces[i].1;
        match out.last_mut() {
            Some(last) if last.same_style(style) => last.text.push(c),
            _ => out.push(Run {
                text: c.into(),
                ..*style
            }),
        }
    }
    line.width = 0.0;
    for run in out {
        let w = styled_width(&run.text, run.size, run.bold, run.italic);
        line.pieces.push((line.width, run));
        line.width += w;
    }
}

/// A one-line text (a cell, a label) in display order; its first strong character sets the
/// direction.
pub fn visual(text: String) -> String {
    if !has_rtl(&text) {
        return text;
    }
    let rtl = starts_rtl(&text);
    let run = Run {
        text,
        ..Run::default()
    };
    let chars = levels(&[run], rtl)
        .into_iter()
        .map(|(c, level)| (c, level, ()))
        .collect();
    display_order(chars, rtl).into_iter().map(|c| c.0).collect()
}

/// `c` as drawn in right-to-left text: brackets and comparison signs flip.
fn mirrored(c: char) -> char {
    const PAIRS: [(char, char); 20] = [
        ('(', ')'),
        ('[', ']'),
        ('{', '}'),
        ('<', '>'),
        ('\u{AB}', '\u{BB}'),
        ('\u{2039}', '\u{203A}'),
        ('\u{2045}', '\u{2046}'),
        ('\u{2264}', '\u{2265}'),
        ('\u{226A}', '\u{226B}'),
        ('\u{27E8}', '\u{27E9}'),
        ('\u{27EA}', '\u{27EB}'),
        ('\u{3008}', '\u{3009}'),
        ('\u{300A}', '\u{300B}'),
        ('\u{300C}', '\u{300D}'),
        ('\u{300E}', '\u{300F}'),
        ('\u{3010}', '\u{3011}'),
        ('\u{3014}', '\u{3015}'),
        ('\u{FF08}', '\u{FF09}'),
        ('\u{FF3B}', '\u{FF3D}'),
        ('\u{FF1C}', '\u{FF1E}'),
    ];
    PAIRS
        .iter()
        .find_map(|&(a, b)| match c {
            _ if c == a => Some(b),
            _ if c == b => Some(a),
            _ => None,
        })
        .unwrap_or(c)
}

/// `wrap` in logical order.
fn wrap_logical(runs: &[Run], width: f32, empty_size: f32) -> Vec<Line> {
    let blank = || Line {
        pieces: Vec::new(),
        width: 0.0,
        height: 0.0,
        ascent: 0.0,
    };
    let mut lines = Vec::new();
    let mut cur = blank();
    for run in runs {
        let (lh, asc) = (line_h(run.size), ascent(run.size));
        // add `piece` (`pw` wide) to the current line, merging with a same-style piece
        let add = |cur: &mut Line, piece: &str, pw: f32| {
            cur.height = cur.height.max(lh);
            cur.ascent = cur.ascent.max(asc);
            match cur.pieces.last_mut() {
                Some((_, last)) if last.same_style(run) => last.text.push_str(piece),
                _ => cur.pieces.push((
                    cur.width,
                    Run {
                        text: piece.to_owned(),
                        // not `run.clone()`: that copies the whole run's text for every line
                        ..*run
                    },
                )),
            }
            cur.width += pw;
        };
        for (i, seg) in run.text.split('\n').enumerate() {
            if i > 0 {
                cur.height = cur.height.max(lh);
                cur.ascent = cur.ascent.max(asc);
                lines.push(std::mem::replace(&mut cur, blank()));
            }
            for word in words(seg) {
                let adv = char_advances(word, run.size, run.bold, run.italic);
                let ww: f32 = adv.iter().map(|a| a.1).sum();
                if cur.width + ww > width && !cur.pieces.is_empty() {
                    lines.push(std::mem::replace(&mut cur, blank()));
                }
                if cur.width + ww <= width {
                    add(&mut cur, word, ww);
                    continue;
                }
                // longer than a whole line: split by chars (at least one per line)
                let mut start = 0;
                while start < adv.len() {
                    let mut end = start;
                    let mut pw = 0.0;
                    while end < adv.len() && (end == start || pw + adv[end].1 <= width) {
                        pw += adv[end].1;
                        end += 1;
                    }
                    let to = adv.get(end).map_or(word.len(), |a| a.0);
                    // from byte 0: invisible characters have no entry in `adv`
                    let from = if start == 0 { 0 } else { adv[start].0 };
                    add(&mut cur, &word[from..to], pw);
                    start = end;
                    if start < adv.len() {
                        lines.push(std::mem::replace(&mut cur, blank()));
                    }
                }
            }
        }
    }
    if cur.height == 0.0 {
        let size = runs.first().map_or(empty_size, |r| r.size);
        cur.height = line_h(size);
        cur.ascent = ascent(size);
    }
    lines.push(cur);
    lines
}

/// Wide (CJK) characters break anywhere.
fn wide(c: char) -> bool {
    matches!(c as u32, 0x1100..=0x11FF | 0x2E80..=0xA4CF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF | 0xFF00..=0xFF60 | 0x20000..=0x3FFFF)
}

/// Words with their trailing space; each wide char is a word of its own.
fn words(seg: &str) -> impl Iterator<Item = &str> {
    let mut rest = seg;
    std::iter::from_fn(move || {
        let mut it = rest.char_indices();
        let (_, first) = it.next()?;
        let end = if wide(first) {
            first.len_utf8()
        } else {
            let mut end = rest.len();
            for (i, c) in it {
                if wide(c) {
                    end = i;
                    break;
                }
                if rest[..i].ends_with(' ') && c != ' ' {
                    end = i;
                    break;
                }
            }
            end
        };
        let (w, r) = rest.split_at(end);
        rest = r;
        Some(w)
    })
}

/// Emit `line` at top-left (`x`, `y`) in a box `width` wide.
pub fn emit(items: &mut Vec<Item>, line: Line, x: f32, y: f32, width: f32, align: Align) {
    let dx = match align {
        Align::Left => 0.0,
        Align::Center => (width - line.width).max(0.0) / 2.0,
        Align::Right => (width - line.width).max(0.0),
    };
    let base = y + line.ascent;
    for (off, r) in line.pieces {
        if r.text.trim().is_empty() && !r.underline {
            continue;
        }
        items.push(Item::Text {
            x: x + dx + off,
            y: base,
            size: r.size,
            bold: r.bold,
            italic: r.italic,
            underline: r.underline,
            color: r.color,
            text: r.text,
        });
    }
}

/// Niqqud and cantillation marks, drawn on the letter before them.
/// ponytail: centered by rule of thumb, the font's own anchors (GPOS) are not read
fn hebrew_point(c: char) -> bool {
    matches!(
        c,
        '\u{591}'
            ..='\u{5BD}' | '\u{5BF}' | '\u{5C1}' | '\u{5C2}' | '\u{5C4}' | '\u{5C5}' | '\u{5C7}'
    )
}

/// Most Hebrew points drawn on one letter (real text has up to three or four).
const POINTS_MAX: usize = 8;
/// Largest glyph drawn, in pixels (a glyph's coverage buffer is its size squared).
const GLYPH_CAP: f32 = 2048.0;
/// Fake italic slant (x shift per pixel up).
const SLANT: f32 = 0.2;

/// `pts` clipped to the rectangle [0, w] x [0, h] (Sutherland-Hodgman).
fn clip(pts: Vec<(f32, f32)>, w: f32, h: f32) -> Vec<(f32, f32)> {
    type Edge = (
        fn((f32, f32), f32) -> bool,
        fn((f32, f32), (f32, f32), f32) -> (f32, f32),
    );
    fn at_x(a: (f32, f32), b: (f32, f32), x: f32) -> (f32, f32) {
        let t = (x - a.0) / (b.0 - a.0);
        (x, a.1 + (b.1 - a.1) * t)
    }
    fn at_y(a: (f32, f32), b: (f32, f32), y: f32) -> (f32, f32) {
        let t = (y - a.1) / (b.1 - a.1);
        (a.0 + (b.0 - a.0) * t, y)
    }
    let edges: [(Edge, f32); 4] = [
        ((|p, v| p.0 >= v, at_x), 0.0),
        ((|p, v| p.0 <= v, at_x), w),
        ((|p, v| p.1 >= v, at_y), 0.0),
        ((|p, v| p.1 <= v, at_y), h),
    ];
    let mut out = pts;
    for ((inside, cut), v) in edges {
        let inp = std::mem::take(&mut out);
        for (i, &cur) in inp.iter().enumerate() {
            let prev = inp[(i + inp.len() - 1) % inp.len()];
            match (inside(cur, v), inside(prev, v)) {
                (true, true) => out.push(cur),
                (true, false) => {
                    out.push(cut(prev, cur, v));
                    out.push(cur);
                }
                (false, true) => out.push(cut(prev, cur, v)),
                (false, false) => {}
            }
        }
        if out.is_empty() {
            break;
        }
    }
    out
}

/// A segment as a quad `half` pixels to each side.
fn thick(a: (f32, f32), b: (f32, f32), half: f32) -> Vec<(f32, f32)> {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len = (dx * dx + dy * dy).sqrt().max(1e-6);
    let (nx, ny) = (-dy / len * half, dx / len * half);
    vec![
        (a.0 + nx, a.1 + ny),
        (b.0 + nx, b.1 + ny),
        (b.0 - nx, b.1 - ny),
        (a.0 - nx, a.1 - ny),
    ]
}

/// Render `page` into a `w` x `h` RGBA8 buffer on white. `decode(img, w, h)` gives an image
/// scaled to `w` x `h` pixels, or None (skipped). None if `cancel()` turns true (checked per item).
pub fn render(
    page: &Page,
    w: u32,
    h: u32,
    decode: &mut dyn FnMut(usize, u32, u32) -> Option<image::RgbaImage>,
    cancel: &dyn Fn() -> bool,
) -> Option<Vec<u8>> {
    let mut buf = vec![255u8; w as usize * h as usize * 4];
    let (sx, sy) = (w as f32 / page.w, h as f32 / page.h);
    let (fw, fh) = (w as f32, h as f32);
    let mut blend = |x: i64, y: i64, c: Rgb, a: f32| {
        if x < 0 || y < 0 || x >= i64::from(w) || y >= i64::from(h) || a <= 0.0 {
            return;
        }
        let i = (y as usize * w as usize + x as usize) * 4;
        let a = a.min(1.0);
        for k in 0..3 {
            let d = f32::from(buf[i + k]);
            buf[i + k] = (d + (f32::from(c[k]) - d) * a).round() as u8;
        }
    };
    // a polygon in pixel space, clipped to the canvas, anti-aliased
    let fill = |blend: &mut dyn FnMut(i64, i64, Rgb, f32), pts: Vec<(f32, f32)>, c: Rgb| {
        let pts = clip(pts, fw, fh);
        if pts.len() < 3 {
            return;
        }
        let (x0, y0) = pts
            .iter()
            .fold((f32::MAX, f32::MAX), |a, p| (a.0.min(p.0), a.1.min(p.1)));
        let (x1, y1) = pts
            .iter()
            .fold((f32::MIN, f32::MIN), |a, p| (a.0.max(p.0), a.1.max(p.1)));
        let (ox, oy) = (x0.floor(), y0.floor());
        let (rw, rh) = ((x1 - ox).ceil() as usize + 1, (y1 - oy).ceil() as usize + 1);
        let mut r = ab_glyph_rasterizer::Rasterizer::new(rw, rh);
        for (i, a) in pts.iter().enumerate() {
            let b = pts[(i + 1) % pts.len()];
            r.draw_line(
                ab_glyph_rasterizer::point(a.0 - ox, a.1 - oy),
                ab_glyph_rasterizer::point(b.0 - ox, b.1 - oy),
            );
        }
        r.for_each_pixel_2d(|x, y, cov| {
            blend(
                ox as i64 + i64::from(x),
                oy as i64 + i64::from(y),
                c,
                cov.abs(),
            );
        });
    };
    let shared = page.shared.as_deref().unwrap_or_default();
    for it in shared.iter().chain(&page.items) {
        if cancel() {
            return None;
        }
        match it {
            Item::Rect {
                x,
                y,
                w: rw,
                h: rh,
                color,
            } => {
                let (x0, y0) = ((x * sx).round() as i64, (y * sy).round() as i64);
                // at least one pixel: hairlines stay visible when zoomed out
                let x1 = ((x + rw) * sx).round().max(x0 as f32 + 1.0) as i64;
                let y1 = ((y + rh) * sy).round().max(y0 as f32 + 1.0) as i64;
                for py in y0.max(0)..y1.min(i64::from(h)) {
                    for px in x0.max(0)..x1.min(i64::from(w)) {
                        blend(px, py, *color, 1.0);
                    }
                }
            }
            Item::Poly { pts, color } => {
                let pts = pts.iter().map(|p| (p.0 * sx, p.1 * sy)).collect();
                fill(&mut blend, pts, *color);
            }
            Item::Line { pts, width, color } => {
                let half = (width * sx).max(1.0) / 2.0;
                for s in pts.windows(2) {
                    if cancel() {
                        return None;
                    }
                    let (a, b) = ((s[0].0 * sx, s[0].1 * sy), (s[1].0 * sx, s[1].1 * sy));
                    fill(&mut blend, thick(a, b, half), *color);
                }
            }
            Item::Text {
                x,
                y,
                size,
                bold,
                italic,
                underline,
                color,
                text,
            } => {
                let px = size * sy;
                // off the canvas vertically, or absurdly big: skip
                if px > GLYPH_CAP || y * sy - px * 1.5 > fh || y * sy + px < 0.0 {
                    continue;
                }
                let base = y * sy;
                let start = x * sx;
                let mut caret = start;
                let mut prev: Option<(*const FontArc, GlyphId)> = None;
                // the last letter's left edge and width: Hebrew points sit on it
                let mut letter = (start, 0.0);
                let mut points = 0;
                for (i, c) in text.chars().enumerate() {
                    // zero-width characters never reach the page edge
                    if i % 1024 == 1023 && cancel() {
                        return None;
                    }
                    if invisible(c) {
                        continue;
                    }
                    points = if hebrew_point(c) { points + 1 } else { 0 };
                    if points > POINTS_MAX {
                        continue;
                    }
                    let (font, id, fake_bold, fake_italic) = glyph(c, *bold, *italic);
                    let scale = px_scale(font, px);
                    let f = font.as_scaled(scale);
                    if let Some((pf, pid)) = prev
                        && std::ptr::eq(pf, font)
                    {
                        caret += f.kern(pid, id);
                    }
                    prev = Some((font, id));
                    let mut at = caret;
                    caret += advance(&f, id, c);
                    if hebrew_point(c) {
                        if let Some(o) = font.outline(id) {
                            let k = f.h_scale_factor();
                            let (min, max) = (o.bounds.min.x * k, o.bounds.max.x * k);
                            at = letter.0 - min
                                + match c {
                                    // shin dot on the right; sin dot and holam on the left
                                    '\u{5C1}' => letter.1 * 0.9 - (max - min),
                                    '\u{5C2}' => letter.1 * 0.1,
                                    '\u{5B9}' if letter.1 > px * 0.35 => letter.1 * 0.1,
                                    _ => (letter.1 - (max - min)) / 2.0,
                                };
                        }
                    } else {
                        letter = (at, caret - at);
                    }
                    let g = id.with_scale_and_position(scale, point(at, base));
                    if caret < 0.0 {
                        continue;
                    }
                    if g.position.x > fw {
                        break;
                    }
                    let Some(og) = font.outline_glyph(g) else {
                        continue;
                    };
                    let b = og.px_bounds();
                    if b.max.x < 0.0 || b.min.x > fw + px || b.max.y < 0.0 || b.min.y > fh {
                        continue;
                    }
                    let shifts: &[i64] = if fake_bold { &[0, 1] } else { &[0] };
                    og.draw(|gx, gy, cov| {
                        let py = b.min.y as i64 + i64::from(gy);
                        let slant = if fake_italic {
                            ((base - py as f32) * SLANT).round() as i64
                        } else {
                            0
                        };
                        for s in shifts {
                            blend(b.min.x as i64 + i64::from(gx) + s + slant, py, *color, cov);
                        }
                    });
                }
                if *underline {
                    let uy = (base + px * 0.12).round() as i64;
                    let th = (px * 0.06).round().max(1.0) as i64;
                    let (x0, x1) = (start.round() as i64, caret.min(fw).round() as i64);
                    for py in uy..uy + th {
                        for xx in x0.max(0)..x1 {
                            blend(xx, py, *color, 1.0);
                        }
                    }
                }
            }
            Item::Image {
                x,
                y,
                w: iw,
                h: ih,
                img,
            } => {
                let (x0, y0) = ((x * sx).round() as i64, (y * sy).round() as i64);
                if x0 >= i64::from(w)
                    || y0 >= i64::from(h)
                    || (x + iw) * sx < 0.0
                    || (y + ih) * sy < 0.0
                {
                    continue;
                }
                let pw = ((iw * sx).round() as i64).clamp(1, i64::from(w));
                let ph = ((ih * sy).round() as i64).clamp(1, i64::from(h));
                let Some(im) = decode(*img, pw as u32, ph as u32) else {
                    continue;
                };
                for (px, py, p) in im.enumerate_pixels() {
                    blend(
                        x0 + i64::from(px),
                        y0 + i64::from(py),
                        [p[0], p[1], p[2]],
                        f32::from(p[3]) / 255.0,
                    );
                }
            }
        }
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cjk_breaks_between_chars() {
        let w: Vec<&str> = words("\u{6f22}\u{5b57}ab cd").collect();
        assert_eq!(w, ["\u{6f22}", "\u{5b57}", "ab ", "cd"]);
        // a missing character still measures (a box), never panics
        assert!(text_width("\u{10FFFD}", 12.0, false) >= 0.0);
    }

    #[test]
    fn underline_and_italic_draw() {
        let mut page = Page::new(100.0, 40.0);
        page.items.push(Item::Text {
            x: 2.0,
            y: 20.0,
            size: 12.0,
            bold: false,
            italic: true,
            underline: true,
            color: BLACK,
            text: "under".into(),
        });
        let px = render(&page, 100, 40, &mut |_, _, _| None, &|| false).unwrap();
        // the underline: a dark row just below the baseline
        let dark = |y: usize| (5..30).filter(|x| px[(y * 100 + x) * 4] < 128).count();
        assert!((21..25).any(|y| dark(y) > 20), "underline drawn");
    }

    #[test]
    fn polygons_fill_and_clip() {
        let mut page = Page::new(10.0, 10.0);
        page.items.push(Item::Poly {
            pts: vec![(-5.0, -5.0), (5.0, -5.0), (5.0, 5.0), (-5.0, 5.0)],
            color: [0, 0, 255],
        });
        page.items.push(Item::Line {
            pts: vec![(0.0, 8.0), (10.0, 8.0)],
            width: 1.0,
            color: [255, 0, 0],
        });
        let px = render(&page, 10, 10, &mut |_, _, _| None, &|| false).unwrap();
        assert_eq!(
            &px[(2 * 10 + 2) * 4..][..3],
            &[0, 0, 255],
            "inside the clipped square"
        );
        assert_eq!(&px[(2 * 10 + 7) * 4..][..3], &[255, 255, 255], "outside");
        assert!(px[(8 * 10 + 5) * 4 + 1] < 200, "line drawn");
    }
}
