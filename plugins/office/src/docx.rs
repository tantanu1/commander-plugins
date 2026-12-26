//! Word (.docx): paragraphs (bold, italic, underline, size, color, alignment, headings,
//! bullets), tables, inline images and charts, flowed onto pages of the document's size and
//! margins, with the default / first-page header and footer (PAGE / NUMPAGES fields filled in).
//! `w:bidi` paragraphs and `bidiVisual` tables run from the right.
//! ponytail: last section's page setup only; no even-page headers, floating shapes, footnotes.
use crate::paint::{self, Align, BLACK, Item, Line, Page, Run};
use crate::xml::{self, El};
use crate::{Doc, Images};
use std::collections::HashMap;

const BASE_SIZE: f32 = 11.0;
const GRID: [u8; 3] = [160, 160, 160];

/// A laid-out piece of a paragraph: a text line, `indent` from the box left (or from its right
/// in a right-to-left paragraph: true), or an image (x, width, height).
enum Block {
    Line(Line, Align, f32, bool),
    Image(f32, f32, f32, usize),
    Items(f32, Vec<Item>),
    Gap(f32),
    PageBreak,
}

impl Block {
    fn height(&self) -> f32 {
        match self {
            Block::Line(l, ..) => l.height,
            Block::Image(_, _, h, _) | Block::Items(h, _) => *h,
            Block::Gap(g) => *g,
            Block::PageBreak => 0.0,
        }
    }
}

/// Field placeholders, replaced per page once the page count is known.
pub const PAGE: char = '\u{E000}';
pub const PAGES: char = '\u{E001}';

struct Ctx<'a, R: std::io::Read + std::io::Seek> {
    zip: &'a mut xml::Zip<R>,
    rels: Vec<(String, String)>,
    images: &'a mut Images,
    /// The document theme (chart colors).
    theme: crate::color::Theme,
    lists: Lists,
    styles: Styles,
    /// The paragraph formatting of the table style of the table being laid out.
    table_style: Props,
    /// Inside a complex field (`fldChar` begin..end): its code so far, and whether its cached
    /// result text is hidden (PAGE / NUMPAGES get a placeholder instead).
    field: Option<Field>,
}

/// List numbering: paragraph style -> numId (styles.xml), numId -> level formats
/// (numbering.xml), and the running counters.
#[derive(Default)]
struct Lists {
    style_num: HashMap<String, String>,
    /// abstractNumId -> (format, level text <= LVL_TEXT_MAX chars, start) per level 0..9.
    abs: HashMap<String, Vec<(String, String, u32)>>,
    /// numId -> abstractNumId.
    nums: HashMap<String, String>,
    /// numId -> counters per level (None: not started).
    counters: HashMap<String, [Option<u32>; 9]>,
}

impl Lists {
    fn read<R: std::io::Read + std::io::Seek>(zip: &mut xml::Zip<R>, styles: Option<&El>) -> Self {
        let mut out = Lists::default();
        if let Some(st) = styles.and_then(|r| r.child("styles")) {
            for e in st.els().filter(|e| e.name == "style") {
                let id = e.attr("w:styleId");
                let num = e
                    .at(&["pPr", "numPr", "numId"])
                    .and_then(|n| n.attr("w:val"));
                if let (Some(id), Some(num)) = (id, num) {
                    out.style_num.insert(id.to_owned(), num.to_owned());
                }
            }
        }
        let Some(root) = xml::part(zip, "word/numbering.xml")
            .ok()
            .flatten()
            .and_then(|x| xml::parse(&x).ok())
        else {
            return out;
        };
        let Some(nb) = root.child("numbering") else {
            return out;
        };
        for a in nb.els().filter(|e| e.name == "abstractNum") {
            let mut lv = vec![("bullet".to_owned(), String::new(), 1); 9];
            for l in a.els().filter(|e| e.name == "lvl") {
                let Some(i) = l.num("w:ilvl").filter(|i| (0.0..9.0).contains(i)) else {
                    continue;
                };
                let val = |k: &str| l.child(k).and_then(|e| e.attr("w:val")).unwrap_or("");
                let start = l.child("start").and_then(|e| e.num("w:val")).unwrap_or(1.0);
                lv[i as usize] = (
                    val("numFmt").to_owned(),
                    val("lvlText").chars().take(LVL_TEXT_MAX).collect(),
                    start.clamp(0.0, 32767.0) as u32,
                );
            }
            if let Some(id) = a.attr("w:abstractNumId") {
                out.abs.insert(id.to_owned(), lv);
            }
        }
        for n in nb.els().filter(|e| e.name == "num") {
            let a = n.child("abstractNumId").and_then(|e| e.attr("w:val"));
            if let (Some(id), Some(a)) = (n.attr("w:numId"), a) {
                out.nums.insert(id.to_owned(), a.to_owned());
            }
        }
        out
    }

    /// The label of the next item of list `id` at level `lvl` ("•", "3.", "b)" ...).
    fn label(&mut self, id: &str, lvl: usize) -> String {
        let Some(levels) = self.nums.get(id).and_then(|a| self.abs.get(a)) else {
            return "\u{2022}".into();
        };
        if !self.counters.contains_key(id) {
            self.counters.insert(id.to_owned(), [None; 9]);
        }
        let Some(c) = self.counters.get_mut(id) else {
            return String::new();
        };
        c[lvl] = Some(c[lvl].map_or(levels[lvl].2, |n| n.saturating_add(1)));
        c[lvl + 1..].iter_mut().for_each(|v| *v = None);
        let (fmt, text, _) = &levels[lvl];
        match fmt.as_str() {
            "none" => return text.clone(),
            _ if fmt == "bullet" || text.is_empty() => return "\u{2022}".into(),
            _ => {}
        }
        // "%1.%2." -> the counters of those levels
        let mut out = String::new();
        let mut it = text.chars().peekable();
        while let Some(ch) = it.next() {
            match (ch, it.peek().and_then(|d| d.to_digit(10))) {
                ('%', Some(d)) if (1..=9).contains(&d) => {
                    it.next();
                    let k = d as usize - 1;
                    let n = c[k].unwrap_or(levels[k].2);
                    out += &number(n, &levels[k].0);
                }
                _ => out.push(ch),
            }
        }
        out
    }
}

/// Longest list level text kept (Word's are a few chars: "%1.%2.").
const LVL_TEXT_MAX: usize = 32;

/// What a style, or a paragraph's / run's own pPr + rPr, sets (None: inherited).
#[derive(Clone, Copy, Default)]
struct Props {
    size: Option<f32>,
    bold: Option<bool>,
    italic: Option<bool>,
    underline: Option<bool>,
    color: Option<paint::Rgb>,
    /// As in a left-to-right paragraph (Left = its leading edge).
    align: Option<Align>,
    /// Paragraph `w:bidi`: right-to-left.
    bidi: Option<bool>,
    /// Run `w:rtl`.
    rtl: Option<bool>,
    before: Option<f32>,
    after: Option<f32>,
    /// Line height factor (`lineRule` auto).
    line: Option<f32>,
    /// Indent from the leading edge.
    left: Option<f32>,
    /// First-line indent (negative: hanging).
    first: Option<f32>,
}

impl Props {
    fn read(ppr: Option<&El>, rpr: Option<&El>) -> Self {
        let r = |n: &str| rpr.and_then(|p| p.child(n));
        let flag = |n: &str| r(n).map(|b| xml::on(b.attr("w:val")));
        let sp = ppr.and_then(|p| p.child("spacing"));
        let ind = ppr.and_then(|p| p.child("ind"));
        let pt = |e: Option<&El>, k: &str| e.and_then(|e| e.num(k)).map(|v| v / 20.0);
        Props {
            size: r("sz")
                .and_then(|s| s.num("w:val"))
                .map(|v| (v / 2.0).clamp(1.0, 200.0)),
            bold: flag("b"),
            italic: flag("i"),
            underline: r("u").map(|u| u.attr("w:val") != Some("none")),
            color: r("color").and_then(|c| xml::hex(c.attr("w:val")?)),
            align: ppr
                .and_then(|p| p.child("jc"))
                .and_then(|j| j.attr("w:val"))
                .map(|v| match v {
                    "center" => Align::Center,
                    "right" | "end" => Align::Right,
                    _ => Align::Left,
                }),
            bidi: ppr
                .and_then(|p| p.child("bidi"))
                .map(|b| xml::on(b.attr("w:val"))),
            rtl: flag("rtl"),
            before: pt(sp, "w:before").map(|v| v.clamp(0.0, 72.0)),
            after: pt(sp, "w:after").map(|v| v.clamp(0.0, 72.0)),
            line: sp
                .filter(|s| matches!(s.attr("w:lineRule"), None | Some("auto")))
                .and_then(|s| s.num("w:line"))
                .map(|v| (v / 240.0).clamp(0.5, 3.0)),
            left: pt(ind, "w:left")
                .or_else(|| pt(ind, "w:start"))
                .map(|v| v.clamp(-72.0, 500.0)),
            first: pt(ind, "w:firstLine")
                .or_else(|| pt(ind, "w:hanging").map(|h| -h))
                .map(|v| v.clamp(-200.0, 200.0)),
        }
    }

    /// `self`, with what it leaves unset taken from `b`.
    fn over(self, b: Props) -> Props {
        Props {
            size: self.size.or(b.size),
            bold: self.bold.or(b.bold),
            italic: self.italic.or(b.italic),
            underline: self.underline.or(b.underline),
            color: self.color.or(b.color),
            align: self.align.or(b.align),
            bidi: self.bidi.or(b.bidi),
            rtl: self.rtl.or(b.rtl),
            before: self.before.or(b.before),
            after: self.after.or(b.after),
            line: self.line.or(b.line),
            left: self.left.or(b.left),
            first: self.first.or(b.first),
        }
    }
}

/// styles.xml: paragraph / character styles (with `basedOn`) and the document defaults.
#[derive(Default)]
struct Styles {
    /// styleId -> (basedOn, own formatting).
    map: HashMap<String, (Option<String>, Props)>,
    /// The paragraph style of a paragraph without `pStyle`.
    default_para: Option<String>,
    /// docDefaults (or, without styles.xml, our own).
    defaults: Props,
}

impl Styles {
    fn read(root: Option<&El>) -> Self {
        let Some(st) = root.and_then(|r| r.child("styles")) else {
            return Styles {
                defaults: Props {
                    size: Some(BASE_SIZE),
                    after: Some(6.0),
                    ..Props::default()
                },
                ..Styles::default()
            };
        };
        let dd = st.child("docDefaults");
        // Word's own defaults: 10 pt, no spacing
        let defaults = Props::read(
            dd.and_then(|d| d.at(&["pPrDefault", "pPr"])),
            dd.and_then(|d| d.at(&["rPrDefault", "rPr"])),
        )
        .over(Props {
            size: Some(10.0),
            after: Some(0.0),
            ..Props::default()
        });
        let mut out = Styles {
            defaults,
            ..Styles::default()
        };
        for e in st.els().filter(|e| e.name == "style") {
            let Some(id) = e.attr("w:styleId") else {
                continue;
            };
            if e.attr("w:type") == Some("paragraph")
                && matches!(e.attr("w:default"), Some("1" | "true" | "on"))
            {
                out.default_para = Some(id.to_owned());
            }
            let based = e
                .child("basedOn")
                .and_then(|b| b.attr("w:val"))
                .map(str::to_owned);
            let props = Props::read(e.child("pPr"), e.child("rPr"));
            out.map.insert(id.to_owned(), (based, props));
        }
        out
    }

    /// Style `id` over its `basedOn` chain (at most 16 deep, so cycles end); None if unknown.
    fn get(&self, id: &str) -> Option<Props> {
        let mut cur = self.map.get(id)?;
        let mut out = cur.1;
        for _ in 0..16 {
            match cur.0.as_deref().and_then(|b| self.map.get(b)) {
                Some(next) => {
                    out = out.over(next.1);
                    cur = next;
                }
                None => break,
            }
        }
        Some(out)
    }
}

/// Built-in look of well-known paragraph styles a document uses without defining them.
fn known_style(id: &str) -> Props {
    let (size, bold, italic) = match id.to_ascii_lowercase().as_str() {
        "title" => (26.0, false, false),
        "subtitle" => (15.0, false, true),
        "heading1" => (16.0, true, false),
        "heading2" => (13.0, true, false),
        "quote" | "intensequote" => {
            return Props {
                italic: Some(true),
                ..Props::default()
            };
        }
        s if s.starts_with("heading") => (12.0, true, false),
        _ => return Props::default(),
    };
    Props {
        size: Some(size),
        bold: Some(bold),
        italic: Some(italic),
        ..Props::default()
    }
}

const HEBREW: [char; 22] = [
    'א', 'ב', 'ג', 'ד', 'ה', 'ו', 'ז', 'ח', 'ט', 'י', 'כ', 'ל', 'מ', 'נ', 'ס', 'ע', 'פ', 'צ', 'ק',
    'ר', 'ש', 'ת',
];

/// 1..=999 in Hebrew numerals: letters worth 1-9, 10-90 and 100-400, added up.
fn hebrew_numeral(n: usize) -> String {
    let mut s = "ת".repeat(n / 400);
    let (hundreds, rest) = (n % 400 / 100, n % 100);
    // 15 and 16 are written 9 + 6 and 9 + 7
    let (tens, units) = match rest {
        15 | 16 => (0, rest - 9),
        _ => (rest / 10, rest % 10),
    };
    s.extend(hundreds.checked_sub(1).map(|i| HEBREW[18 + i]));
    s.extend(tens.checked_sub(1).map(|i| HEBREW[9 + i]));
    s.extend(matches!(rest, 15 | 16).then_some('ט'));
    s.extend(units.checked_sub(1).map(|i| HEBREW[i]));
    s
}

/// `n` in Word number format `fmt`.
fn number(n: u32, fmt: &str) -> String {
    let letter = |alphabet: &[char]| {
        // Word repeats the letter (aa, bbb ...); capped so a label stays short
        let n = n.clamp(1, 780) as usize - 1;
        let ch = alphabet[n % alphabet.len()];
        ch.to_string().repeat(n / alphabet.len() + 1)
    };
    let roman = || {
        let mut n = n.min(3999);
        let mut s = String::new();
        for (v, r) in [
            (1000, "m"),
            (900, "cm"),
            (500, "d"),
            (400, "cd"),
            (100, "c"),
            (90, "xc"),
            (50, "l"),
            (40, "xl"),
            (10, "x"),
            (9, "ix"),
            (5, "v"),
            (4, "iv"),
            (1, "i"),
        ] {
            while n >= v {
                s += r;
                n -= v;
            }
        }
        s
    };
    match fmt {
        "lowerLetter" => letter(&('a'..='z').collect::<Vec<_>>()),
        "upperLetter" => letter(&('A'..='Z').collect::<Vec<_>>()),
        // numerals (10 = yod, 11 = yod alef) and plain alphabet (11 = kaf)
        "hebrew1" if (1..1000).contains(&n) => hebrew_numeral(n as usize),
        "hebrew2" => letter(&HEBREW),
        "lowerRoman" => roman(),
        "upperRoman" => roman().to_uppercase(),
        _ => n.to_string(),
    }
}

#[derive(Default)]
struct Field {
    depth: u32,
    code: String,
    /// After `separate`: true = skip the cached result.
    result: Option<bool>,
}

/// The placeholder for a field code, if it is one we fill in.
fn field_mark(code: &str) -> Option<char> {
    match code
        .split_whitespace()
        .next()?
        .to_ascii_uppercase()
        .as_str()
    {
        "PAGE" => Some(PAGE),
        "NUMPAGES" | "SECTIONPAGES" => Some(PAGES),
        _ => None,
    }
}

pub fn open(path: &str) -> Result<Doc, String> {
    let mut zip = xml::open_zip(path)?;
    let x = xml::part(&mut zip, "word/document.xml")?.ok_or("not a Word document")?;
    let root = xml::parse(&x)?;
    drop(x);
    let body = root.find("body").ok_or("the document has no body")?;
    let rels = xml::rels(&mut zip, "word/_rels/document.xml.rels", "word")?;
    let mut images = Images::default();
    let theme = rels
        .iter()
        .find(|(_, t)| t.contains("theme/"))
        .and_then(|(_, t)| xml::part(&mut zip, t).ok().flatten())
        .and_then(|x| xml::parse(&x).ok())
        .map_or_else(crate::color::Theme::default, |r| {
            crate::color::Theme::from_xml(&r)
        });
    let styles_xml = xml::part(&mut zip, "word/styles.xml")
        .ok()
        .flatten()
        .and_then(|x| xml::parse(&x).ok());
    let lists = Lists::read(&mut zip, styles_xml.as_ref());
    let styles = Styles::read(styles_xml.as_ref());
    drop(styles_xml);
    let mut cx = Ctx {
        lists,
        styles,
        table_style: Props::default(),
        zip: &mut zip,
        rels,
        images: &mut images,
        theme,
        field: None,
    };
    // page size and margins (twips) from the last section; Letter with 1" margins otherwise
    let sect = body.child("sectPr");
    let tw = |path: &[&str], key: &str, def: f32| {
        sect.and_then(|s| s.at(path))
            .and_then(|e| e.num(key))
            .map_or(def, |v| v / 20.0)
    };
    let (pw, ph) = (
        tw(&["pgSz"], "w:w", 612.0).clamp(72.0, 4000.0),
        tw(&["pgSz"], "w:h", 792.0).clamp(72.0, 4000.0),
    );
    let m = |k| tw(&["pgMar"], k, 72.0).clamp(0.0, pw / 3.0);
    let mut flow = Flow {
        pages: Vec::new(),
        page: Page::new(pw, ph),
        left: m("w:left"),
        width: pw - m("w:left") - m("w:right"),
        top: m("w:top").min(ph / 3.0),
        bottom: ph - m("w:bottom").min(ph / 3.0),
        y: 0.0,
        next: (0.0, 0.0),
    };
    // headers / footers: laid out once (before the body, which they may push in), repeated
    // per page
    let part = |cx: &Ctx<_>, kind: &str, ty: &str| {
        sect?
            .els()
            .find(|e| e.name == kind && e.attr("w:type").unwrap_or("default") == ty)?
            .attr("r:id")
            .and_then(|id| xml::lookup(&cx.rels, id))
            .map(str::to_owned)
    };
    let title_pg = sect
        .and_then(|s| s.child("titlePg"))
        .is_some_and(|t| xml::on(t.attr("w:val")));
    let head_y = tw(&["pgMar"], "w:header", 36.0).clamp(0.0, ph / 3.0);
    let foot_y = ph - tw(&["pgMar"], "w:footer", 36.0).clamp(0.0, ph / 3.0);
    // a header stays in the top third, a footer in the bottom third
    let head_area = (head_y, ph / 3.0);
    let foot_area = (ph * 2.0 / 3.0, ph);
    let mut hf = |kind: &str, ty: &str, footer: bool| {
        let p = part(&cx, kind, ty)?;
        let (y, area) = match footer {
            true => (foot_y, foot_area),
            false => (head_y, head_area),
        };
        Some(header_footer(&mut cx, &p, &flow, y, footer, area))
    };
    let (head, foot) = (
        hf("headerReference", "default", false),
        hf("footerReference", "default", true),
    );
    let (head1, foot1) = match title_pg {
        true => (
            hf("headerReference", "first", false),
            hf("footerReference", "first", true),
        ),
        false => (None, None),
    };
    // like Word, a tall header / footer moves the body's top / bottom edge (the first-page
    // ones on page 1 only)
    let edges = |h: &Option<(Vec<Item>, f32)>, f: &Option<(Vec<Item>, f32)>| {
        (
            h.as_ref()
                .map_or(flow.top, |e| flow.top.max(e.1).min(ph / 3.0)),
            f.as_ref()
                .map_or(flow.bottom, |e| flow.bottom.min(e.1).max(ph * 2.0 / 3.0)),
        )
    };
    let (top, bottom) = edges(&head, &foot);
    let (top1, bottom1) = if title_pg {
        edges(&head1, &foot1)
    } else {
        (top, bottom)
    };
    flow.next = (top, bottom);
    (flow.top, flow.bottom) = (top1, bottom1);
    let [head, head1, foot, foot1] = [head, head1, foot, foot1].map(|h| h.map(|(i, _)| i));
    flow.y = flow.top;
    blocks(&mut cx, body, &mut flow);
    flow.pages
        .push(std::mem::replace(&mut flow.page, Page::new(pw, ph)));
    // the overlay is shared by every page (one Arc); only the few page-number items are
    // copied per page
    let overlay = |h: Option<Vec<Item>>, f: Option<Vec<Item>>| {
        let (fields, fixed): (Vec<Item>, Vec<Item>) =
            h.into_iter().chain(f).flatten().partition(
                |it| matches!(it, Item::Text { text, .. } if text.contains([PAGE, PAGES])),
            );
        let mut fields = fields;
        fields.truncate(FIELDS_MAX);
        (std::sync::Arc::<[Item]>::from(fixed), fields)
    };
    let rest = overlay(head, foot);
    let first = match title_pg {
        true => overlay(head1, foot1),
        false => rest.clone(),
    };
    let total = flow.pages.len();
    let mut pages = std::mem::take(&mut flow.pages);
    for (i, p) in pages.iter_mut().enumerate() {
        let (shared, fields) = if i == 0 { &first } else { &rest };
        p.shared = Some(shared.clone());
        if !xml::take_items(fields.len()) {
            continue;
        }
        // ponytail: the number replaces a one-box placeholder in place, so a centered /
        // right-aligned "Page 12 of 340" sits a few points off; re-align if it shows
        let numbered = fields.iter().cloned().map(|mut it| {
            if let Item::Text { text, .. } = &mut it {
                *text = text
                    .replace(PAGE, &(i + 1).to_string())
                    .replace(PAGES, &total.to_string());
            }
            it
        });
        p.items.splice(0..0, numbered);
    }
    Ok(Doc { pages, images })
}

/// Most page-number items in a header + footer.
const FIELDS_MAX: usize = 16;
/// Most items in one header or footer.
const HF_MAX: usize = 1_000;

/// Items of header / footer part `path`: from `y` down (header) or ending at `y` (footer),
/// only those starting inside `area` (top, bottom), at most `HF_MAX`; and the edge the body
/// must keep clear of (the header's bottom / the footer's top).
fn header_footer<R: std::io::Read + std::io::Seek>(
    cx: &mut Ctx<R>,
    path: &str,
    body: &Flow,
    y: f32,
    footer: bool,
    area: (f32, f32),
) -> (Vec<Item>, f32) {
    let none = (Vec::new(), y);
    let Ok(Some(x)) = xml::part(cx.zip, path) else {
        return none;
    };
    let Ok(root) = xml::parse(&x) else {
        return none;
    };
    let Some(top) = root.els().next() else {
        return none;
    };
    let (rp, dir) = xml::rels_of(path);
    let own = xml::rels(cx.zip, &rp, &dir).unwrap_or_default();
    let body_rels = std::mem::replace(&mut cx.rels, own);
    let mut f = Flow {
        pages: Vec::new(),
        page: Page::new(body.page.w, body.page.h),
        left: body.left,
        width: body.width,
        top: y,
        bottom: f32::MAX,
        y,
        next: (y, f32::MAX),
    };
    // a field left open by the body must not hide this part's text
    cx.field = None;
    blocks(cx, top, &mut f);
    cx.rels = body_rels;
    cx.field = None;
    let mut items = f.page.items;
    // its height without the last paragraph's spacing
    let tall = (f.y - y - 6.0).max(0.0);
    let edge = if footer { y - tall } else { y + tall };
    if footer {
        // bottom-align at `y`
        let dy = y - f.y + 6.0;
        for it in &mut items {
            it.offset(0.0, dy);
        }
    }
    items.retain(|it| {
        let top = match it {
            Item::Rect { y, .. } | Item::Image { y, .. } => *y,
            // a line's middle: its top (baseline - ascent) depends on the font, and fonts with
            // a small ascent (Helvetica, DejaVu) put `y - size` above the area
            Item::Text { y, size, .. } => y - size * 0.5,
            Item::Poly { pts, .. } | Item::Line { pts, .. } => {
                pts.iter().map(|p| p.1).fold(f32::MAX, f32::min)
            }
        };
        (area.0 - 1.0..area.1).contains(&top)
    });
    items.truncate(HF_MAX);
    (items, edge)
}

struct Flow {
    pages: Vec<Page>,
    page: Page,
    left: f32,
    width: f32,
    top: f32,
    bottom: f32,
    y: f32,
    /// Top and bottom of the pages after this one.
    next: (f32, f32),
}

impl Flow {
    fn new_page(&mut self) {
        let next = Page::new(self.page.w, self.page.h);
        self.pages.push(std::mem::replace(&mut self.page, next));
        (self.top, self.bottom) = self.next;
        self.y = self.top;
    }

    /// Room for `h` more points (a new page unless at the top already).
    fn room(&mut self, h: f32) {
        if self.y + h > self.bottom && self.y > self.top {
            self.new_page();
        }
    }
}

/// Body-level children: paragraphs, tables, content controls.
fn blocks<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, parent: &El, flow: &mut Flow) {
    for e in parent.els() {
        match e.name.as_str() {
            "p" => {
                for b in para(cx, e, flow.width) {
                    if let Block::PageBreak = b {
                        flow.new_page();
                        continue;
                    }
                    let h = b.height();
                    flow.room(h);
                    place(&mut flow.page.items, b, flow.left, flow.y, flow.width);
                    flow.y += h;
                }
            }
            "tbl" => table(cx, e, flow),
            "sdt" | "sdtContent" | "customXml" | "ins" => blocks(cx, e, flow),
            _ => {}
        }
    }
}

/// Draw `b` at (`x`, `y`) in a box `width` wide.
fn place(items: &mut Vec<Item>, b: Block, x: f32, y: f32, width: f32) {
    match b {
        Block::Line(l, align, indent, rtl) => {
            let x = if rtl { x } else { x + indent };
            paint::emit(items, l, x, y, width - indent, align)
        }
        Block::Image(dx, w, h, img) => items.push(Item::Image {
            x: x + dx,
            y,
            w,
            h,
            img,
        }),
        Block::Items(_, its) => items.extend(its.into_iter().map(|mut it| {
            it.offset(x, y);
            it
        })),
        Block::Gap(_) | Block::PageBreak => {}
    }
}

/// Lay out paragraph `p` for a box `width` wide.
fn para<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, p: &El, width: f32) -> Vec<Block> {
    let ppr = p.child("pPr");
    let style = ppr
        .and_then(|s| s.child("pStyle"))
        .and_then(|s| s.attr("w:val"))
        .or(cx.styles.default_para.as_deref())
        .unwrap_or("")
        .to_owned();
    let pp = Props::read(ppr, None)
        .over(cx.styles.get(&style).unwrap_or_else(|| known_style(&style)))
        // like Word, a table style's paragraph settings beat the document defaults only
        .over(cx.table_style)
        .over(cx.styles.defaults);
    let size = pp.size.unwrap_or(BASE_SIZE);
    let base = Run {
        size,
        bold: pp.bold.unwrap_or(false),
        italic: pp.italic.unwrap_or(false),
        underline: pp.underline.unwrap_or(false),
        color: pp.color.unwrap_or(BLACK),
        rtl: pp.rtl.unwrap_or(false),
        ..Run::default()
    };
    let style = style.as_str();
    let bidi = pp.bidi.unwrap_or(false);
    // like Word, "left" / "start" is the leading edge: the right one in a bidi paragraph
    let align = match pp.align.unwrap_or_default() {
        Align::Left if bidi => Align::Right,
        Align::Right if bidi => Align::Left,
        a => a,
    };
    let after = pp.after.unwrap_or(0.0);
    let line = pp.line.unwrap_or(1.0);
    let first = pp.first.unwrap_or(0.0);
    let mut out = Vec::new();
    if ppr.and_then(|s| s.child("pageBreakBefore")).is_some() {
        out.push(Block::PageBreak);
    }
    if let Some(b) = pp.before.filter(|b| *b > 0.0) {
        out.push(Block::Gap(b));
    }
    let mut indent = pp.left.unwrap_or(0.0).min(width * 0.8);
    let mut runs = Vec::new();
    // list: the paragraph's numPr, else its style's; numId 0 = not a list
    let num = ppr.and_then(|s| s.child("numPr"));
    let num_id = num
        .and_then(|n| n.child("numId"))
        .and_then(|n| n.attr("w:val"))
        .or_else(|| cx.lists.style_num.get(style).map(String::as_str))
        .filter(|id| *id != "0")
        .map(str::to_owned);
    if let Some(id) = num_id {
        let lvl = num
            .and_then(|n| n.child("ilvl"))
            .and_then(|l| l.num("w:val"))
            .unwrap_or(0.0)
            .clamp(0.0, 8.0) as usize;
        indent += 18.0 * lvl as f32;
        let mut text = cx.lists.label(&id, lvl) + " ";
        if bidi || paint::has_rtl(&text) {
            text.push(paint::LABEL_END);
        }
        runs.push(Run {
            text,
            size,
            ..Run::default()
        });
    }
    let labelled = !runs.is_empty();
    let mut segs = Vec::new();
    collect(cx, p, &base, &mut runs, &mut segs);
    // a list label takes the size / color of the item's text, and wrapped lines hang under
    // the text, not under the label
    let mut hang = 0.0;
    if labelled {
        let first = segs.iter().skip(1).find_map(|s| match s {
            Seg::Runs(r) => r.first(),
            _ => None,
        });
        let (fs, fc) = first.map_or((size, BLACK), |f| (f.size, f.color));
        if let Some(Seg::Runs(l)) = segs.first_mut()
            && let Some(label) = l.first_mut()
        {
            label.size = fs;
            label.color = fc;
            hang = paint::text_width(&label.text, fs, false);
        }
    }
    let full = width;
    let width = (width - indent - hang - first.max(0.0)).max(10.0);
    // pictures ignore `align`, but start at the leading edge
    let pic_x = |w: f32| match bidi && align == Align::Right {
        true => (full - w).max(0.0),
        false => 0.0,
    };
    let flush = |runs: &mut Vec<Run>, out: &mut Vec<Block>, force: bool| {
        if !runs.is_empty() || force {
            for mut l in paint::wrap(runs, width, size, bidi) {
                let started = out.iter().any(|b| matches!(b, Block::Line(..)));
                l.height *= line;
                out.push(Block::Line(
                    l,
                    align,
                    indent + if started { hang } else { first },
                    bidi,
                ));
            }
            runs.clear();
        }
    };
    for s in segs {
        match s {
            Seg::Runs(mut r) => {
                runs.append(&mut r);
            }
            Seg::Image(w, h, img) => {
                flush(&mut runs, &mut out, false);
                let k = (width / w).min(1.0);
                out.push(Block::Image(pic_x(w * k), w * k, h * k, img));
            }
            Seg::Chart(w, h, target) => {
                flush(&mut runs, &mut out, false);
                let k = (width / w).min(1.0);
                let r = (pic_x(w * k), 0.0, w * k, h * k);
                let items = crate::chart::draw(cx.zip, &target, r, &cx.theme);
                out.push(Block::Items(h * k, items));
            }
            Seg::PageBreak => {
                flush(&mut runs, &mut out, false);
                out.push(Block::PageBreak);
            }
        }
    }
    // an empty paragraph still takes a line
    let empty = out.iter().all(|b| matches!(b, Block::PageBreak));
    flush(&mut runs, &mut out, empty);
    out.push(Block::Gap(after));
    out
}

enum Seg {
    Runs(Vec<Run>),
    Image(f32, f32, usize),
    /// A chart part, `w` x `h`: drawn when the paragraph width is known.
    Chart(f32, f32, String),
    PageBreak,
}

/// Runs of `el` in order, following hyperlinks / inserted text / fields.
fn collect<R: std::io::Read + std::io::Seek>(
    cx: &mut Ctx<R>,
    el: &El,
    base: &Run,
    pre: &mut Vec<Run>,
    segs: &mut Vec<Seg>,
) {
    if !pre.is_empty() {
        segs.push(Seg::Runs(std::mem::take(pre)));
    }
    for e in el.els() {
        match e.name.as_str() {
            "r" => run(cx, e, base, segs),
            "fldSimple" => match e.attr("w:instr").and_then(field_mark) {
                // the field's own result runs are a stale cached value
                Some(mark) => segs.push(Seg::Runs(vec![Run {
                    text: mark.into(),
                    ..base.clone()
                }])),
                None => collect(cx, e, base, pre, segs),
            },
            "hyperlink" | "ins" | "smartTag" | "sdt" | "sdtContent" => {
                collect(cx, e, base, pre, segs)
            }
            _ => {}
        }
    }
}

fn run<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, r: &El, base: &Run, segs: &mut Vec<Seg>) {
    let rpr = r.child("rPr");
    // own formatting over the character style's
    let char_style = rpr
        .and_then(|p| p.child("rStyle"))
        .and_then(|s| cx.styles.get(s.attr("w:val")?))
        .unwrap_or_default();
    let rp = Props::read(None, rpr).over(char_style);
    let style = Run {
        text: String::new(),
        size: rp.size.unwrap_or(base.size),
        bold: rp.bold.unwrap_or(base.bold),
        italic: rp.italic.unwrap_or(base.italic),
        underline: rp.underline.unwrap_or(base.underline),
        color: rp.color.unwrap_or(base.color),
        rtl: rp.rtl.unwrap_or(base.rtl),
    };
    let mut text = String::new();
    let push = |text: &mut String, segs: &mut Vec<Seg>| {
        if !text.is_empty() {
            segs.push(Seg::Runs(vec![Run {
                text: std::mem::take(text),
                ..style.clone()
            }]));
        }
    };
    for e in r.els() {
        // complex fields: begin / code / separate / cached result / end
        if e.name == "fldChar" {
            match e.attr("w:fldCharType") {
                Some("begin") => match &mut cx.field {
                    Some(f) => f.depth += 1,
                    None => cx.field = Some(Field::default()),
                },
                Some("separate") => {
                    if let Some(f) = &mut cx.field
                        && f.depth == 0
                    {
                        let mark = field_mark(&f.code);
                        if let Some(m) = mark {
                            text.push(m);
                        }
                        f.result = Some(mark.is_some());
                    }
                }
                Some("end") => match &mut cx.field {
                    Some(f) if f.depth > 0 => f.depth -= 1,
                    _ => cx.field = None,
                },
                _ => {}
            }
            continue;
        }
        if let Some(f) = &mut cx.field {
            match (e.name.as_str(), f.result) {
                ("instrText", None) if f.depth == 0 => {
                    if f.code.len() < 256 {
                        f.code.push_str(&e.text());
                    }
                    continue;
                }
                // the field code, or a result we replace
                (_, None | Some(true)) => continue,
                _ => {}
            }
        }
        match e.name.as_str() {
            "t" => text.push_str(&e.text()),
            "tab" => text.push_str("    "),
            "cr" => text.push('\n'),
            "br" if e.attr("w:type") == Some("page") => {
                push(&mut text, segs);
                segs.push(Seg::PageBreak);
            }
            "br" => text.push('\n'),
            "drawing" | "pict" => {
                push(&mut text, segs);
                if let Some(seg) = image(cx, e).or_else(|| chart(cx, e)) {
                    segs.push(seg);
                }
            }
            _ => {}
        }
    }
    push(&mut text, segs);
}

fn image<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, d: &El) -> Option<Seg> {
    let id = d
        .find("blip")
        .and_then(|b| b.attr("r:embed"))
        .or_else(|| d.find("imagedata").and_then(|i| i.attr("r:id")))?;
    let ext = d.find("extent");
    let w = ext.and_then(|e| e.num("cx")).map_or(100.0, crate::emu);
    let h = ext.and_then(|e| e.num("cy")).map_or(100.0, crate::emu);
    let target = xml::lookup(&cx.rels, id)?.to_owned();
    let img = cx.images.get(cx.zip, &target)?;
    (w > 0.0 && h > 0.0).then_some(Seg::Image(w, h, img))
}

/// An inline chart (`c:chart r:id`), drawn at its extent.
fn chart<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, d: &El) -> Option<Seg> {
    let id = d.find("chart")?.attr("r:id")?;
    let ext = d.find("extent");
    let w = ext
        .and_then(|e| e.num("cx"))
        .map_or(300.0, crate::emu)
        .clamp(10.0, 2000.0);
    let h = ext
        .and_then(|e| e.num("cy"))
        .map_or(200.0, crate::emu)
        .clamp(10.0, 2000.0);
    let target = xml::lookup(&cx.rels, id)?.to_owned();
    Some(Seg::Chart(w, h, target))
}

fn table<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, t: &El, flow: &mut Flow) {
    let style = t
        .at(&["tblPr", "tblStyle"])
        .and_then(|s| cx.styles.get(s.attr("w:val")?))
        .unwrap_or_default();
    let outer = std::mem::replace(&mut cx.table_style, style);
    table_rows(cx, t, flow);
    cx.table_style = outer;
}

fn table_rows<R: std::io::Read + std::io::Seek>(cx: &mut Ctx<R>, t: &El, flow: &mut Flow) {
    let rows: Vec<&El> = t.els().filter(|e| e.name == "tr").collect();
    let ncols = rows
        .iter()
        .map(|r| r.els().filter(|c| c.name == "tc").map(span).sum::<usize>())
        .max()
        .unwrap_or(0)
        .clamp(1, 64);
    let mut cols: Vec<f32> = t
        .child("tblGrid")
        .map(|g| {
            g.els()
                .filter(|c| c.name == "gridCol")
                .map(|c| c.num("w:w").unwrap_or(0.0) / 20.0)
                .collect()
        })
        .unwrap_or_default();
    cols.resize(ncols, 0.0);
    let known: f32 = cols.iter().sum();
    if known <= 1.0 || cols.contains(&0.0) {
        cols = vec![flow.width / ncols as f32; ncols];
    } else if known > flow.width {
        cols.iter_mut().for_each(|c| *c *= flow.width / known);
    }
    // Word's cell margins: 0.075" left / right, none top / bottom
    let tpr = t.child("tblPr");
    let mar = |k: &str, def: f32| {
        tpr.and_then(|p| p.at(&["tblCellMar", k]))
            .and_then(|e| e.num("w:w"))
            .map_or(def, |v| (v / 20.0).clamp(0.0, 36.0))
    };
    let (px, py) = (mar("left", 5.4), mar("top", 0.0));
    let total: f32 = cols.iter().sum();
    // the table's distance from its leading edge (`bidiVisual`: the right one)
    let lead = match tpr
        .and_then(|p| p.child("jc"))
        .and_then(|j| j.attr("w:val"))
    {
        Some("center") => (flow.width - total) / 2.0,
        Some("right" | "end") => flow.width - total,
        _ => tpr
            .and_then(|p| p.child("tblInd"))
            .and_then(|e| e.num("w:w"))
            .map_or(0.0, |v| v / 20.0)
            .clamp(-72.0, (flow.width - total).max(0.0)),
    };
    let bidi = tpr
        .and_then(|p| p.child("bidiVisual"))
        .is_some_and(|b| xml::on(b.attr("w:val")));
    for r in rows {
        let mut cells = Vec::new();
        let mut col = 0;
        for c in r.els().filter(|c| c.name == "tc") {
            if col >= ncols {
                break;
            }
            let n = span(c).min(ncols - col);
            let w: f32 = cols[col..col + n].iter().sum();
            let inner = (w - 2.0 * px).max(10.0);
            let mut bl = Vec::new();
            cell_paras(cx, c, inner, &mut bl);
            let h: f32 = bl.iter().map(Block::height).sum();
            let fill = c
                .at(&["tcPr", "shd"])
                .and_then(|s| xml::hex(s.attr("w:fill")?));
            let before = lead + cols[..col].iter().sum::<f32>();
            let x = flow.left
                + match bidi {
                    true => flow.width - before - w,
                    false => before,
                };
            cells.push((x, w, bl, h, fill));
            col += n;
        }
        let rh = cells.iter().map(|c| c.3).fold(0.0f32, f32::max) + 2.0 * py + 1.0;
        flow.room(rh);
        let y = flow.y;
        let items = &mut flow.page.items;
        for (x, w, bl, _, fill) in cells {
            if let Some(color) = fill {
                items.push(Item::Rect {
                    x,
                    y,
                    w,
                    h: rh,
                    color,
                });
            }
            frame(items, x, y, w, rh);
            let mut cy = y + py + 0.5;
            for b in bl {
                let h = b.height();
                place(items, b, x + px, cy, w - 2.0 * px);
                cy += h;
            }
        }
        // ponytail: a row taller than a page is clipped at the page bottom, never split
        flow.y += rh;
    }
    flow.y += 6.0;
}

fn span(c: &El) -> usize {
    c.at(&["tcPr", "gridSpan"])
        .and_then(|g| g.num("w:val"))
        .map_or(1, |v| v.clamp(1.0, 64.0) as usize)
}

/// Paragraphs of a cell (nested tables flattened to their paragraphs).
fn cell_paras<R: std::io::Read + std::io::Seek>(
    cx: &mut Ctx<R>,
    c: &El,
    width: f32,
    out: &mut Vec<Block>,
) {
    for e in c.els() {
        match e.name.as_str() {
            "p" => out.extend(
                para(cx, e, width)
                    .into_iter()
                    .filter(|b| !matches!(b, Block::PageBreak)),
            ),
            "tbl" | "tr" | "tc" | "sdt" | "sdtContent" => cell_paras(cx, e, width, out),
            _ => {}
        }
    }
    if let Some(Block::Gap(_)) = out.last() {
        out.pop();
    }
}

/// A thin grey cell border.
pub fn frame(items: &mut Vec<Item>, x: f32, y: f32, w: f32, h: f32) {
    for (x, y, w, h) in [
        (x, y, w, 0.5),
        (x, y + h, w, 0.5),
        (x, y, 0.5, h),
        (x + w, y, 0.5, h + 0.5),
    ] {
        items.push(Item::Rect {
            x,
            y,
            w,
            h,
            color: GRID,
        });
    }
}

#[cfg(test)]
mod number_tests {
    use super::number;

    #[test]
    fn hebrew_numbers() {
        for (n, want) in [
            (1, "א"),
            (10, "י"),
            (11, "יא"),
            (15, "טו"),
            (16, "טז"),
            (20, "כ"),
            (100, "ק"),
            (116, "קטז"),
            (392, "שצב"),
            (400, "ת"),
            (999, "תתקצט"),
            (1000, "1000"),
        ] {
            assert_eq!(number(n, "hebrew1"), want, "{n}");
        }
        for (n, want) in [(10, "י"), (11, "כ"), (22, "ת"), (23, "אא")] {
            assert_eq!(number(n, "hebrew2"), want, "{n}");
        }
        assert_eq!(number(27, "lowerLetter"), "aa");
        assert_eq!(number(26, "upperLetter"), "Z");
    }
}
