//! PowerPoint (.pptx): one page per slide, text boxes / shapes / pictures / tables / charts /
//! SmartArt at their positions (placeholders take theirs from the slide layout or master).
//! Colors: sRGB and theme colors (the master's theme and color map, lumMod / lumOff / tint /
//! shade), shape style references, backgrounds inherited slide -> layout -> master.
//! Text styles inherit master txStyles -> master / layout placeholder -> shape lstStyle ->
//! paragraph (size, bold, italic, color, alignment, margins, bullets, spacing, anchor).
//! ponytail: a gradient shows its first stop; auto-numbered bullets show as "•"; no rotation,
//! common preset shapes only (others drawn as their box).
use crate::color::{self, Theme};
use crate::docx::frame;
use crate::paint::{self, Align, Item, Page, Rgb, Run};
use crate::xml::{self, El};
use crate::{Doc, Images, emu};
use std::collections::HashMap;

type R = std::fs::File;

/// Most slides shown.
const SLIDE_CAP: usize = 5_000;

/// x, y, w, h in points.
type Rect = (f32, f32, f32, f32);

/// Child -> slide coordinates of a group: slide = off + (child - ch_off) * scale.
#[derive(Clone, Copy)]
struct Xf {
    off: (f32, f32),
    ch_off: (f32, f32),
    scale: (f32, f32),
}

const ID: Xf = Xf {
    off: (0.0, 0.0),
    ch_off: (0.0, 0.0),
    scale: (1.0, 1.0),
};

impl Xf {
    fn map(&self, (x, y, w, h): Rect) -> Rect {
        (
            self.off.0 + (x - self.ch_off.0) * self.scale.0,
            self.off.1 + (y - self.ch_off.1) * self.scale.1,
            w * self.scale.0,
            h * self.scale.1,
        )
    }
}

/// A placeholder of a layout or master: what a slide's placeholder of the same idx / type
/// inherits.
#[derive(Clone)]
struct Holder {
    ty: String,
    idx: Option<String>,
    rect: Option<Rect>,
    levels: Levels,
    /// bodyPr `anchor` (t / ctr / b).
    anchor: Option<String>,
}

/// The layout's placeholders, then the master's.
type Holders = Vec<Holder>;

/// Paragraph formatting of one outline level (None: inherited).
#[derive(Clone, Copy, Default)]
struct Lvl {
    size: Option<f32>,
    bold: Option<bool>,
    italic: Option<bool>,
    color: Option<Rgb>,
    align: Option<Align>,
    /// Right-to-left: margin, indent and bullet count from the right.
    rtl: Option<bool>,
    mar_l: Option<f32>,
    indent: Option<f32>,
    /// `buChar` (Some(Some)), `buNone` (Some(None)).
    bullet: Option<Option<char>>,
    /// Space before: points, or (negative) minus a fraction of the line.
    before: Option<f32>,
    /// Line spacing factor.
    line: Option<f32>,
}

type Levels = [Lvl; 9];

impl Lvl {
    /// A `lvlNpPr` / `pPr` element.
    fn read(p: &El, theme: &Theme) -> Lvl {
        let d = p.child("defRPr");
        let flag = |k: &str| d.and_then(|d| d.attr(k)).map(|v| xml::on(Some(v)));
        let pct = |e: &El| {
            e.child("spcPct")
                .and_then(|v| v.num("val"))
                .map(|v| v / 100_000.0)
        };
        Lvl {
            size: d
                .and_then(|d| d.num("sz"))
                .map(|v| (v / 100.0).clamp(1.0, 400.0)),
            bold: flag("b"),
            italic: flag("i"),
            color: d.and_then(|d| color::fill(d, theme)).flatten(),
            align: p.attr("algn").map(|a| match a {
                "ctr" => Align::Center,
                "r" => Align::Right,
                _ => Align::Left,
            }),
            rtl: p.attr("rtl").map(|v| xml::on(Some(v))),
            mar_l: p.num("marL").map(|v| emu(v).clamp(0.0, 1000.0)),
            indent: p.num("indent").map(|v| emu(v).clamp(-500.0, 500.0)),
            bullet: if p.child("buNone").is_some() {
                Some(None)
            } else if let Some(c) = p.child("buChar") {
                let font = p.child("buFont").and_then(|f| f.attr("typeface"));
                Some(
                    c.attr("char")
                        .and_then(|c| c.chars().next())
                        .map(|c| symbol_bullet(c, font)),
                )
            } else if p.child("buAutoNum").is_some() {
                Some(Some('\u{2022}'))
            } else {
                None
            },
            before: p.child("spcBef").and_then(|b| {
                match b.child("spcPts").and_then(|v| v.num("val")) {
                    Some(v) => Some((v / 100.0).clamp(0.0, 200.0)),
                    None => pct(b).map(|f| -f.clamp(0.0, 5.0)),
                }
            }),
            line: p.child("lnSpc").and_then(pct).map(|f| f.clamp(0.3, 3.0)),
        }
    }

    /// `self`, with what it leaves unset taken from `b`.
    fn over(self, b: Lvl) -> Lvl {
        Lvl {
            size: self.size.or(b.size),
            bold: self.bold.or(b.bold),
            italic: self.italic.or(b.italic),
            color: self.color.or(b.color),
            align: self.align.or(b.align),
            rtl: self.rtl.or(b.rtl),
            mar_l: self.mar_l.or(b.mar_l),
            indent: self.indent.or(b.indent),
            bullet: self.bullet.or(b.bullet),
            before: self.before.or(b.before),
            line: self.line.or(b.line),
        }
    }
}

/// A bullet drawn in a symbol font (Wingdings / Symbol) as the Unicode character it shows.
fn symbol_bullet(c: char, font: Option<&str>) -> char {
    let Some(f) = font.filter(|f| f.starts_with("Wingdings") || *f == "Symbol") else {
        return c;
    };
    // the private-use form (U+F0xx) of a symbol font char is the same char
    let c = match c as u32 {
        u @ 0xF000..=0xF0FF => char::from_u32(u - 0xF000).unwrap_or(c),
        _ => c,
    };
    let wing = f.starts_with("Wingdings");
    match (f, c) {
        ("Symbol", '\u{B7}') => '\u{2022}',
        (_, '\u{A7}') => '\u{25AA}',
        (_, 'n') if wing => '\u{25AA}',
        (_, '\u{D8}') => '\u{27A2}',
        (_, '\u{FC}') => '\u{2713}',
        (_, 'q') if wing => '\u{2751}',
        (_, 'v') if wing => '\u{2756}',
        (_, 'l') if wing => '\u{25CF}',
        (_, '\u{E0}' | '\u{E8}') => '\u{27A2}',
        _ => '\u{2022}',
    }
}

/// The levels of a `lstStyle` / `titleStyle` / ... element.
fn levels(lst: Option<&El>, theme: &Theme) -> Levels {
    std::array::from_fn(|i| {
        lst.and_then(|l| l.child(&format!("lvl{}pPr", i + 1)))
            .map_or_else(Lvl::default, |p| Lvl::read(p, theme))
    })
}

/// The `sp` shapes of a layout / master.
fn sps(root: &Option<El>) -> Vec<&El> {
    root.as_ref()
        .and_then(|r| r.find("spTree"))
        .map(|t| t.els().filter(|e| e.name == "sp").collect())
        .unwrap_or_default()
}

fn over_all(top: &Levels, base: &Levels) -> Levels {
    std::array::from_fn(|i| top[i].over(base[i]))
}

/// What a slide inherits from its layout and master (parsed once per layout).
#[derive(Clone, Default)]
struct Master {
    holders: Holders,
    theme: Theme,
    bg: Option<Rgb>,
}

struct Slide<'a> {
    zip: &'a mut xml::Zip<R>,
    rels: Vec<(String, String)>,
    images: &'a mut Images,
    holders: Holders,
    theme: Theme,
    page: Page,
    /// Inside a SmartArt drawing (one that names another diagram is not followed).
    in_art: bool,
    /// Where an unpositioned shape goes next.
    next_y: f32,
    /// ppt/tableStyles.xml's `tblStyleLst`.
    table_styles: Option<&'a El>,
}

pub fn open(path: &str) -> Result<Doc, String> {
    let mut zip = xml::open_zip(path)?;
    let x = xml::part(&mut zip, "ppt/presentation.xml")?.ok_or("not a PowerPoint file")?;
    let pres = xml::parse(&x)?;
    let sz = pres.find("sldSz");
    let pw = sz
        .and_then(|s| s.num("cx"))
        .map_or(720.0, emu)
        .clamp(36.0, 4000.0);
    let ph = sz
        .and_then(|s| s.num("cy"))
        .map_or(540.0, emu)
        .clamp(36.0, 4000.0);
    let rels = xml::rels(&mut zip, "ppt/_rels/presentation.xml.rels", "ppt")?;
    let slides: Vec<String> = pres
        .find("sldIdLst")
        .map(|l| {
            l.els()
                .filter_map(|s| xml::lookup(&rels, s.attr("r:id")?).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if slides.is_empty() {
        return Err("the presentation has no slides".into());
    }
    let mut images = Images::default();
    let mut pages = Vec::with_capacity(slides.len());
    let mut layouts = HashMap::new();
    let table_styles = xml::part(&mut zip, "ppt/tableStyles.xml")
        .ok()
        .flatten()
        .and_then(|x| xml::parse(&x).ok());
    let table_styles = table_styles.as_ref().and_then(|r| r.child("tblStyleLst"));
    for s in slides.iter().take(SLIDE_CAP) {
        let page = match slide(&mut zip, &mut images, &mut layouts, table_styles, s, pw, ph) {
            Ok(p) => p,
            Err(e) => error_page(pw, ph, &e),
        };
        pages.push(page);
    }
    Ok(Doc { pages, images })
}

fn error_page(pw: f32, ph: f32, e: &str) -> Page {
    let mut p = Page::new(pw, ph);
    p.items.push(Item::Text {
        italic: false,
        underline: false,
        x: 20.0,
        y: 40.0,
        size: 14.0,
        bold: false,
        color: [200, 0, 0],
        text: paint::fit(
            &format!("cannot show this slide: {e}"),
            14.0,
            false,
            pw - 40.0,
        ),
    });
    p
}

fn slide(
    zip: &mut xml::Zip<R>,
    images: &mut Images,
    layouts: &mut HashMap<String, Master>,
    table_styles: Option<&El>,
    path: &str,
    pw: f32,
    ph: f32,
) -> Result<Page, String> {
    let x = xml::part(zip, path)?.ok_or_else(|| format!("{path} is missing"))?;
    let root = xml::parse(&x)?;
    let (rp, dir) = xml::rels_of(path);
    let rels = xml::rels(zip, &rp, &dir)?;
    // placeholder positions: the layout's win over the master's
    let layout = rels
        .iter()
        .find(|(_, t)| t.contains("slideLayouts/"))
        .map(|(_, t)| t.clone())
        .unwrap_or_default();
    // each layout (and its master) is parsed once per document
    if !layouts.contains_key(&layout) {
        let m = if layout.is_empty() {
            Master::default()
        } else {
            master(zip, &layout)?
        };
        layouts.insert(layout.clone(), m);
    }
    let m = layouts[&layout].clone();
    let bg = bg_of(&root, &m.theme).or(m.bg);
    let mut s = Slide {
        zip,
        rels,
        images,
        holders: m.holders,
        theme: m.theme,
        page: Page::new(pw, ph),
        in_art: false,
        next_y: ph * 0.05,
        table_styles,
    };
    if let Some(c) = bg {
        s.page.items.push(Item::Rect {
            x: 0.0,
            y: 0.0,
            w: pw,
            h: ph,
            color: c,
        });
    }
    if let Some(tree) = root.find("spTree") {
        shapes(&mut s, tree, ID);
    }
    Ok(s.page)
}

/// Layout + master: placeholder positions (the layout's first), the master's theme, and the
/// first background found (layout, then master).
fn master(zip: &mut xml::Zip<R>, layout: &str) -> Result<Master, String> {
    let parse = |zip: &mut xml::Zip<R>, p: &str| -> Result<Option<El>, String> {
        xml::part(zip, p)?.map(|x| xml::parse(&x)).transpose()
    };
    let lroot = parse(zip, layout)?;
    let (lrp, ldir) = xml::rels_of(layout);
    let lrels = xml::rels(zip, &lrp, &ldir)?;
    let mpath = lrels
        .iter()
        .find(|(_, t)| t.contains("slideMasters/"))
        .map(|(_, t)| t.clone());
    let mroot = match &mpath {
        Some(p) => parse(zip, p)?,
        None => None,
    };
    let mut theme = Theme::default();
    if let Some(p) = &mpath {
        let (mrp, mdir) = xml::rels_of(p);
        let mrels = xml::rels(zip, &mrp, &mdir)?;
        if let Some((_, t)) = mrels.iter().find(|(_, t)| t.contains("theme/"))
            && let Some(troot) = parse(zip, t)?
        {
            theme = Theme::from_xml(&troot);
        }
    }
    let theme = theme.with_map(mroot.as_ref().and_then(|m| m.find("clrMap")));
    let tx = mroot.as_ref().and_then(|m| m.find("txStyles"));
    // a layout placeholder inherits from the master's of its type, a master's from txStyles
    let holder = |sp: &El, base: Option<&Holder>| -> Option<Holder> {
        let (ty, idx) = ph(sp)?;
        let body = sp.child("txBody");
        let inherited = match base {
            Some(b) => b.levels,
            None => levels(
                tx.and_then(|t| {
                    t.child(match ty.as_str() {
                        t if is_title(t) => "titleStyle",
                        "body" | "subTitle" | "obj" => "bodyStyle",
                        _ => "otherStyle",
                    })
                }),
                &theme,
            ),
        };
        Some(Holder {
            rect: xfrm(sp.child("spPr")).or(base.and_then(|b| b.rect)),
            levels: over_all(
                &levels(body.and_then(|b| b.child("lstStyle")), &theme),
                &inherited,
            ),
            anchor: body
                .and_then(|b| b.child("bodyPr"))
                .and_then(|p| p.attr("anchor"))
                .map(str::to_owned)
                .or_else(|| base.and_then(|b| b.anchor.clone())),
            ty,
            idx,
        })
    };
    let masters: Holders = sps(&mroot)
        .into_iter()
        .filter_map(|sp| holder(sp, None))
        .collect();
    let mut holders: Holders = sps(&lroot)
        .into_iter()
        .filter_map(|sp| {
            let (ty, _) = ph(sp)?;
            let base = masters
                .iter()
                .find(|m| m.ty == ty || is_title(&m.ty) && is_title(&ty));
            holder(sp, base)
        })
        .collect();
    holders.extend(masters);
    let bg = lroot.iter().chain(&mroot).find_map(|r| bg_of(r, &theme));
    Ok(Master { holders, theme, bg })
}

/// A slide / layout / master background color (`bgPr` fill or `bgRef` color).
fn bg_of(root: &El, theme: &Theme) -> Option<Rgb> {
    let bg = root.find("cSld")?.child("bg")?;
    if let Some(p) = bg.child("bgPr") {
        return color::fill(p, theme).flatten();
    }
    color::child(bg.child("bgRef")?, theme)
}

/// Placeholder type (default "body") and idx of a shape.
fn ph(sp: &El) -> Option<(String, Option<String>)> {
    let p = sp.at(&["nvSpPr", "nvPr", "ph"])?;
    Some((
        p.attr("type").unwrap_or("body").to_owned(),
        p.attr("idx").map(str::to_owned),
    ))
}

fn xfrm(parent: Option<&El>) -> Option<Rect> {
    let x = parent?.child("xfrm")?;
    let off = x.child("off")?;
    let ext = x.child("ext")?;
    Some((
        emu(off.num("x")?),
        emu(off.num("y")?),
        emu(ext.num("cx")?),
        emu(ext.num("cy")?),
    ))
}

fn is_title(t: &str) -> bool {
    matches!(t, "title" | "ctrTitle")
}

fn shapes(s: &mut Slide, tree: &El, xf: Xf) {
    for e in tree.els() {
        match e.name.as_str() {
            "sp" | "cxnSp" => shape(s, e, xf),
            "pic" => pic(s, e, xf),
            "graphicFrame" => graphic_frame(s, e, xf),
            "grpSp" => {
                let g = e.at(&["grpSpPr", "xfrm"]);
                let pt = |el: Option<&El>, a: &str, b: &str| {
                    el.and_then(|o| Some((emu(o.num(a)?), emu(o.num(b)?))))
                };
                let inner = match (
                    pt(g.and_then(|g| g.child("off")), "x", "y"),
                    pt(g.and_then(|g| g.child("ext")), "cx", "cy"),
                    pt(g.and_then(|g| g.child("chOff")), "x", "y"),
                    pt(g.and_then(|g| g.child("chExt")), "cx", "cy"),
                ) {
                    (Some(off), Some(ext), Some(ch_off), Some(ch_ext)) => {
                        let k = |a: f32, b: f32| if b > 0.0 { a / b } else { 1.0 };
                        let (x, y, w, h) = xf.map((off.0, off.1, ext.0, ext.1));
                        Xf {
                            off: (x, y),
                            ch_off,
                            scale: (k(w, ch_ext.0), k(h, ch_ext.1)),
                        }
                    }
                    _ => xf,
                };
                shapes(s, e, inner);
            }
            "AlternateContent" => {
                if let Some(f) = e.child("Fallback") {
                    shapes(s, f, xf);
                }
            }
            _ => {}
        }
    }
}

/// Where a shape goes: its own xfrm, else its placeholder's, else stacked down the slide.
fn place(s: &mut Slide, sp: &El, xf: Xf) -> Rect {
    if let Some(r) = xfrm(sp.child("spPr")) {
        return xf.map(r);
    }
    if let Some(r) = holder_of(&s.holders, sp).and_then(|h| h.rect) {
        return r;
    }
    let (pw, ph) = (s.page.w, s.page.h);
    let r = (pw * 0.05, s.next_y, pw * 0.9, ph * 0.2);
    s.next_y = (s.next_y + ph * 0.2).min(ph * 0.8);
    r
}

/// The layout / master placeholder a slide shape inherits from: same idx, else same type.
fn holder_of<'h>(holders: &'h [Holder], sp: &El) -> Option<&'h Holder> {
    let (ty, idx) = ph(sp)?;
    holders
        .iter()
        .find(|h| idx.is_some() && h.idx == idx)
        .or_else(|| {
            holders
                .iter()
                .find(|h| h.ty == ty || is_title(&h.ty) && is_title(&ty))
        })
}

/// The outline of preset shape `geom` in box `r` (a rectangle for the unknown ones).
fn outline(geom: &str, (x, y, w, h): Rect) -> Vec<(f32, f32)> {
    let p = |fx: f32, fy: f32| (x + w * fx, y + h * fy);
    match geom {
        "ellipse" | "flowChartConnector" | "donut" => (0..64)
            .map(|k| {
                let a = std::f32::consts::TAU * k as f32 / 64.0;
                p(0.5 + 0.5 * a.cos(), 0.5 + 0.5 * a.sin())
            })
            .collect(),
        "triangle" => vec![p(0.5, 0.0), p(1.0, 1.0), p(0.0, 1.0)],
        "diamond" | "flowChartDecision" => vec![p(0.5, 0.0), p(1.0, 0.5), p(0.5, 1.0), p(0.0, 0.5)],
        "rightArrow" => vec![
            p(0.0, 0.25),
            p(0.6, 0.25),
            p(0.6, 0.0),
            p(1.0, 0.5),
            p(0.6, 1.0),
            p(0.6, 0.75),
            p(0.0, 0.75),
        ],
        "chevron" => {
            let k = (h / 2.0 / w.max(1e-3)).min(0.5);
            vec![
                p(0.0, 0.0),
                p(1.0 - k, 0.0),
                p(1.0, 0.5),
                p(1.0 - k, 1.0),
                p(0.0, 1.0),
                p(k, 0.5),
            ]
        }
        "homePlate" => {
            let k = (h / 2.0 / w.max(1e-3)).min(0.5);
            vec![
                p(0.0, 0.0),
                p(1.0 - k, 0.0),
                p(1.0, 0.5),
                p(1.0 - k, 1.0),
                p(0.0, 1.0),
            ]
        }
        "hexagon" => vec![
            p(0.25, 0.0),
            p(0.75, 0.0),
            p(1.0, 0.5),
            p(0.75, 1.0),
            p(0.25, 1.0),
            p(0.0, 0.5),
        ],
        "pentagon" => vec![
            p(0.5, 0.0),
            p(1.0, 0.38),
            p(0.81, 1.0),
            p(0.19, 1.0),
            p(0.0, 0.38),
        ],
        // ponytail: roundRect and other presets drawn as their box
        _ => vec![p(0.0, 0.0), p(1.0, 0.0), p(1.0, 1.0), p(0.0, 1.0)],
    }
}

/// The polyline of a connector / line preset in box `r` (flipped), None for other presets.
/// ponytail: no arrowheads; elbows at the default 50%.
fn connector(geom: &str, (x, y, w, h): Rect, (fh, fv): (bool, bool)) -> Option<Vec<(f32, f32)>> {
    let rel: &[(f32, f32)] = match geom {
        "line" | "straightConnector1" => &[(0.0, 0.0), (1.0, 1.0)],
        "bentConnector2" => &[(0.0, 0.0), (1.0, 0.0), (1.0, 1.0)],
        "bentConnector3" | "bentConnector4" | "bentConnector5" | "curvedConnector2"
        | "curvedConnector3" | "curvedConnector4" | "curvedConnector5" => {
            &[(0.0, 0.0), (0.5, 0.0), (0.5, 1.0), (1.0, 1.0)]
        }
        _ => return None,
    };
    let f = |v: f32, flip: bool| if flip { 1.0 - v } else { v };
    Some(
        rel.iter()
            .map(|&(px, py)| (x + w * f(px, fh), y + h * f(py, fv)))
            .collect(),
    )
}

/// Most guides / points read from one custom geometry.
const GEOM_MAX: usize = 4_096;

/// A drawn path: points, filled, closed.
type Path = (Vec<(f32, f32)>, bool, bool);

/// The paths of a `custGeom` (guides of the `*/ +- +/ val` kinds; beziers and arcs flattened)
/// mapped into box `r`, mirrored by `flip` (flipH, flipV); `ext` is the shape's size in EMU,
/// the space guides and path coordinates without their own size are in. At most `GEOM_MAX`
/// guides and about `GEOM_MAX` / 8 path commands.
fn custom(g: &El, (x, y, w, h): Rect, ext: Option<&El>, (fh, fv): (bool, bool)) -> Vec<Path> {
    let sw = ext
        .and_then(|e| e.num("cx"))
        .unwrap_or(w * 12_700.0)
        .max(1.0);
    let sh = ext
        .and_then(|e| e.num("cy"))
        .unwrap_or(h * 12_700.0)
        .max(1.0);
    let mut vars: HashMap<String, f32> = HashMap::new();
    let val = |vars: &HashMap<String, f32>, t: &str| -> f32 {
        t.parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .unwrap_or_else(|| match t {
                "w" | "r" => sw,
                "h" | "b" => sh,
                "wd2" | "hc" => sw / 2.0,
                "hd2" | "vc" => sh / 2.0,
                "ss" => sw.min(sh),
                _ => vars.get(t).copied().unwrap_or(0.0),
            })
    };
    for gd in g
        .child("gdLst")
        .into_iter()
        .flat_map(El::els)
        .take(GEOM_MAX)
    {
        let (Some(name), Some(f)) = (gd.attr("name"), gd.attr("fmla")) else {
            continue;
        };
        let t: Vec<&str> = f.split_whitespace().collect();
        let a = |i: usize| t.get(i).map_or(0.0, |s| val(&vars, s));
        let v = match t.first().copied() {
            Some("*/") if a(3) != 0.0 => a(1) * a(2) / a(3),
            Some("+-") => a(1) + a(2) - a(3),
            Some("+/") if a(3) != 0.0 => (a(1) + a(2)) / a(3),
            Some("val") => a(1),
            _ => 0.0,
        };
        vars.insert(name.to_owned(), if v.is_finite() { v } else { 0.0 });
    }
    let mut out = Vec::new();
    let mut budget = GEOM_MAX;
    for path in g.child("pathLst").into_iter().flat_map(El::els) {
        let pw = path.num("w").filter(|v| *v > 0.0).unwrap_or(sw);
        let ph = path.num("h").filter(|v| *v > 0.0).unwrap_or(sh);
        let filled = path.attr("fill") != Some("none");
        // path units -> slide points (mirrored inside the box)
        let map = |(px, py): (f32, f32)| {
            let (fx, fy) = (px / pw, py / ph);
            (
                x + w * if fh { 1.0 - fx } else { fx },
                y + h * if fv { 1.0 - fy } else { fy },
            )
        };
        let raw = |e: &El| -> (f32, f32) {
            let get = |k: &str| e.attr(k).map_or(0.0, |v| val(&vars, v));
            (get("x"), get("y"))
        };
        // in path units
        let mut cur: Vec<(f32, f32)> = Vec::new();
        let mut push = |cur: &mut Vec<(f32, f32)>, closed: bool| {
            if cur.len() > 1 {
                let pts = std::mem::take(cur).into_iter().map(map).collect();
                out.push((pts, filled, closed));
            }
            cur.clear();
        };
        for c in path.els() {
            if budget == 0 {
                break;
            }
            let pts: Vec<(f32, f32)> = c.els().filter(|e| e.name == "pt").map(raw).collect();
            let p0 = cur.last().copied().unwrap_or((0.0, 0.0));
            match (c.name.as_str(), pts.as_slice()) {
                ("moveTo", [p]) => {
                    push(&mut cur, false);
                    cur.push(*p);
                }
                ("lnTo", [p]) => cur.push(*p),
                ("arcTo", _) => {
                    // the pen is on the ellipse at stAng; sweep swAng (60000ths of a degree)
                    let get = |k: &str| c.attr(k).map_or(0.0, |v| val(&vars, v));
                    let (wr, hr) = (get("wR"), get("hR"));
                    let rad = |v: f32| (v / 60_000.0).to_radians();
                    let (st, sweep) = (rad(get("stAng")), rad(get("swAng")).clamp(-7.0, 7.0));
                    let (cx, cy) = (p0.0 - wr * st.cos(), p0.1 - hr * st.sin());
                    cur.extend((1..=8).map(|i| {
                        let a = st + sweep * i as f32 / 8.0;
                        (cx + wr * a.cos(), cy + hr * a.sin())
                    }));
                }
                ("quadBezTo", [c1, p]) => {
                    cur.extend((1..=8).map(|i| {
                        let t = i as f32 / 8.0;
                        let u = 1.0 - t;
                        (
                            u * u * p0.0 + 2.0 * u * t * c1.0 + t * t * p.0,
                            u * u * p0.1 + 2.0 * u * t * c1.1 + t * t * p.1,
                        )
                    }));
                }
                ("cubicBezTo", [c1, c2, p]) => {
                    cur.extend((1..=8).map(|i| {
                        let t = i as f32 / 8.0;
                        let u = 1.0 - t;
                        let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
                        (
                            a * p0.0 + b * c1.0 + c * c2.0 + d * p.0,
                            a * p0.1 + b * c1.1 + c * c2.1 + d * p.1,
                        )
                    }));
                }
                ("close", _) => push(&mut cur, true),
                _ => {}
            }
            budget = budget.saturating_sub(8);
        }
        // an unclosed path is still filled (implicitly closed), its outline left open
        push(&mut cur, false);
    }
    out
}

/// A style reference's color (`a:fillRef` / `a:lnRef` / `a:fontRef`); idx 0 = none.
fn style_ref(sp: &El, name: &str, theme: &Theme) -> Option<Rgb> {
    let r = sp.child("style")?.child(name)?;
    if r.attr("idx") == Some("0") {
        return None;
    }
    color::child(r, theme)
}

fn shape(s: &mut Slide, sp: &El, xf: Xf) {
    let r = place(s, sp, xf);
    let pr = sp.child("spPr");
    let geom = pr
        .and_then(|p| p.child("prstGeom"))
        .and_then(|g| g.attr("prst"))
        .unwrap_or("rect");
    let xfrm_el = pr.and_then(|p| p.child("xfrm"));
    let flag = |k: &str| {
        xfrm_el
            .and_then(|x| x.attr(k))
            .is_some_and(|v| xml::on(Some(v)))
    };
    let flip = (flag("flipH"), flag("flipV"));
    // (points, closed); a custom geometry may have several
    let paths: Vec<Path> = match pr.and_then(|p| p.child("custGeom")) {
        Some(g) => custom(g, r, pr.and_then(|p| p.at(&["xfrm", "ext"])), flip),
        None => match connector(geom, r, flip) {
            Some(pts) => vec![(pts, false, false)],
            None => vec![(outline(geom, r), true, true)],
        },
    };
    let fill = match pr.and_then(|p| color::fill(p, &s.theme)) {
        Some(f) => f,
        None => style_ref(sp, "fillRef", &s.theme),
    };
    if let Some(color) = fill {
        for (pts, filled, _) in &paths {
            if *filled && pts.len() > 2 {
                s.page.items.push(Item::Poly {
                    pts: pts.clone(),
                    color,
                });
            }
        }
    }
    let ln = pr.and_then(|p| p.child("ln"));
    let line = match ln.and_then(|l| color::fill(l, &s.theme)) {
        Some(c) => c,
        None => style_ref(sp, "lnRef", &s.theme),
    };
    if let Some(color) = line {
        let width = ln
            .and_then(|l| l.num("w"))
            .map_or(0.75, emu)
            .clamp(0.25, 20.0);
        for (mut pts, _, closed) in paths {
            if pts.len() < 2 {
                continue;
            }
            if closed {
                pts.push(pts[0]);
            }
            s.page.items.push(Item::Line { pts, width, color });
        }
    }
    // SmartArt drawings put the text in its own box
    let tr = sp
        .child("txXfrm")
        .and_then(|t| {
            let off = t.child("off")?;
            let ext = t.child("ext")?;
            Some(xf.map((
                emu(off.num("x")?),
                emu(off.num("y")?),
                emu(ext.num("cx")?),
                emu(ext.num("cy")?),
            )))
        })
        .unwrap_or(r);
    let Some(body) = sp.child("txBody") else {
        return;
    };
    let title = ph(sp).is_some_and(|(t, _)| is_title(&t));
    let hold = holder_of(&s.holders, sp);
    let own = levels(body.child("lstStyle"), &s.theme);
    let lv = match hold {
        Some(h) => over_all(&own, &h.levels),
        None => own,
    };
    let style = Run {
        size: if title { 36.0 } else { 18.0 },
        color: style_ref(sp, "fontRef", &s.theme)
            .or_else(|| s.theme.scheme("tx1"))
            .unwrap_or(paint::BLACK),
        ..Run::default()
    };
    let anchor = hold.and_then(|h| h.anchor.as_deref());
    text_box(&mut s.page.items, body, tr, &style, &s.theme, &lv, anchor);
}

/// Paragraphs of a `txBody` in box `r` (insets, top/middle/bottom anchor, autofit scale
/// applied): `levels` are the inherited outline levels, `base` the size / color when they
/// set none, `anchor` the inherited anchor.
fn text_box(
    items: &mut Vec<Item>,
    body: &El,
    r: Rect,
    base: &Run,
    theme: &Theme,
    levels: &Levels,
    anchor: Option<&str>,
) -> f32 {
    let (x, y, w, h) = r;
    let pr = body.child("bodyPr");
    let ins = |k: &str, d: f32| pr.and_then(|p| p.num(k)).map_or(d, emu);
    let (l, t, rr, b) = (
        ins("lIns", 7.2),
        ins("tIns", 3.6),
        ins("rIns", 7.2),
        ins("bIns", 3.6),
    );
    let scale = pr
        .and_then(|p| p.child("normAutofit"))
        .and_then(|a| a.num("fontScale"))
        .map_or(1.0, |v| (v / 100_000.0).clamp(0.1, 1.0));
    let width = (w - l - rr).max(10.0);
    // (line, align, right-to-left, offset from the leading edge, bullet and its offset, space
    // above)
    type Placed = (
        paint::Line,
        Align,
        bool,
        f32,
        Option<(paint::Line, f32)>,
        f32,
    );
    let mut lines: Vec<Placed> = Vec::new();
    for p in body.els().filter(|e| e.name == "p") {
        let ppr = p.child("pPr");
        let lvl = ppr
            .and_then(|q| q.num("lvl"))
            .map_or(0, |v| v.clamp(0.0, 8.0) as usize);
        let lv = ppr
            .map_or_else(Lvl::default, |q| Lvl::read(q, theme))
            .over(levels[lvl]);
        // unlike Word's, `algn` names the side itself
        let align = lv.align.unwrap_or_default();
        let rtl = lv.rtl.unwrap_or(false);
        let size = lv.size.unwrap_or(base.size) * scale;
        let psize = p
            .child("endParaRPr")
            .and_then(|e| e.num("sz"))
            .map_or(size, |v| (v / 100.0).clamp(1.0, 400.0) * scale);
        let bold = lv.bold.unwrap_or(base.bold);
        let italic = lv.italic.unwrap_or(base.italic);
        let color = lv.color.unwrap_or(base.color);
        let mut runs = Vec::new();
        for e in p.els() {
            match e.name.as_str() {
                "r" | "fld" => {
                    let rp = e.child("rPr");
                    let flag = |k: &str, def: bool| {
                        rp.and_then(|r| r.attr(k)).map_or(def, |v| xml::on(Some(v)))
                    };
                    runs.push(Run {
                        text: e.child("t").map(El::text).unwrap_or_default(),
                        size: rp
                            .and_then(|r| r.num("sz"))
                            .map_or(size, |v| (v / 100.0).clamp(1.0, 400.0) * scale),
                        bold: flag("b", bold),
                        italic: flag("i", italic),
                        underline: rp
                            .and_then(|r| r.attr("u"))
                            .map_or(base.underline, |u| u != "none"),
                        color: rp
                            .and_then(|r| color::fill(r, theme))
                            .flatten()
                            .unwrap_or(color),
                        rtl: false,
                    });
                }
                "br" => runs.push(Run {
                    text: "\n".into(),
                    size,
                    ..base.clone()
                }),
                _ => {}
            }
        }
        let mar = lv.mar_l.unwrap_or(0.0).min(width * 0.8);
        let has_text = runs.iter().any(|r| !r.text.trim().is_empty());
        let bullet = match lv.bullet {
            Some(Some(c)) if has_text => {
                let first = runs.first().map_or(size, |r| r.size);
                let run = Run {
                    text: c.into(),
                    size: first,
                    color: runs.first().map_or(color, |r| r.color),
                    ..Run::default()
                };
                let bx = (mar + lv.indent.unwrap_or(0.0)).max(0.0);
                paint::wrap(&[run], f32::MAX, first, rtl)
                    .into_iter()
                    .next()
                    .map(|l| (l, bx))
            }
            _ => None,
        };
        let factor = lv.line.unwrap_or(1.0);
        let gap = match lv.before {
            _ if lines.is_empty() => 0.0,
            Some(v) if v < 0.0 => -v * psize * 1.2,
            Some(v) => v,
            None => 0.0,
        };
        let mut bullet = bullet;
        let mut gap = gap;
        for (i, mut line) in paint::wrap(&runs, (width - mar).max(10.0), psize, rtl)
            .into_iter()
            .enumerate()
        {
            line.height *= factor;
            // without a bullet the first line takes the (hanging / first-line) indent
            let dx = match (i, &bullet) {
                (0, None) => (mar + lv.indent.unwrap_or(0.0)).max(0.0),
                _ => mar,
            };
            let mut bl = bullet.take();
            if let Some((b, _)) = &mut bl {
                b.ascent = line.ascent;
            }
            lines.push((line, align, rtl, dx, bl, std::mem::take(&mut gap)));
        }
    }
    let total: f32 = lines.iter().map(|l| l.0.height + l.5).sum();
    let mut cy = match pr.and_then(|p| p.attr("anchor")).or(anchor) {
        Some("ctr") => y + (h - total) / 2.0,
        Some("b") => y + h - b - total,
        _ => y + t,
    };
    for (line, align, rtl, dx, bullet, gap) in lines {
        cy += gap;
        let lh = line.height;
        if let Some((bl, bx)) = bullet {
            match rtl {
                true => paint::emit(items, bl, x + l, cy, width - bx, Align::Right),
                false => paint::emit(items, bl, x + l + bx, cy, width - bx, Align::Left),
            }
        }
        let left = if rtl { x + l } else { x + l + dx };
        paint::emit(items, line, left, cy, width - dx, align);
        cy += lh;
    }
    total + t + b
}

fn pic(s: &mut Slide, p: &El, xf: Xf) {
    let r = place(s, p, xf);
    let img = p
        .find("blip")
        .and_then(|b| b.attr("r:embed"))
        .and_then(|id| xml::lookup(&s.rels, id))
        .map(str::to_owned)
        .and_then(|t| s.images.get(s.zip, &t));
    if let Some(img) = img {
        let (x, y, w, h) = r;
        s.page.items.push(Item::Image { x, y, w, h, img });
    }
}

/// A graphic frame: a table, a chart or a SmartArt diagram.
fn graphic_frame(s: &mut Slide, g: &El, xf: Xf) {
    let Some(r) = xfrm(Some(g)).map(|r| xf.map(r)) else {
        return;
    };
    let Some(data) = g.find("graphicData") else {
        return;
    };
    if let Some(tbl) = data.child("tbl") {
        table(s, tbl, r);
    } else if let Some(c) = data.child("chart") {
        if let Some(t) = c
            .attr("r:id")
            .and_then(|id| xml::lookup(&s.rels, id))
            .map(str::to_owned)
        {
            let items = crate::chart::draw(s.zip, &t, r, &s.theme);
            s.page.items.extend(items);
        }
    } else if let Some(ids) = data.child("relIds")
        && !s.in_art
    {
        smart_art(s, ids, r);
    }
}

/// SmartArt: the shapes of its saved drawing part, placed in the frame; without one, the
/// diagram's text as a list.
fn smart_art(s: &mut Slide, ids: &El, r: Rect) {
    let target = |s: &Slide, id: Option<&str>| xml::lookup(&s.rels, id?).map(str::to_owned);
    let data = target(s, ids.attr("r:dm"));
    let data_root = data
        .as_deref()
        .and_then(|p| xml::part(s.zip, p).ok().flatten())
        .and_then(|x| xml::parse(&x).ok());
    // the data part names the drawing (dsp:dataModelExt relId, a slide relationship)
    let drawing = data_root
        .as_ref()
        .and_then(|d| d.find("dataModelExt"))
        .and_then(|e| target(s, e.attr("relId")))
        .and_then(|p| xml::part(s.zip, &p).ok().flatten())
        .and_then(|x| xml::parse(&x).ok());
    if let Some(tree) = drawing.as_ref().and_then(|d| d.find("spTree")) {
        let xf = Xf {
            off: (r.0, r.1),
            ch_off: (0.0, 0.0),
            scale: (1.0, 1.0),
        };
        s.in_art = true;
        shapes(s, tree, xf);
        s.in_art = false;
        return;
    }
    // fallback: the nodes' text, one per line
    let Some(list) = data_root.as_ref().and_then(|d| d.find("ptLst")) else {
        return;
    };
    let mut lines: Vec<String> = Vec::new();
    for pt in list.els().filter(|p| p.name == "pt") {
        if !matches!(pt.attr("type"), None | Some("node")) {
            continue;
        }
        let mut t = String::new();
        if let Some(b) = pt.child("t") {
            for e in b.els().filter(|e| e.name == "p") {
                for run in e.els().filter(|e| e.name == "r") {
                    t.push_str(&run.child("t").map(El::text).unwrap_or_default());
                }
            }
        }
        if !t.trim().is_empty() {
            lines.push(format!("\u{2022} {t}"));
        }
    }
    let base = Run {
        size: 14.0,
        color: s.theme.scheme("tx1").unwrap_or(paint::BLACK),
        ..Run::default()
    };
    let (x, y, w, h) = r;
    frame(&mut s.page.items, x, y, w, h);
    // each line is a paragraph
    let end = match lines.iter().any(|l| paint::has_rtl(l)) {
        true => "\u{2029}\n",
        false => "\n",
    };
    let runs = [Run {
        text: lines.join(end),
        ..base
    }];
    let mut cy = y + 6.0;
    for line in paint::wrap(&runs, (w - 12.0).max(10.0), 14.0, false) {
        let lh = line.height;
        if cy + lh > y + h {
            break;
        }
        paint::emit(&mut s.page.items, line, x + 6.0, cy, w - 12.0, Align::Left);
        cy += lh;
    }
}

/// A table: its cells as a grid of text boxes.
fn table(s: &mut Slide, tbl: &El, (x, y, w, _): Rect) {
    let mut cols: Vec<f32> = tbl
        .child("tblGrid")
        .map(|t| t.els().filter_map(|c| c.num("w").map(emu)).collect())
        .unwrap_or_default();
    let sum: f32 = cols.iter().sum();
    if cols.is_empty() || sum <= 0.0 {
        return;
    }
    cols.iter_mut().for_each(|c| *c *= w / sum);
    // the table style (tableStyles.xml): whole-table / banded-row / header-row fills and the
    // header text; one the file lacks looks like PowerPoint's default (Medium Style 2,
    // accent 1). ponytail: no column bands, first / last column or style borders
    let tpr = tbl.child("tblPr");
    let id = tpr.and_then(|p| p.child("tableStyleId")).map(El::text);
    let styled = id.is_some();
    let def = id.as_deref().and_then(|id| {
        s.table_styles?
            .els()
            .find(|t| t.attr("styleId") == Some(id.trim()))
    });
    let on = |k: &str| {
        tpr.and_then(|p| p.attr(k))
            .is_some_and(|v| xml::on(Some(v)))
    };
    let (first_row, band) = (styled && on("firstRow"), styled && on("bandRow"));
    let accent = s.theme.accent(0);
    let fill_of = |part: &str| {
        let st = def.and_then(|d| d.at(&[part, "tcStyle"]))?;
        match st.child("fill") {
            Some(f) => color::fill(f, &s.theme).flatten(),
            None => color::child(st.child("fillRef")?, &s.theme),
        }
    };
    let (whole, band1, head_fill) = match def {
        Some(_) => (fill_of("wholeTbl"), fill_of("band1H"), fill_of("firstRow")),
        None if styled => (
            Some(color::tint(accent, 0.2)),
            Some(color::tint(accent, 0.4)),
            Some(accent),
        ),
        None => (None, None, None),
    };
    let head_tx = def.and_then(|d| d.at(&["firstRow", "tcTxStyle"]));
    let head_color = match def {
        Some(_) => head_tx.and_then(|t| color::child(t, &s.theme)),
        None => s.theme.scheme("lt1"),
    };
    let head_bold = match def {
        Some(_) => head_tx.and_then(|t| t.attr("b")) == Some("on"),
        None => true,
    };
    let mut cy = y;
    for (ri, tr) in tbl.els().filter(|e| e.name == "tr").enumerate() {
        let rh = tr.num("h").map_or(20.0, emu).max(14.0);
        let head = first_row && ri == 0;
        let body_row = ri.saturating_sub(usize::from(first_row));
        let style_fill = match () {
            _ if head => head_fill.or(whole),
            _ if band && body_row % 2 == 0 => band1.or(whole),
            _ => whole,
        };
        let base = Run {
            size: 18.0,
            bold: head && head_bold,
            color: match head {
                true => head_color.or_else(|| s.theme.scheme("tx1")),
                false => s.theme.scheme("tx1"),
            }
            .unwrap_or(paint::BLACK),
            ..Run::default()
        };
        let cells: Vec<(&El, f32)> = tr
            .els()
            .filter(|e| e.name == "tc")
            .zip(cols.iter().copied())
            .collect();
        // like PowerPoint, a row grows to fit its text
        let no_levels = Levels::default();
        let rh = cells
            .iter()
            .filter_map(|(tc, cw)| {
                let body = tc.child("txBody")?;
                let mut scratch = Vec::new();
                let r = (0.0, 0.0, *cw, rh);
                Some(text_box(
                    &mut scratch,
                    body,
                    r,
                    &base,
                    &s.theme,
                    &no_levels,
                    None,
                ))
            })
            .fold(rh, f32::max);
        let mut cx = x;
        for (tc, cw) in cells {
            let own = tc.child("tcPr").and_then(|p| color::fill(p, &s.theme));
            if let Some(c) = own.unwrap_or(style_fill) {
                s.page.items.push(Item::Rect {
                    x: cx,
                    y: cy,
                    w: cw,
                    h: rh,
                    color: c,
                });
            }
            frame(&mut s.page.items, cx, cy, cw, rh);
            if let Some(body) = tc.child("txBody") {
                text_box(
                    &mut s.page.items,
                    body,
                    (cx, cy, cw, rh),
                    &base,
                    &s.theme,
                    &no_levels,
                    None,
                );
            }
            cx += cw;
        }
        cy += rh;
    }
}

#[cfg(test)]
mod geom_tests {
    use super::*;

    fn geom(x: &str) -> El {
        xml::parse(format!(r#"<a:custGeom xmlns:a="a">{x}</a:custGeom>"#).as_bytes())
            .unwrap()
            .kids
            .into_iter()
            .find_map(|n| match n {
                xml::Node::El(e) => Some(e),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn custom_paths_flip_arc_and_fill_open() {
        // an open triangle path 100 x 100 units in a 100 x 100 pt box
        let g = geom(concat!(
            r#"<a:pathLst><a:path w="100" h="100"><a:moveTo><a:pt x="0" y="0"/></a:moveTo>"#,
            r#"<a:lnTo><a:pt x="100" y="0"/></a:lnTo><a:lnTo><a:pt x="100" y="100"/></a:lnTo></a:path></a:pathLst>"#
        ));
        let p = custom(&g, (0.0, 0.0, 100.0, 100.0), None, (false, false));
        assert_eq!(p.len(), 1);
        assert!(p[0].1 && !p[0].2, "open path still filled, not closed");
        let flipped = custom(&g, (0.0, 0.0, 100.0, 100.0), None, (true, false));
        assert_eq!(flipped[0].0[1], (0.0, 0.0), "flipH mirrors x");
        // a quarter arc of radius 50 from (100, 50) around (50, 50) ends at (50, 100)
        let arc = geom(concat!(
            r#"<a:pathLst><a:path w="100" h="100"><a:moveTo><a:pt x="100" y="50"/></a:moveTo>"#,
            r#"<a:arcTo wR="50" hR="50" stAng="0" swAng="5400000"/><a:close/></a:path></a:pathLst>"#
        ));
        let a = custom(&arc, (0.0, 0.0, 100.0, 100.0), None, (false, false));
        let end = *a[0].0.last().unwrap();
        assert!(
            (end.0 - 50.0).abs() < 0.01 && (end.1 - 100.0).abs() < 0.01,
            "{end:?}"
        );
        assert!(a[0].2, "closed");
    }

    #[test]
    fn symbol_font_bullets_map_to_unicode() {
        assert_eq!(symbol_bullet('\u{A7}', Some("Wingdings")), '\u{25AA}');
        assert_eq!(symbol_bullet('\u{F0FC}', Some("Wingdings")), '\u{2713}');
        assert_eq!(symbol_bullet('\u{B7}', Some("Symbol")), '\u{2022}');
        assert_eq!(symbol_bullet('-', Some("Arial")), '-');
        assert_eq!(symbol_bullet('l', Some("Symbol")), '\u{2022}');
        assert_eq!(symbol_bullet('l', Some("Wingdings")), '\u{25CF}');
        assert_eq!(symbol_bullet('\u{2013}', None), '\u{2013}');
    }
}
