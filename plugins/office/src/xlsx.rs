//! Excel (.xlsx / .xlsm): each sheet becomes pages of up to `ROWS` rows and `MAX_W` points of
//! columns, with column letters, row numbers and grid lines. Long runs of empty rows/columns
//! are collapsed (row/column labels keep the real numbers). Sheets are streamed (quick-xml over
//! the zip entry, capped), shared strings / styles / workbook go through `xml::part`.
//! Number formats: dates, and decimals / thousands / percent / currency text of the format's
//! first section. Hebrew / Arabic cells read and align right to left (a cell's `readingOrder`
//! first), and a `rightToLeft` sheet starts its columns on the right.
//! ponytail: values only (no cell styles, merges); a negative number shows "-" whatever the
//! format's negative section says; scientific / fraction / text formats show the plain number.
use crate::paint::{self, Align, Item, Page};
use crate::xml::{self, El, Zip};
use crate::{Doc, Images};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use std::collections::BTreeSet;
use std::io::{BufReader, Read, Seek};

/// Most cells read per workbook; past it the rest is cut (said on the last page).
const CELL_CAP: usize = 500_000;
/// Most pages per workbook (only (row, column) chunks holding cells become pages).
const PAGE_CAP: usize = 5_000;
/// Longest cell text kept.
const TEXT_CAP: usize = 256;
/// Most sheets read.
const SHEETS_MAX: usize = 1_000;
const ROWS: usize = 50;
const ROW_H: f32 = 16.0;
const HEAD_W: f32 = 44.0;
const TITLE_H: f32 = 22.0;
const MAX_W: f32 = 900.0;
const SIZE: f32 = 10.0;
/// Empty rows/columns shown between used ones before the gap is collapsed.
const GAP: u32 = 3;
const HEAD_BG: [u8; 3] = [232, 232, 232];
const GRID: [u8; 3] = [200, 200, 200];
/// Excel's last row / column (0-based).
const MAX_ROW: u32 = 1_048_575;
const MAX_COL: u32 = 16_383;

/// (row, column, text) of each non-empty cell.
type Cells = Vec<(u32, u32, String)>;

struct Sheet {
    name: String,
    cells: Cells,
    /// Columns run from the right.
    rtl: bool,
}

/// What a sheet's cells need from the rest of the workbook.
struct Book {
    strings: Vec<String>,
    /// Per cell style (`s`): its number format, an index into `fmts`.
    xf_fmt: Vec<u32>,
    fmts: Vec<Fmt>,
    /// Per cell style: the direction mark of its `readingOrder`, if set.
    xf_dir: Vec<Option<char>>,
    is_1904: bool,
}

pub fn open(path: &str) -> Result<Doc, String> {
    let mut zip = xml::open_zip(path)?;
    let wb = xml::part(&mut zip, "xl/workbook.xml")?.ok_or("not an Excel workbook")?;
    let wb = xml::parse(&wb)?;
    let rels = xml::rels(&mut zip, "xl/_rels/workbook.xml.rels", "xl")?;
    let sheets: Vec<(String, Option<String>)> = wb
        .find("sheets")
        .map(|s| {
            s.els()
                .filter(|e| e.name == "sheet")
                .take(SHEETS_MAX)
                .map(|e| {
                    let name = e.attr("name").unwrap_or("?").to_owned();
                    let target = e
                        .attr("r:id")
                        .and_then(|id| xml::lookup(&rels, id))
                        .map(str::to_owned);
                    (name, target)
                })
                .collect()
        })
        .unwrap_or_default();
    if sheets.is_empty() {
        return Err("the workbook has no sheets".into());
    }
    let (xf_fmt, xf_dir, fmts) = cell_formats(&mut zip)?;
    let book = Book {
        strings: shared_strings(&mut zip)?,
        xf_fmt,
        fmts,
        xf_dir,
        is_1904: wb
            .find("workbookPr")
            .and_then(|p| p.attr("date1904"))
            .is_some_and(|v| v == "1" || v == "true"),
    };
    let mut budget = CELL_CAP;
    let n = sheets.len();
    let mut pages = Vec::new();
    for (i, (name, target)) in sheets.into_iter().enumerate() {
        let mut title = format!("{name}  (sheet {}/{n})", i + 1);
        // page titles read left to right, whatever the sheet's name
        if paint::starts_rtl(&title) {
            title.insert(0, paint::LRM);
        }
        let cells = match target {
            Some(t) => read_sheet(&mut zip, &t, &book, &mut budget),
            None => Err("sheet part missing".into()),
        };
        match cells {
            Ok((cells, rtl)) => layout(
                &Sheet {
                    name: title,
                    cells,
                    rtl,
                },
                &mut pages,
            ),
            Err(e) => pages.push(note(&title, &format!("cannot read this sheet: {e}"))),
        }
        if pages.len() >= PAGE_CAP {
            pages.truncate(PAGE_CAP);
            pages.push(note(
                "",
                &format!("only the first {PAGE_CAP} pages are shown"),
            ));
            break;
        }
    }
    if budget == 0 {
        pages.push(note(
            "",
            &format!("only the first {CELL_CAP} cells of the workbook are shown"),
        ));
    }
    Ok(Doc {
        pages,
        images: Images::default(),
    })
}

/// `xl/sharedStrings.xml`: each `si`'s text (rich runs joined, phonetic `rPh` left out).
fn shared_strings<R: Read + Seek>(zip: &mut Zip<R>) -> Result<Vec<String>, String> {
    let Some(x) = xml::part(zip, "xl/sharedStrings.xml")? else {
        return Ok(Vec::new());
    };
    fn text(e: &El, out: &mut String) {
        for k in e.els() {
            match k.name.as_str() {
                "t" => out.push_str(&k.text()),
                "rPh" => {}
                _ => text(k, out),
            }
        }
    }
    let root = xml::parse(&x)?;
    Ok(root
        .child("sst")
        .map(|sst| {
            sst.els()
                .filter(|e| e.name == "si")
                .map(|si| {
                    let mut s = String::new();
                    text(si, &mut s);
                    s.chars().take(TEXT_CAP).collect()
                })
                .collect()
        })
        .unwrap_or_default())
}

/// How a number shows.
#[derive(Debug, Clone, PartialEq)]
enum Fmt {
    General,
    Date,
    /// An empty first section (`;;;`): the cell shows nothing.
    Hidden,
    Num {
        decimals: usize,
        thousands: bool,
        percent: bool,
        /// Commas after the last digit: each divides by 1000 (`#,##0,"K"`).
        scale: u8,
        prefix: String,
        suffix: String,
    },
}

/// Built-in number formats (en-US) beyond General and the dates.
const BUILTIN: [(u32, &str); 10] = [
    (1, "0"),
    (2, "0.00"),
    (3, "#,##0"),
    (4, "#,##0.00"),
    (9, "0%"),
    (10, "0.00%"),
    (37, "#,##0"),
    (38, "#,##0"),
    (39, "#,##0.00"),
    (40, "#,##0.00"),
];

/// `Book`'s `xf_fmt`, `xf_dir` and `fmts`.
type CellFormats = (Vec<u32>, Vec<Option<char>>, Vec<Fmt>);

/// `xl/styles.xml`: per `cellXfs` entry an index into the returned formats (0 = General) and
/// its reading order.
fn cell_formats<R: Read + Seek>(zip: &mut Zip<R>) -> Result<CellFormats, String> {
    let mut fmts = vec![Fmt::General, Fmt::Date];
    let Some(x) = xml::part(zip, "xl/styles.xml")? else {
        return Ok((Vec::new(), Vec::new(), fmts));
    };
    let root = xml::parse(&x)?;
    // numFmtId -> index (styles may hold ~1M formats and ~1M xfs: one Fmt per format)
    let mut ids: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let builtin: Vec<(String, Fmt)> = BUILTIN
        .iter()
        .map(|(id, code)| (id.to_string(), parse_fmt(code)))
        .collect();
    for (id, f) in &builtin {
        ids.insert(id, fmts.len() as u32);
        fmts.push(f.clone());
    }
    if let Some(nf) = root.find("numFmts") {
        for n in nf.els() {
            if let (Some(id), Some(code)) = (n.attr("numFmtId"), n.attr("formatCode")) {
                ids.insert(id, fmts.len() as u32);
                fmts.push(parse_fmt(code));
            }
        }
    }
    let (xf_fmt, xf_dir) = root
        .find("cellXfs")
        .map(|x| {
            x.els()
                .filter(|e| e.name == "xf")
                .map(|xf| {
                    let id = xf.attr("numFmtId").unwrap_or("0");
                    let fmt = match id.parse::<u32>() {
                        // built-in date / time formats
                        Ok(14..=22 | 45..=47) => 1,
                        _ => ids.get(id).copied().unwrap_or(0),
                    };
                    let order = xf.child("alignment").and_then(|a| a.attr("readingOrder"));
                    let dir = match order {
                        Some("1") => Some(paint::LRM),
                        Some("2") => Some(paint::RLM),
                        _ => None,
                    };
                    (fmt, dir)
                })
                .unzip()
        })
        .unwrap_or_default();
    Ok((xf_fmt, xf_dir, fmts))
}

/// A format code's first section as a [`Fmt`].
fn parse_fmt(code: &str) -> Fmt {
    if date_code(code) {
        return Fmt::Date;
    }
    if code.starts_with(';') {
        return Fmt::Hidden;
    }
    let (mut prefix, mut suffix) = (String::new(), String::new());
    let (mut digits, mut in_dec, mut decimals, mut thousands, mut percent) =
        (false, false, 0usize, false, false);
    let mut scale = 0u8;
    let mut it = code.chars().peekable();
    while let Some(c) = it.next() {
        let mut lit = String::new();
        match c {
            ';' => break,
            '"' => lit.extend(it.by_ref().take_while(|&c| c != '"')),
            '\\' => lit.extend(it.next()),
            '_' => {
                it.next();
                lit.push(' ');
            }
            '*' => {
                it.next();
            }
            // [Red], [$€-407] (a currency: the text after `$`)
            '[' => {
                let inner: String = it.by_ref().take_while(|&c| c != ']').collect();
                if let Some(cur) = inner.strip_prefix('$') {
                    lit.push_str(cur.split('-').next().unwrap_or(""));
                }
            }
            '0' | '#' | '?' => {
                digits = true;
                if in_dec {
                    decimals += 1;
                }
            }
            '.' if digits || matches!(it.peek(), Some('0' | '#' | '?')) => {
                digits = true;
                in_dec = true;
            }
            // between digit placeholders: grouping; after the last one: scaling
            ',' if digits => match it.peek() {
                Some('0' | '#' | '?') if !in_dec => thousands = true,
                _ => scale = (scale + 1).min(5),
            },
            '%' => {
                percent = true;
                lit.push('%');
            }
            'E' | 'e' | '@' | '/' => return Fmt::General,
            c => lit.push(c),
        }
        if digits { &mut suffix } else { &mut prefix }.push_str(&lit);
    }
    if !digits {
        return Fmt::General;
    }
    Fmt::Num {
        decimals: decimals.min(15),
        thousands,
        percent,
        scale,
        prefix,
        suffix,
    }
}

/// `v` shown in number format `f` (General / dates handled by the caller).
fn fmt_num(v: f64, f: &Fmt) -> String {
    let Fmt::Num {
        decimals,
        thousands,
        percent,
        scale,
        prefix,
        suffix,
    } = f
    else {
        return num(v);
    };
    let v = if *percent { v * 100.0 } else { v } / 1000f64.powi(i32::from(*scale));
    if !v.is_finite() || v.abs() >= 1e15 {
        return num(v);
    }
    let s = format!("{:.*}", decimals, v.abs());
    let (int, frac) = s.split_at(s.find('.').unwrap_or(s.len()));
    let int = match thousands {
        true => {
            let mut out = String::new();
            for (i, c) in int.chars().enumerate() {
                if i > 0 && (int.len() - i) % 3 == 0 {
                    out.push(',');
                }
                out.push(c);
            }
            out
        }
        false => int.to_owned(),
    };
    // a value that rounds to zero shows no sign
    let neg = v < 0.0 && s.chars().any(|c| c.is_ascii_digit() && c != '0');
    format!(
        "{}{prefix}{int}{frac}{}",
        if neg { "-" } else { "" },
        suffix.trim_end()
    )
}

/// Does a custom number format show a date/time (y, d or h outside quotes / brackets)?
fn date_code(code: &str) -> bool {
    let (mut quoted, mut bracket) = (false, false);
    code.chars().any(|c| {
        match c {
            '"' => quoted = !quoted,
            '[' => bracket = true,
            ']' => bracket = false,
            _ => {}
        }
        !quoted && !bracket && matches!(c.to_ascii_lowercase(), 'y' | 'd' | 'h')
    })
}

/// "BC12" -> (row 11, col 54).
fn cell_ref(r: &str) -> Option<(u32, u32)> {
    let split = r.find(|c: char| c.is_ascii_digit())?;
    let (letters, digits) = r.split_at(split);
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    let col = letters.bytes().try_fold(0u32, |a, b| {
        b.is_ascii_uppercase()
            .then(|| a * 26 + u32::from(b - b'A') + 1)
    })? - 1;
    let row = digits.parse::<u32>().ok()?.checked_sub(1)?;
    (row <= MAX_ROW && col <= MAX_COL).then_some((row, col))
}

fn attr(s: &BytesStart, key: &str) -> Option<String> {
    s.attributes()
        .with_checks(false)
        .take(64)
        .filter_map(Result::ok)
        .find(|a| a.key.as_ref() == key)
        .map(|a| a.value.into_owned())
}

/// Non-empty cells of sheet part `path` as text, until `budget` runs out, and whether the
/// sheet is right-to-left. Streamed: memory is
/// the cells kept (text capped) plus quick-xml's buffer for one event (a single huge text node
/// or tag: at most the part limit, `SHEET_CAP`). What was unpacked is charged to the document
/// budget on every path, errors included.
fn read_sheet<R: Read + Seek>(
    zip: &mut Zip<R>,
    path: &str,
    book: &Book,
    budget: &mut usize,
) -> Result<(Cells, bool), String> {
    let limit = xml::limit(xml::SHEET_CAP)?;
    let f = zip.by_name(path).map_err(|e| format!("{path}: {e}"))?;
    let mut r = quick_xml::Reader::from_reader(BufReader::new(f.take(limit + 1)));
    let mut out = Vec::new();
    let mut buf = Vec::new();
    // current cell: position, type, style; text inside <v> or <is><t>
    let (mut row, mut col) = (0u32, 0u32);
    let mut cell: Option<(u32, u32, String, usize)> = None;
    let mut text = String::new();
    let mut in_text = false;
    let mut rtl = false;
    let mut bad = None;
    loop {
        let ev = match r.read_event_into(&mut buf) {
            Ok(ev) => ev,
            Err(e) => {
                bad = Some(format!("bad XML: {e}"));
                break;
            }
        };
        match ev {
            Event::Start(ref s) | Event::Empty(ref s) => match s.local_name().as_ref() {
                "sheetView" => {
                    rtl = attr(s, "rightToLeft").is_some_and(|v| xml::on(Some(&v)));
                }
                "row" => {
                    row = attr(s, "r")
                        .and_then(|v| v.parse::<u32>().ok())
                        .and_then(|v| v.checked_sub(1))
                        .unwrap_or(row + 1)
                        .min(MAX_ROW);
                    col = 0;
                }
                "c" => {
                    let (rw, cl) = attr(s, "r")
                        .and_then(|v| cell_ref(&v))
                        .unwrap_or((row, col));
                    (row, col) = (rw, (cl + 1).min(MAX_COL));
                    let ty = attr(s, "t").unwrap_or_default();
                    let style = attr(s, "s").and_then(|v| v.parse().ok()).unwrap_or(0);
                    text.clear();
                    cell = matches!(ev, Event::Start(_)).then_some((rw, cl, ty, style));
                }
                "v" | "t" if cell.is_some() => in_text = matches!(ev, Event::Start(_)),
                _ => {}
            },
            Event::Text(ref t) if in_text => {
                push_capped(&mut text, &t.xml_content(XmlVersion::Implicit1_0))
            }
            Event::GeneralRef(ref g) if in_text => {
                let c = match g.as_ref() {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => g.resolve_char_ref().ok().flatten(),
                };
                if let Some(c) = c {
                    push_capped(&mut text, c.encode_utf8(&mut [0; 4]));
                }
            }
            Event::End(ref e) => match e.local_name().as_ref() {
                "v" | "t" => in_text = false,
                "c" => {
                    if let Some((rw, cl, ty, style)) = cell.take()
                        && let Some(v) = value(&text, &ty, style, book)
                    {
                        out.push((rw, cl, v));
                        *budget -= 1;
                        if *budget == 0 {
                            break;
                        }
                    }
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    let read = r.buffer_position();
    xml::spend(read)?;
    if read > limit {
        return Err(format!("{path} is too large"));
    }
    match bad {
        Some(e) => Err(e),
        None => Ok((out, rtl)),
    }
}

fn push_capped(text: &mut String, s: &str) {
    let room = TEXT_CAP.saturating_sub(text.chars().count());
    text.extend(s.chars().take(room));
}

/// A cell's shown text, None when empty.
fn value(raw: &str, ty: &str, style: usize, book: &Book) -> Option<String> {
    let v = match ty {
        "s" => book.strings.get(raw.trim().parse::<usize>().ok()?)?.clone(),
        "b" => if raw.trim() == "1" { "TRUE" } else { "FALSE" }.to_owned(),
        "str" | "inlineStr" | "e" => raw.to_owned(),
        _ => match raw.trim().parse::<f64>() {
            Ok(f) => {
                let i = book.xf_fmt.get(style).copied().unwrap_or(0) as usize;
                match book.fmts.get(i) {
                    Some(Fmt::Date) => date(f, book.is_1904),
                    Some(Fmt::Hidden) => String::new(),
                    Some(fmt @ Fmt::Num { .. }) => fmt_num(f, fmt),
                    _ => num(f),
                }
            }
            Err(_) => raw.to_owned(),
        },
    };
    let v = v.replace(['\n', '\r', '\t'], " ");
    if v.is_empty() {
        return None;
    }
    match book.xf_dir.get(style).copied().flatten() {
        // a number reads the same either way (and is told by parsing it)
        Some(mark) if v.parse::<f64>().is_err() => Some(format!("{mark}{v}")),
        _ => Some(v),
    }
}

/// A float as Excel shows it: 15 significant digits, no trailing zeros (0.1 + 0.2 = 0.3).
pub fn num(f: f64) -> String {
    if f == 0.0 || !f.is_finite() || !(1e-9..1e15).contains(&f.abs()) {
        return f.to_string();
    }
    let decimals = (14 - f.abs().log10().floor() as i32).clamp(0, 20) as usize;
    let s = format!("{f:.decimals$}");
    match s.contains('.') {
        true => s.trim_end_matches('0').trim_end_matches('.').to_owned(),
        false => s,
    }
}

/// An Excel serial date as `YYYY-MM-DD[ hh:mm[:ss]]`.
pub fn date(serial: f64, is_1904: bool) -> String {
    if !serial.is_finite() || !(0.0..3_000_000.0).contains(&serial) {
        return serial.to_string();
    }
    // days since 1970-01-01 (1900 system: serial 25569 = 1970-01-01, Lotus leap bug included)
    let unix = if is_1904 {
        serial - 24107.0
    } else {
        serial - 25569.0
    };
    let days = unix.floor() as i64;
    let secs = ((unix - unix.floor()) * 86400.0).round() as i64;
    let (y, m, d) = commander_plugin_abi::time::civil_from_days(days);
    let day = format!("{y:04}-{m:02}-{d:02}");
    match (secs / 3600, secs / 60 % 60, secs % 60) {
        (0, 0, 0) | (24, _, _) => day,
        (h, mi, 0) => format!("{day} {h:02}:{mi:02}"),
        (h, mi, s) => format!("{day} {h:02}:{mi:02}:{s:02}"),
    }
}

/// `A`, `Z`, `AA`, ...
pub fn col_name(mut c: u32) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b'A' + (c % 26) as u8);
        if c < 26 {
            break;
        }
        c = c / 26 - 1;
    }
    s.reverse();
    String::from_utf8(s).unwrap_or_default()
}

/// Used indices plus empty ones in gaps of at most `GAP`.
fn shown(used: &BTreeSet<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let mut prev: Option<u32> = None;
    for &i in used {
        if let Some(p) = prev
            && i - p - 1 <= GAP
        {
            out.extend(p + 1..i);
        }
        out.push(i);
        prev = Some(i);
    }
    out
}

fn note(title: &str, msg: &str) -> Page {
    let mut p = Page::new(400.0, 80.0);
    p.items.push(Item::Text {
        italic: false,
        underline: false,
        x: 8.0,
        y: 16.0,
        size: SIZE,
        bold: true,
        color: paint::BLACK,
        text: paint::visual(paint::fit(title, SIZE, true, 384.0)),
    });
    p.items.push(Item::Text {
        italic: false,
        underline: false,
        x: 8.0,
        y: 40.0,
        size: SIZE,
        bold: false,
        color: [90, 90, 90],
        text: paint::fit(msg, SIZE, false, 384.0),
    });
    p
}

fn layout(sheet: &Sheet, pages: &mut Vec<Page>) {
    if sheet.cells.is_empty() {
        pages.push(note(&sheet.name, "(empty sheet)"));
        return;
    }
    let rows = shown(&sheet.cells.iter().map(|c| c.0).collect());
    let cols = shown(&sheet.cells.iter().map(|c| c.1).collect());
    // column widths from their widest text
    let mut width = std::collections::HashMap::new();
    for (_, c, t) in &sheet.cells {
        let w = width.entry(*c).or_insert(30.0f32);
        *w = w.max((paint::text_width(t, SIZE, false) + 8.0).min(240.0));
    }
    let col_w = |c: u32| width.get(&c).copied().unwrap_or(30.0);
    // column chunks that fit MAX_W
    let mut chunks: Vec<&[u32]> = Vec::new();
    let mut start = 0;
    let mut acc = 0.0;
    for (i, &c) in cols.iter().enumerate() {
        if acc + col_w(c) > MAX_W && i > start {
            chunks.push(&cols[start..i]);
            start = i;
            acc = 0.0;
        }
        acc += col_w(c);
    }
    chunks.push(&cols[start..]);
    // cells by row for lookup: sorted (row, col)
    let mut cells: Vec<&(u32, u32, String)> = sheet.cells.iter().collect();
    cells.sort_unstable_by_key(|c| (c.0, c.1));
    let get = |r: u32, c: u32| {
        cells
            .binary_search_by_key(&(r, c), |x| (x.0, x.1))
            .ok()
            .map(|i| cells[i].2.as_str())
    };
    // only chunks holding a cell become pages (a diagonal of cells is not rows x columns pages)
    let chunk_of: std::collections::HashMap<u32, usize> = chunks
        .iter()
        .enumerate()
        .flat_map(|(k, ch)| ch.iter().map(move |&c| (c, k)))
        .collect();
    let row_chunks: Vec<&[u32]> = rows.chunks(ROWS).collect();
    let used: BTreeSet<(usize, usize)> = sheet
        .cells
        .iter()
        .filter_map(|c| Some((rows.binary_search(&c.0).ok()? / ROWS, *chunk_of.get(&c.1)?)))
        .collect();
    for (ri, ci) in used {
        if pages.len() >= PAGE_CAP {
            return;
        }
        let (rchunk, cchunk) = (row_chunks[ri], &chunks[ci]);
        {
            let w = HEAD_W + cchunk.iter().map(|&c| col_w(c)).sum::<f32>();
            let h = TITLE_H + ROW_H * (rchunk.len() + 1) as f32;
            // at least 600 pt x 20 rows: fit page never blows a tiny sheet up
            let mut p = Page::new(
                w.max(600.0),
                TITLE_H + ROW_H * (rchunk.len().max(20) + 1) as f32,
            );
            // the left edge of a box `bw` wide, `x` from the sheet's leading edge
            let page_w = p.w;
            let at = |x: f32, bw: f32| if sheet.rtl { page_w - x - bw } else { x };
            let it = &mut p.items;
            let (r0, r1) = (rchunk[0] + 1, rchunk[rchunk.len() - 1] + 1);
            let (c0, c1) = (col_name(cchunk[0]), col_name(cchunk[cchunk.len() - 1]));
            let title = format!("{}  rows {r0}-{r1}, columns {c0}-{c1}", sheet.name);
            it.push(text(
                4.0,
                0.0,
                p.w - 8.0,
                &paint::fit(&title, SIZE, true, p.w - 8.0),
                true,
                Align::Left,
            ));
            let top = TITLE_H;
            // header row and column backgrounds
            it.push(Item::Rect {
                x: at(0.0, w),
                y: top,
                w,
                h: ROW_H,
                color: HEAD_BG,
            });
            it.push(Item::Rect {
                x: at(0.0, HEAD_W),
                y: top,
                w: HEAD_W,
                h: h - top,
                color: HEAD_BG,
            });
            let mut x = HEAD_W;
            for &c in *cchunk {
                let cw = col_w(c);
                it.push(text(at(x, cw), top, cw, &col_name(c), true, Align::Center));
                x += cw;
            }
            for (i, &r) in rchunk.iter().enumerate() {
                let y = top + ROW_H * (i + 1) as f32;
                it.push(text(
                    at(0.0, HEAD_W),
                    y,
                    HEAD_W,
                    &(r + 1).to_string(),
                    false,
                    Align::Center,
                ));
                let mut x = HEAD_W;
                for &c in *cchunk {
                    let cw = col_w(c);
                    if let Some(t) = get(r, c) {
                        let numeric = t.parse::<f64>().is_ok();
                        let s = paint::fit(t, SIZE, false, cw - 6.0);
                        let al = match numeric || paint::starts_rtl(t) {
                            true => Align::Right,
                            false => Align::Left,
                        };
                        it.push(text(at(x, cw) + 3.0, y, cw - 6.0, &s, false, al));
                    }
                    x += cw;
                }
            }
            // grid
            for i in 0..=rchunk.len() + 1 {
                let y = top + ROW_H * i as f32;
                it.push(Item::Rect {
                    x: at(0.0, w),
                    y,
                    w,
                    h: 0.5,
                    color: GRID,
                });
            }
            let mut x = 0.0;
            for cw in std::iter::once(HEAD_W).chain(cchunk.iter().map(|&c| col_w(c))) {
                it.push(Item::Rect {
                    x: at(x, 0.5),
                    y: top,
                    w: 0.5,
                    h: h - top,
                    color: GRID,
                });
                x += cw;
            }
            it.push(Item::Rect {
                x: at(x, 0.5),
                y: top,
                w: 0.5,
                h: h - top,
                color: GRID,
            });
            pages.push(p);
        }
    }
}

/// One line of text in a cell-high box at (`x`, `y`), `w` wide.
fn text(x: f32, y: f32, w: f32, s: &str, bold: bool, align: Align) -> Item {
    let tw = paint::text_width(s, SIZE, bold);
    let dx = match align {
        Align::Left => 0.0,
        Align::Center => ((w - tw) / 2.0).max(0.0),
        Align::Right => (w - tw).max(0.0),
    };
    Item::Text {
        italic: false,
        underline: false,
        x: x + dx,
        y: y + ROW_H - 4.5,
        size: SIZE,
        bold,
        color: paint::BLACK,
        text: paint::visual(s.to_owned()),
    }
}

#[cfg(test)]
mod fmt_tests {
    use super::*;

    #[test]
    fn number_formats_show_like_excel() {
        let f = |code: &str, v: f64| fmt_num(v, &parse_fmt(code));
        assert_eq!(f("#,##0.00", 1234567.891), "1,234,567.89");
        assert_eq!(f("0%", 0.62), "62%");
        assert_eq!(f("0.0%", 0.125), "12.5%");
        assert_eq!(f("\"$\"#,##0.00", 2500.0), "$2,500.00");
        assert_eq!(f("[$€-407]#,##0", -1500.0), "-€1,500");
        assert_eq!(f("#,##0.00_);[Red](#,##0.00)", 45.0), "45.00");
        assert_eq!(f("0", -0.2), "0");
        assert_eq!(f("#,##0,\"K\"", 1_500_000.0), "1,500K");
        assert_eq!(f("0.0,,\"M\"", 1_500_000.0), "1.5M");
        assert_eq!(f("0.00", 1e300), num(1e300));
        assert_eq!(parse_fmt("General"), Fmt::General);
        assert_eq!(parse_fmt("0.00E+00"), Fmt::General);
        assert_eq!(parse_fmt("yyyy-mm-dd"), Fmt::Date);
        assert_eq!(parse_fmt(";;;"), Fmt::Hidden);
    }
}
