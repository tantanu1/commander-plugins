//! Bounded zip part reads and a tiny XML tree (untrusted input: every size is capped).
use quick_xml::XmlVersion;
use quick_xml::events::Event;
use std::io::{Read, Seek};

/// Largest unpacked part we read (XML or image).
pub const PART_CAP: u64 = 64 << 20;
/// Most elements in one XML tree.
const NODE_CAP: usize = 2_000_000;
/// Deepest element nesting (recursive walks and drops stay well inside the stack).
const DEPTH_CAP: usize = 200;
/// Attributes kept per element.
const ATTR_CAP: usize = 64;
/// Bytes unpacked per document across all reads (many small bombs, repeated parts).
#[cfg(not(test))]
const DOC_BUDGET: u64 = 1 << 30;
/// Smaller in tests: the budget tests stay quick in debug builds.
#[cfg(test)]
const DOC_BUDGET: u64 = 128 << 20;
/// Largest sheet part (streamed: bounds the time spent, not memory).
pub const SHEET_CAP: u64 = 256 << 20;

/// Most drawn items one document may generate from repeated references (charts, headers).
#[cfg(not(test))]
const ITEM_BUDGET: usize = 4_000_000;
#[cfg(test)]
const ITEM_BUDGET: usize = 200_000;

thread_local! {
    /// What is left of `DOC_BUDGET` for the document being opened on this thread.
    static BUDGET: std::cell::Cell<u64> = const { std::cell::Cell::new(DOC_BUDGET) };
    static ITEMS: std::cell::Cell<usize> = const { std::cell::Cell::new(ITEM_BUDGET) };
}

/// Start a document: the whole unpack and item budgets are available again.
pub fn reset_budget() {
    BUDGET.with(|b| b.set(DOC_BUDGET));
    ITEMS.with(|b| b.set(ITEM_BUDGET));
}

/// Take `n` items from the document's item budget; false (nothing taken) when it is short.
pub fn take_items(n: usize) -> bool {
    ITEMS.with(|b| match b.get().checked_sub(n) {
        Some(left) => {
            b.set(left);
            true
        }
        None => false,
    })
}

/// `cap` bounded by what is left of the budget; Err when it is spent.
pub fn limit(cap: u64) -> Result<u64, String> {
    match BUDGET.with(|b| b.get()) {
        0 => Err(format!(
            "document too large (over {} MiB unpacked)",
            DOC_BUDGET >> 20
        )),
        left => Ok(cap.min(left)),
    }
}

/// Take `n` bytes from the budget; past it the budget is spent (0) and every later read fails
/// before unpacking anything.
pub fn spend(n: u64) -> Result<(), String> {
    BUDGET.with(|b| {
        let left = b.get().checked_sub(n);
        b.set(left.unwrap_or(0));
        left.map(drop).ok_or_else(|| {
            format!(
                "document too large (over {} MiB unpacked)",
                DOC_BUDGET >> 20
            )
        })
    })
}

pub type Zip<R> = zip::ZipArchive<R>;

pub fn open_zip(path: &str) -> Result<Zip<std::fs::File>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    zip::ZipArchive::new(f).map_err(|e| format!("not an Office file (zip): {e}"))
}

/// Unpacked bytes of `name`, None if missing; Err past `PART_CAP` (zip bombs stop there).
pub fn part<R: Read + Seek>(zip: &mut Zip<R>, name: &str) -> Result<Option<Vec<u8>>, String> {
    let mut f = match zip.by_name(name) {
        Ok(f) => f,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(e) => return Err(format!("{name}: {e}")),
    };
    // never unpack past what the document budget has left
    let cap = limit(PART_CAP)?;
    let mut out = Vec::new();
    (&mut f)
        .take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{name}: {e}"))?;
    spend(out.len() as u64)?;
    if out.len() as u64 > cap {
        return Err(format!("{name} is too large (over {} MiB)", cap >> 20));
    }
    Ok(Some(out))
}

/// An element: local name (prefix dropped), attributes by qualified name, children.
#[derive(Debug, Default)]
pub struct El {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub kids: Vec<Node>,
}

#[derive(Debug)]
pub enum Node {
    El(El),
    Text(String),
}

impl El {
    pub fn attr(&self, qname: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == qname)
            .map(|(_, v)| v.as_str())
    }

    pub fn num(&self, qname: &str) -> Option<f32> {
        self.attr(qname)?
            .parse()
            .ok()
            .filter(|v: &f32| v.is_finite())
    }

    pub fn els(&self) -> impl Iterator<Item = &El> {
        self.kids.iter().filter_map(|n| match n {
            Node::El(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn child(&self, name: &str) -> Option<&El> {
        self.els().find(|e| e.name == name)
    }

    /// First descendant (depth first, self excluded) named `name`.
    pub fn find(&self, name: &str) -> Option<&El> {
        self.els()
            .find_map(|e| (e.name == name).then_some(e).or_else(|| e.find(name)))
    }

    /// Path of child names, e.g. `at(&["spPr", "xfrm", "off"])`.
    pub fn at(&self, path: &[&str]) -> Option<&El> {
        path.iter().try_fold(self, |e, n| e.child(n))
    }

    /// Concatenated text of this element's text nodes.
    pub fn text(&self) -> String {
        self.kids
            .iter()
            .filter_map(|n| match n {
                Node::Text(t) => Some(t.as_str()),
                Node::El(_) => None,
            })
            .collect()
    }
}

/// Text into `el`, appended to its last text node (entity refs never multiply nodes).
fn push_text(el: &mut El, s: &str) {
    match el.kids.last_mut() {
        Some(Node::Text(t)) => t.push_str(s),
        _ => el.kids.push(Node::Text(s.to_owned())),
    }
}

/// Parse `xml` into a tree under a nameless root. Text is kept only inside `t` / `instrText` / `v`
/// elements (`w:t`, `a:t`, field codes, chart values): the rest of OOXML text is formatting whitespace.
pub fn parse(xml: &[u8]) -> Result<El, String> {
    let mut r = quick_xml::Reader::from_reader(xml);
    let mut stack = vec![El::default()];
    let mut nodes = 0usize;
    let mut buf = Vec::new();
    loop {
        let ev = r
            .read_event_into(&mut buf)
            .map_err(|e| format!("bad XML: {e}"))?;
        match ev {
            Event::Start(ref s) | Event::Empty(ref s) => {
                nodes += 1;
                if nodes > NODE_CAP {
                    return Err("document too large".into());
                }
                let local = s.local_name().as_ref().to_owned();
                let attrs = s
                    .attributes()
                    .with_checks(false)
                    .take(ATTR_CAP)
                    .filter_map(Result::ok)
                    .map(|a| {
                        let k = a.key.as_ref().to_owned();
                        let v = a
                            .normalized_value(XmlVersion::Implicit1_0)
                            .map_or_else(|_| a.value.clone().into_owned(), |v| v.into_owned());
                        (k, v)
                    })
                    .collect();
                let el = El {
                    name: local,
                    attrs,
                    kids: Vec::new(),
                };
                if matches!(ev, Event::Start(_)) {
                    if stack.len() > DEPTH_CAP {
                        return Err("document nested too deeply".into());
                    }
                    stack.push(el);
                } else if let Some(top) = stack.last_mut() {
                    top.kids.push(Node::El(el));
                }
            }
            Event::End(_) => {
                if stack.len() > 1 {
                    let el = stack.pop().expect("len > 1");
                    if let Some(top) = stack.last_mut() {
                        top.kids.push(Node::El(el));
                    }
                }
            }
            Event::Text(ref t) => {
                if let Some(top) = stack.last_mut()
                    && matches!(top.name.as_str(), "t" | "instrText" | "v" | "tableStyleId")
                {
                    push_text(top, &t.xml_content(XmlVersion::Implicit1_0));
                }
            }
            Event::GeneralRef(ref g) => {
                if let Some(top) = stack.last_mut()
                    && matches!(top.name.as_str(), "t" | "instrText" | "v" | "tableStyleId")
                {
                    let c = match g.as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => g.resolve_char_ref().ok().flatten(),
                    };
                    if let Some(c) = c {
                        push_text(top, c.encode_utf8(&mut [0; 4]));
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    // unclosed elements: fold them up
    while stack.len() > 1 {
        let el = stack.pop().expect("len > 1");
        if let Some(top) = stack.last_mut() {
            top.kids.push(Node::El(el));
        }
    }
    Ok(stack.pop().unwrap_or_default())
}

/// Relationship id -> target part path, resolved against `base_dir` (e.g. "word").
pub fn rels<R: Read + Seek>(
    zip: &mut Zip<R>,
    rels_path: &str,
    base_dir: &str,
) -> Result<Vec<(String, String)>, String> {
    let Some(x) = part(zip, rels_path)? else {
        return Ok(Vec::new());
    };
    let root = parse(&x)?;
    let Some(r) = root.child("Relationships") else {
        return Ok(Vec::new());
    };
    Ok(r.els()
        .filter(|e| e.name == "Relationship" && e.attr("TargetMode") != Some("External"))
        .filter_map(|e| Some((e.attr("Id")?.to_owned(), join(base_dir, e.attr("Target")?))))
        .collect())
}

/// `dir/_rels/name.rels` for part `dir/name`, and `dir`.
pub fn rels_of(part: &str) -> (String, String) {
    let (dir, name) = part.rsplit_once('/').unwrap_or(("", part));
    (format!("{dir}/_rels/{name}.rels"), dir.to_owned())
}

/// `base/target` with `..` and `.` resolved; a leading `/` is from the package root.
pub fn join(base: &str, target: &str) -> String {
    let mut parts: Vec<&str> = match target.strip_prefix('/') {
        Some(_) => Vec::new(),
        None => base.split('/').filter(|s| !s.is_empty()).collect(),
    };
    for s in target.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

pub fn lookup<'a>(rels: &'a [(String, String)], id: &str) -> Option<&'a str> {
    rels.iter().find(|(i, _)| i == id).map(|(_, t)| t.as_str())
}

/// `RRGGBB` -> color.
pub fn hex(s: &str) -> Option<[u8; 3]> {
    if s.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(s, 16).ok()?;
    Some([(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

/// Is an OOXML on/off property on (`<w:b/>`, `w:val="1"`, `b="true"`)?
pub fn on(v: Option<&str>) -> bool {
    !matches!(v, Some("0" | "false" | "off" | "none"))
}
