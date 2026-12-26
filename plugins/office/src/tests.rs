use super::*;
use paint::Item;
use std::io::Write;

/// A zip of `parts` (name, bytes), deflated.
fn zip_of(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opt = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (n, b) in parts {
        w.start_file(*n, opt).unwrap();
        w.write_all(b).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn s(x: &str) -> Vec<u8> {
    x.as_bytes().to_vec()
}

fn write(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> String {
    let p = dir.path().join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_owned()
}

fn texts(p: &paint::Page) -> Vec<&str> {
    p.shared
        .iter()
        .flat_map(|s| s.iter())
        .chain(&p.items)
        .filter_map(|i| match i {
            Item::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn has(p: &paint::Page, needle: &str) -> bool {
    texts(p).iter().any(|t| t.contains(needle))
}

/// A `w` x `h` solid red PNG.
fn png(w: u32, h: u32) -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(w, h, image::Rgba([255, 0, 0, 255]));
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn rels(list: &[(&str, &str)]) -> Vec<u8> {
    let mut x = format!(r#"<?xml version="1.0"?><Relationships xmlns="{RELS_NS}">"#);
    for (id, t) in list {
        let kind = if t.contains("worksheets/") {
            "worksheet"
        } else {
            "officeDocument"
        };
        x += &format!(r#"<Relationship Id="{id}" Type="{R_NS}/{kind}" Target="{t}"/>"#);
    }
    s(&(x + "</Relationships>"))
}

fn xlsx() -> Vec<u8> {
    let sheet = |rows: &str| {
        s(&format!(
            r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>"#
        ))
    };
    zip_of(&[
        (
            "[Content_Types].xml",
            s(
                r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#,
            ),
        ),
        ("_rels/.rels", rels(&[("rId1", "xl/workbook.xml")])),
        (
            "xl/workbook.xml",
            s(&format!(
                r#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="{R_NS}"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/><sheet name="Blank" sheetId="2" r:id="rId2"/></sheets></workbook>"#
            )),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            rels(&[
                ("rId1", "worksheets/sheet1.xml"),
                ("rId2", "worksheets/sheet2.xml"),
            ]),
        ),
        (
            "xl/worksheets/sheet1.xml",
            sheet(concat!(
                r#"<row r="1"><c r="A1" t="inlineStr"><is><t>Name</t></is></c><c r="B1" t="inlineStr"><is><t>Qty</t></is></c></row>"#,
                r#"<row r="2"><c r="A2" t="inlineStr"><is><t>apples &amp; pears</t></is></c><c r="B2"><v>42</v></c></row>"#,
                // far away: the empty run between is collapsed, not 120 pages of blanks
                r#"<row r="6000"><c r="C6000"><v>7.5</v></c></row>"#,
            )),
        ),
        ("xl/worksheets/sheet2.xml", sheet("")),
    ])
}

#[test]
fn excel_sheets_to_pages() {
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "book.xlsx", &xlsx())).unwrap();
    assert_eq!(doc.pages(), 2, "one page of Data, one note for Blank");
    let p = &doc.pages[0];
    assert!(has(p, "Data  (sheet 1/2)"), "{:?}", texts(p));
    for t in [
        "Name",
        "Qty",
        "apples & pears",
        "42",
        "7.5",
        "6000",
        "A",
        "C",
    ] {
        assert!(texts(p).contains(&t), "{t} in {:?}", texts(p));
    }
    assert!(!texts(p).contains(&"3000"), "empty rows collapsed");
    assert!(has(&doc.pages[1], "(empty sheet)"));
    let (w, h) = doc.page_size(0).unwrap();
    let img = doc
        .render(0, w as u32, h as u32, &|| false)
        .unwrap()
        .unwrap();
    assert!(img.chunks(4).any(|p| p[0] < 80), "text drawn");
}

#[test]
fn excel_helpers() {
    assert_eq!(xlsx::col_name(0), "A");
    assert_eq!(xlsx::col_name(25), "Z");
    assert_eq!(xlsx::col_name(26), "AA");
    assert_eq!(xlsx::col_name(16383), "XFD");
    assert_eq!(xlsx::date(25569.0, false), "1970-01-01");
    assert_eq!(xlsx::date(45000.5, false), "2023-03-15 12:00");
    assert_eq!(xlsx::date(0.0, true), "1904-01-01");
    assert_eq!(xlsx::date(f64::NAN, false), "NaN");
}

fn docx() -> Vec<u8> {
    let body = concat!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Report</w:t></w:r></w:p>"#,
        r#"<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:rPr><w:b/><w:color w:val="FF0000"/><w:sz w:val="28"/></w:rPr><w:t xml:space="preserve">Bold red </w:t></w:r><w:r><w:t>plain</w:t></w:r></w:p>"#,
        r#"<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>first item</w:t></w:r></w:p>"#,
        r#"<w:tbl><w:tblGrid><w:gridCol w:w="2000"/><w:gridCol w:w="3000"/></w:tblGrid>"#,
        r#"<w:tr><w:tc><w:p><w:r><w:t>cell one</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:shd w:fill="DDEEFF"/></w:tcPr><w:p><w:r><w:t>cell two</w:t></w:r></w:p></w:tc></w:tr>"#,
        r#"<w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>wide cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#,
        r#"<w:p><w:r><w:drawing><wp:inline><wp:extent cx="1270000" cy="635000"/><a:graphic><a:graphicData><pic:pic><pic:blipFill><a:blip r:embed="rIdImg"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#,
        r#"<w:p><w:r><w:br w:type="page"/><w:t>page two</w:t></w:r></w:p>"#,
        r#"<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr>"#,
    );
    zip_of(&[
        (
            "word/document.xml",
            s(&format!(
                r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="{R_NS}" xmlns:wp="wp" xmlns:a="a" xmlns:pic="pic"><w:body>{body}</w:body></w:document>"#
            )),
        ),
        (
            "word/_rels/document.xml.rels",
            rels(&[("rIdImg", "media/image1.png")]),
        ),
        ("word/media/image1.png", png(20, 10)),
    ])
}

#[test]
fn word_flows_text_tables_images() {
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "letter.docx", &docx())).unwrap();
    assert_eq!(doc.pages(), 2, "page break");
    let (w, h) = doc.page_size(0).unwrap();
    assert!(
        (w - 595.3).abs() < 0.1 && (h - 841.9).abs() < 0.1,
        "A4: {w}x{h}"
    );
    let p = &doc.pages[0];
    for t in [
        "Report",
        "plain",
        "first item",
        "cell one",
        "cell two",
        "wide cell",
    ] {
        assert!(has(p, t), "{t} in {:?}", texts(p));
    }
    assert!(has(p, "\u{2022}"), "bullet");
    let red_bold = p.items.iter().any(|i| {
        matches!(i, Item::Text { text, bold: true, color: [255, 0, 0], size, .. }
            if text.starts_with("Bold red") && *size == 14.0)
    });
    assert!(red_bold, "run style kept");
    let heading = p.items.iter().any(
        |i| matches!(i, Item::Text { text, bold: true, size, .. } if text == "Report" && *size == 16.0),
    );
    assert!(heading, "heading style");
    let img = p.items.iter().find_map(|i| match i {
        Item::Image { w, h, img, .. } => Some((*w, *h, *img)),
        _ => None,
    });
    assert_eq!(
        img,
        Some((100.0, 50.0, 0)),
        "image at its extent (EMU -> pt)"
    );
    assert!(p.items.iter().any(|i| matches!(
        i,
        Item::Rect {
            color: [0xDD, 0xEE, 0xFF],
            ..
        }
    )));
    assert!(has(&doc.pages[1], "page two"));
    // the image renders red
    let px = doc
        .render(0, w as u32, h as u32, &|| false)
        .unwrap()
        .unwrap();
    assert!(px.chunks(4).filter(|p| p[..3] == [255, 0, 0]).count() > 1000);
}

fn pptx() -> Vec<u8> {
    let slide = |tree: &str| {
        s(&format!(
            r#"<?xml version="1.0"?><p:sld xmlns:p="p" xmlns:a="a" xmlns:r="{R_NS}"><p:cSld><p:spTree>{tree}</p:spTree></p:cSld></p:sld>"#
        ))
    };
    zip_of(&[
        (
            "ppt/presentation.xml",
            s(&format!(
                r#"<?xml version="1.0"?><p:presentation xmlns:p="p" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId3"/></p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/></p:presentation>"#
            )),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("rId2", "slides/slide1.xml"), ("rId3", "slides/slide2.xml")]),
        ),
        // slide 1: a title placeholder positioned by its layout, plus a filled box
        (
            "ppt/slides/slide1.xml",
            slide(concat!(
                r#"<p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>Quarterly review</a:t></a:r></a:p></p:txBody></p:sp>"#,
                r#"<p:sp><p:spPr><a:xfrm><a:off x="1270000" y="2540000"/><a:ext cx="2540000" cy="1270000"/></a:xfrm><a:solidFill><a:srgbClr val="00FF00"/></a:solidFill></p:spPr><p:txBody><a:bodyPr/><a:p><a:pPr algn="ctr"/><a:r><a:rPr sz="2400" b="1"/><a:t>Green box</a:t></a:r></a:p></p:txBody></p:sp>"#,
            )),
        ),
        (
            "ppt/slides/_rels/slide1.xml.rels",
            rels(&[("rId1", "../slideLayouts/slideLayout1.xml")]),
        ),
        (
            "ppt/slideLayouts/slideLayout1.xml",
            s(
                r#"<?xml version="1.0"?><p:sldLayout xmlns:p="p" xmlns:a="a"><p:cSld><p:spTree><p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="635000" y="317500"/><a:ext cx="10160000" cy="1270000"/></a:xfrm></p:spPr></p:sp></p:spTree></p:cSld></p:sldLayout>"#,
            ),
        ),
        // slide 2: a picture inside a group scaled 2x
        (
            "ppt/slides/slide2.xml",
            slide(concat!(
                r#"<p:grpSp><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="2540000" cy="2540000"/><a:chOff x="0" y="0"/><a:chExt cx="1270000" cy="1270000"/></a:xfrm></p:grpSpPr>"#,
                r#"<p:pic><p:blipFill><a:blip r:embed="rId9"/></p:blipFill><p:spPr><a:xfrm><a:off x="127000" y="127000"/><a:ext cx="635000" cy="635000"/></a:xfrm></p:spPr></p:pic></p:grpSp>"#,
            )),
        ),
        (
            "ppt/slides/_rels/slide2.xml.rels",
            rels(&[("rId9", "../media/image1.png")]),
        ),
        ("ppt/media/image1.png", png(8, 8)),
    ])
}

#[test]
fn powerpoint_slides_positioned() {
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "deck.pptx", &pptx())).unwrap();
    assert_eq!(doc.pages(), 2);
    assert_eq!(doc.page_size(0), Some((960.0, 540.0)));
    let p = &doc.pages[0];
    let title = p.items.iter().find_map(|i| match i {
        Item::Text {
            text, x, y, bold, ..
        } if text == "Quarterly review" => Some((*x, *y, *bold)),
        _ => None,
    });
    let (x, y, bold) = title.expect("title text");
    assert!(
        !bold && (50.0..60.0).contains(&x) && (25.0..125.0).contains(&y),
        "layout position {x},{y}, not bold without a master style saying so"
    );
    assert!(p.items.contains(&Item::Poly {
        pts: vec![
            (100.0, 200.0),
            (300.0, 200.0),
            (300.0, 300.0),
            (100.0, 300.0)
        ],
        color: [0, 255, 0]
    }));
    assert!(has(p, "Green box"));
    let pic = doc.pages[1].items.iter().find_map(|i| match i {
        Item::Image { x, y, w, h, .. } => Some((*x, *y, *w, *h)),
        _ => None,
    });
    assert_eq!(
        pic,
        Some((20.0, 20.0, 100.0, 100.0)),
        "group transform applied"
    );
    let px = doc.render(1, 96, 54, &|| false).unwrap().unwrap();
    assert_eq!(
        &px[(5 * 96 + 5) * 4..][..4],
        &[255, 0, 0, 255],
        "picture drawn"
    );
    assert_eq!(
        &px[(50 * 96 + 90) * 4..][..4],
        &[255, 255, 255, 255],
        "white elsewhere"
    );
}

#[test]
fn bad_files_say_why() {
    let d = tempfile::tempdir().unwrap();
    let err = |name: &str, bytes: &[u8]| match Doc::open(&write(&d, name, bytes)) {
        Ok(_) => panic!("{name} opened"),
        Err(e) => e,
    };
    assert!(err("x.docx", b"not a zip").contains("not an Office file"));
    assert!(err("x.pptx", &zip_of(&[("a.txt", s("hi"))])).contains("not a PowerPoint"));
    assert!(
        err(
            "x.docx",
            &zip_of(&[("word/document.xml", s("<w:document/>"))])
        )
        .contains("no body")
    );
    let half = docx();
    err("t.docx", &half[..half.len() / 2]);
    let half = xlsx();
    err("t.xlsx", &half[..half.len() / 2]);
    assert!(err("x.txt", b"").contains("unsupported"));
    assert!(Doc::open("Z:/no/such/file.docx").is_err());
    // nested too deep: an error, not a stack overflow
    let deep = "<a>".repeat(100_000);
    let e = err("deep.docx", &zip_of(&[("word/document.xml", s(&deep))]));
    assert!(e.contains("nested"), "{e}");
}

#[test]
fn zip_bomb_parts_are_capped() {
    // 65 MiB of zeros deflates to ~65 KiB: over PART_CAP once unpacked
    let big = vec![0u8; (xml::PART_CAP + 1024) as usize];
    let d = tempfile::tempdir().unwrap();
    let bomb = zip_of(&[("word/document.xml", big.clone())]);
    assert!(bomb.len() < 1 << 20);
    let e = match Doc::open(&write(&d, "bomb.docx", &bomb)) {
        Err(e) => e,
        Ok(_) => panic!("bomb opened"),
    };
    assert!(e.contains("too large"), "{e}");
    let ok = r#"<row r="1"><c r="A1"><v>1</v></c></row>"#;
    let book = xlsx_extra(ok, vec![("xl/sharedStrings.xml".into(), big)]);
    let e = match Doc::open(&write(&d, "bomb.xlsx", &book)) {
        Err(e) => e,
        Ok(_) => panic!("bomb opened"),
    };
    assert!(e.contains("too large"), "{e}");
}

#[test]
fn xml_helpers() {
    assert_eq!(xml::join("ppt/slides", "../media/a.png"), "ppt/media/a.png");
    assert_eq!(xml::join("word", "/word/media/b.png"), "word/media/b.png");
    assert_eq!(xml::join("word", "./media/../c.png"), "word/c.png");
    assert_eq!(xml::hex("1A2B3C"), Some([0x1A, 0x2B, 0x3C]));
    assert_eq!(xml::hex("auto"), None);
    let root = xml::parse(br#"<w:p><w:t>a &lt; b&#33;</w:t><w:x w:val="1"/></w:p>"#).unwrap();
    let p = root.child("p").unwrap();
    assert_eq!(p.child("t").unwrap().text(), "a < b!");
    assert_eq!(p.child("x").unwrap().attr("w:val"), Some("1"));
}

#[test]
fn wrap_breaks_long_lines() {
    let run = paint::Run {
        text: "one two three four five six seven eight nine ten".into(),
        size: 12.0,
        ..paint::Run::default()
    };
    let lines = paint::wrap(std::slice::from_ref(&run), 80.0, 12.0, false);
    assert!(lines.len() > 2, "{}", lines.len());
    assert!(lines.iter().all(|l| l.width <= 80.0 + 0.01));
    let long = paint::Run {
        text: "x".repeat(200),
        ..run
    };
    let lines = paint::wrap(&[long], 50.0, 12.0, false);
    assert!(lines.len() > 3, "a word longer than the line is split");
    assert_eq!(
        paint::wrap(&[], 50.0, 12.0, false).len(),
        1,
        "empty paragraph = one line"
    );
}

#[test]
fn c_abi_round_trip() {
    let d = tempfile::tempdir().unwrap();
    let p = write(&d, "deck.pptx", &pptx());
    // SAFETY: the plugin's own entry point and vtable, used per the header contract.
    unsafe {
        let plug = &*cmdr_plugin_entry(abi::CMDR_ABI, std::ptr::null());
        assert!(cmdr_plugin_entry(abi::CMDR_ABI + 1, std::ptr::null()).is_null());
        let v = &*plug.viewer;
        let (mut doc, mut pages) = (std::ptr::null_mut(), 0u32);
        let path = Str {
            ptr: p.as_ptr(),
            len: p.len(),
        };
        assert_eq!(v.open.unwrap()(path, &mut doc, &mut pages), abi::OK);
        assert_eq!(pages, 2);
        let (mut w, mut h) = (0f32, 0f32);
        assert_eq!(v.page_size.unwrap()(doc, 0, &mut w, &mut h), abi::OK);
        assert_eq!((w, h), (960.0, 540.0));
        assert_eq!(v.page_size.unwrap()(doc, 5, &mut w, &mut h), abi::INVALID);
        let mut buf = vec![0u8; 96 * 54 * 4];
        assert_eq!(
            v.render.unwrap()(
                doc,
                1,
                96,
                54,
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::null()
            ),
            abi::OK
        );
        assert_eq!(&buf[(5 * 96 + 5) * 4..][..4], &[255, 0, 0, 255]);
        assert_eq!(
            v.render.unwrap()(doc, 1, 96, 54, buf.as_mut_ptr(), 10, std::ptr::null()),
            abi::INVALID,
            "buffer too small"
        );
        let stop = std::sync::atomic::AtomicBool::new(true);
        let job = abi::Job {
            size: size_of::<abi::Job>() as u32,
            cancel: std::ptr::from_ref(&stop).cast(),
            ctx: std::ptr::null_mut(),
            progress: None,
        };
        assert_eq!(
            v.render.unwrap()(doc, 1, 96, 54, buf.as_mut_ptr(), buf.len(), &job),
            abi::CANCELLED
        );
        v.close.unwrap()(doc);
        let bad = "Z:/missing.docx";
        let path = Str {
            ptr: bad.as_ptr(),
            len: bad.len(),
        };
        assert_eq!(v.open.unwrap()(path, &mut doc, &mut pages), abi::IO);
        let e = v.last_error.unwrap()();
        assert!(e.as_str().unwrap().contains("cannot read"));
    }
}

/// An .xlsx whose first sheet's `<sheetData>` is `rows`.
fn xlsx_with(rows: &str) -> Vec<u8> {
    xlsx_extra(rows, vec![])
}

/// `xlsx_with(rows)` plus `extra` parts.
fn xlsx_extra(rows: &str, extra: Vec<(String, Vec<u8>)>) -> Vec<u8> {
    let book = xlsx();
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(book)).unwrap();
    let mut parts = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let name = f.name().unwrap().into_owned();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        if name == "xl/worksheets/sheet1.xml" {
            b = s(&format!(
                r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>"#
            ));
        }
        parts.push((name, b));
    }
    parts.extend(extra);
    let parts: Vec<(&str, Vec<u8>)> = parts.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
    zip_of(&parts)
}

#[test]
fn excel_sparse_diagonal_stays_small() {
    // cells at (i*50, i*50): every row and column chunk differs; only chunks with a cell
    // become pages, not rows x columns of them
    let mut rows = String::new();
    for i in 0..300u32 {
        let (r, c) = (i * 50 + 1, i * 50);
        rows += &format!(
            r#"<row r="{r}"><c r="{}{r}"><v>{i}</v></c></row>"#,
            xlsx::col_name(c)
        );
    }
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "diag.xlsx", &xlsx_with(&rows))).unwrap();
    // 6 row chunks x ~11 column chunks would be ~66 pages; the diagonal touches ~16
    assert!((5..=30).contains(&doc.pages()), "{} pages", doc.pages());
    assert!(has(&doc.pages[0], "299") || doc.pages.iter().any(|p| has(p, "299")));
}

#[test]
fn excel_numbers_as_excel_shows_them() {
    assert_eq!(xlsx::num(0.1 + 0.2), "0.3");
    assert_eq!(xlsx::num(42.0), "42");
    assert_eq!(xlsx::num(-1234.5678), "-1234.5678");
    assert_eq!(xlsx::num(1e20), "100000000000000000000");
}

#[test]
fn excel_inline_string_bomb_is_refused() {
    let big = "x".repeat((xml::SHEET_CAP + 10) as usize);
    let rows = format!(r#"<row r="1"><c r="A1" t="inlineStr"><is><t>{big}</t></is></c></row>"#);
    let d = tempfile::tempdir().unwrap();
    // streamed with the cell text capped; the oversized part is refused on its sheet's page
    let doc = Doc::open(&write(&d, "bomb.xlsx", &xlsx_with(&rows))).unwrap();
    assert!(
        has(&doc.pages[0], "too large"),
        "{:?}",
        texts(&doc.pages[0])
    );
}

fn docx_body(body: &str, rels_list: &[(&str, &str)], extra: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut parts = vec![
        (
            "word/document.xml",
            s(&format!(
                r#"<?xml version="1.0"?><w:document xmlns:w="w" xmlns:r="{R_NS}" xmlns:wp="wp" xmlns:a="a"><w:body>{body}</w:body></w:document>"#
            )),
        ),
        ("word/_rels/document.xml.rels", rels(rels_list)),
    ];
    parts.extend(extra);
    zip_of(&parts)
}

#[test]
fn word_hostile_inputs_stay_bounded() {
    let d = tempfile::tempdir().unwrap();
    // a 1M-char word: wrapped in linear time
    let word = "a".repeat(1_000_000);
    let t = std::time::Instant::now();
    let doc = Doc::open(&write(
        &d,
        "w.docx",
        &docx_body(
            &format!("<w:p><w:r><w:t>{word}</w:t></w:r></w:p>"),
            &[],
            vec![],
        ),
    ))
    .unwrap();
    assert!(doc.pages() > 10);
    assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    // NaN / inf sizes are ignored, never NaN layout or a panic
    let body = r#"<w:p><w:pPr><w:spacing w:after="NaN"/></w:pPr><w:r><w:rPr><w:sz w:val="inf"/></w:rPr><w:t>x</w:t></w:r></w:p><w:sectPr><w:pgSz w:w="NaN" w:h="inf"/><w:pgMar w:left="NaN"/></w:sectPr>"#;
    let doc = Doc::open(&write(&d, "nan.docx", &docx_body(body, &[], vec![]))).unwrap();
    assert_eq!(doc.page_size(0), Some((612.0, 792.0)));
    assert!(has(&doc.pages[0], "x"));
    // one over-cap image referenced many times: unpacked once, then remembered as missing
    let drawing = r#"<w:p><w:r><w:drawing><wp:extent cx="12700" cy="12700"/><a:blip r:embed="i"/></w:drawing></w:r></w:p>"#.repeat(2000);
    let big = vec![0u8; (xml::PART_CAP + 1) as usize];
    let t = std::time::Instant::now();
    let doc = Doc::open(&write(
        &d,
        "img.docx",
        &docx_body(
            &drawing,
            &[("i", "media/big.png")],
            vec![("word/media/big.png", big)],
        ),
    ))
    .unwrap();
    assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    assert!(
        !doc.pages[0]
            .items
            .iter()
            .any(|i| matches!(i, Item::Image { .. }))
    );
    // entity refs append to one text node: no node blow-up
    let root = xml::parse(format!("<t>{}</t>", "&amp;x".repeat(100_000)).as_bytes()).unwrap();
    assert_eq!(root.child("t").unwrap().kids.len(), 1);
    // too many attributes: kept up to the cap
    let attrs: String = (0..1000).map(|i| format!(" a{i}=\"\"")).collect();
    let root = xml::parse(format!("<e{attrs}/>").as_bytes()).unwrap();
    assert_eq!(root.child("e").unwrap().attrs.len(), 64);
}

#[test]
fn excel_shared_strings_dates_and_types() {
    let rows = concat!(
        r#"<row r="1"><c r="A1" t="s"><v>1</v></c><c r="B1" s="1"><v>45000</v></c>"#,
        r#"<c r="C1" s="2"><v>45000.25</v></c><c r="D1" t="b"><v>1</v></c><c r="E1" t="e"><v>#DIV/0!</v></c>"#,
        r#"<c r="F1" t="str"><f>A1</f><v>calc</v></c><c r="G1"><v>0.30000000000000004</v></c><c r="H1"/></row>"#,
    );
    let sst = s(
        r#"<sst><si><t>zero</t></si><si><r><t>rich </t></r><r><t>one</t></r><rPh><t>skip</t></rPh></si></sst>"#,
    );
    let styles = s(
        r#"<styleSheet><numFmts><numFmt numFmtId="164" formatCode="&quot;d&quot;0.00"/><numFmt numFmtId="165" formatCode="yyyy-mm-dd hh:mm"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="165"/><xf numFmtId="164"/></cellXfs></styleSheet>"#,
    );
    let book = xlsx_extra(
        rows,
        vec![
            ("xl/sharedStrings.xml".into(), sst),
            ("xl/styles.xml".into(), styles),
        ],
    );
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "t.xlsx", &book)).unwrap();
    let t = texts(&doc.pages[0]);
    for want in [
        "rich one",
        "2023-03-15",
        "2023-03-15 06:00",
        "TRUE",
        "#DIV/0!",
        "calc",
        "0.3",
    ] {
        assert!(t.contains(&want), "{want} in {t:?}");
    }
    assert!(
        !t.iter().any(|x| x.contains("skip")),
        "phonetic runs left out"
    );
}

#[test]
fn powerpoint_repeated_big_slide_hits_the_budget_fast() {
    // 3000 slide entries all pointing at one ~60 MiB slide (tiny compressed): the document
    // budget runs out after a few reads, then each further read fails without unpacking
    let ids: String = (0..3000)
        .map(|i| format!(r#"<p:sldId id="{}" r:id="rId1"/>"#, 256 + i))
        .collect();
    let big = format!(
        r#"<p:sld xmlns:p="p"><p:cSld><p:spTree/></p:cSld>{}</p:sld>"#,
        " ".repeat(60 << 20)
    );
    let deck = zip_of(&[
        (
            "ppt/presentation.xml",
            s(&format!(
                r#"<p:presentation xmlns:p="p" xmlns:r="{R_NS}"><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#
            )),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("rId1", "slides/slide1.xml")]),
        ),
        ("ppt/slides/slide1.xml", s(&big)),
    ]);
    let d = tempfile::tempdir().unwrap();
    let t = std::time::Instant::now();
    let doc = Doc::open(&write(&d, "rep.pptx", &deck)).unwrap();
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    assert_eq!(doc.pages(), 3000);
    assert!(
        has(&doc.pages[2999], "too large"),
        "{:?}",
        texts(&doc.pages[2999])
    );
}

#[test]
fn many_distinct_images_on_one_page_render() {
    // 300 different images on one slide: decoded one at a time
    let pics: String = (0..300)
        .map(|i| format!(r#"<p:pic><p:blipFill><a:blip r:embed="i{i}"/></p:blipFill><p:spPr><a:xfrm><a:off x="{}" y="0"/><a:ext cx="12700" cy="12700"/></a:xfrm></p:spPr></p:pic>"#, i * 12700))
        .collect();
    let ids: Vec<(String, String)> = (0..300)
        .map(|i| (format!("i{i}"), format!("../media/{i}.png")))
        .collect();
    let ids: Vec<(&str, &str)> = ids.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let mut parts = vec![
        (
            "ppt/presentation.xml",
            s(&format!(
                r#"<p:presentation xmlns:p="p" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="3810000" cy="12700"/></p:presentation>"#
            )),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("rId1", "slides/slide1.xml")]),
        ),
        (
            "ppt/slides/slide1.xml",
            s(&format!(
                r#"<p:sld xmlns:p="p" xmlns:a="a" xmlns:r="{R_NS}"><p:cSld><p:spTree>{pics}</p:spTree></p:cSld></p:sld>"#
            )),
        ),
        ("ppt/slides/_rels/slide1.xml.rels", rels(&ids)),
    ];
    let names: Vec<String> = (0..300).map(|i| format!("ppt/media/{i}.png")).collect();
    for n in &names {
        parts.push((n.as_str(), png(64, 64)));
    }
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "pics.pptx", &zip_of(&parts))).unwrap();
    let px = doc.render(0, 300, 1, &|| false).unwrap().unwrap();
    assert!(
        px.chunks(4).all(|p| p == [255, 0, 0, 255]),
        "every image drawn"
    );
}

#[test]
fn excel_broken_big_sheet_still_spends_the_budget() {
    // 400 sheets all pointing at one ~40 MiB sheet that ends in broken XML: each failing read
    // is charged, so the budget stops the rest without unpacking them
    let big = format!(
        r#"<worksheet><sheetData>{}<row r="1"><c r="A1"><v>1</v></c></row></sheetData><<<"#,
        " ".repeat(40 << 20)
    );
    let sheets: String = (0..400)
        .map(|i| format!(r#"<sheet name="S{i}" sheetId="{}" r:id="rId1"/>"#, i + 1))
        .collect();
    let book = zip_of(&[
        (
            "xl/workbook.xml",
            s(&format!(
                r#"<workbook xmlns:r="{R_NS}"><sheets>{sheets}</sheets></workbook>"#
            )),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            rels(&[("rId1", "worksheets/sheet1.xml")]),
        ),
        ("xl/worksheets/sheet1.xml", s(&big)),
    ]);
    let d = tempfile::tempdir().unwrap();
    let t = std::time::Instant::now();
    let doc = Doc::open(&write(&d, "broken.xlsx", &book)).unwrap();
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    assert!(has(&doc.pages[0], "bad XML"), "{:?}", texts(&doc.pages[0]));
    assert!(
        has(&doc.pages[399], "too large"),
        "{:?}",
        texts(&doc.pages[399])
    );
}

#[test]
fn word_styles_headers_footers_and_fields() {
    let body = concat!(
        r#"<w:p><w:r><w:rPr><w:i/></w:rPr><w:t>slanted</w:t></w:r><w:r><w:rPr><w:u w:val="single"/></w:rPr><w:t>lined</w:t></w:r><w:r><w:rPr><w:u w:val="none"/><w:i w:val="0"/></w:rPr><w:t>plain</w:t></w:r></w:p>"#,
        r#"<w:p><w:r><w:br w:type="page"/><w:t>second</w:t></w:r></w:p>"#,
        r#"<w:sectPr><w:headerReference w:type="default" r:id="rH"/><w:footerReference w:type="default" r:id="rF"/><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:bottom="1440" w:left="1440" w:right="1440" w:header="720" w:footer="720"/></w:sectPr>"#,
    );
    let header = r#"<?xml version="1.0"?><w:hdr xmlns:w="w"><w:p><w:r><w:t>Head text</w:t></w:r></w:p></w:hdr>"#;
    let footer = concat!(
        r#"<?xml version="1.0"?><w:ftr xmlns:w="w"><w:p><w:r><w:t xml:space="preserve">Page </w:t></w:r>"#,
        r#"<w:fldSimple w:instr=" PAGE "><w:r><w:t>9</w:t></w:r></w:fldSimple><w:r><w:t xml:space="preserve"> of </w:t></w:r>"#,
        r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> NUMPAGES </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>7</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>"#,
        r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> DATE </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t> cached</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>"#,
    );
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        body,
        &[("rH", "header1.xml"), ("rF", "footer1.xml")],
        vec![
            ("word/header1.xml", s(header)),
            ("word/footer1.xml", s(footer)),
        ],
    );
    let doc = Doc::open(&write(&d, "hf.docx", &bytes)).unwrap();
    assert_eq!(doc.pages(), 2);
    let style = |p: &paint::Page, t: &str| {
        p.items.iter().find_map(|i| match i {
            Item::Text {
                text,
                italic,
                underline,
                ..
            } if text.contains(t) => Some((*italic, *underline)),
            _ => None,
        })
    };
    let p0 = &doc.pages[0];
    assert_eq!(style(p0, "slanted"), Some((true, false)));
    assert_eq!(style(p0, "lined"), Some((false, true)));
    assert_eq!(style(p0, "plain"), Some((false, false)));
    for (i, p) in doc.pages.iter().enumerate() {
        assert!(has(p, "Head text"), "header on page {i}");
        let all = texts(p).concat();
        assert!(all.contains(&format!("Page {} of 2", i + 1)), "{all}");
        assert!(
            all.contains("cached"),
            "other fields keep their result: {all}"
        );
        let fy = p.items.iter().find_map(|it| match it {
            Item::Text { text, y, .. } if text.contains("Page") => Some(*y),
            _ => None,
        });
        assert!(
            fy.is_some_and(|y| y > 792.0 - 72.0 && y < 792.0),
            "footer at the bottom: {fy:?}"
        );
    }
}

/// A deck with a theme (accent1 112233, accent2 445566), a master background from the theme,
/// a theme-filled shape, a chart and two SmartArt diagrams (one drawn, one text only).
fn pptx_rich() -> Vec<u8> {
    let tree = concat!(
        r#"<p:sp><p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="1270000" cy="1270000"/></a:xfrm><a:solidFill><a:schemeClr val="accent1"/></a:solidFill></p:spPr><p:txBody><a:bodyPr/><a:p><a:r><a:rPr i="1" u="sng"/><a:t>themed</a:t></a:r></a:p></p:txBody></p:sp>"#,
        r#"<p:graphicFrame><p:xfrm><a:off x="1270000" y="0"/><a:ext cx="5080000" cy="3810000"/></p:xfrm><a:graphic><a:graphicData><c:chart r:id="rC"/></a:graphicData></a:graphic></p:graphicFrame>"#,
        r#"<p:graphicFrame><p:xfrm><a:off x="2540000" y="5080000"/><a:ext cx="2540000" cy="1270000"/></p:xfrm><a:graphic><a:graphicData><dgm:relIds r:dm="rD"/></a:graphicData></a:graphic></p:graphicFrame>"#,
        r#"<p:graphicFrame><p:xfrm><a:off x="7620000" y="5080000"/><a:ext cx="2540000" cy="1270000"/></p:xfrm><a:graphic><a:graphicData><dgm:relIds r:dm="rD2"/></a:graphicData></a:graphic></p:graphicFrame>"#,
    );
    zip_of(&[
        (
            "ppt/presentation.xml",
            s(&format!(
                r#"<?xml version="1.0"?><p:presentation xmlns:p="p" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/></p:presentation>"#
            )),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("rId2", "slides/slide1.xml")]),
        ),
        (
            "ppt/slides/slide1.xml",
            s(&format!(
                r#"<?xml version="1.0"?><p:sld xmlns:p="p" xmlns:a="a" xmlns:c="c" xmlns:dgm="dgm" xmlns:r="{R_NS}"><p:cSld><p:spTree>{tree}</p:spTree></p:cSld></p:sld>"#
            )),
        ),
        (
            "ppt/slides/_rels/slide1.xml.rels",
            rels(&[
                ("rL", "../slideLayouts/slideLayout1.xml"),
                ("rC", "../charts/chart1.xml"),
                ("rD", "../diagrams/data1.xml"),
                ("rDr", "../diagrams/drawing1.xml"),
                ("rD2", "../diagrams/data2.xml"),
            ]),
        ),
        (
            "ppt/slideLayouts/slideLayout1.xml",
            s(
                r#"<?xml version="1.0"?><p:sldLayout xmlns:p="p"><p:cSld><p:spTree/></p:cSld></p:sldLayout>"#,
            ),
        ),
        (
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
            rels(&[("r1", "../slideMasters/slideMaster1.xml")]),
        ),
        (
            "ppt/slideMasters/slideMaster1.xml",
            s(
                r#"<?xml version="1.0"?><p:sldMaster xmlns:p="p" xmlns:a="a"><p:cSld><p:bg><p:bgRef idx="1001"><a:schemeClr val="accent2"/></p:bgRef></p:bg><p:spTree/></p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2"/></p:sldMaster>"#,
            ),
        ),
        (
            "ppt/slideMasters/_rels/slideMaster1.xml.rels",
            rels(&[("r1", "../theme/theme1.xml")]),
        ),
        (
            "ppt/theme/theme1.xml",
            s(
                r#"<?xml version="1.0"?><a:theme xmlns:a="a"><a:themeElements><a:clrScheme name="t"><a:dk1><a:sysClr val="windowText" lastClr="000000"/></a:dk1><a:lt1><a:srgbClr val="FFFFFF"/></a:lt1><a:accent1><a:srgbClr val="112233"/></a:accent1><a:accent2><a:srgbClr val="445566"/></a:accent2></a:clrScheme></a:themeElements></a:theme>"#,
            ),
        ),
        (
            "ppt/charts/chart1.xml",
            s(concat!(
                r#"<?xml version="1.0"?><c:chartSpace xmlns:c="c" xmlns:a="a"><c:chart><c:title><c:tx><c:rich><a:p><a:r><a:t>Sales</a:t></a:r></a:p></c:rich></c:tx></c:title><c:plotArea><c:barChart><c:barDir val="col"/><c:grouping val="clustered"/>"#,
                r#"<c:ser><c:tx><c:v>North</c:v></c:tx><c:spPr><a:solidFill><a:srgbClr val="AA0000"/></a:solidFill></c:spPr>"#,
                r#"<c:cat><c:strRef><c:strCache><c:ptCount val="2"/><c:pt idx="0"><c:v>R&amp;D</c:v></c:pt><c:pt idx="1"><c:v>Q2</c:v></c:pt></c:strCache></c:strRef></c:cat>"#,
                r#"<c:val><c:numRef><c:numCache><c:ptCount val="2"/><c:pt idx="0"><c:v>3</c:v></c:pt><c:pt idx="1"><c:v>5</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser>"#,
                r#"</c:barChart></c:plotArea><c:legend/></c:chart></c:chartSpace>"#,
            )),
        ),
        (
            "ppt/diagrams/data1.xml",
            s(
                r#"<?xml version="1.0"?><dgm:dataModel xmlns:dgm="dgm" xmlns:a="a" xmlns:dsp="dsp"><dgm:ptLst><dgm:pt modelId="1"><dgm:t><a:p><a:r><a:t>Alpha</a:t></a:r></a:p></dgm:t></dgm:pt></dgm:ptLst><dgm:extLst><a:ext><dsp:dataModelExt relId="rDr"/></a:ext></dgm:extLst></dgm:dataModel>"#,
            ),
        ),
        (
            "ppt/diagrams/drawing1.xml",
            s(
                r#"<?xml version="1.0"?><dsp:drawing xmlns:dsp="dsp" xmlns:a="a" xmlns:dgm="dgm" xmlns:r="r"><dsp:spTree><dsp:sp><dsp:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="1270000" cy="635000"/></a:xfrm><a:prstGeom prst="ellipse"/></dsp:spPr><dsp:style><a:fillRef idx="1"><a:schemeClr val="accent1"><a:lumMod val="60000"/><a:lumOff val="40000"/></a:schemeClr></a:fillRef></dsp:style><dsp:txBody><a:bodyPr/><a:p><a:r><a:t>Alpha</a:t></a:r></a:p></dsp:txBody></dsp:sp><dsp:graphicFrame><dsp:xfrm><a:off x="0" y="0"/><a:ext cx="10" cy="10"/></dsp:xfrm><a:graphic><a:graphicData><dgm:relIds r:dm="rD"/></a:graphicData></a:graphic></dsp:graphicFrame></dsp:spTree></dsp:drawing>"#,
            ),
        ),
        (
            "ppt/diagrams/data2.xml",
            s(
                r#"<?xml version="1.0"?><dgm:dataModel xmlns:dgm="dgm" xmlns:a="a"><dgm:ptLst><dgm:pt modelId="0" type="doc"><dgm:t><a:p><a:r><a:t>root</a:t></a:r></a:p></dgm:t></dgm:pt><dgm:pt modelId="1"><dgm:t><a:p><a:r><a:t>Beta</a:t></a:r></a:p></dgm:t></dgm:pt></dgm:ptLst></dgm:dataModel>"#,
            ),
        ),
    ])
}

#[test]
fn powerpoint_theme_chart_smart_art() {
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "rich.pptx", &pptx_rich())).unwrap();
    let p = &doc.pages[0];
    // master background from the theme (bgRef accent2)
    assert_eq!(
        p.items.first(),
        Some(&Item::Rect {
            x: 0.0,
            y: 0.0,
            w: 960.0,
            h: 540.0,
            color: [0x44, 0x55, 0x66]
        })
    );
    type Poly<'a> = (&'a [(f32, f32)], [u8; 3]);
    let polys: Vec<Poly> = p
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Poly { pts, color } => Some((pts.as_slice(), *color)),
            _ => None,
        })
        .collect();
    assert!(
        polys.iter().any(|(_, c)| *c == [0x11, 0x22, 0x33]),
        "schemeClr fill"
    );
    // SmartArt ellipse: accent1 lightened, placed in its frame (200, 400), 100 x 50
    let (pts, c) = polys
        .iter()
        .find(|(pts, _)| pts.len() == 64)
        .expect("ellipse");
    assert!(
        c.iter().zip([0x11, 0x22, 0x33]).all(|(&v, o)| v > o + 0x20),
        "lumMod/lumOff applied: {c:?}"
    );
    assert!(
        pts.iter()
            .all(|&(x, y)| (199.0..=301.0).contains(&x) && (399.0..=451.0).contains(&y))
    );
    assert_eq!(
        polys.iter().filter(|(p, _)| p.len() == 64).count(),
        1,
        "the self-reference is not followed"
    );
    let themed = p.items.iter().find_map(|i| match i {
        Item::Text {
            text,
            italic,
            underline,
            ..
        } if text == "themed" => Some((*italic, *underline)),
        _ => None,
    });
    assert_eq!(themed, Some((true, true)));
    // chart: title, legend, two columns in the series color, category labels
    for t in ["Sales", "North", "R&D", "Q2", "Alpha"] {
        assert!(has(p, t), "{t} missing: {:?}", texts(p));
    }
    let bars: Vec<f32> = p
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Rect {
                w,
                h,
                color: [0xAA, 0, 0],
                ..
            } if *w > 8.0 => Some(*h),
            _ => None,
        })
        .collect();
    assert_eq!(bars.len(), 2, "{bars:?}");
    assert!(bars[1] > bars[0] * 1.5, "5 is taller than 3: {bars:?}");
    // SmartArt without a drawing: its node text as a list
    assert!(has(p, "\u{2022} Beta") && !has(p, "root"));
    assert!(doc.render(0, 480, 270, &|| false).unwrap().is_some());
}

#[test]
fn hostile_charts_stay_bounded() {
    let d = tempfile::tempdir().unwrap();
    let mut pts = String::new();
    for i in 0..5000 {
        pts += &format!(
            r#"<c:pt idx="{i}"><c:v>{}</c:v></c:pt>"#,
            if i % 7 == 0 {
                "NaN".into()
            } else {
                (i as f64 * 1e300).to_string()
            }
        );
    }
    let chart = format!(
        r#"<?xml version="1.0"?><c:chartSpace xmlns:c="c"><c:chart><c:plotArea><c:pieChart><c:ser><c:val><c:numCache><c:ptCount val="4000000000"/>{pts}<c:pt idx="99999999"><c:v>1</c:v></c:pt></c:numCache></c:val></c:ser></c:pieChart></c:plotArea></c:chart></c:chartSpace>"#
    );
    let body = r#"<w:p><w:r><w:drawing><wp:inline><wp:extent cx="1e30" cy="-5"/><a:graphic><a:graphicData><c:chart xmlns:c="c" r:id="rC"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#;
    let bytes = docx_body(
        body,
        &[("rC", "charts/chart1.xml")],
        vec![("word/charts/chart1.xml", s(&chart))],
    );
    let doc = Doc::open(&write(&d, "c.docx", &bytes)).unwrap();
    assert!(doc.render(0, 300, 400, &|| false).unwrap().is_some());
}

#[test]
fn repeated_chart_references_hit_the_item_budget() {
    // one chart part (10 series x 30 points) referenced 1000 times
    let mut sers = String::new();
    for k in 0..10 {
        let pts: String = (0..30)
            .map(|i| format!(r#"<c:pt idx="{i}"><c:v>{}</c:v></c:pt>"#, i + k))
            .collect();
        sers += &format!(
            r#"<c:ser><c:val><c:numCache><c:ptCount val="2000"/>{pts}</c:numCache></c:val></c:ser>"#
        );
    }
    let chart = format!(
        r#"<?xml version="1.0"?><c:chartSpace xmlns:c="c"><c:chart><c:plotArea><c:barChart>{sers}</c:barChart></c:plotArea></c:chart></c:chartSpace>"#
    );
    let one = r#"<w:p><w:r><w:drawing><wp:inline><wp:extent cx="1270000" cy="1270000"/><a:graphic><a:graphicData><c:chart xmlns:c="c" r:id="rC"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        &one.repeat(1000),
        &[("rC", "charts/chart1.xml")],
        vec![("word/charts/chart1.xml", s(&chart))],
    );
    let doc = Doc::open(&write(&d, "many.docx", &bytes)).unwrap();
    let items: usize = doc.pages.iter().map(|p| p.items.len()).sum();
    assert!(items < 400_000, "{items} items");
    assert!(
        doc.pages.iter().any(|p| has(p, "chart not draw")),
        "the rest become notes"
    );
}

#[test]
fn headers_are_shared_and_clipped_across_many_pages() {
    let header: String = (0..3000)
        .map(|i| format!("<w:p><w:r><w:t>h{i}</w:t></w:r></w:p>"))
        .collect();
    let header = format!(r#"<?xml version="1.0"?><w:hdr xmlns:w="w">{header}</w:hdr>"#);
    let footer = r#"<?xml version="1.0"?><w:ftr xmlns:w="w"><w:p><w:fldSimple w:instr="PAGE"/></w:p></w:ftr>"#;
    let body = r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#.repeat(2000)
        + r#"<w:sectPr><w:headerReference r:id="rH"/><w:footerReference r:id="rF"/></w:sectPr>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        &body,
        &[("rH", "header1.xml"), ("rF", "footer1.xml")],
        vec![
            ("word/header1.xml", s(&header)),
            ("word/footer1.xml", s(footer)),
        ],
    );
    let doc = Doc::open(&write(&d, "long.docx", &bytes)).unwrap();
    assert!(doc.pages() > 1000);
    let (a, b) = (&doc.pages[1], &doc.pages[2]);
    let (sa, sb) = (a.shared.as_ref().unwrap(), b.shared.as_ref().unwrap());
    assert!(std::sync::Arc::ptr_eq(sa, sb), "one overlay for all pages");
    assert!(sa.len() < 20, "header clipped to its area: {}", sa.len());
    assert!(has(b, "3") && has(a, "2"), "page numbers per page");
}

#[test]
fn tall_header_pushes_the_body_down() {
    // a 100 pt logo in a header at 21.6 pt, top margin 46.8 pt: the body starts below the logo
    let header = format!(
        r#"<?xml version="1.0"?><w:hdr xmlns:w="w" xmlns:wp="wp" xmlns:a="a" xmlns:r="{R_NS}"><w:p><w:r><w:drawing><wp:inline><wp:extent cx="1270000" cy="1270000"/><a:graphic><a:graphicData><pic:pic><pic:blipFill><a:blip r:embed="rL"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p></w:hdr>"#
    );
    let body = r#"<w:p><w:r><w:t>body text</w:t></w:r></w:p><w:sectPr><w:headerReference w:type="default" r:id="rH"/><w:pgMar w:top="936" w:bottom="835" w:left="1037" w:right="1037" w:header="432" w:footer="432"/></w:sectPr>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        body,
        &[("rH", "header1.xml")],
        vec![
            ("word/header1.xml", s(&header)),
            (
                "word/_rels/header1.xml.rels",
                rels(&[("rL", "media/logo.png")]),
            ),
            ("word/media/logo.png", png(4, 4)),
        ],
    );
    let doc = Doc::open(&write(&d, "logo.docx", &bytes)).unwrap();
    let p = &doc.pages[0];
    let logo = p
        .shared
        .iter()
        .flat_map(|s| s.iter())
        .find_map(|i| match i {
            Item::Image { y, h, .. } => Some(y + h),
            _ => None,
        });
    let text = p.items.iter().find_map(|i| match i {
        // the line top: baseline - the system font's ascent (not `size`: it differs per OS)
        Item::Text { y, size, text, .. } if text.contains("body") => Some(y - paint::ascent(*size)),
        _ => None,
    });
    let (logo, text) = (logo.expect("logo"), text.expect("text"));
    assert!(
        text + 0.01 >= logo,
        "body top {text} under the logo bottom {logo}"
    );
}

#[test]
fn word_lists_number_by_style_and_level() {
    let numbering = concat!(
        r#"<?xml version="1.0"?><w:numbering xmlns:w="w">"#,
        r#"<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl><w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="lowerLetter"/><w:lvlText w:val="%2)"/></w:lvl></w:abstractNum>"#,
        r#"<w:num w:numId="5"><w:abstractNumId w:val="0"/></w:num></w:numbering>"#,
    );
    let styles = r#"<?xml version="1.0"?><w:styles xmlns:w="w"><w:style w:styleId="ListNumber"><w:pPr><w:numPr><w:numId w:val="5"/></w:numPr></w:pPr></w:style></w:styles>"#;
    let item = |t: &str, extra: &str| {
        format!(
            r#"<w:p><w:pPr><w:pStyle w:val="ListNumber"/>{extra}</w:pPr><w:r><w:t>{t}</w:t></w:r></w:p>"#
        )
    };
    let body = item("one", "")
        + &item(
            "sub",
            r#"<w:numPr><w:ilvl w:val="1"/><w:numId w:val="5"/></w:numPr>"#,
        )
        + &item("two", "")
        + &item(
            "plain",
            r#"<w:numPr><w:ilvl w:val="0"/><w:numId w:val="0"/></w:numPr>"#,
        );
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        &body,
        &[],
        vec![
            ("word/numbering.xml", s(numbering)),
            ("word/styles.xml", s(styles)),
        ],
    );
    let doc = Doc::open(&write(&d, "list.docx", &bytes)).unwrap();
    let all = texts(&doc.pages[0]).concat();
    for want in ["1. one", "a) sub", "2. two"] {
        assert!(all.contains(want), "{want} in {all}");
    }
    assert!(
        !all.contains('\u{2022}') && all.contains("plain"),
        "numId 0 is no list: {all}"
    );
}

#[test]
fn hostile_list_numbering_stays_small() {
    let mut numbering = String::from(r#"<?xml version="1.0"?><w:numbering xmlns:w="w">"#);
    numbering += &format!(
        r#"<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="99999999"/><w:numFmt w:val="lowerLetter"/><w:lvlText w:val="{}"/></w:lvl><w:lvl w:ilvl="1"><w:start w:val="0"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%2."/></w:lvl></w:abstractNum>"#,
        "%1".repeat(100_000)
    );
    for i in 0..50_000 {
        numbering += &format!(r#"<w:num w:numId="{i}"><w:abstractNumId w:val="0"/></w:num>"#);
    }
    numbering += "</w:numbering>";
    let item = |lvl: u8| {
        format!(
            r#"<w:p><w:pPr><w:numPr><w:ilvl w:val="{lvl}"/><w:numId w:val="7"/></w:numPr></w:pPr><w:r><w:t>x</w:t></w:r></w:p>"#
        )
    };
    let body = item(0).repeat(200) + &item(1) + &item(1);
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(&body, &[], vec![("word/numbering.xml", s(&numbering))]);
    let doc = Doc::open(&write(&d, "hostile-list.docx", &bytes)).unwrap();
    let longest = doc
        .pages
        .iter()
        .flat_map(texts)
        .map(str::len)
        .max()
        .unwrap();
    assert!(longest < 2_000, "label bounded: {longest}");
    // start 0 is shown as 0, then 1
    let all: String = doc.pages.iter().flat_map(texts).collect();
    assert!(all.contains("0. x") && all.contains("1. x"), "start 0");
}

#[test]
fn first_page_header_moves_only_the_first_page() {
    let tall = r#"<?xml version="1.0"?><w:hdr xmlns:w="w"><w:p><w:r><w:rPr><w:sz w:val="200"/></w:rPr><w:t>BIG</w:t></w:r></w:p></w:hdr>"#;
    let small =
        r#"<?xml version="1.0"?><w:hdr xmlns:w="w"><w:p><w:r><w:t>small</w:t></w:r></w:p></w:hdr>"#;
    let body = r#"<w:p><w:r><w:t>one</w:t><w:br w:type="page"/><w:t>two</w:t></w:r></w:p><w:sectPr><w:headerReference w:type="first" r:id="rF"/><w:headerReference w:type="default" r:id="rD"/><w:titlePg/><w:pgMar w:top="720" w:header="360" w:bottom="720" w:left="720" w:right="720"/></w:sectPr>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        body,
        &[("rF", "header1.xml"), ("rD", "header2.xml")],
        vec![
            ("word/header1.xml", s(tall)),
            ("word/header2.xml", s(small)),
        ],
    );
    let doc = Doc::open(&write(&d, "first.docx", &bytes)).unwrap();
    let top = |p: &paint::Page, t: &str| {
        p.items.iter().find_map(|i| match i {
            Item::Text { y, text, .. } if text.contains(t) => Some(*y),
            _ => None,
        })
    };
    let (one, two) = (
        top(&doc.pages[0], "one").unwrap(),
        top(&doc.pages[1], "two").unwrap(),
    );
    assert!(
        one > 100.0 && two < 70.0,
        "page 1 below the big header ({one}), page 2 not ({two})"
    );
}

#[test]
fn text_is_measured_in_points() {
    // an em is `size` points (ab_glyph's pt_to_px_scale would make it 4/3 bigger)
    let w = paint::text_width("MMMMMMMMMM", 10.0, false);
    assert!((50.0..100.0).contains(&w), "{w}");
    assert!(paint::ascent(10.0) < 11.5, "{}", paint::ascent(10.0));
}

/// The text item `t`: (x, y, size, bold, italic, color).
fn text_item(p: &paint::Page, t: &str) -> Option<(f32, f32, f32, bool, bool, [u8; 3])> {
    p.items.iter().find_map(|i| match i {
        Item::Text {
            text,
            x,
            y,
            size,
            bold,
            italic,
            color,
            ..
        } if text.contains(t) => Some((*x, *y, *size, *bold, *italic, *color)),
        _ => None,
    })
}

#[test]
fn word_styles_inherit_from_styles_xml() {
    let styles = concat!(
        r#"<?xml version="1.0"?><w:styles xmlns:w="w"><w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="24"/></w:rPr></w:rPrDefault></w:docDefaults>"#,
        r#"<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:pPr><w:spacing w:after="0"/></w:pPr></w:style>"#,
        r#"<w:style w:type="paragraph" w:styleId="Quoted"><w:pPr><w:ind w:left="1440"/><w:jc w:val="right"/></w:pPr><w:rPr><w:i/></w:rPr></w:style>"#,
        r#"<w:style w:type="paragraph" w:styleId="Base"><w:rPr><w:b/></w:rPr></w:style>"#,
        r#"<w:style w:type="paragraph" w:styleId="Heading1"><w:basedOn w:val="Base"/><w:rPr><w:sz w:val="32"/><w:color w:val="2F5496"/></w:rPr></w:style>"#,
        r#"<w:style w:type="character" w:styleId="Strong"><w:rPr><w:b/></w:rPr></w:style>"#,
        r#"<w:style w:type="paragraph" w:styleId="Loop"><w:basedOn w:val="Loop"/></w:style>"#,
        r#"<w:style w:type="table" w:styleId="Grid"><w:pPr><w:spacing w:before="400"/></w:pPr></w:style>"#,
        r#"</w:styles>"#,
    );
    let body = concat!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Heading</w:t></w:r></w:p>"#,
        r#"<w:p><w:r><w:t>plain</w:t></w:r><w:r><w:rPr><w:rStyle w:val="Strong"/></w:rPr><w:t>strong</w:t></w:r></w:p>"#,
        r#"<w:p><w:pPr><w:pStyle w:val="Loop"/></w:pPr><w:r><w:t>looped</w:t></w:r></w:p>"#,
        r#"<w:tbl><w:tblPr><w:tblStyle w:val="Grid"/><w:jc w:val="center"/></w:tblPr><w:tblGrid><w:gridCol w:w="2000"/></w:tblGrid><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p><w:p><w:r><w:t>below</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#,
    );
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(body, &[], vec![("word/styles.xml", s(styles))]);
    let doc = Doc::open(&write(&d, "styles.docx", &bytes)).unwrap();
    let p = &doc.pages[0];
    let (_, _, size, bold, _, color) = text_item(p, "Heading").unwrap();
    assert_eq!(
        (size, bold, color),
        (16.0, true, [0x2F, 0x54, 0x96]),
        "basedOn chain"
    );
    let (px, _, size, bold, italic, _) = text_item(p, "plain").unwrap();
    // docDefaults size; a non-default style ("Quoted") is not the default paragraph style
    assert_eq!((size, bold, italic), (12.0, false, false));
    assert!((70.0..75.0).contains(&px), "no indent: {px}");
    assert!(text_item(p, "strong").unwrap().3, "character style");
    assert!(text_item(p, "looped").is_some(), "a basedOn cycle ends");
    // a 100 pt table centered on a 468 pt text column from 72 pt
    let (cx, ..) = text_item(p, "cell").unwrap();
    assert!((250.0..270.0).contains(&cx), "centered table: {cx}");
    // the table style's spacing (20 pt before; Normal sets none) applies to cell paragraphs
    let (_, cell_y, ..) = text_item(p, "cell").unwrap();
    let (_, below_y, ..) = text_item(p, "below").unwrap();
    assert!(
        below_y - cell_y > 30.0,
        "table style spacing: {cell_y} {below_y}"
    );
}

fn pptx_styled() -> Vec<u8> {
    let master = concat!(
        r#"<?xml version="1.0"?><p:sldMaster xmlns:p="p" xmlns:a="a"><p:cSld><p:spTree>"#,
        r#"<p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="12192000" cy="1270000"/></a:xfrm></p:spPr><p:txBody><a:bodyPr anchor="ctr"/></p:txBody></p:sp>"#,
        r#"<p:sp><p:nvSpPr><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="0" y="1270000"/><a:ext cx="6096000" cy="3810000"/></a:xfrm></p:spPr></p:sp>"#,
        r#"</p:spTree></p:cSld><p:txStyles><p:titleStyle><a:lvl1pPr algn="ctr"><a:defRPr sz="4400" b="0"/></a:lvl1pPr></p:titleStyle>"#,
        r#"<p:bodyStyle><a:lvl1pPr marL="342900" indent="-342900"><a:buChar char="&#8226;"/><a:defRPr sz="3200"/></a:lvl1pPr><a:lvl2pPr marL="742950" indent="-285750"><a:buChar char="&#8211;"/><a:defRPr sz="2800"/></a:lvl2pPr></p:bodyStyle></p:txStyles></p:sldMaster>"#,
    );
    let tree = concat!(
        r#"<p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>Centered</a:t></a:r></a:p></p:txBody></p:sp>"#,
        r#"<p:sp><p:nvSpPr><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>Top</a:t></a:r></a:p><a:p><a:pPr lvl="1"/><a:r><a:t>Nested</a:t></a:r></a:p><a:p><a:pPr><a:buNone/></a:pPr><a:r><a:t>Bare</a:t></a:r></a:p></p:txBody></p:sp>"#,
        r#"<p:cxnSp><p:spPr><a:xfrm flipV="1"><a:off x="6350000" y="1270000"/><a:ext cx="1270000" cy="0"/></a:xfrm><a:prstGeom prst="line"/><a:ln w="12700"><a:solidFill><a:srgbClr val="0000FF"/></a:solidFill></a:ln></p:spPr></p:cxnSp>"#,
        r#"<p:sp><p:spPr><a:xfrm><a:off x="6350000" y="2540000"/><a:ext cx="1270000" cy="1270000"/></a:xfrm><a:custGeom><a:gdLst><a:gd name="half" fmla="*/ 1 w 2"/></a:gdLst><a:pathLst><a:path><a:moveTo><a:pt x="0" y="0"/></a:moveTo><a:lnTo><a:pt x="half" y="h"/></a:lnTo><a:cubicBezTo><a:pt x="w" y="h"/><a:pt x="w" y="0"/><a:pt x="w" y="0"/></a:cubicBezTo><a:close/></a:path></a:pathLst></a:custGeom><a:solidFill><a:srgbClr val="00AA00"/></a:solidFill></p:spPr></p:sp>"#,
        r#"<p:graphicFrame><p:xfrm><a:off x="7620000" y="0"/><a:ext cx="2540000" cy="508000"/></p:xfrm><a:graphic><a:graphicData><a:tbl><a:tblPr firstRow="1" bandRow="1"><a:tableStyleId>{S1}</a:tableStyleId></a:tblPr><a:tblGrid><a:gridCol w="2540000"/></a:tblGrid><a:tr h="254000"><a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>Head</a:t></a:r></a:p></a:txBody></a:tc></a:tr><a:tr h="254000"><a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>Line one</a:t></a:r><a:br/><a:r><a:t>Line two</a:t></a:r><a:br/><a:r><a:t>Line three</a:t></a:r></a:p></a:txBody></a:tc></a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame>"#,
        r#"<p:graphicFrame><p:xfrm><a:off x="7620000" y="2540000"/><a:ext cx="3810000" cy="3810000"/></p:xfrm><a:graphic><a:graphicData><c:chart r:id="rC"/></a:graphicData></a:graphic></p:graphicFrame>"#,
    );
    let table_styles = concat!(
        r#"<?xml version="1.0"?><a:tblStyleLst xmlns:a="a"><a:tblStyle styleId="{S1}"><a:wholeTbl><a:tcStyle><a:fill><a:noFill/></a:fill></a:tcStyle></a:wholeTbl>"#,
        r#"<a:firstRow><a:tcTxStyle b="on"><a:srgbClr val="FFFF00"/></a:tcTxStyle><a:tcStyle><a:fillRef idx="1"><a:srgbClr val="800000"/></a:fillRef></a:tcStyle></a:firstRow></a:tblStyle></a:tblStyleLst>"#,
    );
    let chart = concat!(
        r#"<?xml version="1.0"?><c:chartSpace xmlns:c="c" xmlns:a="a"><c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:barChart><c:barDir val="bar"/>"#,
        r#"<c:ser><c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>First</c:v></c:pt><c:pt idx="1"><c:v>Second</c:v></c:pt></c:strCache></c:strRef></c:cat>"#,
        r#"<c:val><c:numRef><c:numCache><c:pt idx="0"><c:v>1</c:v></c:pt><c:pt idx="1"><c:v>2</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser>"#,
        r#"</c:barChart></c:plotArea></c:chart><c:txPr><a:bodyPr/><a:p><a:pPr><a:defRPr sz="1800"/></a:pPr></a:p></c:txPr></c:chartSpace>"#,
    );
    zip_of(&[
        (
            "ppt/presentation.xml",
            s(&format!(
                r#"<?xml version="1.0"?><p:presentation xmlns:p="p" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/></p:presentation>"#
            )),
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("rId2", "slides/slide1.xml")]),
        ),
        ("ppt/tableStyles.xml", s(table_styles)),
        (
            "ppt/slides/slide1.xml",
            s(&format!(
                r#"<?xml version="1.0"?><p:sld xmlns:p="p" xmlns:a="a" xmlns:c="c" xmlns:r="{R_NS}"><p:cSld><p:spTree>{tree}</p:spTree></p:cSld></p:sld>"#
            )),
        ),
        (
            "ppt/slides/_rels/slide1.xml.rels",
            rels(&[
                ("rL", "../slideLayouts/slideLayout1.xml"),
                ("rC", "../charts/chart1.xml"),
            ]),
        ),
        (
            "ppt/slideLayouts/slideLayout1.xml",
            s(
                r#"<?xml version="1.0"?><p:sldLayout xmlns:p="p"><p:cSld><p:spTree/></p:cSld></p:sldLayout>"#,
            ),
        ),
        (
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
            rels(&[("r1", "../slideMasters/slideMaster1.xml")]),
        ),
        ("ppt/slideMasters/slideMaster1.xml", s(master)),
        ("ppt/charts/chart1.xml", s(chart)),
    ])
}

#[test]
fn powerpoint_master_styles_connectors_tables_charts() {
    let d = tempfile::tempdir().unwrap();
    let doc = Doc::open(&write(&d, "styled.pptx", &pptx_styled())).unwrap();
    let p = &doc.pages[0];
    // title: the master's titleStyle (44 pt, not bold, centered on the 960 pt slide)
    let (tx, ty, size, bold, ..) = text_item(p, "Centered").unwrap();
    let tw = paint::text_width("Centered", 44.0, false);
    assert_eq!((size, bold), (44.0, false));
    assert!((tx + tw / 2.0 - 480.0).abs() < 2.0, "centered: {tx}");
    assert!(
        (40.0..80.0).contains(&ty),
        "anchored middle of 0..100: {ty}"
    );
    // body: bullets and level indents from bodyStyle; buNone drops the bullet
    let (top_x, top_y, top_size, ..) = text_item(p, "Top").unwrap();
    let (nest_x, _, nest_size, ..) = text_item(p, "Nested").unwrap();
    assert_eq!((top_size, nest_size), (32.0, 28.0));
    assert!(nest_x > top_x + 20.0, "level 2 indented: {top_x} {nest_x}");
    let bullet = text_item(p, "\u{2022}").expect("level 1 bullet");
    assert!(bullet.0 < top_x && (bullet.1 - top_y).abs() < 0.5);
    assert!(text_item(p, "\u{2013}").is_some(), "level 2 bullet");
    let bullets = texts(p).iter().filter(|t| **t == "\u{2022}").count();
    assert_eq!(bullets, 1, "buNone: {:?}", texts(p));
    // connector: an open line, flipped vertically (zero height, so still flat)
    assert!(
        p.items
            .iter()
            .any(|i| matches!(i, Item::Line { pts, color: [0, 0, 255], .. }
        if pts.len() == 2 && (pts[0].0 - 500.0).abs() < 0.5 && (pts[1].0 - 600.0).abs() < 0.5))
    );
    // custom geometry: the guide "*/ 1 w 2" is the middle of the box
    let geo = p.items.iter().find_map(|i| match i {
        Item::Poly {
            pts,
            color: [0, 0xAA, 0],
        } => Some(pts),
        _ => None,
    });
    let geo = geo.expect("custom shape filled");
    assert!(
        geo.iter()
            .any(|&(x, y)| (x - 550.0).abs() < 0.5 && (y - 300.0).abs() < 0.5)
    );
    // table style: header fill (fillRef) and text from tableStyles.xml; rows grow to fit
    assert!(p.items.iter().any(|i| matches!(
        i,
        Item::Rect {
            color: [0x80, 0, 0],
            ..
        }
    )));
    let head = text_item(p, "Head").unwrap();
    assert!(head.3 && head.5 == [0xFF, 0xFF, 0], "header text {head:?}");
    let last = text_item(p, "Line three").unwrap();
    assert!(
        last.1 > 20.0 + 20.0 + 18.0,
        "row grew for three lines: {}",
        last.1
    );
    // horizontal bars: the first category at the bottom, text at the chart's 18 pt
    let (_, first_y, first_size, ..) = text_item(p, "First").unwrap();
    let (_, second_y, ..) = text_item(p, "Second").unwrap();
    assert!(first_y > second_y, "bottom-up: {first_y} {second_y}");
    assert_eq!(first_size, 18.0);
    assert!(doc.render(0, 480, 270, &|| false).unwrap().is_some());
}

/// Hand-written display order: the letters of a Hebrew word from left to right.
fn rev(s: &str) -> String {
    s.chars().rev().collect()
}

/// The lines of a page, top to bottom: (left edge, right edge, text as seen left to right).
fn seen(p: &paint::Page) -> Vec<(f32, f32, String)> {
    let mut items: Vec<_> = p
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Text {
                x,
                y,
                size,
                bold,
                text,
                ..
            } => Some((*y, *x, x + paint::text_width(text, *size, *bold), text)),
            _ => None,
        })
        .collect();
    items.sort_by(|a, b| (a.0, a.1).partial_cmp(&(b.0, b.1)).unwrap());
    let mut out: Vec<(f32, f32, String)> = Vec::new();
    let mut last = f32::MIN;
    for (y, x0, x1, t) in items {
        match out.last_mut() {
            Some(l) if y == last => {
                l.1 = x1;
                l.2.push_str(t);
            }
            _ => out.push((x0, x1, t.clone())),
        }
        last = y;
    }
    out
}

fn runs(texts: &[&str]) -> Vec<paint::Run> {
    texts
        .iter()
        .enumerate()
        .map(|(i, t)| paint::Run {
            text: (*t).into(),
            size: 12.0,
            // neighbours differ in style, so they stay separate pieces
            bold: i % 2 == 1,
            ..paint::Run::default()
        })
        .collect()
}

/// `texts` as one paragraph on one line, as seen left to right.
fn line_of(texts: &[&str], rtl: bool) -> String {
    let lines = paint::wrap(&runs(texts), 1000.0, 12.0, rtl);
    assert_eq!(lines.len(), 1);
    lines[0].pieces.iter().map(|p| p.1.text.as_str()).collect()
}

const MIXED: &str = "קובץ ה-Dockerfile מוגש (גרסת gcc 5.3)";

#[test]
fn mixed_lines_show_in_display_order() {
    let (file, the, served, version) = (rev("קובץ"), rev("ה"), rev("מוגש"), rev("גרסת"));
    assert_eq!(
        line_of(&[MIXED], true),
        format!("(gcc 5.3 {version}) {served} Dockerfile-{the} {file}"),
        "right-to-left paragraph, brackets mirrored"
    );
    // the same in runs: levels and brackets cross the run boundaries
    let split = ["קובץ ה-", "Dockerfile", " מוגש (גר", "סת gcc 5", ".3)"];
    assert_eq!(line_of(&split, true), line_of(&[MIXED], true));
    // a left-to-right paragraph: the Hebrew inside it is still right to left
    assert_eq!(
        line_of(&["See שלום עולם (ok) now"], false),
        format!("See {} (ok) now", rev("שלום עולם"))
    );
    // a line break does not end the paragraph; each line is ordered on its own
    let lines = paint::wrap(&runs(&["שלום\nab עולם"]), 1000.0, 12.0, true);
    let text = |i: usize| lines[i].pieces[0].1.text.clone();
    assert_eq!(
        (text(0), text(1)),
        (rev("שלום"), format!("{} ab", rev("עולם")))
    );
}

#[test]
fn a_run_boundary_inside_a_hebrew_word_keeps_the_word() {
    let lines = paint::wrap(&runs(&["של", "ום"]), 1000.0, 12.0, true);
    let p = &lines[0].pieces;
    assert_eq!(
        (p[0].1.text.as_str(), p[0].1.bold),
        (rev("ום").as_str(), true)
    );
    assert_eq!(
        (p[1].1.text.as_str(), p[1].1.bold),
        (rev("של").as_str(), false)
    );
    assert!((p[1].0 - paint::text_width(&p[0].1.text, 12.0, true)).abs() < 0.01);
}

#[test]
fn marked_runs_take_their_punctuation_along() {
    let mut r = runs(&["שלום", "."]);
    let show = |r: &[paint::Run]| -> String {
        let l = paint::wrap(r, 1000.0, 12.0, false);
        l[0].pieces.iter().map(|p| p.1.text.as_str()).collect()
    };
    assert_eq!(show(&r), format!("{}.", rev("שלום")));
    r.iter_mut().for_each(|r| r.rtl = true);
    assert_eq!(show(&r), format!(".{}", rev("שלום")));
    // a number split over two marked runs stays one number
    let mut r = runs(&["20", "26 שנה"]);
    r.iter_mut().for_each(|r| r.rtl = true);
    let l = paint::wrap(&r, 1000.0, 12.0, true);
    let t: String = l[0].pieces.iter().map(|p| p.1.text.as_str()).collect();
    assert_eq!(t, format!("{} 2026", rev("שנה")));
}

#[test]
fn points_stay_after_their_letter() {
    // shin + shin dot + qamats, lamed + holam, final mem
    let word = "ש\u{5C1}\u{5B8}ל\u{5B9}ם";
    let want = "םל\u{5B9}ש\u{5C1}\u{5B8}";
    assert_eq!(line_of(&[word], true), want);
    assert_eq!(paint::visual(word.into()), want);
    // a point in a run of its own still sits on its letter
    assert_eq!(line_of(&["אב", "\u{5B8}", "ג"], true), "גב\u{5B8}א");
}

/// The columns (of 100) with ink, `text` drawn at x = 20.
fn ink(text: &str) -> Vec<usize> {
    let mut page = paint::Page::new(100.0, 60.0);
    page.items.push(Item::Text {
        x: 20.0,
        y: 40.0,
        size: 24.0,
        bold: false,
        italic: false,
        underline: false,
        color: paint::BLACK,
        text: text.into(),
    });
    let px = paint::render(&page, 100, 60, &mut |_, _, _| None, &|| false).unwrap();
    (0..100)
        .filter(|x| (0..60).any(|y| px[(y * 100 + x) * 4] < 200))
        .collect()
}

#[test]
fn direction_characters_are_not_drawn() {
    let marks = "\u{200E}\u{200F}\u{61C}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}";
    assert_eq!(ink(marks), [0usize; 0]);
    assert_eq!(paint::text_width(marks, 12.0, false), 0.0);
    assert_eq!(ink("a\u{200E}b\u{2069}"), ink("ab"));
    // and they are gone from reordered text
    assert_eq!(
        line_of(&["שם \u{200E}make\u{200E} \u{2067}טוב\u{2069}"], true),
        format!("{} make {}", rev("טוב"), rev("שם"))
    );
}

#[test]
fn hebrew_points_are_drawn_on_the_letter() {
    let (bare, pointed) = (ink("ה"), ink("ה\u{5B8}"));
    let ends = |v: &[usize]| (v[0], v[v.len() - 1]);
    assert_eq!(ends(&bare), ends(&pointed));
    assert_eq!(
        paint::text_width("ה\u{5B8}", 24.0, false),
        paint::text_width("ה", 24.0, false)
    );
}

#[test]
fn text_without_hebrew_is_left_alone() {
    let r = runs(&["(plain) ", "text, 5.3 ", "\u{6f22}\u{5b57} e\u{301}"]);
    let lines = paint::wrap(&r, 1000.0, 12.0, false);
    let pieces: Vec<_> = lines[0].pieces.iter().map(|p| p.1.clone()).collect();
    assert_eq!(pieces, r);
    assert_eq!(paint::visual("a (b) <c>".into()), "a (b) <c>");
}

#[test]
fn wrapped_hebrew_keeps_the_first_words_on_the_first_line() {
    let text = "אחת שתים שלוש ארבע חמש שש";
    let width = paint::text_width("אחת שתים שלוש ", 12.0, false) + 1.0;
    let lines = paint::wrap(&runs(&[text]), width, 12.0, true);
    let got: Vec<&str> = lines.iter().map(|l| l.pieces[0].1.text.trim()).collect();
    assert_eq!(got, [rev("אחת שתים שלוש"), rev("ארבע חמש שש")]);
}

/// `ppr` + `text` as a Word paragraph.
fn word_p(ppr: &str, text: &str) -> String {
    format!(r#"<w:p><w:pPr>{ppr}</w:pPr><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>"#)
}

/// The text column of `docx_body` pages: Letter, 1" margins.
const COLUMN: (f32, f32) = (72.0, 540.0);

#[track_caller]
fn near(a: f32, b: f32) {
    assert!((a - b).abs() < 1.0, "{a} is not {b}");
}

#[test]
fn word_bidi_paragraphs_start_at_the_right() {
    let numbering = concat!(
        r#"<?xml version="1.0"?><w:numbering xmlns:w="w">"#,
        r#"<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl></w:abstractNum>"#,
        r#"<w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/></w:lvl></w:abstractNum>"#,
        r#"<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num><w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num></w:numbering>"#,
    );
    let styles = concat!(
        r#"<?xml version="1.0"?><w:styles xmlns:w="w">"#,
        r#"<w:style w:type="paragraph" w:styleId="Base"><w:pPr><w:bidi/></w:pPr></w:style>"#,
        r#"<w:style w:type="paragraph" w:styleId="Child"><w:basedOn w:val="Base"/></w:style></w:styles>"#,
    );
    let num = |id: u32| {
        format!(
            r#"<w:pStyle w:val="Child"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="{id}"/></w:numPr>"#
        )
    };
    let word = "שלום";
    let body = [
        word_p("<w:bidi/>", word),
        word_p(r#"<w:pStyle w:val="Child"/>"#, word),
        word_p(r#"<w:pStyle w:val="Child"/><w:bidi w:val="0"/>"#, word),
        word_p(r#"<w:bidi/><w:jc w:val="left"/>"#, word),
        word_p(r#"<w:bidi/><w:jc w:val="start"/>"#, word),
        word_p(r#"<w:bidi/><w:jc w:val="right"/>"#, word),
        word_p(r#"<w:bidi/><w:jc w:val="end"/>"#, word),
        word_p(
            r#"<w:bidi/><w:ind w:left="720" w:hanging="360"/>"#,
            "שלום\nעולם",
        )
        .replace('\n', "</w:t><w:br/><w:t>"),
        word_p(&num(1), "ה-Dockerfile"),
        word_p(&num(2), word),
        word_p(&num(1), "Docker"),
        word_p("", "ab שלום עולם"),
    ]
    .concat();
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        &body,
        &[],
        vec![
            ("word/numbering.xml", s(numbering)),
            ("word/styles.xml", s(styles)),
        ],
    );
    let doc = Doc::open(&write(&d, "rtl.docx", &bytes)).unwrap();
    let l = seen(&doc.pages[0]);
    let (left, right) = COLUMN;
    // own `w:bidi`, the style chain's, and `jc` left / start: at the right margin
    for i in [0, 1, 3, 4] {
        near(l[i].1, right);
        assert_eq!(l[i].2, rev(word));
    }
    // `w:bidi` off, `jc` right / end: at the left margin
    for i in [2, 5, 6] {
        near(l[i].0, left);
    }
    // indents count from the right: the first line hangs out by 18 pt
    near(l[7].1, right - 18.0);
    near(l[8].1, right - 36.0);
    // labels at the right, the text to their left
    assert_eq!(l[9].2.trim(), format!("Dockerfile-{} .1", rev("ה")));
    assert_eq!(l[10].2.trim(), format!("{} \u{2022}", rev(word)));
    assert_eq!(l[11].2.trim(), "Docker .2");
    for item in &l[9..12] {
        near(item.1, right);
    }
    // no `w:bidi`: left to right around the Hebrew
    near(l[12].0, left);
    assert_eq!(l[12].2, format!("ab {}", rev("שלום עולם")));
}

#[test]
fn word_document_defaults_set_the_direction() {
    let styles = r#"<?xml version="1.0"?><w:styles xmlns:w="w"><w:docDefaults><w:pPrDefault><w:pPr><w:bidi/></w:pPr></w:pPrDefault></w:docDefaults></w:styles>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        &word_p("", "שלום"),
        &[],
        vec![("word/styles.xml", s(styles))],
    );
    let doc = Doc::open(&write(&d, "defaults.docx", &bytes)).unwrap();
    near(seen(&doc.pages[0])[0].1, COLUMN.1);
}

#[test]
fn word_bidi_tables_run_from_the_right() {
    let cell = |t: &str| format!("<w:tc>{}</w:tc>", word_p("", t));
    let table = |pr: &str| {
        format!(
            r#"<w:tbl><w:tblPr>{pr}</w:tblPr><w:tblGrid><w:gridCol w:w="2000"/><w:gridCol w:w="1000"/></w:tblGrid><w:tr>{}{}</w:tr></w:tbl>"#,
            cell("one"),
            cell("two")
        )
    };
    let d = tempfile::tempdir().unwrap();
    let first = |pr: &str| {
        let doc = Doc::open(&write(&d, "t.docx", &docx_body(&table(pr), &[], vec![]))).unwrap();
        let x = |t| text_item(&doc.pages[0], t).unwrap().0;
        (x("one"), x("two"))
    };
    // cell margin 5.4 pt; columns 100 and 50 pt
    let (one, two) = first("<w:bidiVisual/>");
    near(one, 540.0 - 100.0 + 5.4);
    near(two, 540.0 - 150.0 + 5.4);
    let (one, two) = first(r#"<w:bidiVisual w:val="0"/>"#);
    near(one, 72.0 + 5.4);
    near(two, 172.0 + 5.4);
}

#[test]
fn word_page_numbers_work_in_hebrew_footers() {
    let field = |code: &str| format!(r#"<w:fldSimple w:instr="{code}"/>"#);
    let t = |t: &str| format!(r#"<w:r><w:t xml:space="preserve">{t}</w:t></w:r>"#);
    let footer = format!(
        r#"<w:ftr xmlns:w="w"><w:p><w:pPr><w:bidi/></w:pPr>{}{}{}{}</w:p></w:ftr>"#,
        t("עמוד "),
        field("PAGE"),
        t(" מתוך "),
        field("NUMPAGES")
    );
    let body = r#"<w:p><w:r><w:t>body</w:t><w:br w:type="page"/><w:t>next</w:t></w:r></w:p><w:sectPr><w:footerReference w:type="default" r:id="rIdF"/></w:sectPr>"#;
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(
        body,
        &[("rIdF", "footer1.xml")],
        vec![("word/footer1.xml", s(&footer))],
    );
    let doc = Doc::open(&write(&d, "footer.docx", &bytes)).unwrap();
    let want = |n: u32| format!("2 {} {n} {}", rev("מתוך"), rev("עמוד"));
    for (i, p) in doc.pages.iter().enumerate() {
        let lines = seen(p);
        assert_eq!(lines.last().unwrap().2, want(i as u32 + 1));
    }
}

#[test]
fn powerpoint_right_to_left_paragraphs() {
    let d = tempfile::tempdir().unwrap();
    let deck = |body: &str| {
        let ns = format!(r#"xmlns:p="p" xmlns:a="a" xmlns:r="{R_NS}""#);
        zip_of(&[
            (
                "ppt/presentation.xml",
                s(&format!(
                    r#"<?xml version="1.0"?><p:presentation {ns}><p:sldSz cx="6096000" cy="3429000"/><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#
                )),
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                rels(&[("rId1", "slides/slide1.xml")]),
            ),
            (
                "ppt/slides/slide1.xml",
                s(&format!(
                    r#"<?xml version="1.0"?><p:sld {ns}><p:cSld><p:spTree><p:sp><p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="2540000" cy="1270000"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr marL="254000" indent="-254000" algn="r" rtl="1"><a:buChar char="-"/></a:lvl1pPr></a:lstStyle>{body}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#
                )),
            ),
        ])
    };
    let body = concat!(
        "<a:p><a:r><a:t>שלום (טוב)</a:t></a:r></a:p>",
        r#"<a:p><a:pPr algn="l" rtl="0" marL="0" indent="0"><a:buNone/></a:pPr><a:r><a:t>ab שלום</a:t></a:r></a:p>"#,
    );
    let doc = Doc::open(&write(&d, "rtl.pptx", &deck(body))).unwrap();
    let l = seen(&doc.pages[0]);
    // a 200 pt box with 7.2 pt insets: the bullet at its right, the text 20 pt further in
    near(l[0].1, 192.8);
    assert_eq!(l[0].2, format!("({}) {}-", rev("טוב"), rev("שלום")));
    let (x, .., size, _, _, _) = text_item(&doc.pages[0], &rev("שלום")).unwrap();
    let text = format!("({}) {}", rev("טוב"), rev("שלום"));
    near(x + paint::text_width(&text, size, false), 172.8);
    // `rtl` off again
    near(l[1].0, 7.2);
    assert_eq!(l[1].2, format!("ab {}", rev("שלום")));
}

#[test]
fn excel_right_to_left_cells_and_sheets() {
    let d = tempfile::tempdir().unwrap();
    let cell = |r: &str, st: u32, t: &str| {
        format!(r#"<c r="{r}" s="{st}" t="inlineStr"><is><t>{t}</t></is></c>"#)
    };
    let row = format!(
        r#"<row r="1">{}{}{}<c r="D1" s="1"><v>7</v></c></row>"#,
        cell("A1", 0, "סך (הכול)"),
        cell("B1", 1, "ab שלום"),
        cell("C1", 0, "plain")
    );
    let styles = r#"<?xml version="1.0"?><styleSheet><cellXfs><xf numFmtId="0"/><xf numFmtId="0"><alignment readingOrder="2"/></xf></cellXfs></styleSheet>"#;
    let open = |name: &str, view: &str| {
        // the reader is a stream: the view's place in the sheet does not matter
        let rows = format!("{view}{row}");
        let bytes = xlsx_extra(&rows, vec![("xl/styles.xml".into(), s(styles))]);
        Doc::open(&write(&d, name, &bytes)).unwrap()
    };
    let x = |p: &paint::Page, t: &str| text_item(p, t).unwrap_or_else(|| panic!("{t}")).0;
    let hebrew = format!("({}) {}", rev("הכול"), rev("סך"));
    let ordered = format!("{} ab", rev("שלום"));

    let doc = open("ltr.xlsx", "");
    let p = &doc.pages[0];
    // Hebrew text reads and sits right to left; `readingOrder` 2 beats the first letter
    assert!(has(p, &hebrew) && has(p, &ordered), "{:?}", texts(p));
    assert!(x(p, "A") < x(p, "B") && x(p, "7") > x(p, "plain"));

    let doc = open(
        "rtl.xlsx",
        r#"<sheetViews><sheetView rightToLeft="1" workbookViewId="0"/></sheetViews>"#,
    );
    let p = &doc.pages[0];
    assert!(x(p, &hebrew) > x(p, &ordered) && x(p, &ordered) > x(p, "plain"));
    assert!(x(p, "plain") > x(p, "7"), "columns run from the right");
}

#[test]
fn a_long_word_after_a_direction_mark_keeps_the_order() {
    let latin = "abcdefghijklmnopqrstuvwxyz";
    for mark in ["\u{200F}", "\u{200E}", "\u{202B}", "\u{2067}"] {
        for rtl in [true, false] {
            let text = format!("שלום {mark}{latin} אבג (דהו) xyz");
            let lines = paint::wrap(&runs(&[&text]), 60.0, 12.0, rtl);
            let all: Vec<String> = lines
                .iter()
                .map(|l| l.pieces.iter().map(|p| p.1.text.trim()).collect())
                .collect();
            assert_eq!(all[0], rev("שלום"), "{mark:?} {rtl}");
            // where the lines break depends on the font: look at the letters, line by line
            let letters: String = all.concat();
            let letters: String = letters.chars().filter(char::is_ascii_lowercase).collect();
            assert_eq!(letters, format!("{latin}xyz"), "{mark:?} {rtl}: {all:?}");
            for word in [rev("אבג"), format!("({})", rev("דהו"))] {
                assert!(
                    all.iter().any(|l| l.contains(&word)),
                    "{mark:?} {rtl}: {all:?}"
                );
            }
        }
    }
}

#[test]
fn endless_points_draw_few_and_can_be_cancelled() {
    let word = |n: usize| "ה".to_owned() + &"\u{5B8}".repeat(n);
    let page = |text: String| {
        let mut p = paint::Page::new(60.0, 40.0);
        p.items.push(Item::Text {
            x: 10.0,
            y: 25.0,
            size: 20.0,
            bold: false,
            italic: false,
            underline: false,
            color: paint::BLACK,
            text,
        });
        p
    };
    let draw = |n: usize, cancel: &dyn Fn() -> bool| {
        paint::render(&page(word(n)), 60, 40, &mut |_, _, _| None, cancel)
    };
    assert_eq!(draw(8, &|| false), draw(20_000, &|| false));
    assert_ne!(draw(1, &|| false), draw(8, &|| false), "eight are drawn");
    // invisible characters between the points do not start a new count
    let mixed = page("ה".to_owned() + &"\u{5B8}\u{200C}".repeat(10_000));
    assert_eq!(
        paint::render(&mixed, 60, 40, &mut |_, _, _| None, &|| false),
        draw(8, &|| false)
    );
    // cancelled inside the text, not only before it
    let asked = std::cell::Cell::new(0);
    let later = || {
        asked.set(asked.get() + 1);
        asked.get() > 2
    };
    assert_eq!(draw(20_000, &later), None);
}

#[test]
fn a_huge_run_wraps_in_linear_time() {
    let (words, tail) = ("a ".repeat(5_000), "\u{200C}".repeat(1_000_000));
    let time = |texts: &[&str]| {
        let start = std::time::Instant::now();
        assert!(paint::wrap(&runs(texts), 10.0, 12.0, false).len() > 1_000);
        start.elapsed()
    };
    let one = words.clone() + &tail;
    // a copy of the run for every line also copies the tail
    assert!((0..3).any(|_| time(&[&one]) < time(&[&words, &tail]) * 4));
}

#[test]
fn word_lists_number_in_hebrew() {
    let numbering = concat!(
        r#"<?xml version="1.0"?><w:numbering xmlns:w="w">"#,
        r#"<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="14"/><w:numFmt w:val="hebrew1"/><w:lvlText w:val="%1."/></w:lvl></w:abstractNum>"#,
        r#"<w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:start w:val="11"/><w:numFmt w:val="hebrew2"/><w:lvlText w:val="%1)"/></w:lvl></w:abstractNum>"#,
        r#"<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num><w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num></w:numbering>"#,
    );
    let item = |pr: &str, id: u32| {
        word_p(
            &format!(r#"{pr}<w:numPr><w:ilvl w:val="0"/><w:numId w:val="{id}"/></w:numPr>"#),
            "שלום",
        )
    };
    let body = [
        item("<w:bidi/>", 1),
        item("<w:bidi/>", 1),
        item("<w:bidi/>", 1),
        item("<w:bidi/>", 2),
        item("", 2),
    ]
    .concat();
    let d = tempfile::tempdir().unwrap();
    let bytes = docx_body(&body, &[], vec![("word/numbering.xml", s(numbering))]);
    let doc = Doc::open(&write(&d, "hebrew.docx", &bytes)).unwrap();
    let l: Vec<String> = seen(&doc.pages[0])
        .into_iter()
        .map(|l| l.2.trim().to_owned())
        .collect();
    let hello = rev("שלום");
    assert_eq!(l[0], format!("{hello} .{}", rev("יד")));
    assert_eq!(l[1], format!("{hello} .{}", rev("טו")));
    assert_eq!(l[2], format!("{hello} .{}", rev("טז")));
    assert_eq!(l[3], format!("{hello} (כ"));
    // left to right: the label stays at the left
    assert_eq!(l[4], format!("ל) {hello}"));
}
