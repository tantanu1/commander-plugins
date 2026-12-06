use super::*;

/// A 2-page PDF: page 1 is 200x100 pt with its left half black; page 2 is 100x300 pt turned
/// by /Rotate 90 (shown 300x100) with its lower half red.
fn fixture() -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << >> >>"
            .to_owned(),
        stream("0 0 0 rg 0 0 100 100 re f"),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 300] /Rotate 90 /Contents 6 0 R /Resources << >> >>"
            .to_owned(),
        stream("1 0 0 rg 0 0 100 150 re f"),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offs = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offs.push(out.len());
        out.extend(format!("{} 0 obj\n{o}\nendobj\n", i + 1).bytes());
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).bytes());
    for o in offs {
        out.extend(format!("{o:010} 00000 n \n").bytes());
    }
    let n = objs.len() + 1;
    out.extend(format!("trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").bytes());
    out
}

fn stream(s: &str) -> String {
    format!("<< /Length {} >>\nstream\n{s}\nendstream", s.len())
}

fn px(img: &[u8], w: u32, x: u32, y: u32) -> [u8; 4] {
    let i = ((y * w + x) * 4) as usize;
    img[i..i + 4].try_into().unwrap()
}

fn write_fixture() -> (tempfile::TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("two.pdf");
    std::fs::write(&p, fixture()).unwrap();
    let s = p.to_str().unwrap().to_owned();
    (d, s)
}

#[test]
fn pages_sizes_and_render() {
    let (_d, p) = write_fixture();
    let doc = Doc::open(&p).unwrap();
    assert_eq!(doc.pages(), 2);
    assert_eq!(doc.page_size(0), Some((200.0, 100.0)));
    assert_eq!(doc.page_size(1), Some((300.0, 100.0)), "rotation applied");
    assert_eq!(doc.page_size(2), None);
    let pix = doc.render(0, 40, 20).unwrap();
    let img = pix.data_as_u8_slice();
    assert_eq!(img.len(), 40 * 20 * 4);
    assert_eq!(px(img, 40, 5, 10), [0, 0, 0, 255], "left half black");
    assert_eq!(
        px(img, 40, 35, 10),
        [255, 255, 255, 255],
        "right half white"
    );
    let pix = doc.render(1, 30, 10).unwrap();
    let img = pix.data_as_u8_slice();
    let red = img.chunks(4).filter(|p| *p == [255, 0, 0, 255]).count();
    let white = img.chunks(4).filter(|p| *p == [255, 255, 255, 255]).count();
    assert!(
        red > 100 && white > 100,
        "half red: {red} red, {white} white"
    );
    assert!(doc.render(0, 0, 10).is_err());
    assert!(doc.render(0, 70_000, 10).is_err());
    assert!(doc.render(9, 10, 10).is_err());
}

#[test]
fn bad_files_say_why() {
    let d = tempfile::tempdir().unwrap();
    let bad = d.path().join("bad.pdf");
    std::fs::write(&bad, b"not a pdf at all").unwrap();
    let e = Doc::open(bad.to_str().unwrap()).err().unwrap();
    assert_eq!(e, "not a valid PDF");
    let gone = d.path().join("gone.pdf");
    let e = Doc::open(gone.to_str().unwrap()).err().unwrap();
    assert!(e.starts_with("cannot read"), "{e}");
}

/// The C ABI the host calls: entry, open, page_size, render, cancel, errors, close.
#[test]
fn c_abi_round_trip() {
    let (_d, p) = write_fixture();
    // SAFETY: test calls follow the header contract.
    unsafe {
        assert!(cmdr_plugin_entry(abi::CMDR_ABI + 1, std::ptr::null()).is_null());
        let pl = &*cmdr_plugin_entry(abi::CMDR_ABI, std::ptr::null());
        assert!(pl.vfs.is_null());
        let v = &*pl.viewer;
        let (mut doc, mut pages): (Handle, u32) = (std::ptr::null_mut(), 0);
        assert_eq!(v.open.unwrap()(Str::new(&p), &mut doc, &mut pages), abi::OK);
        assert_eq!(pages, 2);
        let (mut w, mut h) = (0f32, 0f32);
        assert_eq!(v.page_size.unwrap()(doc, 0, &mut w, &mut h), abi::OK);
        assert_eq!((w, h), (200.0, 100.0));
        assert_eq!(v.page_size.unwrap()(doc, 5, &mut w, &mut h), abi::INVALID);
        assert_eq!(v.last_error.unwrap()().as_str(), Some("no page 5"));
        let mut buf = vec![0u8; 20 * 10 * 4];
        let render = v.render.unwrap();
        let (bp, cap) = (buf.as_mut_ptr(), buf.len());
        assert_eq!(render(doc, 0, 20, 10, bp, cap, std::ptr::null()), abi::OK);
        assert_eq!(px(&buf, 20, 2, 5), [0, 0, 0, 255]);
        assert_eq!(
            render(doc, 0, 20, 10, bp, cap - 1, std::ptr::null()),
            abi::INVALID
        );
        let stop = std::sync::atomic::AtomicBool::new(true);
        let job = abi::Job {
            size: size_of::<abi::Job>() as u32,
            cancel: std::ptr::from_ref(&stop).cast(),
            ctx: std::ptr::null_mut(),
            progress: None,
        };
        assert_eq!(render(doc, 0, 20, 10, bp, cap, &job), abi::CANCELLED);
        v.close.unwrap()(doc);
        let bad = Str::new("/no/such/file.pdf");
        assert_eq!(v.open.unwrap()(bad, &mut doc, &mut pages), abi::IO);
        let e = v.last_error.unwrap()().as_str().unwrap();
        assert!(e.starts_with("cannot read"), "{e}");
        let not_utf8 = Str {
            ptr: [0xffu8].as_ptr(),
            len: 1,
        };
        assert_eq!(
            v.open.unwrap()(not_utf8, &mut doc, &mut pages),
            abi::INVALID
        );
        close(std::ptr::null_mut());
    }
    assert_eq!(guard(|| panic!("boom")), abi::INTERNAL);
}
