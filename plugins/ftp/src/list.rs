//! Directory listing lines -> items: MLSD facts, else `LIST` in unix or DOS format.
use commander_plugin_abi::{self as abi, glue::Error, glue::Item, glue::Result, glue::valid_name};
use std::time::UNIX_EPOCH;
use suppaftp::list::{File, ListParser};

/// MLSD line with only the facts we use (`type`, `size`, `modify`): suppaftp rejects the whole
/// line on a fact it can't parse (e.g. `UNIX.mode=100644`, `type=OS.unix=slink:/x`).
fn mlsx_clean(line: &str) -> Option<String> {
    let (facts, name) = line.split_once("; ")?;
    let mut out = String::new();
    for fact in facts.split(';') {
        let Some((k, v)) = fact.split_once('=') else {
            continue;
        };
        let k = k.to_ascii_lowercase();
        let v = match k.as_str() {
            // RFC 3659 OS-specific types: unix symlinks (`OS.unix=slink:...`) and the like.
            "type" if v.to_ascii_lowercase().starts_with("os.") => "link",
            "type" | "size" | "modify" => v,
            _ => continue,
        };
        out.push_str(&format!("{k}={v};"));
    }
    Some(format!("{out} {name}"))
}

fn to_item(f: &File, name: String) -> Item {
    let kind = match () {
        _ if f.is_directory() => abi::KIND_DIR,
        _ if f.is_symlink() => abi::KIND_SYMLINK,
        _ => abi::KIND_FILE,
    };
    let mtime = f
        .modified()
        .duration_since(UNIX_EPOCH)
        .ok()
        .filter(|d| !d.is_zero()) // parser default = unknown
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    Item {
        name,
        kind,
        size: if kind == abi::KIND_FILE {
            f.size() as u64
        } else {
            0
        },
        mtime,
        link: false,
        ..Default::default()
    }
}

/// Listing entry; `None` for ".", "..", MLSD cdir/pdir and names the host can't hold.
fn item(f: &File) -> Option<Item> {
    valid_name(f.name()).then(|| to_item(f, f.name().to_owned()))
}

/// One MLSD line (`None` = skip).
#[cfg(test)]
pub fn mlsd(line: &str) -> Option<Item> {
    item(&ListParser::parse_mlsd(&mlsx_clean(line)?).ok()?)
}

/// Unix `ls -l` with a month we can't read (localized: `mär`, `févr.`): size and name are at
/// fixed word positions, so keep kind/size/name and give up only the mtime.
fn posix_any_month(line: &str) -> Option<File> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let mode = *w.first()?;
    if mode.len() < 10 || !mode.is_ascii() || !matches!(&mode[..1], "-" | "d" | "l") {
        return None;
    }
    // mode, links, owner, group, size, month, day, year|time, name... (assumes the date is
    // three words, true for every localized `ls` seen; a 2-word date misreads the name).
    let mut rest = line.trim_start();
    for _ in 0..8 {
        rest = rest.split_once(char::is_whitespace)?.1.trim_start();
    }
    let fake = format!("{} 1 u g {} Jan 1 2000 {rest}", &mode[..10], w.get(4)?);
    ListParser::parse_posix(&fake).ok()
}

/// Items of a whole listing. Lines that are neither usable nor harmless (`total N`, ".", "..",
/// MLSD cdir/pdir) are dropped when something else parsed; if nothing did, the server sent a
/// format we can't read and a silent empty folder would lie: UNSUPPORTED naming the first one.
pub fn items(lines: &[String], mlsd_fmt: bool) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    let (mut bad, mut first) = (0usize, "");
    for l in lines {
        let t = l.trim();
        let low = t.to_ascii_lowercase();
        // `total N`, also localized (`insgesamt 0`, `итого 0`, `合計 0`): two words, last a number.
        let mut w = t.split_whitespace();
        let total = matches!((w.next(), w.next(), w.next()), (Some(_), Some(n), None)
            if n.bytes().all(|b| b.is_ascii_digit()));
        if t.is_empty() || total || low.starts_with("total ") {
            continue;
        }
        let mut localized = false;
        let f = if mlsd_fmt {
            let facts = low.split_once("; ").map_or("", |(f, _)| f);
            if facts.contains("type=cdir") || facts.contains("type=pdir") {
                continue;
            }
            mlsx_clean(l).and_then(|c| ListParser::parse_mlsd(&c).ok())
        } else {
            ListParser::parse_posix(l)
                .or_else(|_| ListParser::parse_dos(l))
                .ok()
                .or_else(|| {
                    localized = true;
                    posix_any_month(l)
                })
        };
        match f.as_ref().map(|f| (f.name(), item(f))) {
            Some((".." | ".", _)) => {}
            Some((_, Some(mut i))) => {
                if localized {
                    i.mtime = None; // the date was a placeholder
                }
                out.push(i)
            }
            _ => {
                if bad == 0 {
                    first = t;
                }
                bad += 1;
            }
        }
    }
    if out.is_empty() && bad > 0 {
        let q: String = first.chars().take(80).collect();
        return Err(Error::new(
            abi::UNSUPPORTED,
            format!("ftp: {bad} listing line(s) not understood, first: {q}"),
        ));
    }
    Ok(out)
}

/// MLST reply line, for `stat` (its full-path name is dropped).
pub fn mlst(line: &str) -> Option<Item> {
    let f = ListParser::parse_mlst(&mlsx_clean(line.trim_start())?).ok()?;
    Some(to_item(&f, String::new()))
}
/// One `LIST` line, unix (`ls -l`) or DOS/IIS format (`None` = skip, e.g. `total 12`).
#[cfg(test)]
pub fn list(line: &str) -> Option<Item> {
    let f = ListParser::parse_posix(line)
        .or_else(|_| ListParser::parse_dos(line))
        .ok()?;
    item(&f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kn(i: &Item) -> (&str, u32, u64) {
        (i.name.as_str(), i.kind, i.size)
    }

    #[test]
    fn unix_lines() {
        let f = list("-rw-r--r--   1 ftp  ftp      1234 Nov  5 13:46 readme.txt").unwrap();
        assert_eq!(kn(&f), ("readme.txt", abi::KIND_FILE, 1234));
        assert!(f.mtime.is_some());
        let d = list("drwxr-xr-x   2 0  0      4096 Jan 01  2019 pub").unwrap();
        assert_eq!(kn(&d), ("pub", abi::KIND_DIR, 0));
        assert!(list("total 12").is_none());
        assert!(list("-rw-r--r--   1 u  g  1 Mar 10 09:15 ../etc/passwd").is_none());
        assert!(list("-rw-r--r--   1 u  g  1 Mar 10 09:15 a\\b.txt").is_none());
        assert!(list("04-08-14  03:09PM   403 c:\\x.txt").is_none());
        assert!(list("drwxr-xr-x   2 0  0      4096 Jan 01  2019 ..").is_none());
    }

    #[test]
    fn unix_symlink_and_spaces() {
        let l = list("lrwxrwxrwx   1 0  0         8 Mar 10 09:15 latest -> rel/v2.1").unwrap();
        assert_eq!(kn(&l), ("latest", abi::KIND_SYMLINK, 0));
        let s = list("-rw-r--r--   1 u  g        42 Mar 10 09:15 my  holiday pics.zip").unwrap();
        assert_eq!(kn(&s), ("my  holiday pics.zip", abi::KIND_FILE, 42));
        let u = list("-rw-r--r--   1 u  g         7 Mar 10 09:15 Grüße.txt").unwrap();
        assert_eq!(u.name, "Grüße.txt");
    }

    #[test]
    fn dos_lines() {
        let d = list("10-19-20  03:19PM       <DIR>          pub files").unwrap();
        assert_eq!(kn(&d), ("pub files", abi::KIND_DIR, 0));
        let f = list("04-08-14  03:09PM                  403 readme.txt").unwrap();
        assert_eq!(kn(&f), ("readme.txt", abi::KIND_FILE, 403));
        assert!(f.mtime.is_some());
    }

    #[test]
    fn iis_dos_and_localized_unix() {
        let d = list("11-30-26  09:15PM       <DIR>          Reports").unwrap();
        assert_eq!(kn(&d), ("Reports", abi::KIND_DIR, 0));
        let f = list("11-30-26  09:15PM                 1234 a b.txt").unwrap();
        assert_eq!(kn(&f), ("a b.txt", abi::KIND_FILE, 1234));
        let all = |v: &[&str], m| {
            let v: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            items(&v, m)
        };
        let r = all(
            &[
                "-rw-r--r-- 1 u g 1234 mär 5 13:46 a b.txt",
                "drwxr-xr-x 2 u g 4096 févr. 12 2019 pub",
                "lrwxrwxrwx 1 u g 8 12月 3 09:15 ln -> pub",
            ],
            false,
        )
        .unwrap();
        let k: Vec<_> = r.iter().map(kn).collect();
        assert!(r.iter().all(|i| i.mtime.is_none()), "unknown date");
        let sel = items(
            &["drwxr-xr-x. 2 u g 4096 Jan 01 2019 se".to_string()],
            false,
        )
        .unwrap();
        assert_eq!(sel[0].name, "se");
        let loc = ["insgesamt 0", "итого 0", "合計 0", "总用量 0"].map(String::from);
        assert!(items(&loc, false).unwrap().is_empty());
        assert_eq!(
            k,
            [
                ("a b.txt", abi::KIND_FILE, 1234),
                ("pub", abi::KIND_DIR, 0),
                ("ln", abi::KIND_SYMLINK, 0)
            ]
        );
    }

    #[test]
    fn items_guard() {
        let v = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Truly empty / harmless-only: empty folder, no error.
        assert!(items(&[], false).unwrap().is_empty());
        let e = items(
            &v(&[
                "total 0",
                "",
                "drwxr-xr-x 2 u g 4096 Jan 01 2019 .",
                "drwxr-xr-x 2 u g 4096 Jan 01 2019 ..",
            ]),
            false,
        );
        assert!(e.unwrap().is_empty());
        let e = items(&v(&["type=cdir; .", "type=pdir; .."]), true);
        assert!(e.unwrap().is_empty());
        // Nothing parsed: error naming the first line, truncated.
        let long = format!("garbage {}", "x".repeat(200));
        let e = items(&v(&["total 3", &long, "more garbage"]), false).unwrap_err();
        assert_eq!(e.status, abi::UNSUPPORTED);
        assert!(e.msg.contains("2 listing line") && e.msg.contains("garbage xxx"));
        assert!(e.msg.len() < 140, "{}", e.msg);
        assert!(items(&v(&["type=file;size=1; a/b"]), true).is_err());
        // Mixed: keep what parsed.
        let r = items(
            &v(&["nonsense", "-rw-r--r-- 1 u g 5 Mar 10 09:15 ok"]),
            false,
        )
        .unwrap();
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn mlsd_lines() {
        let f =
            mlsd("type=file;size=1024;modify=20201019151930;UNIX.mode=0644; a b;c.txt").unwrap();
        assert_eq!(kn(&f), ("a b;c.txt", abi::KIND_FILE, 1024));
        assert_eq!(f.mtime, Some(1_603_120_770_000_000_000));
        let d = mlsd("Type=dir;Modify=20201019151930;UNIX.mode=100755; pub").unwrap();
        assert_eq!(kn(&d), ("pub", abi::KIND_DIR, 0));
        let l = mlsd("type=OS.unix=slink:/srv/x;modify=20201019151930; link").unwrap();
        assert_eq!(kn(&l), ("link", abi::KIND_SYMLINK, 0));
        assert!(mlsd("type=cdir;modify=20201019151930; .").is_none());
        assert!(mlsd("type=pdir;modify=20201019151930; ..").is_none());
        assert!(mlsd("type=file;size=1; bad:name").is_none());
        assert!(mlsd("type=file;size=1; a/b").is_none(), "slash");
        assert!(mlsd("type=file;size=1; a\\b").is_none(), "backslash");
        assert!(mlsd("type=file;size=1;").is_none(), "no name");
        assert!(mlsd("type=file;size=1; a\rb").is_none(), "CR");
        assert!(mlsd("type=file;size=1; a\nb").is_none(), "LF");
        assert!(mlsd("type=weird;size=1; x").is_none(), "unknown type");
    }

    #[test]
    fn mlst_reply() {
        let f = mlst(" type=file;size=5;modify=20201019151930; /dir/f.txt").unwrap();
        assert_eq!(kn(&f), ("", abi::KIND_FILE, 5));
        let d = mlst("type=dir; /dir").unwrap();
        assert_eq!(kn(&d), ("", abi::KIND_DIR, 0));
    }
}
