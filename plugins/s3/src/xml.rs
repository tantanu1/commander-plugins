//! S3 XML responses (roxmltree) + the one request body we send.
use roxmltree::{Document, Node};

#[derive(Debug, Default, PartialEq)]
pub struct Obj {
    pub key: String,
    pub size: u64,
    /// unix ns, `None` = unknown.
    pub mtime: Option<i64>,
}

/// One ListObjectsV2 page.
#[derive(Debug, Default, PartialEq)]
pub struct Page {
    /// Full common prefixes (`dir/sub/`).
    pub dirs: Vec<String>,
    pub files: Vec<Obj>,
    /// Continuation token when truncated.
    pub next: Option<String>,
}

/// Whitespace before `<?xml` is legal on the wire (S3 keep-alive spaces during a long
/// CopyObject / Complete) but not for roxmltree: trimmed first.
fn doc(xml: &str) -> Result<Document<'_>, String> {
    Document::parse(xml.trim_start()).map_err(|e| format!("bad S3 XML: {e}"))
}

fn text<'a>(n: Node<'a, '_>, tag: &str) -> Option<&'a str> {
    n.children().find(|c| c.has_tag_name(tag))?.text()
}

fn all<'a, 'i>(n: Node<'a, 'i>, tag: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children().filter(move |c| c.has_tag_name(tag))
}

pub fn list_objects(xml: &str) -> Result<Page, String> {
    let d = doc(xml)?;
    let r = d.root_element();
    let files = all(r, "Contents")
        .filter_map(|c| {
            Some(Obj {
                key: text(c, "Key")?.to_owned(),
                size: text(c, "Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                mtime: text(c, "LastModified").and_then(crate::sign::parse_iso),
            })
        })
        .collect();
    let dirs = all(r, "CommonPrefixes")
        .filter_map(|c| text(c, "Prefix").map(str::to_owned))
        .collect();
    let next = (text(r, "IsTruncated") == Some("true"))
        .then(|| text(r, "NextContinuationToken").map(str::to_owned))
        .flatten();
    Ok(Page { dirs, files, next })
}

/// ListBuckets: (name, creation time).
pub fn buckets(xml: &str) -> Result<Vec<Obj>, String> {
    let d = doc(xml)?;
    let Some(list) = d
        .root_element()
        .children()
        .find(|c| c.has_tag_name("Buckets"))
    else {
        return Ok(Vec::new());
    };
    Ok(all(list, "Bucket")
        .filter_map(|b| {
            Some(Obj {
                key: text(b, "Name")?.to_owned(),
                size: 0,
                mtime: text(b, "CreationDate").and_then(crate::sign::parse_iso),
            })
        })
        .collect())
}

pub fn upload_id(xml: &str) -> Result<String, String> {
    let d = doc(xml)?;
    text(d.root_element(), "UploadId")
        .map(str::to_owned)
        .ok_or_else(|| "S3: no UploadId in response".to_owned())
}

/// One ListParts page: (part number, ETag, size) per part + the next part-number marker
/// when truncated. A part without a number / ETag / size is left out (uploaded again).
pub type Parts = (Vec<(usize, String, u64)>, Option<String>);

pub fn list_parts(xml: &str) -> Result<Parts, String> {
    let d = doc(xml)?;
    let r = d.root_element();
    let parts = all(r, "Part")
        .filter_map(|p| {
            Some((
                text(p, "PartNumber")?.parse().ok()?,
                text(p, "ETag")?.to_owned(),
                text(p, "Size")?.parse().ok()?,
            ))
        })
        .collect();
    let next = (text(r, "IsTruncated") == Some("true"))
        .then(|| text(r, "NextPartNumberMarker").map(str::to_owned))
        .flatten();
    Ok((parts, next))
}

/// `<Error>` body -> (Code, Message). Also catches 200-with-error (CopyObject, Complete).
pub fn error(xml: &str) -> Option<(String, String)> {
    let d = doc(xml).ok()?;
    let r = d.root_element();
    r.has_tag_name("Error").then(|| {
        (
            text(r, "Code").unwrap_or("Unknown").to_owned(),
            text(r, "Message").unwrap_or_default().to_owned(),
        )
    })
}

/// An empty body, or one that parses (after leading whitespace).
pub fn well_formed(xml: &str) -> bool {
    xml.trim().is_empty() || doc(xml).is_ok()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#13;") // a raw CR in a key would be read back as LF
}

/// One uploaded part: its ETag, and its CRC32 (base64) when the upload declared one
/// (S3 Express directory buckets).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Part {
    pub etag: String,
    pub crc32: Option<String>,
}

/// CompleteMultipartUpload body; part numbers are 1-based in order.
pub fn complete_body(parts: &[Part]) -> String {
    let parts: String = parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let crc = (p.crc32.as_deref())
                .map(|c| format!("<ChecksumCRC32>{}</ChecksumCRC32>", escape(c)))
                .unwrap_or_default();
            format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag>{crc}</Part>",
                i + 1,
                escape(&p.etag)
            )
        })
        .collect();
    format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>")
}

/// DeleteObjects body (quiet: the answer lists only the keys that failed).
pub fn delete_body<'a>(keys: impl IntoIterator<Item = &'a str>) -> String {
    let objs: String = keys
        .into_iter()
        .map(|k| format!("<Object><Key>{}</Key></Object>", escape(k)))
        .collect();
    format!("<Delete><Quiet>true</Quiet>{objs}</Delete>")
}

/// DeleteObjects answer (HTTP 200): the keys not deleted, with "Code: Message".
pub fn delete_errors(xml: &str) -> Result<Vec<(String, String)>, String> {
    let d = doc(xml)?;
    Ok(all(d.root_element(), "Error")
        .map(|e| {
            let key = text(e, "Key").unwrap_or_default().to_owned();
            let code = text(e, "Code").unwrap_or("Unknown");
            (
                key,
                format!("{code}: {}", text(e, "Message").unwrap_or_default()),
            )
        })
        .collect())
}

/// A CopyObject answer that confirms the copy: `<CopyObjectResult>` with an ETag.
pub fn copy_result(xml: &str) -> bool {
    doc(xml).is_ok_and(|d| {
        let r = d.root_element();
        r.has_tag_name("CopyObjectResult") && text(r, "ETag").is_some()
    })
}

/// GetObjectTagging answer: (key, value) in order.
pub fn tags(xml: &str) -> Result<Vec<(String, String)>, String> {
    let d = doc(xml)?;
    Ok(d.descendants()
        .filter(|n| n.has_tag_name("Tag"))
        .map(|t| {
            let get = |n| text(t, n).unwrap_or_default().to_owned();
            (get("Key"), get("Value"))
        })
        .collect())
}

/// UploadPartCopy answer: the part's ETag (in the body, not a header).
pub fn copy_part_etag(xml: &str) -> Result<String, String> {
    let d = doc(xml)?;
    text(d.root_element(), "ETag")
        .map(str::to_owned)
        .ok_or_else(|| "S3: no ETag in UploadPartCopy response".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = r#"xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;

    #[test]
    fn list_page_with_dirs_files_and_token() {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult {NS}><Name>b</Name><Prefix>d/</Prefix><KeyCount>3</KeyCount>
<IsTruncated>true</IsTruncated><NextContinuationToken>tok/+=</NextContinuationToken>
<Contents><Key>d/</Key><LastModified>2009-10-12T17:50:30.000Z</LastModified><Size>0</Size></Contents>
<Contents><Key>d/a &amp; b.txt</Key><LastModified>2009-10-12T17:50:30.000Z</LastModified><ETag>"x"</ETag><Size>11</Size></Contents>
<CommonPrefixes><Prefix>d/sub/</Prefix></CommonPrefixes></ListBucketResult>"#
        );
        let p = list_objects(&xml).unwrap();
        assert_eq!(p.dirs, ["d/sub/"]);
        assert_eq!(p.files.len(), 2);
        assert_eq!(p.files[1].key, "d/a & b.txt");
        assert_eq!(p.files[1].size, 11);
        assert_eq!(p.files[1].mtime, Some(1_255_369_830_000_000_000));
        assert_eq!(p.next.as_deref(), Some("tok/+="));
        let last = list_objects(&format!(
            "<ListBucketResult {NS}><IsTruncated>false</IsTruncated></ListBucketResult>"
        ))
        .unwrap();
        assert_eq!(last, Page::default());
        assert!(list_objects("<oops").is_err());
    }

    #[test]
    fn buckets_upload_id_errors() {
        let xml = format!(
            "<ListAllMyBucketsResult {NS}><Owner><ID>o</ID></Owner><Buckets>\
             <Bucket><Name>one</Name><CreationDate>2009-10-12T17:50:30.000Z</CreationDate></Bucket>\
             <Bucket><Name>two</Name></Bucket></Buckets></ListAllMyBucketsResult>"
        );
        let b = buckets(&xml).unwrap();
        assert_eq!(
            b.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(),
            ["one", "two"]
        );
        let id = format!(
            "<InitiateMultipartUploadResult {NS}><Bucket>b</Bucket><Key>k</Key>\
             <UploadId>VXBsb2Fk</UploadId></InitiateMultipartUploadResult>"
        );
        assert_eq!(upload_id(&id).unwrap(), "VXBsb2Fk");
        let e = "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>";
        assert_eq!(error(e), Some(("NoSuchKey".into(), "gone".into())));
        assert_eq!(error(&id), None);
        // S3 keep-alive whitespace before the declaration of a 200-with-error.
        let ws = "  \n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>InternalError</Code>\
                  <Message>x</Message></Error>";
        assert_eq!(error(ws), Some(("InternalError".into(), "x".into())));
        assert!(well_formed(ws) && well_formed("") && well_formed(" \n "));
        assert!(!well_formed("<CopyObjectResult>") && !well_formed("oops"));
    }

    #[test]
    fn delete_objects_body_and_partial_errors() {
        assert_eq!(
            delete_body(["a", "b&<c\r"]),
            "<Delete><Quiet>true</Quiet><Object><Key>a</Key></Object>\
             <Object><Key>b&amp;&lt;c&#13;</Key></Object></Delete>"
        );
        let r = format!(
            "<DeleteResult {NS}><Deleted><Key>a</Key></Deleted><Error><Key>b</Key>\
             <Code>AccessDenied</Code><Message>no</Message></Error></DeleteResult>"
        );
        assert_eq!(
            delete_errors(&r).unwrap(),
            [("b".to_owned(), "AccessDenied: no".to_owned())]
        );
        assert_eq!(delete_errors("<DeleteResult/>").unwrap(), []);
        let c = format!("<CopyPartResult {NS}><ETag>\"e1\"</ETag></CopyPartResult>");
        assert_eq!(copy_part_etag(&c).unwrap(), "\"e1\"");
        assert!(copy_part_etag("<CopyPartResult/>").is_err());
    }

    #[test]
    fn complete_body_numbers_parts() {
        let part = |e: &str| Part {
            etag: e.into(),
            crc32: None,
        };
        let b = complete_body(&[part("\"a\""), part("\"b&\"")]);
        let crc = complete_body(&[Part {
            etag: "e".into(),
            crc32: Some("AAAAAA==".into()),
        }]);
        assert!(crc.contains("<ETag>e</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32>"));
        assert_eq!(
            b,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"a\"</ETag></Part>\
             <Part><PartNumber>2</PartNumber><ETag>\"b&amp;\"</ETag></Part></CompleteMultipartUpload>"
        );
    }
}
