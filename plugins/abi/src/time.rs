//! Proleptic Gregorian calendar arithmetic (Howard Hinnant's algorithms) and RFC 3339.

use alloc::format;

/// Days since 1970-01-01 of `y`-`m`-`d`.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// (y, m, d) of days since 1970-01-01.
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// RFC 3339 / ISO 8601 `2026-12-04T14:18:32[.123][Z|+02:00]` (no zone = UTC) -> unix ns.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let (date, time) = s.trim().split_once('T')?;
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, mo, da) = (d.next()??, d.next()??, d.next()??);
    let (clock, off) = match time.find(['Z', '+', '-']) {
        Some(i) => time.split_at(i),
        None => (time, ""),
    };
    let off_s = match off.as_bytes().first() {
        Some(b'+' | b'-') => {
            let (h, m) = off[1..].split_once(':').unwrap_or((&off[1..], "0"));
            let s = h.parse::<i64>().ok()? * 3600 + m.parse::<i64>().ok()? * 60;
            if off.starts_with('-') { -s } else { s }
        }
        _ => 0,
    };
    let (hms, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let mut t = hms.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (h, mi, sec) = (t.next()??, t.next()??, t.next()??);
    let ns: i64 = format!("{:0<9}", frac.get(..frac.len().min(9))?)
        .parse()
        .ok()?;
    let days = days_from_civil(y, mo, da);
    Some((days * 86_400 + h * 3600 + mi * 60 + sec - off_s) * 1_000_000_000 + ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_edges() {
        for (days, date) in [
            (0, (1970, 1, 1)),
            (-1, (1969, 12, 31)),
            (11_016, (2000, 2, 29)),
            (11_017, (2000, 3, 1)),
            (-25_509, (1900, 2, 28)),
            (-25_508, (1900, 3, 1)),
            (-719_468, (0, 3, 1)),
            (-719_469, (0, 2, 29)),
        ] {
            assert_eq!(civil_from_days(days), date);
            assert_eq!(days_from_civil(date.0, date.1, date.2), days);
        }
        for days in (-1_000_000..1_000_000).step_by(97) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    /// The formats each plugin's server sends.
    #[test]
    fn rfc3339() {
        let at = |s: i64, ns: i64| Some(s * 1_000_000_000 + ns);
        let ok = [
            // vCenter
            ("1970-01-01T00:00:01Z", at(1, 0)),
            ("1970-01-01T00:00:01.5Z", at(1, 500_000_000)),
            ("1970-01-01T02:00:00+02:00", at(0, 0)),
            ("1970-01-01T00:00:00-01:30", at(5400, 0)),
            ("2026-12-04T14:18:32", at(1_796_393_912, 0)),
            (" 2026-12-04T14:18:32Z\n", at(1_796_393_912, 0)),
            // Google Drive (ms), OneDrive (0-7 digits)
            ("1970-01-01T00:00:00.5Z", at(0, 500_000_000)),
            ("2024-02-29T12:00:00.500Z", at(1_709_208_000, 500_000_000)),
            (
                "2024-02-29T12:00:00.1234567Z",
                at(1_709_208_000, 123_456_700),
            ),
            // S3
            ("2009-10-12T17:50:30.000Z", at(1_255_369_830, 0)),
            ("2009-10-12T17:50:30Z", at(1_255_369_830, 0)),
        ];
        for (s, ns) in ok {
            assert_eq!(parse_rfc3339(s), ns, "{s}");
        }
        for bad in [
            "",
            "nope",
            "garbage",
            "2024-01-01",
            "2024-01-01T00:00:00.12345678éZ",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }
}
