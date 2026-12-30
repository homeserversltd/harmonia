//! Shared ordering of RFC 3339 instants.

/// Compare RFC 3339 instants as UTC minutes, seconds, and exact fractions.
/// Staff minting uses UTC datetime, which never emits a leap second. Do not
/// give a signed :60 an order without a leap-second calendar.
pub(crate) fn order_key(value: &str) -> Option<(i64, i64, &str)> {
    if !matches!(
        value.as_bytes().get(..19)?,
        [_, _, _, _, b'-', _, _, b'-', _, _, b'T' | b't', _, _, b':', _, _, b':', _, _]
    ) {
        return None;
    }
    fn digits(value: &str) -> Option<i64> {
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        value.parse().ok()
    }
    let year = digits(value.get(..4)?)?;
    let month = digits(value.get(5..7)?)?;
    let day = digits(value.get(8..10)?)?;
    let hour = digits(value.get(11..13)?)?;
    let minute = digits(value.get(14..16)?)?;
    let second = digits(value.get(17..19)?)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31, 28 + i64::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let month_index = usize::try_from(month - 1).ok()?;
    if !(1..=*month_days.get(month_index)?).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let tail = value.get(19..)?;
    let (fraction, zone) = if let Some(rest) = tail.strip_prefix('.') {
        let end = rest.find(|ch: char| !ch.is_ascii_digit())?;
        if end == 0 {
            return None;
        }
        let (fraction, zone) = rest.split_at(end);
        (fraction.trim_end_matches('0'), zone)
    } else {
        ("", tail)
    };
    let offset_minutes = match zone.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours = digits(zone.get(1..3)?)?;
            let minutes = digits(zone.get(4..6)?)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            (if *sign == b'+' { 1 } else { -1 }) * (hours * 60 + minutes)
        }
        _ => return None,
    };
    // Count Gregorian days since year zero, including leap years before this one.
    let days_before_year = 365 * year + (year + 3) / 4 - (year + 99) / 100 + (year + 399) / 400;
    let days = days_before_year + month_days[..month_index].iter().sum::<i64>() + day - 1;
    let utc_minutes = days * 1440 + hour * 60 + minute - offset_minutes;
    Some((utc_minutes, second, fraction))
}
