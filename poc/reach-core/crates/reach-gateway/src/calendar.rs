fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn month_lengths(year: u64) -> [u64; 12] {
    [
        31,
        28 + u64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

pub(crate) fn parse_utc(date: &str) -> Option<i64> {
    let mut fields = date.split_ascii_whitespace();
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|&month| Some(month) == fields.clone().next())?;
    fields.next()?;
    let day: u64 = fields.next()?.parse().ok()?;
    let mut time = fields.next()?.split(':').map(str::parse::<u64>);
    let hour = time.next()?.ok()?;
    let minute = time.next()?.ok()?;
    let second = time.next()?.ok()?;
    let year: u64 = fields.next()?.parse().ok()?;
    if fields.next() != Some("GMT")
        || fields.next().is_some()
        || time.next().is_some()
        || !(1..=9999).contains(&year)
        || !(1..=month_lengths(year)[month]).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
    {
        return None;
    }
    let days_before = |year: u64| {
        let previous = year - 1;
        (365 * previous + previous / 4 - previous / 100 + previous / 400) as i64
    };
    let days = days_before(year) - days_before(1970)
        + (month_lengths(year)[..month].iter().sum::<u64>() + day - 1) as i64;
    Some(days * 86_400_000 + (hour * 3600 + minute * 60 + second) as i64 * 1000)
}
