use crate::worker::Frame;
use flate2::{Compression, write::DeflateEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};

pub(crate) const MAX_CAPTURE_BYTES: usize = 40 * 1024 * 1024;
pub(crate) const SPOOL_BYTES: usize = 80 * 1024 * 1024;
const MAX_HANDLES: usize = 8;

pub(crate) struct EncodedCapture {
    bytes: Vec<u8>,
    sha256: String,
    jpeg: bool,
}

impl EncodedCapture {
    fn new(bytes: Vec<u8>, jpeg: bool) -> Self {
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        Self {
            bytes,
            sha256,
            jpeg,
        }
    }

    pub fn format(&self) -> &'static str {
        if self.jpeg { "jpeg" } else { "png" }
    }
}

pub(crate) struct Spool {
    directory: PathBuf,
    handles: BTreeMap<u64, usize>,
}

impl Spool {
    pub fn new(directory: PathBuf) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            directory,
            handles: BTreeMap::new(),
        })
    }

    fn path(&self, id: u64) -> PathBuf {
        self.directory.join(format!("{id:016x}"))
    }

    pub fn discard(&mut self, id: u64) {
        if self.handles.contains_key(&id) {
            match fs::remove_file(self.path(id)) {
                Ok(()) => {
                    self.handles.remove(&id);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.handles.remove(&id);
                }
                Err(_) => {}
            }
        }
    }

    pub fn can_reserve(&mut self, bytes: usize) -> bool {
        let directory = &self.directory;
        self.handles.retain(|id, _| {
            // Only confirmed deletion releases the reservation.
            !matches!(fs::symlink_metadata(directory.join(format!("{id:016x}"))),
                Err(error) if error.kind() == io::ErrorKind::NotFound)
        });
        self.handles.len() < MAX_HANDLES
            && self.handles.values().sum::<usize>() + bytes <= SPOOL_BYTES
    }

    pub fn clear(&mut self) {
        for id in std::mem::take(&mut self.handles).into_keys() {
            let _ = fs::remove_file(self.path(id));
        }
    }

    pub fn publish(
        &mut self,
        id: u64,
        generation: u64,
        capture: EncodedCapture,
    ) -> io::Result<Value> {
        if !self.can_reserve(capture.bytes.len()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let path = self.path(id);
        if self.handles.contains_key(&id) || path.exists() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        let media = if capture.jpeg {
            "image/jpeg"
        } else {
            "image/png"
        };
        let EncodedCapture { bytes, sha256, .. } = capture;
        let temporary = path.with_extension("partial");
        let mut file = OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let published = (|| {
            file.write_all(&bytes)?;
            drop(file);
            fs::rename(&temporary, &path)
        })();
        if let Err(error) = published {
            let _ = fs::remove_file(temporary);
            return Err(error);
        }
        self.handles.insert(id, bytes.len());
        Ok(json!({
            "id": format!("{id:016x}"), "byteLength": bytes.len().to_string(),
            "sha256": sha256, "mediaType": media,
            "ownerGeneration": generation.to_string(),
        }))
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.clear();
    }
}

fn png_chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = png.len();
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let crc = crc32fast::hash(&png[start..]);
    png.extend_from_slice(&crc.to_be_bytes());
}

pub(crate) fn valid_dimensions(frame: &Frame<'_>) -> bool {
    (1..=3840).contains(&frame.width)
        && (1..=2160).contains(&frame.height)
        && frame.pixels.len() == usize::from(frame.width) * usize::from(frame.height) * 4
}

/// Bytes per pixel of the encoded picture (8-bit RGBA).
const BPP: usize = 4;

/// How a cropped picture is made smaller (a preview) or larger (a closer look).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Scale {
    /// The longest side is reduced to this many pixels when it is longer.
    pub max_edge: Option<u16>,
    /// Every pixel becomes a square of this many.
    pub zoom: Option<u8>,
}

/// The size of a `width` x `height` picture after `scale`; `None` when it would not fit what can be encoded.
pub(crate) fn scaled_size(width: u16, height: u16, scale: Scale) -> Option<(u16, u16)> {
    let (width, height) = (u32::from(width), u32::from(height));
    let (out_w, out_h) = if let Some(times) = scale.zoom {
        (width * u32::from(times), height * u32::from(times))
    } else if let Some(edge) = scale.max_edge {
        let longest = width.max(height);
        if longest <= u32::from(edge) {
            (width, height)
        } else {
            let reduce = |side: u32| (side * u32::from(edge)).div_ceil(longest).max(1);
            (reduce(width), reduce(height))
        }
    } else {
        (width, height)
    };
    ((1..=3840).contains(&out_w) && (1..=2160).contains(&out_h))
        .then_some((out_w as u16, out_h as u16))
}

/// Resamples 8-bit RGBA pixels: an enlargement repeats each pixel (text stays as sharp as it was captured), a reduction
/// averages the source pixels each new one covers. A picture that is to keep its size is the pixels themselves, not a
/// copy of them.
pub(crate) fn resample(
    pixels: &[u8],
    width: usize,
    height: usize,
    out_width: usize,
    out_height: usize,
) -> Cow<'_, [u8]> {
    if (width, height) == (out_width, out_height) {
        return Cow::Borrowed(pixels);
    }
    let mut out = vec![0u8; out_width * out_height * BPP];
    if out_width >= width && out_height >= height {
        for y in 0..out_height {
            let source = (y * height / out_height) * width;
            for x in 0..out_width {
                let from = (source + x * width / out_width) * BPP;
                let to = (y * out_width + x) * BPP;
                out[to..to + BPP].copy_from_slice(&pixels[from..from + BPP]);
            }
        }
        return Cow::Owned(out);
    }
    for y in 0..out_height {
        let (top, bottom) = (
            y * height / out_height,
            ((y + 1) * height).div_ceil(out_height),
        );
        for x in 0..out_width {
            let (left, right) = (x * width / out_width, ((x + 1) * width).div_ceil(out_width));
            let mut sum = [0u32; BPP];
            let mut count = 0u32;
            for row in top..bottom.min(height).max(top + 1) {
                for column in left..right.min(width).max(left + 1) {
                    let from = (row * width + column) * BPP;
                    for (channel, total) in sum.iter_mut().enumerate() {
                        *total += u32::from(pixels[from + channel]);
                    }
                    count += 1;
                }
            }
            let to = (y * out_width + x) * BPP;
            for (channel, total) in sum.iter().enumerate() {
                out[to + channel] = (total / count) as u8;
            }
        }
    }
    Cow::Owned(out)
}

fn paeth(left: u8, up: u8, upper_left: u8) -> u8 {
    let (a, b, c) = (i16::from(left), i16::from(up), i16::from(upper_left));
    let p = a + b - c;
    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
    if pa <= pb && pa <= pc {
        left
    } else if pb <= pc {
        up
    } else {
        upper_left
    }
}

/// How well a filtered row will compress, estimated by the usual heuristic: the sum of the bytes read as signed values.
fn cost(filtered: &[u8]) -> u64 {
    filtered[1..]
        .iter()
        .map(|byte| u64::from((*byte as i8).unsigned_abs()))
        .sum()
}

/// Filters `row` (the row above is `previous`, empty for the first row) four ways, leaves the cheapest in
/// `scratch[index]` with its filter type in front, and returns `index`.
fn filter_row(row: &[u8], previous: &[u8], scratch: &mut [Vec<u8>; 2]) -> usize {
    let zeros;
    let above = if previous.is_empty() {
        zeros = vec![0u8; row.len()];
        &zeros[..]
    } else {
        previous
    };
    let mut best = (u64::MAX, 0usize);
    let mut work = 0usize;
    for kind in [0u8, 1, 2, 4] {
        let target = &mut scratch[work];
        target[0] = kind;
        filter_into(kind, row, above, &mut target[1..]);
        let score = cost(target);
        if score < best.0 {
            best = (score, work);
            work = 1 - work;
        }
    }
    best.1
}

/// One row filtered one way, each kind in a loop of its own so that nothing is decided per byte.
fn filter_into(kind: u8, row: &[u8], above: &[u8], out: &mut [u8]) {
    match kind {
        0 => out.copy_from_slice(row),
        1 => {
            let head = BPP.min(row.len());
            out[..head].copy_from_slice(&row[..head]);
            for ((out, byte), left) in out[head..].iter_mut().zip(&row[head..]).zip(row) {
                *out = byte.wrapping_sub(*left);
            }
        }
        2 => {
            for ((out, byte), up) in out.iter_mut().zip(row).zip(above) {
                *out = byte.wrapping_sub(*up);
            }
        }
        _ => {
            let head = BPP.min(row.len());
            for i in 0..head {
                out[i] = row[i].wrapping_sub(paeth(0, above[i], 0));
            }
            for i in head..row.len() {
                out[i] = row[i].wrapping_sub(paeth(row[i - BPP], above[i], above[i - BPP]));
            }
        }
    }
}

/// A picture of at least this many bytes is compressed in bands, each on a thread of its own.
const BAND_MIN_BYTES: usize = 1 << 20;
const MAX_BANDS: usize = 4;

/// One horizontal band of the picture: its rows filtered and deflated as a stream of their own that ends on a byte
/// boundary, so that the bands follow one another inside one zlib stream.
struct Band {
    deflated: Vec<u8>,
    /// The Adler-32 and the length of what the band holds before deflate: the filtered rows.
    adler: u32,
    length: usize,
}

/// The Adler-32 of `data` carrying on from `state` (1 for nothing yet).
fn adler_update(state: u32, data: &[u8]) -> u32 {
    const BASE: u32 = 65_521;
    // The most bytes that can be summed before the sums must be reduced, so that nothing overflows.
    const RUN: usize = 5552;
    let (mut a, mut b) = (state & 0xffff, state >> 16);
    for run in data.chunks(RUN) {
        for byte in run {
            a += u32::from(*byte);
            b += a;
        }
        a %= BASE;
        b %= BASE;
    }
    (b << 16) | a
}

/// The Adler-32 of two pieces of data one after the other, from the Adler-32 of each and the length of the second.
fn adler_combine(first: u32, second: u32, second_length: usize) -> u32 {
    const BASE: u64 = 65_521;
    let remainder = second_length as u64 % BASE;
    let mut low = u64::from(first & 0xffff);
    let mut high = (remainder * low) % BASE;
    low += u64::from(second & 0xffff) + BASE - 1;
    high += u64::from(first >> 16) + u64::from(second >> 16) + BASE - remainder;
    if low >= BASE {
        low -= BASE;
    }
    if low >= BASE {
        low -= BASE;
    }
    if high >= BASE << 1 {
        high -= BASE << 1;
    }
    if high >= BASE {
        high -= BASE;
    }
    (low | (high << 16)) as u32
}

/// How large all bands together have become, and how large they may.
struct Size {
    so_far: std::sync::atomic::AtomicUsize,
    most: usize,
}

impl Size {
    fn add(&self, bytes: usize) -> io::Result<()> {
        let before = self
            .so_far
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        if before + bytes > self.most {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}

/// Filters and deflates rows `rows` of the picture; the last band ends the deflate stream, the others leave it open
/// on a byte boundary for the band that follows.
fn encode_band(
    frame: &Frame<'_>,
    rows: std::ops::Range<usize>,
    last: bool,
    cancelled: &(impl Fn() -> bool + Sync),
    size: &Size,
) -> io::Result<Band> {
    let stride = usize::from(frame.width) * BPP;
    let mut deflater = DeflateEncoder::new(Vec::new(), Compression::fast());
    // Each row is filtered against its neighbours (PNG filters Sub, Up and Paeth, or none) before deflate, which is
    // what makes a desktop's flat areas small. The pixels are unchanged: this is the same lossless picture, only
    // smaller, so that it stays within what a person or an AI can be shown.
    let mut filtered = [vec![0u8; stride + 1], vec![0u8; stride + 1]];
    let mut previous: &[u8] = if rows.start == 0 {
        &[]
    } else {
        &frame.pixels[(rows.start - 1) * stride..rows.start * stride]
    };
    let (mut adler, mut length) = (1u32, 0usize);
    let mut counted = 0usize;
    for row in frame.pixels[rows.start * stride..rows.end * stride].chunks_exact(stride) {
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let line = &filtered[filter_row(row, previous, &mut filtered)];
        deflater.write_all(line)?;
        let written = deflater.get_ref().len();
        size.add(written - counted)?;
        counted = written;
        adler = adler_update(adler, line);
        length += line.len();
        previous = row;
    }
    let deflated = if last {
        deflater.finish()?
    } else {
        // A sync flush ends the data so far on a byte boundary without ending the stream.
        deflater.flush()?;
        std::mem::take(deflater.get_mut())
    };
    Ok(Band {
        deflated,
        adler,
        length,
    })
}

pub(crate) fn encode_png(
    frame: &Frame<'_>,
    cancelled: impl Fn() -> bool + Sync,
) -> io::Result<EncodedCapture> {
    encode_bounded(frame, cancelled, MAX_CAPTURE_BYTES)
}

fn encode_bounded(
    frame: &Frame<'_>,
    cancelled: impl Fn() -> bool + Sync,
    most: usize,
) -> io::Result<EncodedCapture> {
    let bytes = usize::from(frame.width) * BPP * usize::from(frame.height);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    encode_png_in_bands(
        frame,
        cancelled,
        (bytes / BAND_MIN_BYTES).clamp(1, MAX_BANDS.min(cores)),
        most,
    )
}

fn encode_png_in_bands(
    frame: &Frame<'_>,
    cancelled: impl Fn() -> bool + Sync,
    bands: usize,
    most: usize,
) -> io::Result<EncodedCapture> {
    if !valid_dimensions(frame) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let (width, height) = (frame.width, frame.height);
    let rows = usize::from(height);
    let per_band = rows.div_ceil(bands.clamp(1, rows));
    let ranges: Vec<_> = (0..rows)
        .step_by(per_band)
        .map(|start| start..(start + per_band).min(rows))
        .collect();
    let last = ranges.len() - 1;
    let cancelled = &cancelled;
    let size = &Size {
        so_far: std::sync::atomic::AtomicUsize::new(0),
        most,
    };
    let results: Vec<io::Result<Band>> = std::thread::scope(|scope| {
        let handles: Vec<_> = ranges
            .iter()
            .enumerate()
            .skip(1)
            .map(|(index, range)| {
                let range = range.clone();
                scope.spawn(move || encode_band(frame, range, index == last, cancelled, size))
            })
            .collect();
        // The first band is done on this thread while the others are on theirs.
        let mut results = vec![encode_band(
            frame,
            ranges[0].clone(),
            last == 0,
            cancelled,
            size,
        )];
        results.extend(handles.into_iter().map(|handle| {
            handle
                .join()
                .unwrap_or_else(|_| Err(io::ErrorKind::Other.into()))
        }));
        results
    });
    let mut data = vec![0x78, 0x01];
    let (mut adler, mut length) = (1u32, 0usize);
    for band in results {
        let band = band?;
        data.extend_from_slice(&band.deflated);
        adler = if length == 0 {
            band.adler
        } else {
            adler_combine(adler, band.adler, band.length)
        };
        length += band.length;
    }
    data.extend_from_slice(&adler.to_be_bytes());
    if data.len() + 57 > most.min(MAX_CAPTURE_BYTES) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut header = [0; 13];
    header[..4].copy_from_slice(&u32::from(width).to_be_bytes());
    header[4..8].copy_from_slice(&u32::from(height).to_be_bytes());
    header[8..10].copy_from_slice(&[8, 6]);
    let mut png = Vec::with_capacity(data.len() + 57);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png_chunk(&mut png, b"IHDR", &header);
    png_chunk(&mut png, b"IDAT", &data);
    png_chunk(&mut png, b"IEND", &[]);
    Ok(EncodedCapture::new(png, false))
}

/// How good a working picture is as a JPEG. The letters of a desktop reduced to two thirds are read as well as in the PNG, and
/// colour is kept at full detail, because the letters of a selection or a link are told from their ground by colour alone.
const WORKING_QUALITY: u8 = 80;

/// A picture to look at while working: a PNG as long as that is small, as it is for flat windows and tables, and a JPEG otherwise. It
/// is made for the eye and is no evidence; that is what `encode_png` is for.
pub(crate) fn encode_working(
    frame: &Frame<'_>,
    cancelled: impl Fn() -> bool + Sync,
) -> io::Result<EncodedCapture> {
    if !valid_dimensions(frame) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // One bit for a pixel, about what the JPEG of a busy desktop takes. The PNG is given up as soon as it is larger.
    let small = usize::from(frame.width) * usize::from(frame.height) / 8;
    match encode_bounded(frame, &cancelled, small) {
        Ok(png) => return Ok(png),
        Err(_) if cancelled() => return Err(io::ErrorKind::Interrupted.into()),
        Err(_) => {}
    }
    let mut jpeg = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut jpeg, WORKING_QUALITY);
    encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
    encoder
        .encode(
            frame.pixels,
            frame.width,
            frame.height,
            jpeg_encoder::ColorType::Rgba,
        )
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(EncodedCapture::new(jpeg, true))
}

/// The decoder side of the PNG filters this encoder may choose.
#[cfg(test)]
pub(crate) fn unfilter(kind: u8, data: &[u8], above: &[u8]) -> Vec<u8> {
    let mut line = vec![0u8; data.len()];
    for i in 0..data.len() {
        let left = if i >= BPP { line[i - BPP] } else { 0 };
        let up = above.get(i).copied().unwrap_or(0);
        let upper_left = if i >= BPP {
            above.get(i - BPP).copied().unwrap_or(0)
        } else {
            0
        };
        line[i] = data[i].wrapping_add(match kind {
            0 => 0,
            1 => left,
            2 => up,
            4 => paeth(left, up, upper_left),
            other => panic!("filter {other} is not one this encoder writes"),
        });
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The filter choice as it was written first, a decision per byte: the reference the faster one must equal.
    fn filter_row_reference(row: &[u8], previous: &[u8], scratch: &mut [Vec<u8>; 2]) -> usize {
        let up = |i: usize| previous.get(i).copied().unwrap_or(0);
        let left = |i: usize| if i >= BPP { row[i - BPP] } else { 0 };
        let upper_left = |i: usize| if i >= BPP { up(i - BPP) } else { 0 };
        let mut best = (u64::MAX, 0usize);
        let mut work = 0usize;
        for kind in [0u8, 1, 2, 4] {
            let target = &mut scratch[work];
            target[0] = kind;
            for (i, byte) in row.iter().enumerate() {
                target[i + 1] = byte.wrapping_sub(match kind {
                    0 => 0,
                    1 => left(i),
                    2 => up(i),
                    _ => paeth(left(i), up(i), upper_left(i)),
                });
            }
            let score = cost(target);
            if score < best.0 {
                best = (score, work);
                work = 1 - work;
            }
        }
        best.1
    }

    #[test]
    fn the_filtered_rows_are_the_ones_the_first_version_chose() {
        // A deterministic mix of flat runs, gradients and noise, in rows of several widths (and the first row, which
        // has nothing above it).
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24) as u8
        };
        for width in [1usize, 2, 3, 17, 64] {
            let stride = width * BPP;
            let mut previous: Vec<u8> = Vec::new();
            for line in 0..40 {
                let row: Vec<u8> = (0..stride)
                    .map(|i| match line % 4 {
                        0 => 200,
                        1 => (i * 3) as u8,
                        2 => next(),
                        _ => previous
                            .get(i)
                            .map_or(7, |above| above.wrapping_add(next() % 4)),
                    })
                    .collect();
                let mut fast = [vec![0u8; stride + 1], vec![0u8; stride + 1]];
                let mut slow = fast.clone();
                let (a, b) = (
                    filter_row(&row, &previous, &mut fast),
                    filter_row_reference(&row, &previous, &mut slow),
                );
                assert_eq!(fast[a], slow[b], "width {width} line {line}");
                previous = row;
            }
        }
    }

    /// Where the time of one capture goes, on a desktop-like picture; run with `--release --ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_the_encoder_on_a_photo_like_desktop() {
        let (width, height) = (2560u16, 1440u16);
        let mut seed = 99u32;
        let mut pixels = Vec::with_capacity(usize::from(width) * usize::from(height) * BPP);
        for y in 0..usize::from(height) {
            for x in 0..usize::from(width) {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = (seed >> 28) as u8;
                let base = ((x / 3 + y / 2) % 200) as u8;
                pixels.extend_from_slice(&[
                    base.wrapping_add(noise),
                    base / 2 + noise,
                    90u8.wrapping_add(noise),
                    255,
                ]);
            }
        }
        let frame = Frame {
            width,
            height,
            pixels: &pixels,
            revision: 1,
            damage: [0, 0, width, height],
        };
        let started = std::time::Instant::now();
        let encoded = encode_png(&frame, || false).unwrap();
        let total = started.elapsed();
        let stride = usize::from(width) * BPP;
        let started = std::time::Instant::now();
        let mut scratch = [vec![0u8; stride + 1], vec![0u8; stride + 1]];
        let mut previous: &[u8] = &[];
        for row in pixels.chunks_exact(stride) {
            filter_row(row, previous, &mut scratch);
            previous = row;
        }
        let filtering = started.elapsed();
        let started = std::time::Instant::now();
        let mut previous: &[u8] = &[];
        for row in pixels.chunks_exact(stride) {
            filter_row_reference(row, previous, &mut scratch);
            previous = row;
        }
        let reference = started.elapsed();
        eprintln!(
            "encode_png {total:?}; filtering now {filtering:?}, as first written {reference:?}; png {} bytes",
            encoded.bytes.len()
        );
    }

    /// What one look costs, on the pictures in `REACH_PICTURES` (raw RGBA, named WIDTHxHEIGHT-NAME.rgba): the original, the reduced
    /// PNG and the working picture. Run with `--release --ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_what_a_look_costs() {
        let Some(directory) = std::env::var_os("REACH_PICTURES") else {
            return;
        };
        let mut paths: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            let (size, _) = name.split_once('-').unwrap();
            let (width, height) = size.split_once('x').unwrap();
            let (width, height): (u16, u16) = (width.parse().unwrap(), height.parse().unwrap());
            let pixels = fs::read(&path).unwrap();
            let edge = |edge: u16| {
                let part = f64::from(edge) / f64::from(width.max(height));
                (
                    (f64::from(width) * part) as u16,
                    (f64::from(height) * part) as u16,
                )
            };
            let (small_width, small_height) = edge(1280);
            let mut told = Vec::new();
            for (what, out) in [
                ("original", (width, height)),
                ("reduced", (small_width, small_height)),
                ("working", (small_width, small_height)),
            ] {
                let mut times = Vec::new();
                let mut bytes = 0;
                for _ in 0..15 {
                    let started = std::time::Instant::now();
                    let shaped = resample(
                        &pixels,
                        width.into(),
                        height.into(),
                        out.0.into(),
                        out.1.into(),
                    );
                    let frame = Frame {
                        width: out.0,
                        height: out.1,
                        pixels: &shaped,
                        revision: 1,
                        damage: [0, 0, out.0, out.1],
                    };
                    let encoded = if what == "working" {
                        encode_working(&frame, || false)
                    } else {
                        encode_png(&frame, || false)
                    };
                    bytes = encoded.unwrap().bytes.len();
                    times.push(started.elapsed().as_millis());
                }
                times.sort_unstable();
                told.push(format!(
                    "{what} {bytes} bytes p50 {} ms p95 {} ms",
                    times[7], times[14]
                ));
            }
            eprintln!("LOOK {name}: {}", told.join(", "));
        }
    }

    fn image() -> EncodedCapture {
        encode_png(
            &Frame {
                width: 1,
                height: 1,
                revision: 1,
                damage: [0, 0, 1, 1],
                pixels: &[11, 22, 33, 0],
            },
            || false,
        )
        .unwrap()
    }

    #[test]
    fn spool_rejects_duplicates_and_a_full_window_and_reaps_on_generation_change() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut first = Spool::new(directory.path().to_owned()).unwrap();
        let handle = first.publish(1, 7, image()).unwrap();
        let path = directory.path().join(handle["id"].as_str().unwrap());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            first.publish(1, 7, image()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let original = fs::read(&path).unwrap();
        assert_eq!(handle["sha256"], format!("{:x}", Sha256::digest(original)));
        for id in 2..=MAX_HANDLES as u64 {
            first.publish(id, 7, image()).unwrap();
        }
        assert_eq!(
            first.publish(100, 7, image()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), MAX_HANDLES);
        fs::remove_file(&path).unwrap();
        first.publish(100, 7, image()).unwrap();
        drop(first);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        let mut replacement = Spool::new(directory.path().to_owned()).unwrap();
        let handle = replacement.publish(1, 8, image()).unwrap();
        assert_eq!(handle["ownerGeneration"], "8");
    }

    #[test]
    fn spool_refuses_a_byte_reservation_before_the_handle_window_fills() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut spool = Spool::new(directory.path().to_owned()).unwrap();
        let first = spool.path(1);
        let second = spool.path(2);
        for (id, path) in [(1, &first), (2, &second)] {
            fs::File::create(path)
                .unwrap()
                .set_len(MAX_CAPTURE_BYTES as u64)
                .unwrap();
            spool.handles.insert(id, MAX_CAPTURE_BYTES);
        }
        assert!(spool.handles.len() < MAX_HANDLES);
        assert!(!spool.can_reserve(1));
        assert_eq!(
            spool.publish(3, 1, image()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        fs::remove_file(&first).unwrap();
        assert!(spool.can_reserve(MAX_CAPTURE_BYTES));
        spool.publish(3, 1, image()).unwrap();
    }

    #[test]
    fn png_rejects_truncated_and_oversized_pixel_buffers() {
        for pixels in [&[1, 2, 3][..], &[1, 2, 3, 4, 5][..]] {
            let frame = Frame {
                width: 1,
                height: 1,
                revision: 1,
                damage: [0, 0, 1, 1],
                pixels,
            };
            assert!(encode_png(&frame, || false).is_err());
        }
        let frame = Frame {
            width: 3841,
            height: 2160,
            revision: 1,
            damage: [0, 0, 1, 1],
            pixels: &[],
        };
        assert!(encode_png(&frame, || false).is_err());
    }

    #[test]
    fn high_entropy_uhd_png_round_trips_without_a_control_frame_size_limit() {
        use std::io::Read;
        let (width, height) = (3840u16, 2160u16);
        let stride = usize::from(width) * 4;
        let mut pixels = vec![0; stride * usize::from(height)];
        let mut seed = 0x4466_aa22_5500_77bbu64;
        for chunk in pixels.chunks_exact_mut(8) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            chunk.copy_from_slice(&seed.to_le_bytes());
        }
        let frame = Frame {
            width,
            height,
            revision: 23,
            damage: [0, 0, width, height],
            pixels: &pixels,
        };
        let capture = encode_png(&frame, || false).unwrap();
        assert!(
            (32 * 1024 * 1024 - 1024 * 1024..=MAX_CAPTURE_BYTES).contains(&capture.bytes.len())
        );
        assert_eq!(
            capture.sha256,
            format!("{:x}", Sha256::digest(&capture.bytes))
        );
        let size = u32::from_be_bytes(capture.bytes[33..37].try_into().unwrap()) as usize;
        let mut decoded = flate2::read::ZlibDecoder::new(&capture.bytes[41..41 + size]);
        let mut row = vec![0; stride + 1];
        let mut above = Vec::new();
        for original in pixels.chunks_exact(stride) {
            decoded.read_exact(&mut row).unwrap();
            let line = unfilter(row[0], &row[1..], &above);
            assert_eq!(line, original);
            above = line;
        }
        assert_eq!(decoded.read(&mut row).unwrap(), 0);
    }

    #[test]
    fn a_picture_compressed_in_bands_is_the_same_picture_in_one_valid_zlib_stream() {
        use std::io::Read;
        let (width, height) = (37u16, 101u16);
        let stride = usize::from(width) * 4;
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let pixels: Vec<u8> = (0..stride * usize::from(height))
            .map(|i| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                // Runs, gradients and noise, so that every filter gets chosen somewhere.
                match (i / stride) % 3 {
                    0 => 90,
                    1 => (i % 251) as u8,
                    _ => (seed >> 33) as u8,
                }
            })
            .collect();
        let frame = Frame {
            width,
            height,
            revision: 3,
            damage: [0, 0, width, height],
            pixels: &pixels,
        };
        for bands in [1, 2, 3, 4, 7, 200] {
            let capture = encode_png_in_bands(&frame, || false, bands, MAX_CAPTURE_BYTES).unwrap();
            let size = u32::from_be_bytes(capture.bytes[33..37].try_into().unwrap()) as usize;
            // The decoder checks the zlib header and the Adler-32 over everything, so a wrong combination of the
            // bands' sums fails here.
            let mut decoded = flate2::read::ZlibDecoder::new(&capture.bytes[41..41 + size]);
            let mut all = Vec::new();
            decoded.read_to_end(&mut all).unwrap();
            assert_eq!(
                all.len(),
                (stride + 1) * usize::from(height),
                "{bands} bands"
            );
            let mut above = Vec::new();
            for (original, row) in pixels
                .chunks_exact(stride)
                .zip(all.chunks_exact(stride + 1))
            {
                let line = unfilter(row[0], &row[1..], &above);
                assert_eq!(line, original, "{bands} bands");
                above = line;
            }
        }
    }

    #[test]
    fn the_adler_sums_of_the_parts_combine_into_the_sum_of_the_whole() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for split in [0, 1, 5551, 5552, 5553, 12_345, 19_999, 20_000] {
            let (first, second) = data.split_at(split);
            assert_eq!(
                adler_combine(
                    adler_update(1, first),
                    adler_update(1, second),
                    second.len()
                ),
                adler_update(1, &data),
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_desktop_with_flat_areas_and_gradients_is_far_smaller_than_raw_and_round_trips() {
        use std::io::Read;
        let (width, height) = (1920u16, 1080u16);
        let stride = usize::from(width) * 4;
        let mut pixels = vec![255; stride * usize::from(height)];
        for (y, line) in pixels.chunks_exact_mut(stride).enumerate() {
            for (x, pixel) in line.chunks_exact_mut(4).enumerate() {
                // A smooth wallpaper with a flat taskbar and a window.
                let (red, green, blue) = if y > 1040 {
                    (30, 30, 40)
                } else if (400..1200).contains(&x) && (200..800).contains(&y) {
                    (245, 245, 245)
                } else {
                    ((x / 8) as u8, (y / 6) as u8, ((x + y) / 14) as u8)
                };
                pixel.copy_from_slice(&[red, green, blue, 255]);
            }
        }
        let capture = encode_png(
            &Frame {
                width,
                height,
                revision: 5,
                damage: [0, 0, width, height],
                pixels: &pixels,
            },
            || false,
        )
        .unwrap();
        assert!(
            capture.bytes.len() < pixels.len() / 20,
            "{} of {}",
            capture.bytes.len(),
            pixels.len()
        );
        let size = u32::from_be_bytes(capture.bytes[33..37].try_into().unwrap()) as usize;
        let mut decoded = flate2::read::ZlibDecoder::new(&capture.bytes[41..41 + size]);
        let mut row = vec![0; stride + 1];
        let mut above = Vec::new();
        for original in pixels.chunks_exact(stride) {
            decoded.read_exact(&mut row).unwrap();
            let line = unfilter(row[0], &row[1..], &above);
            assert_eq!(line, original);
            above = line;
        }
    }

    #[test]
    fn a_working_picture_is_a_png_while_that_is_small_and_a_jpeg_otherwise() {
        let (width, height) = (320u16, 200u16);
        let picture = |noise: bool| -> Vec<u8> {
            let mut seed = 7u32;
            (0..usize::from(width) * usize::from(height))
                .flat_map(|at| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let shade = (at % 199) as u8 / 2;
                    let grain = if noise { (seed >> 28) as u8 } else { 0 };
                    let value = if noise { shade + grain } else { 240 };
                    [value, value, value, 255]
                })
                .collect()
        };
        for (noise, media) in [(true, "jpeg"), (false, "png")] {
            let pixels = picture(noise);
            let frame = Frame {
                width,
                height,
                revision: 1,
                damage: [0, 0, width, height],
                pixels: &pixels,
            };
            let working = encode_working(&frame, || false).unwrap();
            let evidence = encode_png(&frame, || false).unwrap();
            assert_eq!(working.format(), media);
            assert_eq!(evidence.format(), "png");
            assert!(working.bytes.len() <= evidence.bytes.len());
            let magic: &[u8] = if noise {
                &[0xff, 0xd8, 0xff]
            } else {
                b"\x89PNG"
            };
            assert!(working.bytes.starts_with(magic));
            assert!(encode_working(&frame, || true).is_err());
            let short = Frame {
                pixels: &pixels[4..],
                ..frame
            };
            assert!(encode_working(&short, || false).is_err());
        }
    }

    #[test]
    fn failed_publication_does_not_touch_an_existing_partial_file() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut spool = Spool::new(directory.path().to_owned()).unwrap();
        let final_path = spool.path(1);
        let partial = final_path.with_extension("partial");
        fs::write(&partial, b"incomplete").unwrap();
        assert_eq!(
            spool.publish(1, 1, image()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(!final_path.exists());
        assert_eq!(fs::read(partial).unwrap(), b"incomplete");
    }

    #[test]
    fn a_region_is_enlarged_pixel_for_pixel_and_a_preview_is_averaged() {
        let none = Scale::default();
        assert_eq!(scaled_size(100, 50, none), Some((100, 50)));
        assert_eq!(
            scaled_size(
                100,
                50,
                Scale {
                    max_edge: None,
                    zoom: Some(4)
                }
            ),
            Some((400, 200))
        );
        // The longest side is reduced to the edge; a smaller picture is left as it is.
        assert_eq!(
            scaled_size(
                1920,
                1080,
                Scale {
                    max_edge: Some(960),
                    zoom: None
                }
            ),
            Some((960, 540))
        );
        assert_eq!(
            scaled_size(
                300,
                200,
                Scale {
                    max_edge: Some(960),
                    zoom: None
                }
            ),
            Some((300, 200))
        );
        // What could not be encoded is not made.
        assert_eq!(
            scaled_size(
                1000,
                600,
                Scale {
                    max_edge: None,
                    zoom: Some(4)
                }
            ),
            None
        );
        // 2x2 pixels (one per channel value) enlarged twice: each pixel becomes a 2x2 square.
        let source = [1, 1, 1, 255, 2, 2, 2, 255, 3, 3, 3, 255, 4, 4, 4, 255];
        let big = resample(&source, 2, 2, 4, 4);
        let at = |x: usize, y: usize| big[(y * 4 + x) * 4];
        assert_eq!(
            [at(0, 0), at(1, 1), at(2, 0), at(3, 1), at(0, 2), at(3, 3)],
            [1, 1, 2, 2, 3, 4]
        );
        // Reduced to one pixel it is the average of the four.
        assert_eq!(resample(&source, 2, 2, 1, 1), vec![2, 2, 2, 255]);
    }
}
