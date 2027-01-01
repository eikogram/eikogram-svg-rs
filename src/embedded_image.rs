//! Validated embedded-image resolver for one drawing's `<image>` / `<feImage>` hrefs.
//!
//! Clean-room adaptation of Photocraft's validated embedded-image resolver
//! (`craft-libs/crates/svg/src/tree/validated.rs`, `tree/image_href.rs`,
//! `href.rs` and the `ImageResolver` accounting in `tree.rs`; MIT OR
//! Apache-2.0; EffectCraft contributors; the image-resolver design derives
//! from usvg/resvg, Apache-2.0 OR MIT). Photocraft rendered through usvg and
//! had to normalize malformed data URLs back into a DOM before conversion.
//! eikogram-svg has no renderer: this resolver works directly on the parsed
//! model and returns the decoded image (raster header facts or the embedded
//! SVG [`Document`]).
//!
//! What is enforced:
//!
//! * only `data:` URLs resolve; every other href (network, relative, file,
//!   fragment) is refused as an external reference and never read;
//! * data URLs decode per WHATWG (percent-encoding or forgiving base64), with
//!   the MIME-header separator cap that keeps the MIME parser linear;
//! * raster images (PNG, JPEG, GIF, WebP) are matched to their declared MIME,
//!   header-probed for dimensions, and charged against a cumulative pixel
//!   budget before any payload is returned;
//! * embedded SVG documents (including SVGZ, one gzip layer only) are
//!   unpacked within the byte budget, preflighted with the shared pre-parse
//!   allowance, limited in nesting depth, and recursively resolved;
//! * every data-URL scan, decoded body and raster probe is charged against a
//!   work budget, so repeated hostile images cannot cost unbounded time or
//!   memory.
//!
//! Upstream's full raster decode validation is header-probing here: this
//! crate carries no PNG/JPEG/GIF/WebP decoders, so pixel data past the header
//! is not verified.

use std::str::FromStr as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::dom::{Document, Element};
use crate::preflight::{self, Allowance, Refusal};
use crate::svgz;

/// The namespace of `xlink:href`.
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// The most MIME parameters a data URL header may hold before it is refused.
/// The pinned MIME parser searches earlier parameters for each new name, so an
/// unbounded parameter list is quadratic work.
const MAX_MIME_SEPARATORS: usize = 64;

/// The `href` an element references: its plain `href`, or its `xlink:href` when
/// it has no plain one, in either order (<https://www.w3.org/TR/SVG2/linking.html#XLinkRefAttrs>).
/// An empty plain `href` counts too, and an `href` in any other namespace never does.
#[must_use]
pub fn href(element: &Element) -> Option<&str> {
    let in_namespace = |namespace: Option<&str>| {
        element
            .attributes
            .iter()
            .find(|a| a.local_name() == "href" && a.namespace_uri.as_deref() == namespace)
    };
    in_namespace(None)
        .or_else(|| in_namespace(Some(XLINK_NS)))
        .map(|a| a.value.as_str())
}

/// A raster format the resolver admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RasterFormat {
    Png,
    Jpeg,
    Gif,
    WebP,
}

impl RasterFormat {
    /// The canonical MIME type of the format.
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            RasterFormat::Png => "image/png",
            RasterFormat::Jpeg => "image/jpeg",
            RasterFormat::Gif => "image/gif",
            RasterFormat::WebP => "image/webp",
        }
    }
}

/// A resolved embedded image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageKind {
    /// A raster payload whose header was validated and whose dimensions fit
    /// the pixel budget.
    Raster {
        format: RasterFormat,
        width: u32,
        height: u32,
        bytes: Vec<u8>,
    },
    /// An embedded SVG document that passed the shared pre-parse limits and
    /// whose own images were resolved too.
    Svg {
        document: Document,
        text_bytes: usize,
    },
}

/// Budgets for one drawing's embedded images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Pre-parse limits applied to the outer and every embedded SVG document.
    pub preflight: preflight::Limits,
    /// Unpacked bytes of all embedded SVG documents together.
    pub embedded_bytes: usize,
    /// Deepest chain of embedded SVG documents admitted.
    pub embedded_depth: usize,
    /// Cumulative raster pixels admitted by header probing.
    pub embedded_raster_pixels: u64,
    /// Cumulative work bytes: data-URL source scans, decoded bodies and
    /// raster probe bytes, kept for every attempted resolution.
    pub work: usize,
}

impl Default for Limits {
    fn default() -> Self {
        let preflight = preflight::Limits::default();
        let embedded_bytes = 32 << 20;
        Limits {
            work: preflight.bytes.saturating_add(embedded_bytes),
            preflight,
            embedded_bytes,
            embedded_depth: 4,
            embedded_raster_pixels: 24_000_000,
        }
    }
}

/// What resolving one drawing's embedded images used or refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Raster pixels charged.
    pub raster_pixels: u64,
    /// Embedded SVG text bytes charged (original decoded text, including
    /// refused work that consumed the room).
    pub embedded_svg_bytes: usize,
    /// Embedded SVG images parsed, including nested images.
    pub embedded_svg_count: usize,
    /// Deepest admitted embedded SVG chain.
    pub embedded_svg_depth: usize,
    /// Raster payloads that could not be probed as their declared MIME.
    pub invalid_raster_images: usize,
    /// Raster images refused by the pixel or work budget.
    pub raster_limit_images: usize,
    /// Embedded SVG data that was invalid.
    pub invalid_svg_images: usize,
    /// Embedded SVG data refused by byte, nesting or shared-preflight limits.
    pub svg_limit_images: usize,
    /// Subset of `svg_limit_images` refused by the unpacked byte or work
    /// budgets, including shared entity/attribute/node allowances.
    pub svg_resource_limit_images: usize,
    /// Non-data-URL image references refused without being read.
    pub external_references: usize,
    /// Data-URL and raster-probe work bytes charged.
    pub work_bytes: usize,
}

/// Why one embedded image reference was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The outer SVG document failed the pre-parse limits.
    Preflight(preflight::Error),
    /// An href that is not a `data:` URL (network, relative, file or
    /// fragment): external references are never read.
    ExternalReference(String),
    /// A `data:` URL that could not be parsed or decoded.
    InvalidDataUrl(String),
    /// A raster image whose header does not match its MIME or is malformed.
    InvalidRaster(String),
    /// The raster pixel budget is exhausted.
    RasterLimit,
    /// The embedded SVG byte budget is exhausted.
    ByteLimit,
    /// The embedded SVG nesting depth limit is exceeded.
    DepthLimit,
    /// The data-URL or raster-probe work budget is exhausted.
    WorkLimit,
    /// Embedded SVG text is not valid in its encoding or not valid SVG XML.
    InvalidSvg(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Preflight(error) => error.fmt(f),
            Error::ExternalReference(href) => {
                write!(f, "external image reference refused: {href:?}")
            }
            Error::InvalidDataUrl(detail) => write!(f, "invalid data URL: {detail}"),
            Error::InvalidRaster(detail) => write!(f, "invalid raster image: {detail}"),
            Error::RasterLimit => f.write_str("embedded raster pixel budget exhausted"),
            Error::ByteLimit => f.write_str("embedded SVG byte budget exhausted"),
            Error::DepthLimit => f.write_str("embedded SVG nesting depth limit exceeded"),
            Error::WorkLimit => f.write_str("embedded image work budget exhausted"),
            Error::InvalidSvg(detail) => write!(f, "invalid embedded SVG: {detail}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<preflight::Error> for Error {
    fn from(error: preflight::Error) -> Self {
        Error::Preflight(error)
    }
}

struct State {
    embedded_bytes_left: usize,
    pixels_left: u64,
    work_left: usize,
    allowance: Allowance,
    embedded_svg_count: usize,
    embedded_svg_depth: usize,
    invalid_raster_images: usize,
    raster_limit_images: usize,
    invalid_svg_images: usize,
    svg_limit_images: usize,
    svg_resource_limit_images: usize,
    external_references: usize,
}

impl State {
    fn new(limits: &Limits) -> Self {
        State {
            embedded_bytes_left: limits.embedded_bytes,
            pixels_left: limits.embedded_raster_pixels,
            work_left: limits.work,
            allowance: Allowance::new(&limits.preflight),
            embedded_svg_count: 0,
            embedded_svg_depth: 0,
            invalid_raster_images: 0,
            raster_limit_images: 0,
            invalid_svg_images: 0,
            svg_limit_images: 0,
            svg_resource_limit_images: 0,
            external_references: 0,
        }
    }
}

/// A validated embedded-image resolver and the accounting for the drawing it
/// serves. Budgets persist across calls on one resolver; create a fresh
/// resolver per drawing.
#[derive(Clone)]
pub struct ValidatedImageResolver {
    limits: Limits,
    state: Arc<Mutex<State>>,
}

impl ValidatedImageResolver {
    /// Create a resolver with its own budget for one drawing.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        let state = State::new(&limits);
        ValidatedImageResolver {
            limits,
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// The immutable admission policy captured by this instance.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Snapshot admitted work and optional-image omissions.
    #[must_use]
    pub fn usage(&self) -> Usage {
        let state = self.lock();
        Usage {
            raster_pixels: self
                .limits
                .embedded_raster_pixels
                .saturating_sub(state.pixels_left),
            embedded_svg_bytes: self
                .limits
                .embedded_bytes
                .saturating_sub(state.embedded_bytes_left),
            embedded_svg_count: state.embedded_svg_count,
            embedded_svg_depth: state.embedded_svg_depth,
            invalid_raster_images: state.invalid_raster_images,
            raster_limit_images: state.raster_limit_images,
            invalid_svg_images: state.invalid_svg_images,
            svg_limit_images: state.svg_limit_images,
            svg_resource_limit_images: state.svg_resource_limit_images,
            external_references: state.external_references,
            work_bytes: self.limits.work.saturating_sub(state.work_left),
        }
    }

    /// Check the outer SVG document within the pre-parse limits and resolve the
    /// embedded image references of every `<image>` and `<feImage>` element in
    /// it. A refused image is omitted and counted in [`Self::usage`]; only a
    /// failure of the outer document itself is an `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Preflight`] when the outer document fails the
    /// pre-parse limits.
    pub fn resolve_document(&self, svg: &str) -> Result<Document, Error> {
        let document = preflight::parse_text(svg, &self.limits.preflight)?;
        self.resolve_children(&document, 0);
        Ok(document)
    }

    /// Resolve one href as an embedded image, charging every budget. Returns
    /// `Ok(None)` for a valid data URL that is not an image this resolver
    /// admits (for example `data:application/octet-stream,...`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExternalReference`] for non-data URLs and the specific
    /// [`Error`] variant for invalid or over-budget images. Omission counters
    /// in [`Self::usage`] are updated for every failed resolution.
    pub fn resolve_href(&self, href: &str) -> Result<Option<ImageKind>, Error> {
        self.resolve_href_at(href, 0)
    }

    /// Resolve already-decoded child SVG text as one embedded document. The
    /// original text is charged before XML validation, so a malformed child
    /// still spends its bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ByteLimit`], [`Error::DepthLimit`],
    /// [`Error::WorkLimit`], [`Error::InvalidSvg`] or [`Error::Preflight`]
    /// when the text is refused.
    pub fn resolve_text(&self, text: &str) -> Result<ImageKind, Error> {
        if self.limits.embedded_depth < 1 {
            let mut state = self.lock();
            state.svg_limit_images = state.svg_limit_images.saturating_add(1);
            state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
            return Err(Error::DepthLimit);
        }
        {
            let mut state = self.lock();
            let Some(left) = state.embedded_bytes_left.checked_sub(text.len()) else {
                state.embedded_bytes_left = 0;
                state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
                return Err(Error::ByteLimit);
            };
            state.embedded_bytes_left = left;
        }
        self.admit_svg_text(text, 1)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn refuse_work(&self, svgish: bool) -> Error {
        let mut state = self.lock();
        if svgish {
            state.svg_limit_images = state.svg_limit_images.saturating_add(1);
            state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
        } else {
            state.raster_limit_images = state.raster_limit_images.saturating_add(1);
        }
        Error::WorkLimit
    }

    /// Resolve the image hrefs of every `<image>` / `<feImage>` element in
    /// `document`. `depth` is the embedded-SVG nesting level of `document`
    /// (0 for the outer document).
    fn resolve_children(&self, document: &Document, depth: usize) {
        for element in document.elements() {
            if !matches!(element.local_name(), "image" | "feImage") {
                continue;
            }
            if let Some(value) = href(element) {
                // A refused image is omitted; its reason is counted in `usage`.
                let _ = self.resolve_href_at(value, depth);
            }
        }
    }

    fn resolve_href_at(&self, href: &str, depth: usize) -> Result<Option<ImageKind>, Error> {
        let trimmed = href.trim_start_matches(|c: char| c <= ' ');
        if trimmed.is_empty() {
            return Ok(None);
        }
        // Cap the MIME parameter list before the pinned MIME parser sees it.
        if !mime_header_admitted(trimmed) {
            let svgish = malformed_is_image_like(trimmed);
            if svgish {
                let mut state = self.lock();
                state.invalid_raster_images = state.invalid_raster_images.saturating_add(1);
                return Err(Error::InvalidDataUrl(
                    "the data URL MIME header holds too many parameters".to_string(),
                ));
            }
            return Ok(None);
        }
        let url = match data_url::DataUrl::process(trimmed) {
            Ok(url) => url,
            Err(data_url::DataUrlError::NotADataUrl) => {
                let mut state = self.lock();
                state.external_references = state.external_references.saturating_add(1);
                return Err(Error::ExternalReference(href.to_string()));
            }
            Err(data_url::DataUrlError::NoComma) => {
                let svgish = malformed_is_image_like(trimmed);
                let mut state = self.lock();
                if svgish {
                    state.invalid_raster_images = state.invalid_raster_images.saturating_add(1);
                    return Err(Error::InvalidDataUrl(
                        "the data URL has no comma before its body".to_string(),
                    ));
                }
                return Ok(None);
            }
        };
        let mime_type = url.mime_type().type_.as_str();
        let mime_subtype = url.mime_type().subtype.as_str();
        let svgish = (mime_type == "image" && mime_subtype == "svg+xml")
            || (mime_type == "text" && mime_subtype == "plain");
        let image_mime = mime_type == "image";
        if !image_mime && !svgish {
            // A valid non-image data URL is ignored (no counter, no decode).
            return Ok(None);
        }
        // Charge the source scan.
        let charged = {
            let mut state = self.lock();
            match state.work_left.checked_sub(href.len()) {
                Some(left) => {
                    state.work_left = left;
                    true
                }
                None => false,
            }
        };
        if !charged {
            return Err(self.refuse_work(svgish));
        }
        // Streaming decode; each decoded byte is charged before it is kept.
        let mut overflow = false;
        let (decoded, decode_result) = {
            let mut state = self.lock();
            let mut decoded = Vec::new();
            let result = url.decode(|bytes| match state.work_left.checked_sub(bytes.len()) {
                Some(left) => {
                    state.work_left = left;
                    decoded.extend_from_slice(bytes);
                    Ok(())
                }
                None => {
                    overflow = true;
                    Err(())
                }
            });
            (decoded, result)
        };
        if overflow {
            return Err(self.refuse_work(svgish));
        }
        if decode_result.is_err() {
            let mut state = self.lock();
            // Malformed image and text/plain data URLs are counted with the
            // raster omissions, as upstream's repair sentinel is.
            state.invalid_raster_images = state.invalid_raster_images.saturating_add(1);
            return Err(Error::InvalidDataUrl(
                "the data URL body is not valid in its encoding".to_string(),
            ));
        }
        if let Some(format) = declared_raster(mime_type, mime_subtype, &decoded) {
            // Charge the encoded raster probe bytes (each attempt is charged).
            let charged = {
                let mut state = self.lock();
                match state.work_left.checked_sub(decoded.len()) {
                    Some(left) => {
                        state.work_left = left;
                        true
                    }
                    None => false,
                }
            };
            if !charged {
                let mut state = self.lock();
                state.raster_limit_images = state.raster_limit_images.saturating_add(1);
                return Err(Error::WorkLimit);
            }
            let Some((width, height)) = probe_raster(format, &decoded) else {
                let mut state = self.lock();
                state.invalid_raster_images = state.invalid_raster_images.saturating_add(1);
                return Err(Error::InvalidRaster(
                    "the raster image header is invalid".to_string(),
                ));
            };
            let pixels = u64::from(width).saturating_mul(u64::from(height));
            {
                let mut state = self.lock();
                let fits = pixels > 0
                    && pixels <= self.limits.embedded_raster_pixels
                    && state.pixels_left >= pixels;
                if !fits {
                    state.raster_limit_images = state.raster_limit_images.saturating_add(1);
                    return Err(Error::RasterLimit);
                }
                state.pixels_left -= pixels;
            }
            return Ok(Some(ImageKind::Raster {
                format,
                width,
                height,
                bytes: decoded,
            }));
        }
        if svgish {
            let level = depth.saturating_add(1);
            if level > self.limits.embedded_depth {
                let mut state = self.lock();
                state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
                return Err(Error::DepthLimit);
            }
            return self.admit_embedded_svg(&decoded, level).map(Some);
        }
        // An image/* MIME whose payload is neither its declared raster nor SVG.
        let mut state = self.lock();
        state.invalid_raster_images = state.invalid_raster_images.saturating_add(1);
        Err(Error::InvalidRaster(format!(
            "unsupported image type {mime_type}/{mime_subtype}"
        )))
    }

    /// Unpack and preflight one embedded SVG payload, charging the byte
    /// budget, then resolve the images inside it.
    fn admit_embedded_svg(&self, data: &[u8], level: usize) -> Result<ImageKind, Error> {
        let room = self.lock().embedded_bytes_left;
        let limit = room.min(self.limits.preflight.bytes);
        let text = match svgz::text(data, limit) {
            Ok(text) => text,
            Err(error) => {
                let mut state = self.lock();
                match error {
                    svgz::Error::TooLarge(_) => {
                        // The attempted inflation spends the remaining room.
                        state.embedded_bytes_left = 0;
                        state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                        state.svg_resource_limit_images =
                            state.svg_resource_limit_images.saturating_add(1);
                        return Err(Error::ByteLimit);
                    }
                    svgz::Error::Encoding if !crate::sniff::is_svgz(data) => {
                        // Plain invalid encoding spends at most its input bytes.
                        let spent = data.len().min(state.embedded_bytes_left);
                        state.embedded_bytes_left -= spent;
                        state.invalid_svg_images = state.invalid_svg_images.saturating_add(1);
                        return Err(Error::InvalidSvg(error.to_string()));
                    }
                    other => {
                        // A damaged or nested compressed stream may have used the room.
                        state.embedded_bytes_left = 0;
                        state.invalid_svg_images = state.invalid_svg_images.saturating_add(1);
                        return Err(Error::InvalidSvg(other.to_string()));
                    }
                }
            }
        };
        if text.len() > room {
            let mut state = self.lock();
            state.embedded_bytes_left = 0;
            state.svg_limit_images = state.svg_limit_images.saturating_add(1);
            state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
            return Err(Error::ByteLimit);
        }
        {
            let mut state = self.lock();
            let Some(left) = state.embedded_bytes_left.checked_sub(text.len()) else {
                state.embedded_bytes_left = 0;
                state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                state.svg_resource_limit_images = state.svg_resource_limit_images.saturating_add(1);
                return Err(Error::ByteLimit);
            };
            state.embedded_bytes_left = left;
        }
        self.admit_svg_text(&text, level)
    }

    /// Preflight decoded embedded SVG text with the shared allowance, charge
    /// the document count/depth and resolve its nested images.
    fn admit_svg_text(&self, text: &str, level: usize) -> Result<ImageKind, Error> {
        let document = {
            let mut state = self.lock();
            match preflight::parse_text_within(text, &self.limits.preflight, &mut state.allowance) {
                Ok((document, _, _)) => document,
                Err(Refusal::Own(preflight::Error::TooDeep(_))) => {
                    state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                    return Err(Error::DepthLimit);
                }
                Err(
                    Refusal::Own(preflight::Error::Text(svgz::Error::TooLarge(_)))
                    | Refusal::Shared(_),
                ) => {
                    state.svg_limit_images = state.svg_limit_images.saturating_add(1);
                    state.svg_resource_limit_images =
                        state.svg_resource_limit_images.saturating_add(1);
                    return Err(Error::ByteLimit);
                }
                Err(Refusal::Own(error)) => {
                    state.invalid_svg_images = state.invalid_svg_images.saturating_add(1);
                    return Err(Error::InvalidSvg(error.to_string()));
                }
            }
        };
        {
            let mut state = self.lock();
            state.embedded_svg_count = state.embedded_svg_count.saturating_add(1);
            state.embedded_svg_depth = state.embedded_svg_depth.max(level);
        }
        self.resolve_children(&document, level);
        Ok(ImageKind::Svg {
            document,
            text_bytes: text.len(),
        })
    }
}

/// Whether a data URL header stays within the MIME parameter cap.
fn mime_header_admitted(value: &str) -> bool {
    let trimmed = value.trim_start_matches(|ch| ch <= ' ');
    let mut bytes = trimmed.bytes();
    for expected in b"data:" {
        let Some(actual) = bytes
            .by_ref()
            .find(|&byte| !matches!(byte, b'\t' | b'\n' | b'\r'))
        else {
            return true;
        };
        if !actual.eq_ignore_ascii_case(expected) {
            return true; // Not a data URL: preserve external handling.
        }
    }
    let mut separators = 0;
    for byte in bytes {
        if matches!(byte, b',' | b'#') {
            break;
        }
        if byte == b';' {
            separators += 1;
            if separators > MAX_MIME_SEPARATORS {
                return false;
            }
        }
    }
    true
}

/// The text after a case-insensitive `data:` scheme, tolerating tabs/newlines
/// in the scheme as the WHATWG URL parser does.
fn data_scheme_rest(value: &str) -> Option<&str> {
    let rest = value.trim_start_matches(|ch: char| ch <= ' ');
    let mut matched = 0usize;
    let mut end = 0usize;
    for (i, byte) in rest.bytes().enumerate() {
        if matches!(byte, b'\t' | b'\n' | b'\r') {
            continue;
        }
        let expected = b"data:"[matched];
        if !byte.eq_ignore_ascii_case(&expected) {
            return None;
        }
        matched += 1;
        end = i + 1;
        if matched == 5 {
            break;
        }
    }
    (matched == 5).then(|| rest.get(end..)).flatten()
}

/// For a malformed data URL, whether its MIME essence is `image/*` or
/// `text/plain` (the default when the header is absent or unparseable). This
/// mirrors upstream's repair sentinel: those fail as raster omissions, others
/// are ignored.
fn malformed_is_image_like(value: &str) -> bool {
    let Some(rest) = data_scheme_rest(value) else {
        return false;
    };
    let header = rest.split([',', '#']).next().unwrap_or("");
    let essence = header.split(';').next().unwrap_or("").trim();
    let mime = if essence.is_empty() {
        return true; // data-url defaults to text/plain
    } else {
        data_url::mime::Mime::from_str(essence)
    };
    match mime {
        Ok(mime) => mime.type_ == "image" || (mime.type_ == "text" && mime.subtype == "plain"),
        // The WHATWG MIME parser falls back to text/plain on an invalid essence.
        Err(_) => true,
    }
}

/// Match supported raster signatures to the MIME types accepted for them.
fn declared_raster(mime_type: &str, mime_subtype: &str, data: &[u8]) -> Option<RasterFormat> {
    let format = detect_raster(data)?;
    match (mime_type, mime_subtype, format) {
        ("text", "plain", _) => Some(format),
        ("image", "png", RasterFormat::Png) => Some(format),
        ("image", "jpg" | "jpeg", RasterFormat::Jpeg) => Some(format),
        ("image", "gif", RasterFormat::Gif) => Some(format),
        ("image", "webp", RasterFormat::WebP) => Some(format),
        _ => None,
    }
}

fn detect_raster(data: &[u8]) -> Option<RasterFormat> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(RasterFormat::Png)
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(RasterFormat::Jpeg)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(RasterFormat::Gif)
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some(RasterFormat::WebP)
    } else {
        None
    }
}

/// Probe the pixel dimensions from a raster header. The payload past the
/// header is not decoded here (see the module docs).
fn probe_raster(format: RasterFormat, data: &[u8]) -> Option<(u32, u32)> {
    match format {
        RasterFormat::Png => probe_png(data),
        RasterFormat::Jpeg => probe_jpeg(data),
        RasterFormat::Gif => probe_gif(data),
        RasterFormat::WebP => probe_webp(data),
    }
}

fn probe_png(data: &[u8]) -> Option<(u32, u32)> {
    // signature (8) + IHDR chunk (4 length + 4 type + 13 data + 4 CRC)
    if data.len() < 33 || data.get(12..16)? != b"IHDR" {
        return None;
    }
    let length = u32::from_be_bytes(data.get(8..12)?.try_into().ok()?);
    if length != 13 {
        return None;
    }
    let width = u32::from_be_bytes(data.get(16..20)?.try_into().ok()?);
    let height = u32::from_be_bytes(data.get(20..24)?.try_into().ok()?);
    (width > 0 && height > 0).then_some((width, height))
}

fn probe_gif(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 10 || !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let width = u32::from(u16::from_le_bytes([*data.get(6)?, *data.get(7)?]));
    let height = u32::from(u16::from_le_bytes([*data.get(8)?, *data.get(9)?]));
    (width > 0 && height > 0).then_some((width, height))
}

fn probe_jpeg(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }
    let mut i = 2usize;
    while i < data.len() {
        // Find the next marker: skip non-0xFF bytes, then 0xFF fill bytes.
        while i < data.len() && data[i] != 0xFF {
            i += 1;
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        let marker = *data.get(i)?;
        i += 1;
        match marker {
            // Standalone markers.
            0x01 | 0xD0..=0xD7 | 0xD8 => continue,
            // End of image or start of scan before any SOF: no dimensions.
            0xD9 | 0xDA => return None,
            _ => {}
        }
        let length = u32::from(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?])) as usize;
        if length < 2 {
            return None;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof {
            if length < 7 {
                return None;
            }
            let height = u32::from(u16::from_be_bytes([*data.get(i + 3)?, *data.get(i + 4)?]));
            let width = u32::from(u16::from_be_bytes([*data.get(i + 5)?, *data.get(i + 6)?]));
            return (width > 0 && height > 0).then_some((width, height));
        }
        i = i.checked_add(length)?;
        if i > data.len() {
            return None;
        }
    }
    None
}

fn probe_webp(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 16 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    match data.get(12..16)? {
        b"VP8 " => {
            if data.len() < 30 || data.get(23..26)? != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let width = u32::from(u16::from_le_bytes([*data.get(26)?, *data.get(27)?]) & 0x3FFF);
            let height = u32::from(u16::from_le_bytes([*data.get(28)?, *data.get(29)?]) & 0x3FFF);
            (width > 0 && height > 0).then_some((width, height))
        }
        b"VP8L" => {
            if data.len() < 25 || data[20] != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes(data.get(21..25)?.try_into().ok()?);
            let width = (bits & 0x3FFF) + 1;
            let height = ((bits >> 14) & 0x3FFF) + 1;
            Some((width, height))
        }
        b"VP8X" => {
            if data.len() < 30 {
                return None;
            }
            let width = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
            let height = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
            (width > 0 && height > 0).then_some((width, height))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datauri::strict_encode64;

    const SVG_NS: &str = "http://www.w3.org/2000/svg";

    fn png_header(width: u32, height: u32) -> Vec<u8> {
        let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
        data.extend((13u32).to_be_bytes());
        data.extend(b"IHDR");
        data.extend(width.to_be_bytes());
        data.extend(height.to_be_bytes());
        data.extend([8, 2, 0, 0, 0]); // bit depth, color type, compression, filter, interlace
        data.extend([0, 0, 0, 0]); // CRC placeholder
        assert_eq!(data.len(), 33);
        data
    }

    fn gif_header(width: u16, height: u16) -> Vec<u8> {
        let mut data = b"GIF89a".to_vec();
        data.extend(width.to_le_bytes());
        data.extend(height.to_le_bytes());
        data.extend([0, 0, 0, 0]);
        data
    }

    fn jpeg_header(width: u16, height: u16) -> Vec<u8> {
        let mut data = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08];
        data.extend(height.to_be_bytes());
        data.extend(width.to_be_bytes());
        data.push(3);
        data.extend([1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        data
    }

    fn webp_vp8x_header(width: u32, height: u32) -> Vec<u8> {
        let mut data = b"RIFF".to_vec();
        data.extend(0u32.to_le_bytes());
        data.extend(b"WEBP");
        data.extend(b"VP8X");
        data.extend(10u32.to_le_bytes());
        data.extend([0, 0, 0, 0]);
        let w = width - 1;
        let h = height - 1;
        data.extend([w as u8, (w >> 8) as u8, (w >> 16) as u8]);
        data.extend([h as u8, (h >> 8) as u8, (h >> 16) as u8]);
        data
    }

    fn base64_url(mime: &str, bytes: &[u8]) -> String {
        format!("data:{mime};base64,{}", strict_encode64(bytes))
    }

    fn percent_url(mime: &str, bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut url = format!("data:{mime},");
        for byte in bytes {
            let _ = write!(url, "%{byte:02X}");
        }
        url
    }

    fn child_svg(body: &str) -> String {
        format!("<svg xmlns='{SVG_NS}' width='1' height='1'>{body}</svg>")
    }

    #[test]
    fn resolves_raster_data_urls_and_probes_dimensions() {
        let resolver = ValidatedImageResolver::new(Limits::default());
        let cases: [(RasterFormat, Vec<u8>); 4] = [
            (RasterFormat::Png, png_header(2, 2)),
            (RasterFormat::Jpeg, jpeg_header(2, 2)),
            (RasterFormat::Gif, gif_header(2, 2)),
            (RasterFormat::WebP, webp_vp8x_header(2, 2)),
        ];
        for (format, bytes) in cases {
            let outcome = resolver
                .resolve_href(&base64_url(format.mime(), &bytes))
                .expect("valid raster resolves");
            match outcome {
                Some(ImageKind::Raster {
                    format: actual,
                    width,
                    height,
                    bytes: returned,
                }) => {
                    assert_eq!(actual, format);
                    assert_eq!((width, height), (2, 2));
                    assert_eq!(returned, bytes);
                }
                other => panic!("expected raster, got {other:?}"),
            }
        }
        assert_eq!(resolver.usage().raster_pixels, 16);
        assert_eq!(resolver.usage().invalid_raster_images, 0);

        // MIME and content must agree.
        let mismatch = resolver
            .resolve_href(&base64_url("image/png", &gif_header(1, 1)))
            .unwrap_err();
        assert!(matches!(mismatch, Error::InvalidRaster(_)));
        assert_eq!(resolver.usage().invalid_raster_images, 1);

        // text/plain sniffs the raster signature.
        let text_plain = resolver
            .resolve_href(&base64_url("text/plain", &png_header(1, 1)))
            .expect("text/plain PNG resolves");
        assert!(matches!(text_plain, Some(ImageKind::Raster { .. })));
    }

    #[test]
    fn malformed_and_non_image_data_urls_are_counted_or_ignored() {
        let resolver = ValidatedImageResolver::new(Limits::default());
        for (href, ignored) in [
            ("data:application/octet-stream;base64,A", true),
            ("data:application/octet-stream;base64", true),
            ("data:APPLICATION/OCTET-STREAM;BASE64,A", true),
            ("data:text/css;base64,A", true),
            ("data:audio/ogg;base64,A", true),
        ] {
            assert_eq!(resolver.resolve_href(href).unwrap(), None, "{href}");
            assert!(ignored);
        }
        assert_eq!(resolver.usage(), Usage::default());

        for href in [
            "data:image/png;base64,A",
            "data:IMAGE/PNG;base64,A",
            "data:image/png;base64",
            "data:text/plain;base64,A",
            "data:;base64,A",
            "data:;base64",
            "data:not-a-mime;base64",
            "data:image/svg+xml;base64,A",
        ] {
            let error = resolver.resolve_href(href).unwrap_err();
            assert!(matches!(error, Error::InvalidDataUrl(_)), "{href}: {error}");
        }
        assert_eq!(resolver.usage().invalid_raster_images, 8);
        assert_eq!(resolver.usage().invalid_svg_images, 0);
        assert_eq!(resolver.usage().embedded_svg_count, 0);

        // A header with too many MIME parameters is refused before the parser.
        let header = "a=b;".repeat(MAX_MIME_SEPARATORS + 1);
        let excessive = format!("data:image/png;{header}base64,A");
        assert!(matches!(
            resolver.resolve_href(&excessive).unwrap_err(),
            Error::InvalidDataUrl(_)
        ));
        let ignored = format!("data:application/octet-stream;{header}base64,A");
        assert_eq!(resolver.resolve_href(&ignored).unwrap(), None);
    }

    #[test]
    fn external_references_are_refused_and_never_resolved() {
        let resolver = ValidatedImageResolver::new(Limits::default());
        for href in [
            "file.png",
            "http://example.com/a.png",
            "https://example.com/a.png",
            "//example.com/a.png",
            "./relative.png",
            "/absolute.png",
            "#fragment",
            "recipe:data:image/png;base64,A",
        ] {
            let error = resolver.resolve_href(href).unwrap_err();
            assert!(
                matches!(error, Error::ExternalReference(_)),
                "{href}: {error}"
            );
        }
        assert_eq!(resolver.usage().external_references, 8);
        // An empty plain href is neither resolved nor counted as external.
        assert_eq!(resolver.resolve_href("").unwrap(), None);
        assert_eq!(resolver.resolve_href("   ").unwrap(), None);
        assert_eq!(resolver.usage().external_references, 8);
    }

    #[test]
    fn raster_pixel_budget_is_cumulative_and_per_image_limits_count() {
        let limits = Limits {
            embedded_raster_pixels: 8,
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        let png = base64_url("image/png", &png_header(2, 2));
        assert!(matches!(
            resolver.resolve_href(&png),
            Ok(Some(ImageKind::Raster { .. }))
        ));
        assert!(matches!(
            resolver.resolve_href(&png),
            Ok(Some(ImageKind::Raster { .. }))
        ));
        assert_eq!(resolver.resolve_href(&png), Err(Error::RasterLimit));
        let usage = resolver.usage();
        assert_eq!(
            (
                usage.raster_pixels,
                usage.raster_limit_images,
                usage.invalid_raster_images
            ),
            (8, 1, 0)
        );

        // One image over the per-image limit never charges pixels.
        let fresh = ValidatedImageResolver::new(limits);
        let large = base64_url("image/png", &png_header(4, 4));
        assert_eq!(fresh.resolve_href(&large), Err(Error::RasterLimit));
        assert_eq!(
            (
                fresh.usage().raster_pixels,
                fresh.usage().raster_limit_images
            ),
            (0, 1)
        );

        // A truncated header is invalid, not a pixel charge.
        let truncated = base64_url("image/png", &png_header(2, 2)[..16]);
        assert!(matches!(
            fresh.resolve_href(&truncated).unwrap_err(),
            Error::InvalidRaster(_)
        ));
        assert_eq!(fresh.usage().raster_pixels, 0);
        assert_eq!(fresh.usage().invalid_raster_images, 1);
    }

    #[test]
    fn work_budget_bounds_data_url_decoding_and_raster_probes() {
        let png = png_header(2, 2);
        let href = base64_url("image/png", &png);
        // Source scan alone exceeds the budget.
        let limits = Limits {
            work: href.len() - 1,
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        assert_eq!(resolver.resolve_href(&href), Err(Error::WorkLimit));
        assert_eq!(resolver.usage().raster_limit_images, 1);
        assert_eq!(resolver.usage().raster_pixels, 0);

        // Source + decoded body fit, the raster probe charge does not.
        let limits = Limits {
            work: href.len() + png.len() * 2 - 1,
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        assert_eq!(resolver.resolve_href(&href), Err(Error::WorkLimit));
        assert_eq!(resolver.usage().raster_limit_images, 1);
        assert_eq!(resolver.usage().raster_pixels, 0);
        assert_eq!(resolver.usage().work_bytes, href.len() + png.len());

        // Exact budget admits the image and leaves nothing.
        let limits = Limits {
            work: href.len() + png.len() * 2,
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        assert!(matches!(
            resolver.resolve_href(&href),
            Ok(Some(ImageKind::Raster { .. }))
        ));
        assert_eq!(resolver.usage().work_bytes, href.len() + png.len() * 2);

        // An embedded SVG counts as an SVG resource refusal when work runs out.
        let svg = percent_url("image/svg+xml", child_svg("").as_bytes());
        let resolver = ValidatedImageResolver::new(Limits {
            work: svg.len() - 1,
            ..Limits::default()
        });
        assert_eq!(resolver.resolve_href(&svg), Err(Error::WorkLimit));
        let usage = resolver.usage();
        assert_eq!(
            (usage.svg_limit_images, usage.svg_resource_limit_images),
            (1, 1)
        );
    }

    #[test]
    fn embedded_svg_data_urls_resolve_and_count_bytes_and_depth() {
        let child = child_svg("<rect width='1' height='1'/>");
        for href in [
            percent_url("image/svg+xml", child.as_bytes()),
            base64_url("image/svg+xml", child.as_bytes()),
            base64_url("text/plain", child.as_bytes()),
            base64_url("image/svg+xml", &svgz::compress(child.as_bytes())),
        ] {
            let resolver = ValidatedImageResolver::new(Limits::default());
            match resolver.resolve_href(&href).unwrap() {
                Some(ImageKind::Svg {
                    document,
                    text_bytes,
                }) => {
                    assert_eq!(text_bytes, child.len());
                    assert_eq!(document.root.as_ref().unwrap().local_name(), "svg");
                }
                other => panic!("expected embedded SVG, got {other:?}"),
            }
            let usage = resolver.usage();
            assert_eq!(usage.embedded_svg_count, 1);
            assert_eq!(usage.embedded_svg_bytes, child.len());
            assert_eq!(usage.embedded_svg_depth, 1);
            assert_eq!(usage.invalid_svg_images, 0);
        }
    }

    #[test]
    fn malformed_plain_child_leaves_work_for_valid_siblings() {
        let child = child_svg("<rect width='4' height='4' fill='red'/>");
        let invalid = [0xffu8];
        let limits = Limits {
            embedded_bytes: invalid.len() + child.len(),
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        let first = percent_url("image/svg+xml", &invalid);
        assert!(matches!(
            resolver.resolve_href(&first).unwrap_err(),
            Error::InvalidSvg(_)
        ));
        let second = percent_url("image/svg+xml", child.as_bytes());
        assert!(matches!(
            resolver.resolve_href(&second).unwrap(),
            Some(ImageKind::Svg { .. })
        ));
        let usage = resolver.usage();
        assert_eq!(
            (
                usage.invalid_svg_images,
                usage.embedded_svg_count,
                usage.svg_limit_images
            ),
            (1, 1, 0)
        );
        assert_eq!(usage.embedded_svg_bytes, limits.embedded_bytes);
    }

    #[test]
    fn embedded_gzip_obeys_document_bytes_before_aggregate_room() {
        let mut text =
            b"<svg xmlns='http://www.w3.org/2000/svg' width='1' height='1'><!--".to_vec();
        text.resize(256 - b"--></svg>".len(), b' ');
        text.extend_from_slice(b"--></svg>");
        assert_eq!(text.len(), 256);
        let encoded = svgz::compress(&text);
        for bytes in [text.len() - 1, text.len()] {
            let limits = Limits {
                preflight: preflight::Limits {
                    bytes,
                    ..Default::default()
                },
                embedded_bytes: 1024,
                ..Limits::default()
            };
            let resolver = ValidatedImageResolver::new(limits);
            let href = base64_url("image/svg+xml", &encoded);
            let outcome = resolver.resolve_href(&href);
            let usage = resolver.usage();
            if bytes == text.len() {
                assert!(matches!(outcome, Ok(Some(ImageKind::Svg { .. }))));
                assert_eq!(
                    (usage.embedded_svg_count, usage.embedded_svg_bytes),
                    (1, text.len())
                );
                assert_eq!(
                    (usage.svg_resource_limit_images, usage.invalid_svg_images),
                    (0, 0)
                );
            } else {
                assert_eq!(outcome, Err(Error::ByteLimit));
                assert_eq!(
                    (
                        usage.embedded_svg_count,
                        usage.svg_resource_limit_images,
                        usage.invalid_svg_images
                    ),
                    (0, 1, 0)
                );
                assert_eq!(
                    usage.embedded_svg_bytes, 1024,
                    "refused work retains its aggregate charge"
                );
            }
        }
    }

    #[test]
    fn nested_gzip_and_gzip_bombs_are_refused() {
        let child = child_svg("");
        let nested = svgz::compress(&svgz::compress(child.as_bytes()));
        let resolver = ValidatedImageResolver::new(Limits::default());
        let error = resolver
            .resolve_href(&base64_url("image/svg+xml", &nested))
            .unwrap_err();
        assert!(matches!(error, Error::InvalidSvg(_)));
        assert_eq!(resolver.usage().invalid_svg_images, 1);

        let bomb = svgz::compress(&vec![b' '; 8 << 20]);
        let limits = Limits {
            preflight: preflight::Limits {
                bytes: 1 << 20,
                ..Default::default()
            },
            embedded_bytes: 4096,
            ..Limits::default()
        };
        let resolver = ValidatedImageResolver::new(limits);
        let error = resolver
            .resolve_href(&base64_url("image/svg+xml", &bomb))
            .unwrap_err();
        assert_eq!(error, Error::ByteLimit);
        let usage = resolver.usage();
        assert_eq!(
            (usage.svg_limit_images, usage.svg_resource_limit_images),
            (1, 1)
        );
        assert_eq!(usage.embedded_svg_bytes, 4096);
    }

    fn svg_with_image(href: &str) -> String {
        child_svg(&format!("<image width='1' height='1' href='{href}'/>"))
    }

    #[test]
    fn embedded_svg_nesting_depth_is_limited_and_counted() {
        let inner = child_svg("");
        let middle = svg_with_image(&base64_url("image/svg+xml", inner.as_bytes()));
        let outer = base64_url("image/svg+xml", middle.as_bytes());

        let depth_one = ValidatedImageResolver::new(Limits {
            embedded_depth: 1,
            ..Limits::default()
        });
        assert!(matches!(
            depth_one.resolve_href(&outer).unwrap(),
            Some(ImageKind::Svg { .. })
        ));
        let usage = depth_one.usage();
        assert_eq!(usage.embedded_svg_count, 1);
        assert_eq!(usage.embedded_svg_depth, 1);
        assert_eq!(
            (usage.svg_limit_images, usage.svg_resource_limit_images),
            (1, 1)
        );
        assert_eq!(usage.invalid_svg_images, 0);

        let depth_two = ValidatedImageResolver::new(Limits {
            embedded_depth: 2,
            ..Limits::default()
        });
        assert!(matches!(
            depth_two.resolve_href(&outer).unwrap(),
            Some(ImageKind::Svg { .. })
        ));
        let usage = depth_two.usage();
        assert_eq!(usage.embedded_svg_count, 2);
        assert_eq!(usage.embedded_svg_depth, 2);
        assert_eq!(
            (usage.svg_limit_images, usage.svg_resource_limit_images),
            (0, 0)
        );

        let depth_zero = ValidatedImageResolver::new(Limits {
            embedded_depth: 0,
            ..Limits::default()
        });
        assert_eq!(depth_zero.resolve_href(&outer), Err(Error::DepthLimit));
    }

    #[test]
    fn resolve_document_checks_outer_and_resolves_every_image_element() {
        let raster = base64_url("image/png", &png_header(2, 2));
        let child = percent_url("image/svg+xml", child_svg("<rect/>").as_bytes());
        let doc = format!(
            "<svg xmlns='{SVG_NS}' xmlns:xlink='{XLINK_NS}' width='4' height='4'>\
             <rect width='4' height='4'/>\
             <image width='2' height='2' href='{raster}'/>\
             <image width='2' height='2' href='https://example.com/never.png'/>\
             <feImage xlink:href='{child}'/>\
             <image href='data:application/octet-stream;base64,AA=='/>\
             </svg>"
        );
        let resolver = ValidatedImageResolver::new(Limits::default());
        let document = resolver
            .resolve_document(&doc)
            .expect("outer document valid");
        assert_eq!(document.root.as_ref().unwrap().local_name(), "svg");
        let usage = resolver.usage();
        assert_eq!(usage.raster_pixels, 4);
        assert_eq!(usage.embedded_svg_count, 1);
        assert_eq!(usage.external_references, 1);
        assert_eq!(usage.invalid_raster_images, 0);
        assert_eq!(usage.invalid_svg_images, 0);

        // The outer document's own limits still refuse it.
        let resolver = ValidatedImageResolver::new(Limits {
            preflight: preflight::Limits {
                bytes: 16,
                ..Default::default()
            },
            ..Limits::default()
        });
        assert!(matches!(
            resolver.resolve_document(&doc).unwrap_err(),
            Error::Preflight(_)
        ));
        assert_eq!(resolver.usage(), Usage::default());
    }

    #[test]
    fn resolve_text_charges_original_bytes_and_resolves_children() {
        let inner = base64_url("image/png", &png_header(2, 2));
        let child = svg_with_image(&inner);
        let resolver = ValidatedImageResolver::new(Limits::default());
        match resolver.resolve_text(&child).unwrap() {
            ImageKind::Svg { text_bytes, .. } => assert_eq!(text_bytes, child.len()),
            other => panic!("expected SVG, got {other:?}"),
        }
        let usage = resolver.usage();
        assert_eq!(usage.embedded_svg_count, 1);
        assert_eq!(usage.embedded_svg_bytes, child.len());
        assert_eq!(usage.raster_pixels, 4);

        let too_small = ValidatedImageResolver::new(Limits {
            embedded_bytes: child.len() - 1,
            ..Limits::default()
        });
        assert_eq!(too_small.resolve_text(&child), Err(Error::ByteLimit));
        assert_eq!(too_small.usage().embedded_svg_bytes, child.len() - 1);
        assert_eq!(too_small.usage().svg_resource_limit_images, 1);
    }

    #[test]
    fn the_plain_href_counts_in_either_order() {
        for (attributes, expected) in [
            ("href='plain' x:href='linked'", Some("plain")),
            ("x:href='linked' href='plain'", Some("plain")),
            ("x:href='linked' href=''", Some("")),
            ("f:href='foreign' x:href='linked'", Some("linked")),
            ("f:href='foreign' href='plain'", Some("plain")),
            ("f:href='foreign'", None),
            ("", None),
        ] {
            let text = format!("<use xmlns:x='{XLINK_NS}' xmlns:f='urn:foreign' {attributes}/>");
            let document = Document::parse(&text).expect("test XML parses");
            let element = document.root.as_ref().expect("root element");
            assert_eq!(href(element), expected, "{attributes}");
        }
    }
}
