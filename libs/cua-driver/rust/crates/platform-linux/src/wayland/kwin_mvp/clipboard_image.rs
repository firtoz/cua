// SPDX-License-Identifier: MIT

//! Bounded native PNG transport. File authorization stays in the shared invoker.
use image::ImageEncoder;
use std::{
    fs::OpenOptions,
    io::{Cursor, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

pub(super) const MAX_SOURCE: usize = 4 * 1024 * 1024;
pub(super) const MAX_PNG: usize = 1024 * 1024;
pub(super) const MAX_DIMENSION: u32 = 1024;

struct BoundedPng(Zeroizing<Vec<u8>>);
impl Write for BoundedPng {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_PNG.saturating_sub(self.0.len()) {
            return Err(std::io::Error::other("native PNG limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Nonblocking/no-follow open avoids waiting on a substituted FIFO or final link.
// The shared authorization has already canonicalized approved paths. Unrestricted
// callers still require an absolute regular file; no broader path is synthesized.
fn open_regular(path: &str) -> Result<std::fs::File, ()> {
    if !Path::new(path).is_absolute() || path.len() > 4096 {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    Ok(file)
}

// A single local reference, not a copy/upload of the file's contents.
pub(super) fn file_url(path: &str) -> Result<String, ()> {
    let file = open_regular(path)?;
    let canonical = std::fs::canonicalize(path).map_err(|_| ())?;
    // Verify the reference still names the opened regular file after canonicalizing.
    use std::os::unix::fs::MetadataExt;
    let opened = file.metadata().map_err(|_| ())?;
    let named = canonical.metadata().map_err(|_| ())?;
    if opened.dev() != named.dev() || opened.ino() != named.ino() {
        return Err(());
    }
    let uri = url::Url::from_file_path(canonical)
        .map_err(|_| ())?
        .to_string();
    if uri.len() > 16384 || uri.contains(['\r', '\n']) {
        return Err(());
    }
    Ok(uri)
}

pub(super) fn prepare(path: &str) -> Result<Zeroizing<Vec<u8>>, ()> {
    let file = open_regular(path)?;
    if file.metadata().map_err(|_| ())?.len() > MAX_SOURCE as u64 {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_SOURCE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.is_empty() || bytes.len() > MAX_SOURCE {
        return Err(());
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes.as_slice()))
        .with_guessed_format()
        .map_err(|_| ())?;
    if !matches!(
        reader.format(),
        Some(image::ImageFormat::Png | image::ImageFormat::Jpeg)
    ) {
        return Err(());
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().map_err(|_| ())?.into_rgba8();
    let (width, height) = image.dimensions();
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(());
    }
    let pixels = Zeroizing::new(image.into_raw());
    let mut output = BoundedPng(Zeroizing::new(Vec::new()));
    image::codecs::png::PngEncoder::new(&mut output)
        .write_image(&pixels, width, height, image::ExtendedColorType::Rgba8)
        .map_err(|_| ())?;
    Ok(output.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn file_reference_encodes_exact_local_regular_file_without_reading_contents() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("résumé #100%\nfile.txt");
        std::fs::write(&path, b"original bytes").unwrap();
        let uri = file_url(path.to_str().unwrap()).unwrap();
        assert_eq!(
            url::Url::parse(&uri).unwrap().to_file_path().unwrap(),
            path.canonicalize().unwrap()
        );
        assert!(uri.contains("%23") && uri.contains("%25") && uri.contains("%0A"));
        assert!(!uri.contains(['\r', '\n']));
        assert_eq!(std::fs::read(&path).unwrap(), b"original bytes");
        let link = directory.path().join("alias");
        symlink(&path, &link).unwrap();
        for bad in [
            "relative",
            link.to_str().unwrap(),
            directory.path().to_str().unwrap(),
        ] {
            assert!(file_url(bad).is_err());
        }
    }
    #[test]
    fn normalization_preserves_real_png_pixels() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input.png");
        let pixels = image::RgbaImage::from_fn(7, 5, |x, y| {
            image::Rgba([(x * 31) as u8, (y * 43) as u8, 91, 255])
        });
        pixels.save(&path).unwrap();
        let png = prepare(path.to_str().unwrap()).unwrap();
        assert_eq!(image::load_from_memory(&png).unwrap().into_rgba8(), pixels);
    }
    #[test]
    fn sources_are_bounded_regular_files_without_final_links() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input.png");
        image::RgbaImage::new(1, 1).save(&path).unwrap();
        let link = directory.path().join("alias.png");
        symlink(&path, &link).unwrap();
        let fifo = directory.path().join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        for source in [
            "relative.png",
            link.to_str().unwrap(),
            fifo.to_str().unwrap(),
            directory.path().to_str().unwrap(),
        ] {
            assert!(prepare(source).is_err());
        }
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_SOURCE as u64 + 1)
            .unwrap();
        assert!(prepare(path.to_str().unwrap()).is_err());
    }
    #[test]
    fn malformed_and_oversized_decoded_images_refuse() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input.png");
        std::fs::write(&path, b"not an image").unwrap();
        assert!(prepare(path.to_str().unwrap()).is_err());
        image::RgbaImage::new(MAX_DIMENSION + 1, 1)
            .save(&path)
            .unwrap();
        assert!(prepare(path.to_str().unwrap()).is_err());
    }
    #[test]
    fn encoded_writer_does_not_grow_past_transport_limit() {
        let mut writer = BoundedPng(Zeroizing::new(vec![0; MAX_PNG]));
        assert!(writer.write_all(&[1]).is_err());
        assert_eq!(writer.0.len(), MAX_PNG);
    }
}
