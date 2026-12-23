use std::sync::Arc;
use zeroize::Zeroizing;

/// Replaces secret values in a program's output with ***. Works on bytes, so the encoding does not matter.
/// A clone is a mask for another stream with the same secrets.
#[derive(Clone)]
pub struct OutputMask {
    secrets: Arc<Vec<Zeroizing<Vec<u8>>>>,
    pending: Zeroizing<Vec<u8>>,
}

impl OutputMask {
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> OutputMask {
        // Very short values would hide ordinary text, so they are left alone.
        let mut secrets: Vec<_> = secrets.into_iter().filter(|s| s.chars().count() >= 4).map(|s| Zeroizing::new(s.as_bytes().to_vec())).collect();
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        OutputMask { secrets: Arc::new(secrets), pending: Default::default() }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Returns what is safe to print now; the end of the data is kept while it may be the start of a secret.
    pub fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.mask(chunk, true)
    }

    /// The end of the data, or a pause in it: nothing is waited for any more.
    pub fn flush(&mut self) -> Vec<u8> {
        self.mask(&[], false)
    }

    fn mask(&mut self, chunk: &[u8], wait: bool) -> Vec<u8> {
        let data = Zeroizing::new([&self.pending, chunk].concat());
        let mut output = Vec::with_capacity(data.len());
        let mut rest = &data[..];
        while let Some(&first) = rest.first() {
            // before the whole ones: a short secret can be the start of a longer one, whose end would be printed
            if wait && self.secrets.iter().any(|s| s.len() > rest.len() && s.starts_with(rest)) {
                break;
            }
            if let Some(secret) = self.secrets.iter().find(|s| rest.starts_with(s)) {
                output.extend_from_slice(b"***");
                rest = &rest[secret.len()..];
            } else {
                output.push(first);
                rest = &rest[1..];
            }
        }
        self.pending = Zeroizing::new(rest.to_vec());
        output
    }
}
