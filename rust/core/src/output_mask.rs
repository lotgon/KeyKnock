use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE, Engine};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Replaces secret values in a program's output with ***, also in the forms in which programs usually print them: base64, hex, in
/// a URL, in JSON. Works on bytes, so the encoding of the text does not matter.
/// A clone is a mask for another stream with the same secrets.
#[derive(Clone)]
pub struct OutputMask {
    /// By their first byte, so that most bytes of the output need one look. The longest come first.
    secrets: Arc<[Vec<Form>; 256]>,
    pending: Zeroizing<Vec<u8>>,
}

type Form = Zeroizing<Vec<u8>>;

/// A shorter piece of base64 could be a part of an ordinary word.
const SHORTEST_BASE64: usize = 6;
/// What a URL keeps as it is, and what `encodeURIComponent` keeps too.
const URL: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
const URL_OF_BROWSERS: &AsciiSet = &URL.remove(b'!').remove(b'*').remove(b'\'').remove(b'(').remove(b')');

fn forms(secret: &str) -> Vec<Form> {
    let bytes = secret.as_bytes();
    let mut texts: Vec<Zeroizing<String>> = vec![secret.to_owned().into()];
    texts.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>().into());
    texts.push(bytes.iter().map(|b| format!("{b:02X}")).collect::<String>().into());
    // in "user:password" or a longer text the value begins at any of the three places of a group
    for before in 0..3 {
        let whole = Zeroizing::new([&[0; 2][..before], bytes].concat());
        // the characters that hold bits of the value only
        let (from, to) = ((before * 8).div_ceil(6), whole.len() * 8 / 6);
        if to - from >= SHORTEST_BASE64 {
            for engine in [BASE64_STANDARD, BASE64_URL_SAFE] {
                texts.push(engine.encode(&whole)[from..to].to_owned().into());
            }
        }
    }
    for keep in [URL, URL_OF_BROWSERS] {
        let encoded = Zeroizing::new(utf8_percent_encode(secret, keep).to_string());
        let of_forms = Zeroizing::new(encoded.replace("%20", "+"));
        texts.extend([small_hex(&encoded).into(), small_hex(&of_forms).into(), encoded, of_forms]);
    }
    let json = Zeroizing::new(serde_json::to_string(secret).expect("a text is always JSON"));
    let json = &json[1..json.len() - 1];
    // some writers use an escape for every character that is special in HTML or not ASCII
    let escape = |special: fn(char) -> bool| {
        json.chars().map(|c| if special(c) { c.encode_utf16(&mut [0; 2]).iter().map(|u| format!("\\u{u:04x}")).collect() } else { c.to_string() }).collect::<String>()
    };
    texts.push(json.to_owned().into());
    texts.push(json.replace('/', "\\/").into());
    texts.push(escape(|c| !c.is_ascii()).into());
    texts.push(escape(|c| !c.is_ascii() || "<>&'+".contains(c)).into());
    texts.push(escape(|c| "<>&".contains(c)).into());
    // others write the letters of the numbers large, and .NET the quote as a number too
    for of_small in [escape(|c| !c.is_ascii()), escape(|c| !c.is_ascii() || "<>&'+`".contains(c)).replace("\\\"", "\\u0022")] {
        texts.push(large_numbers(&Zeroizing::new(of_small)).into());
    }
    texts.iter().map(|text| text.as_bytes().to_vec().into()).collect()
}

/// "\u00e4" as "\u00E4".
fn large_numbers(json: &str) -> String {
    let mut parts = json.split("\\u");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |text, part| match part.split_at_checked(4) {
        Some((number, rest)) => text + "\\u" + &number.to_uppercase() + rest,
        None => text + "\\u" + part,
    })
}

/// "%2F" as "%2f".
fn small_hex(encoded: &str) -> String {
    let mut left = 0;
    let small = |c: char| {
        left = if c == '%' { 2 } else if left > 0 { left - 1 } else { return c };
        c.to_ascii_lowercase()
    };
    encoded.chars().map(small).collect()
}

impl OutputMask {
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> OutputMask {
        // Very short values would hide ordinary text, so they are left alone.
        let mut by_first = [const { vec![] }; 256];
        for form in secrets.into_iter().filter(|s| s.chars().count() >= 4).flat_map(forms) {
            by_first[form[0] as usize].push(form);
        }
        for forms in &mut by_first {
            forms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            forms.dedup();
        }
        OutputMask { secrets: Arc::new(by_first), pending: Default::default() }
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
            let secrets = &self.secrets[first as usize];
            // before the whole ones: a short secret can be the start of a longer one, whose end would be printed
            if wait && secrets.iter().any(|s| s.len() > rest.len() && s.starts_with(rest)) {
                break;
            }
            if let Some(secret) = secrets.iter().find(|s| rest.starts_with(s)) {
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
