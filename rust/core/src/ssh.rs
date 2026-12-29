//! SSH keys as records: the private key is a field that no program gets, the public one lies in the metadata, so that nobody has
//! to be asked when a program only wants to know which keys there are.

use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use rsa::pkcs1::DecodeRsaPrivateKey;
use serde_json::{Map, Value};
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, Signature};
use zeroize::Zeroizing;

/// The field with the private key, in OpenSSH's format and without a passphrase.
pub const SSH_FIELD: &str = "ssh-private-key";
/// The name in the metadata; OpenBao takes 512 bytes in one, so a long key goes on in "ssh-public-key-2".
const PUBLIC: &str = "ssh-public-key";
const PIECE: usize = 512;
const PIECES: usize = 8;

const OLD_FORMAT: &str = "-----BEGIN RSA PRIVATE KEY-----";

fn bad(text: impl Into<String>) -> Error {
    Error::BadInput(text.into())
}

/// Whether the file of a key needs its passphrase.
pub fn is_locked(file: &str) -> bool {
    PrivateKey::from_openssh(file).is_ok_and(|key| key.is_encrypted())
}

/// The key in a file as KeyKnock keeps it. `passphrase`: only for one that [`is_locked`].
pub fn open(file: &str, passphrase: &str) -> Result<Zeroizing<String>> {
    let file = file.trim_start_matches('\u{feff}').trim();
    let key = if file.starts_with(OLD_FORMAT) {
        if file.contains("ENCRYPTED") {
            return Err(bad("this key is in an old format with a passphrase, which KeyKnock does not read. Change a copy of the file with: ssh-keygen -p -f <copy>"));
        }
        let key = rsa::RsaPrivateKey::from_pkcs1_pem(file).map_err(|_| bad("this is no whole RSA key"))?;
        PrivateKey::from(RsaKeypair::try_from(key).map_err(|_| bad("this is no whole RSA key"))?)
    } else if file.contains(" PRIVATE KEY-----") {
        let key = PrivateKey::from_openssh(file).map_err(|_| bad("KeyKnock can not read this key. It takes ed25519, RSA and ECDSA keys in the format of OpenSSH (ssh-keygen writes it)"))?;
        if key.is_encrypted() { key.decrypt(passphrase).map_err(|_| bad("this is not the passphrase of the key"))? } else { key }
    } else {
        return Err(bad("this file is no private SSH key. Name the file without .pub"));
    };
    key.to_openssh(LineEnding::LF).map_err(|_| bad("this key can not be stored"))
}

/// A key as KeyKnock keeps it, ready to sign.
pub(crate) fn parse(text: &str) -> Result<PrivateKey> {
    let key = PrivateKey::from_openssh(text).map_err(|_| bad("this is no SSH key"))?;
    match key.algorithm() {
        _ if key.is_encrypted() => Err(bad("this key still has its passphrase")),
        Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. } => Ok(key),
        other => Err(bad(format!("KeyKnock can not sign with a key of the kind {other}"))),
    }
}

/// "ssh-ed25519 AAAA...", without a comment.
pub(crate) fn public_line(key: &PrivateKey) -> Result<String> {
    let key = PublicKey::new(key.public_key().key_data().clone(), "");
    Ok(key.to_openssh().map_err(|_| bad("this key has no public part"))?.trim().to_owned())
}

/// "SHA256:...", as ssh shows it.
pub fn fingerprint(public_line: &str) -> String {
    PublicKey::from_openssh(public_line).map_or(String::new(), |key| key.fingerprint(HashAlg::Sha256).to_string())
}

/// The public key as it travels.
pub(crate) fn blob(public_line: &str) -> Option<Vec<u8>> {
    STANDARD.decode(public_line.split(' ').nth(1)?).ok()
}

fn piece_name(i: usize) -> String {
    if i == 0 { PUBLIC.into() } else { format!("{PUBLIC}-{}", i + 1) }
}

/// For the metadata of the record, with nothing left of a longer key before it.
pub(crate) fn to_metadata(public_line: &str) -> Result<Value> {
    if public_line.len() > PIECE * PIECES {
        return Err(bad("this key is too long"));
    }
    let mut pieces = public_line.as_bytes().chunks(PIECE).map(|p| Value::from(String::from_utf8_lossy(p)));
    Ok(Value::Object((0..PIECES).map(|i| (piece_name(i), pieces.next().unwrap_or_default())).collect::<Map<_, _>>()))
}

// how an RSA key may sign
const SHA_256: u32 = 2;
const SHA_512: u32 = 4;

/// Empty: this record is no SSH key.
pub(crate) fn from_metadata(metadata: &Value) -> String {
    let line: String = (0..PIECES).map_while(|i| metadata[piece_name(i)].as_str()).collect();
    if PublicKey::from_openssh(&line).is_ok() { line } else { String::new() }
}

/// The key of a server as it travels, also when the server shows it in a certificate.
pub(crate) fn plain_host_key(blob: &[u8]) -> Option<PublicKey> {
    let of_certificate = || Some(ssh_key::Certificate::from_bytes(blob).ok()?.public_key().clone().into());
    PublicKey::from_bytes(blob).ok().or_else(of_certificate)
}

/// The program wants a signature with SHA-1, which is not safe any more.
pub(crate) fn is_sha_1(key: &[u8], flags: u32) -> bool {
    flags & (SHA_256 | SHA_512) == 0 && PublicKey::from_bytes(key).is_ok_and(|key| key.algorithm().is_rsa())
}

/// The signature as it travels. `flags`: how the program wants an RSA key to sign.
pub(crate) fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>> {
    use rsa::signature::Signer;
    let failed = || Error::State("the key could not sign".into());
    let signature = match key.key_data() {
        KeypairData::Rsa(key) => sign_rsa(key, data, flags)?,
        _ => key.try_sign(data).map_err(|_| failed())?,
    };
    Vec::try_from(signature).map_err(|_| failed())
}

/// Not with ssh-key: version 0.6.7 takes the wrong primes, and its signatures do not fit the key.
fn sign_rsa(key: &RsaKeypair, data: &[u8], flags: u32) -> Result<Signature> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    use ssh_key::sha2::{Sha256, Sha512};
    let number = |n: &ssh_key::Mpint| rsa::BigUint::try_from(n);
    let private = || {
        let primes = vec![number(&key.private.p).ok()?, number(&key.private.q).ok()?];
        rsa::RsaPrivateKey::from_components(number(&key.public.n).ok()?, number(&key.public.e).ok()?, number(&key.private.d).ok()?, primes).ok()
    };
    let private = private().ok_or(Error::Damaged("The SSH key is damaged."))?;
    // with random numbers: then the time it takes tells little about the key. The crate does not promise more (RUSTSEC-2023-0071)
    let random = &mut ssh_key::rand_core::OsRng;
    let (hash, signed) = match flags {
        f if f & SHA_512 != 0 => (HashAlg::Sha512, SigningKey::<Sha512>::new(private).try_sign_with_rng(random, data)),
        f if f & SHA_256 != 0 => (HashAlg::Sha256, SigningKey::<Sha256>::new(private).try_sign_with_rng(random, data)),
        _ => return Err(Error::State("the program wants a signature with SHA-1, which is not safe any more".into())),
    };
    let signed = signed.map_err(|_| Error::State("the RSA key could not sign".into()))?;
    Signature::new(Algorithm::Rsa { hash: Some(hash) }, signed.to_vec()).map_err(|_| Error::State("the RSA key could not sign".into()))
}

/// The names of servers that ssh trusts, with their keys.
pub fn known_hosts_file() -> Option<std::path::PathBuf> {
    std::env::home_dir().map(|home| home.join(".ssh").join("known_hosts"))
}

pub(crate) fn known_hosts() -> String {
    known_hosts_file().and_then(|file| std::fs::read(file).ok()).map_or(String::new(), |text| String::from_utf8_lossy(&text).into_owned())
}

/// The lines of known_hosts, from 1 on, that hold the key with this fingerprint ("SHA256:..."). The owner changes the names there.
pub fn known_hosts_lines(fingerprint: &str) -> Vec<usize> {
    lines_in(&known_hosts(), fingerprint)
}

fn lines_in(known_hosts: &str, fingerprint: &str) -> Vec<usize> {
    let is_it = |line: &str| {
        let mut words = line.split_whitespace();
        let (Some(hosts), Some(_), Some(key)) = (words.next(), words.next(), words.next()) else { return false };
        let key = || ssh_key::PublicKey::from_bytes(&STANDARD.decode(key).ok()?).ok();
        !hosts.starts_with(['@', '#']) && key().is_some_and(|key| key.fingerprint(HashAlg::Sha256).to_string() == fingerprint)
    };
    known_hosts.lines().enumerate().filter(|(_, line)| is_it(line)).map(|(at, _)| at + 1).collect()
}

/// The names of a server in the text of a known_hosts file. Empty: it has none there, or they are hashed.
pub(crate) fn names_in(known_hosts: &str, host_key: &[u8]) -> String {
    let wanted = STANDARD.encode(host_key);
    let mut names: Vec<&str> = vec![];
    for line in known_hosts.lines() {
        // a line that begins with a mark ("@revoked") says something else, and "#" is a comment
        let mut words = line.split_whitespace();
        let (Some(hosts), Some(_), Some(key)) = (words.next(), words.next(), words.next()) else { continue };
        if key == wanted && !hosts.starts_with(['@', '#', '|']) {
            names.extend(hosts.split(','));
        }
    }
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(*name));
    names.truncate(3);
    crate::one_line(&names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::signature::Verifier;
    use ssh_key::{EcdsaCurve, rand_core::OsRng};

    fn signature(encoded: &[u8]) -> Signature {
        Signature::try_from(encoded).unwrap()
    }

    #[test]
    fn every_kind_of_key_is_stored_and_signs() {
        for algorithm in [Algorithm::Ed25519, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }, Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }, Algorithm::Rsa { hash: None }] {
            let made = PrivateKey::random(&mut OsRng, algorithm.clone()).unwrap();
            let locked = made.encrypt(&mut OsRng, "made up").unwrap().to_openssh(LineEnding::CRLF).unwrap();
            assert!(is_locked(&locked) && !is_locked(&made.to_openssh(LineEnding::LF).unwrap()));
            assert!(open(&locked, "wrong").is_err() && parse(&locked).is_err());
            let key = parse(&open(&locked, "made up").unwrap()).unwrap();
            let line = public_line(&key).unwrap();
            assert_eq!(line, from_metadata(&to_metadata(&line).unwrap()), "{algorithm}");
            assert_eq!(made.public_key().to_bytes().unwrap(), blob(&line).unwrap());
            made.public_key().key_data().verify(b"data", &signature(&sign(&key, b"data", 4).unwrap())).unwrap();
        }
    }

    #[test]
    fn an_rsa_key_in_the_old_format_signs_as_it_is_asked_to() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let made = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let key = parse(&open(&made.to_pkcs1_pem(LineEnding::LF).unwrap(), "").unwrap()).unwrap();
        for (flags, hash) in [(2, HashAlg::Sha256), (4, HashAlg::Sha512), (6, HashAlg::Sha512)] {
            let signed = signature(&sign(&key, b"data", flags).unwrap());
            assert_eq!(Algorithm::Rsa { hash: Some(hash) }, signed.algorithm());
            key.public_key().key_data().verify(b"data", &signed).unwrap();
        }
        assert!(sign(&key, b"data", 0).is_err(), "SHA-1");
        // its public part does not fit into one entry, and nothing of it stays behind a shorter key
        let line = public_line(&key).unwrap();
        let metadata = to_metadata(&format!("{line}{}", " long".repeat(50))).unwrap();
        assert!(metadata["ssh-public-key-2"].is_string() && to_metadata("short").unwrap()["ssh-public-key-2"].is_null());
        assert!(to_metadata(&"x".repeat(5000)).is_err());
    }

    #[test]
    fn what_is_no_key_says_so() {
        for (file, text) in [
            ("ssh-ed25519 AAAA me@home", "without .pub"),
            ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n", "ssh-keygen -p"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", "can not read"),
        ] {
            assert!(open(file, "").unwrap_err().to_string().contains(text), "{file}");
        }
        assert_eq!("", from_metadata(&serde_json::json!({ "ssh-public-key": "ssh-ed25519 made up" })));
        assert_eq!("", from_metadata(&Value::Null));
    }

    #[test]
    fn a_server_has_the_names_that_known_hosts_gives_its_key() {
        let key = STANDARD.encode("key");
        let text = format!("# old ssh-ed25519 {key}\nweb.example.com,10.0.0.1 ssh-ed25519 {key} me\n@revoked bad ssh-ed25519 {key}\n|1|abc|def ssh-ed25519 {key}\nother ssh-ed25519 AAAA\n[web]:2222 ssh-ed25519 {key}\nweb.example.com ssh-ed25519 {key}\nbroken");
        assert_eq!("web.example.com, 10.0.0.1, [web]:2222", names_in(&text, b"key"));
        assert_eq!("", names_in(&text, b"another"));
    }

    #[test]
    fn the_lines_with_the_key_of_a_server_are_found() {
        let key = |_| PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap().public_key().clone();
        let [wanted, other] = [0, 1].map(key);
        let [a, b] = [&wanted, &other].map(|key| key.to_openssh().unwrap());
        let text = format!("web.example.com {a}\r\n# old {a}\nother {b}\n\n|1|abc|def {a}\n@revoked bad {a}\nweb.lan {a} me\nbroken ssh-ed25519 ???");
        assert_eq!([1, 5, 7], *lines_in(&text, &wanted.fingerprint(HashAlg::Sha256).to_string()));
        assert!(lines_in(&text, "").is_empty());
    }
}
