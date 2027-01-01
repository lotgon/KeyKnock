//! What needs no OpenBao: files, names, the phrase, the output mask. On made-up data.

use keyknock_core::*;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn masked(secrets: &[&str], chunks: &[&str]) -> String {
    let mut mask = OutputMask::new(secrets.iter().copied());
    let mut output: Vec<u8> = chunks.iter().flat_map(|c| mask.process(c.as_bytes())).collect();
    output.extend(mask.flush());
    String::from_utf8(output).unwrap()
}

#[test]
fn output_mask() {
    let secret = &["s3cret-value"][..];
    assert_eq!("login with *** ok", masked(secret, &["login with s3cret-value ok"]));
    assert_eq!("a *** b", masked(secret, &["a s3cr", "et-va", "lue b"]));
    assert_eq!("a s3cr b", masked(secret, &["a s3cr", " b"]));
    assert_eq!("***!", masked(&["abcd", "abcdefgh"], &["abcdefgh!"]));
    assert_eq!("***!", masked(&["abcd", "abcdefgh"], &["abcd", "efgh!"]), "waits for the longer one");
    assert_eq!("***", masked(&["abcd", "abcdefgh"], &["abcd"]), "the longer one never came");
    assert_eq!("***e", masked(&["abcd", "abcdefgh"], &["abc", "de"]));
    assert_eq!("abc", masked(&["abc"], &["abc"]), "too short to hide");
}

#[test]
fn output_mask_of_encoded_forms() {
    use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine};
    let value = "pä/ss+wörd ?>'\"&~~~x";
    let hidden = |form: &str| {
        // in one piece, and byte by byte
        for size in [form.len(), 1] {
            let mut mask = OutputMask::new([value]);
            let mut output: Vec<u8> = form.as_bytes().chunks(size).flat_map(|c| mask.process(c)).collect();
            output.extend(mask.flush());
            let output = String::from_utf8_lossy(&output).into_owned();
            assert!(output.contains("***") && output.len() < 14, "{form}: {output}");
        }
    };
    let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
    hidden(&hex);
    hidden(&hex.to_uppercase());
    for before in ["", "a", "ab", "me:"] {
        for after in ["", "z", "zz"] {
            let text = format!("{before}{value}{after}");
            hidden(&BASE64_STANDARD.encode(&text));
            hidden(&BASE64_URL_SAFE_NO_PAD.encode(&text));
        }
    }
    for url in ["p%C3%A4%2Fss%2Bw%C3%B6rd%20%3F%3E%27%22%26~~~x", "p%c3%a4%2fss%2bw%c3%b6rd+%3f%3e%27%22%26~~~x", "p%C3%A4%2Fss%2Bw%C3%B6rd%20%3F%3E'%22%26~~~x"] {
        hidden(url);
    }
    for json in [r#"pä/ss+wörd ?>'\"&~~~x"#, r#"pä\/ss+wörd ?>'\"&~~~x"#, r#"p\u00e4/ss+w\u00f6rd ?>'\"&~~~x"#, r#"pä/ss+wörd ?\u003e'\"\u0026~~~x"#,
        r#"p\u00E4/ss+w\u00F6rd ?>'\"&~~~x"#, r#"p\u00E4/ss\u002Bw\u00F6rd ?\u003E\u0027\u0022\u0026~~~x"#] {
        hidden(json);
    }
    assert_eq!("***", masked(&["C:\\users\\xä+"], &[r"C:\\users\\x\u00E4\u002B"]), "the letters after a backslash of the value stay");
    assert_eq!("cGFzcw== 6162 abcd", masked(&["wxyz"], &["cGFzcw== 6162 abcd"]), "of another value");
}

/// A program that prints a lot must not wait for the mask.
#[test]
fn output_mask_is_fast_enough() {
    let secrets: Vec<_> = (0..20).map(|i| format!("fake-secret-{i}-{}", "x".repeat(i * 7))).collect();
    let line = "2026-12-27 12:00:00 INFO request /api/items?id=42 took 17 ms, 200 OK, Zm9vYmFy 0f3a99\n".repeat(100);
    let mut mask = OutputMask::new(secrets.iter().map(|s| &**s));
    let start = std::time::Instant::now();
    let printed: usize = (0..200).map(|_| mask.process(line.as_bytes()).len()).sum();
    let took = start.elapsed();
    println!("{} KB in {took:?}", printed / 1000);
    assert!(took < std::time::Duration::from_secs(10), "{printed} bytes took {took:?}");
}

#[test]
fn variables_that_change_what_runs() {
    for name in ["PATH", "Path", "node_options", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "GIT_CONFIG_COUNT", "PYTHONPATH", "COR_PROFILER", "HOME", "UserProfile", "npm_config_script_shell"] {
        assert!(changes_what_runs(name), "{name}");
    }
    for name in ["JIRA_TOKEN", "REPORT_PATH", "ENV", "NODE_ENV", "PORT", "GIT_TOKEN", "PATH_TO_DATA", "HOME_URL"] {
        assert!(!changes_what_runs(name), "{name}");
    }
}

fn line(key: &str, value: &str, comment: &str) -> EnvLine {
    EnvLine { key: key.into(), value: value.into(), comment: comment.into(), notes: Notes::default() }
}

#[test]
fn lines_that_can_not_be_moved_are_named_by_number_only() {
    assert!(unclear_env_lines("\u{feff}# it's fine\n\nexport A=\"two words\" # note\r\nB='x\\y'\nC=it's\nFOLDER=\"C:\\x\"\nD_KEY=\"\"\n").is_empty());
    let expected = [
        "line 1 is not NAME=VALUE",
        "line 2 goes on after the closing quote",
        "line 3 has a backslash in double quotes, which programs read in different ways",
        "line 4 has a value in ` quotes",
        "line 5 opens a quote that it does not close",
    ];
    assert_eq!(expected, *unclear_env_lines("fake body\nA_KEY=\"fake\\\"quote\"\nB_KEY=\"fa\\nke\"\nC=`x`\nD_KEY=\"-----BEGIN\nFAKEBODY==\n-----END\"\n"));
}

#[test]
fn parses_what_env_files_usually_hold() {
    let text = "# comment\nexport A=1\nB=\"two words\"\nC='x#y'\nD=plain # note\n\nbad line\nE=\n\"=x\nÄ=y\nF='open\nG=\"a\" # b\n\u{feff}";
    let expected = [
        line("A", "1", "comment"),
        line("B", "two words", ""),
        line("C", "x#y", ""),
        line("D", "plain", "note"),
        line("E", "", ""),
        line("F", "'open", ""),
        line("G", "a", "b"),
    ];
    assert_eq!(&expected[..], parse_env(text));
}

#[test]
fn keeps_the_comment_right_above_a_variable() {
    let text = "\u{feff}# file header\n\n# Jira of Acme,\r\n# read-only account\nJIRA_TOKEN=kk:acme/jira-viewer#password  # for reports\nPLAIN=7\nBAD=kk:Acme/\n";
    let lines = parse_env(text);
    assert_eq!("Jira of Acme, read-only account for reports", lines[0].comment);
    assert_eq!(Some("acme/jira-viewer#password".parse()), lines[0].secret());
    assert_eq!(("", None), (&*lines[1].comment, lines[1].secret()));
    assert!(lines[2].secret().unwrap().is_err());
}

#[test]
fn rewrite_changes_only_the_values_it_is_asked_to() {
    let text = "# Jira\r\nJIRA_URL=https://jira.example.com\r\nJIRA_PASSWORD=fake-pass # old one\r\n\r\n# end\r\n";
    let result = rewrite_env(text, |e| (e.key == "JIRA_PASSWORD").then(|| "kk:acme/jira-viewer#password".into()));
    assert_eq!("# Jira\nJIRA_URL=https://jira.example.com\nJIRA_PASSWORD=kk:acme/jira-viewer#password  # old one\n\n# end\n", result);
}

#[test]
fn guesses_secrets_by_name() {
    for key in ["JIRA_PASSWORD", "GITLAB_TOKEN", "HSM_API_TOKEN_WRITE", "AWS_SECRET_ACCESS_KEY", "db_pass"] {
        assert!(looks_secret(key), "{key}");
    }
    for key in ["JIRA_URL", "KEYBOARD_LAYOUT", "DB_USER"] {
        assert!(!looks_secret(key), "{key}");
    }
}

#[test]
fn a_record_name_round_trips() {
    for text in ["kk:acme/gitlab", "kk:acme/jira-viewer#password", "kk:a/b/c.d_e", "kk:jira", "kk:work@acme/jira#token", "kk:my@jira", "kk:claude/ultraPersonal/oauthToken"] {
        assert_eq!(text, text.parse::<SecretRef>().unwrap().to_string());
    }
    let r: SecretRef = "acme/jira-viewer#password".parse().unwrap();
    assert_eq!((None, "acme/jira-viewer", "password"), (r.place.as_deref(), &*r.name, &*r.field));
    assert_eq!("secrets/data/acme/jira-viewer", r.data_path());
    let r: SecretRef = "work@acme/jira".parse().unwrap();
    assert_eq!((Some("work"), "acme/jira", "work@acme/jira", "work@acme/jira#value"), (r.place.as_deref(), &*r.name, &*r.written(), &*r.full()));
    for bad in ["@acme/jira", "work@", "a@b@c", "a/b@c", "work@/jira", "acme/x#a@b", "acme/", "/jira", "acme//jira", "acme/*", "acme/jira#", "acme/jira#a#b", "acme/jira\n", "acme/-x", "acme/../x", ""] {
        assert_eq!(Err(Error::BadRecordName(bad.into())), bad.parse::<SecretRef>(), "{bad}");
    }
}

#[test]
fn ask_patterns() {
    for (pattern, record, expected) in [
        ("acme/jira-admin", "acme/jira-admin", true),
        ("acme/jira-admin", "acme/jira-viewer", false),
        ("acme/prod-*", "acme/prod-db", true),
        ("acme/prod-*", "acme/test-db", false),
        ("*/prod-*", "other/prod-db", true),
        ("acme/*", "acme/a.b", true),
        ("acme/a.b", "acme/axb", false),
        ("*", "anything", true),
        ("a*a", "a", false),
        ("*ab", "abab", true),
        ("a*b*c", "a-b-b-c", true),
        ("a*b*c", "a-c-b", false),
        ("", "a", false),
    ] {
        assert_eq!(expected, matches(pattern, record), "{pattern} {record}");
    }
}

#[test]
fn the_words_are_clear() {
    let words = phrase::words();
    assert!(words.len() > 900);
    assert_eq!(words.len(), words.iter().collect::<std::collections::HashSet<_>>().len());
    assert!(words.iter().all(|w| (3..=10).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase())));
    assert_eq!(phrase::LENGTH, phrase::generate().split(' ').count());
    assert_ne!(phrase::generate(), phrase::generate());
    assert_eq!("one two three", *phrase::normalize(" One,two\r\n  THREE "));
    assert_eq!("sheriff vendor skate", *phrase::normalize("ырукшаа Мутвщк ылфеу"), "the keyboard is still in Russian");
    let all: String = ('a'..='z').collect();
    assert_eq!(all, *phrase::normalize("фисвуапршолдьтщзйкыегмцчня"));
}

const KEY: [u8; 32] = {
    let mut key = [0; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = i as u8;
        i += 1;
    }
    key
};

fn zeroize(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.into())
}

fn content() -> BackupContent {
    BackupContent {
        time: "2026-05-11T03:00:00+02:00".parse().unwrap(),
        snapshot: vec![1, 2, 3, 250, 251, 252],
        keys: BTreeMap::from([("seal".into(), zeroize("fake-seal ü+/"))]),
        settings: Settings { bao_path: r"C:\x\bao.exe".into(), ..Settings::default() },
        clients: "{}".into(),
    }
}

#[test]
fn only_the_phrase_opens_a_backup_and_a_changed_file_is_noticed() {
    let (lock, account) = phrase::lock("one two three", &KEY).unwrap();
    let file = BackupFile::write(&lock, &KEY, &content());
    let (key, account2) = phrase::open(&BackupFile::read_lock(&file).unwrap(), "ONE two  three").unwrap();
    assert_eq!((KEY, account), (*key, account2));
    assert_eq!("fake-seal ü+/", *BackupFile::read(&file, &KEY).unwrap().keys["seal"]);
    assert_eq!(Some(Error::WrongPhrase), phrase::open(&lock, "one two four").err());
    for at in [0, 30, file.len() / 2, file.len() - 1] {
        let mut broken = file.clone();
        broken[at] ^= 1;
        assert!(BackupFile::read(&broken, &KEY).is_err(), "byte {at}");
    }
    for part in [0, 5, 18, 40, file.len() - 10] {
        assert!(BackupFile::read(&file[..part], &KEY).is_err(), "only {part} bytes");
    }
    assert!(BackupFile::read(&file, &[7; 32]).is_err());
    let greedy = KeyLock { memory_kb: i32::MAX as u32, ..lock };
    assert_eq!(Some(Error::Damaged("The file is damaged.")), phrase::open(&greedy, "one two three").err());
}

#[test]
fn the_locks_open_with_the_phrase_or_the_password() {
    let locks = StoreLocks::new(phrase::lock("one two three", &KEY).unwrap().0, "Pass w0rd", &KEY, "fake-seal").unwrap();
    for opened in [locks.open_with_password("Pass w0rd"), locks.open_with_phrase("One, two, three")] {
        let opened = opened.unwrap();
        assert_eq!((KEY, "fake-seal"), (*opened.key, opened.seal.as_str()));
        assert_eq!("StoreKey", format!("{opened:?}"));
    }
    // a password is taken as it is
    for wrong in ["pass w0rd", "Pass w0rd ", "one two three"] {
        assert_eq!(Some(Error::WrongPassword), locks.open_with_password(wrong).err());
    }
    assert_eq!(Some(Error::WrongPhrase), locks.open_with_phrase("Pass w0rd").err());
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/exchange").join(name)
}

/// "csharp" by the first version, "rust" by the first one in Rust. A backup may be years old: these files stay, and when a format
/// changes, a new set comes beside them.
#[test]
fn reads_backups_and_locks_of_older_versions() {
    for version in ["csharp", "rust"] {
        let file = std::fs::read(fixture(&format!("{version}.kkbackup"))).unwrap();
        let (key, account) = phrase::open(&BackupFile::read_lock(&file).unwrap(), "one two three").unwrap();
        let read = BackupFile::read(&file, &key).unwrap();
        assert_eq!((content().snapshot, content().keys, content().time), (read.snapshot, read.keys, read.time), "{version}");
        assert_eq!((8200, "{}"), (read.settings.port, &*read.clients));
        let locks: StoreLocks = serde_json::from_slice(&std::fs::read(fixture(&format!("{version}-locks.json"))).unwrap()).unwrap();
        assert_eq!("fake-seal ü+/", *locks.open_with_password("Pass wörd").unwrap().seal);
        assert_eq!(std::fs::read_to_string(fixture(&format!("{version}-account.txt"))).unwrap(), *account);
    }
}

/// Only the user, SYSTEM and Administrators (Windows), only the user elsewhere, also when the folder was there before.
#[test]
fn an_empty_data_folder_gets_its_own_access_rights_and_a_full_one_stays() {
    let temporary = tempfile::tempdir().unwrap();
    let data = DataFolder::new(temporary.path().join("store")).unwrap();
    std::fs::create_dir(data.root()).unwrap();
    data.create().unwrap();
    #[cfg(windows)]
    {
        let rights = std::process::Command::new("icacls").arg(data.root()).output().unwrap().stdout;
        let rights = String::from_utf8_lossy(&rights);
        assert_eq!((3, false), (rights.matches("(OI)(CI)(F)").count(), rights.contains("(I)")), "{rights}");
    }
    #[cfg(unix)]
    assert_eq!(0o700, std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(data.root()).unwrap().permissions()) & 0o777);
    std::fs::write(data.root().join("a.txt"), "x").unwrap();
    data.create().unwrap();
    assert!(data.root().join("a.txt").exists());
}

fn fields(all: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
    all.iter().map(|(name, value)| (name.to_string(), Zeroizing::new(value.to_string()))).collect()
}

/// A value must not get into a message by mistake, so an entry can not be printed. These are made up.
#[track_caller]
fn same_fields(expected: &[(&str, &str)], actual: &KeePassEntry) {
    assert_eq!(serde_json::to_string(&fields(expected)).unwrap(), serde_json::to_string(&actual.fields).unwrap());
}

#[test]
fn records_become_entries() {
    let two = [("user", "me"), ("password", "p"), ("value", "v"), ("url", "u"), ("Password", "capital"), ("Notes", "n"), ("key", "k")];
    let entries = ReadableCopy::entries(&BTreeMap::from([("b/x/two".into(), fields(&two)), ("a/one".into(), fields(&[("value", "")]))]), &BTreeMap::from([("a/one".into(), "First <one>".into())]), &BTreeMap::from([("a/one".into(), "https://one.example.com".into()), ("b/x/two".into(), "https://two.example.com".into())]));
    assert_eq!(vec![vec!["a"], vec!["b", "x"]], entries.iter().map(|e| e.groups.iter().map(|g| &**g).collect::<Vec<_>>()).collect::<Vec<_>>());
    same_fields(&[("Title", "one"), ("Password", ""), ("URL", "https://one.example.com"), ("Notes", "First <one>\n\nKeyKnock: a/one\nPassword: field value\nURL: the site of the record")], &entries[0]);
    let notes = "KeyKnock: b/x/two\nUserName: field user\nPassword: field password\nURL: field url";
    let others = [("field Password", "capital"), ("field Notes", "n"), ("key", "k"), ("value", "v"), ("Notes", notes)];
    same_fields(&[&[("Title", "two"), ("UserName", "me"), ("Password", "p"), ("URL", "u")][..], &others].concat(), &entries[1]);
}

#[test]
fn the_phrase_of_the_copy_is_kept_only_for_the_store_key() {
    let copy = ReadableCopy::new(" One two,  THREE", &[1; 32]);
    assert_eq!("one two three", &**copy.open(&[1; 32]).unwrap()); // what the owner types into KeePassXC
    assert!(copy.open(&[2; 32]).is_err());
    assert!(!serde_json::to_string(&copy).unwrap().contains("two"));
}

#[test]
fn a_keepass_file_gives_back_what_it_got() {
    let words = "made up \"пароль\"";
    // more than one block of the file, and nothing that can be packed
    let mut state = 1u64;
    let long: String = std::iter::repeat_with(|| {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        char::from(b'!' + (state >> 40) as u8 % 90)
    })
    .take(1_800_000)
    .collect();
    let entry = |groups: &[&str], all: &[(&str, &str)]| KeePassEntry { groups: groups.iter().map(|g| g.to_string()).collect(), fields: fields(all) };
    let odd = "пароль ' \" ]]> \0\u{1}\r\n end ";
    let hard = [
        entry(&[], &[("Title", "at the top"), ("Password", "first")]),
        entry(&["acme"], &[("Title", "jira <&> \"x\""), ("UserName", " me\t"), ("Password", odd), ("Notes", "line 1\r\nline 2\n")]),
        entry(&["acme"], &[("Title", "same"), ("Password", ""), ("URL", "https://x.example.com/?a=1&b=2")]),
        entry(&["acme", "deep", "er"], &[("Title", "same"), ("Password", &long), ("key 🔑", "🔑")]),
    ];
    let file = write_keepass_file("KeyKnock", words, &hard, chrono::Local::now().fixed_offset()).unwrap();
    // for a look with a KeePass app, see aidoc/working-rules.md
    if let Some(keep) = std::env::var_os("KEYKNOCK_TEST_KDBX") {
        std::fs::write(keep, &file).unwrap();
    }
    assert!(hard == *read_keepass_file(&file, words).unwrap());

    // a program that shares no code with this one reads the same
    let key = keepass::DatabaseKey::new().with_password(words);
    let other = keepass::Database::open(&mut &file[..], key).unwrap();
    let root = other.root();
    let deep = root.group_by_path(&["acme", "deep", "er"]).unwrap();
    assert!(deep.entry_by_name("same").unwrap().get_password() == Some(&long));
    let acme = root.group_by_path(&["acme"]).unwrap();
    let jira = acme.entry_by_name("jira <&> \"x\"").unwrap();
    assert_eq!((Some(odd), Some(" me\t")), (jira.get_password(), jira.get_username()));
    assert_eq!(Some("first"), root.entry_by_name("at the top").unwrap().get_password());

    assert!(read_keepass_file(&file, "another password").is_err());
    // a changed byte anywhere is noticed: in the header, its sums, a block, the last block
    for at in [0, 14, 60, 200, 240, 400, file.len() / 2, file.len() - 1] {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(read_keepass_file(&bad, words).is_err(), "{at}");
    }
    assert!(read_keepass_file(&file[..file.len() - 40], words).is_err());
    let text = String::from_utf8_lossy(&file);
    assert!(["jira", "same", "Password", "KeyKnock"].iter().all(|secret| !text.contains(secret)));
}

#[test]
fn comments_become_a_description() {
    let lines = parse_env("# about the file\n\n# ---- Jira ----\n# Jira of Acme\nA=kk:acme/jira#user\n# === x ===\nB=kk:acme/jira  # read only\n");
    assert_eq!(vec!["Jira of Acme", "read only"], lines.iter().map(|l| &*l.comment).collect::<Vec<_>>());
    // what is said for everybody is no comment
    let lines = parse_env("# about: Jira  of Acme\n# access:Read the issues\n# for the report\nA=kk:acme/jira#user # site: jira.example.com\n# about the wiki: old\nB=kk:acme/wiki\n# Site: main office\n# access:\nC=1\n");
    assert_eq!(Notes { about: "Jira of Acme".into(), site: "jira.example.com".into(), access: "Read the issues".into() }, lines[0].notes);
    assert_eq!(vec!["for the report", "about the wiki: old", "Site: main office"], lines.iter().map(|l| &*l.comment).collect::<Vec<_>>());
    assert!(lines[1].notes.is_empty() && lines[2].notes.is_empty());
    assert_eq!("Jira of Acme; read only", description_from(&["Jira of Acme", "", "read only", " Jira of Acme "]));
    assert_eq!("", description_from(&["", " "]));
    // a line that somebody has switched off, with a secret in it
    for old in ["OLD_TOKEN=fake-1", "before: OLD_TOKEN = fake-1", "export DB_PASSWORD='fake 1' # x"] {
        assert_eq!("", description_from(&["Jira", old]), "{old}");
    }
    assert_eq!("like X_TOKEN=kk:acme/jira, URL=x", description_from(&["like X_TOKEN=kk:acme/jira, URL=x"]));
    assert!(has_secret_line("old one: API_PASSWORD = fake-1") && !has_secret_line("A_TOKEN=kk:acme/jira, URL=x, KEY="));
    let long = description_from(&[&"é".repeat(300)]);
    assert!(long.len() <= setup::LONGEST_DESCRIPTION && long.ends_with("é..."), "{}", long.len());
}
