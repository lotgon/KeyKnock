//! KEY=VALUE files: a project's old .env, or keyknock.env, the committed list of the variables a project may use,
//! with record names instead of secret values.

use crate::{Result, SecretRef, setup::LONGEST_DESCRIPTION};

/// A variable with the comment that explains it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvLine {
    pub key: String,
    pub value: String,
    pub comment: String,
    pub notes: Notes,
}

/// What a keyknock.env says about a record for everybody who has the project: lines above the variable such as
/// "# access: Read the issues". Another comment is about the variable, and at most fills a description that is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notes {
    pub about: String,
    pub site: String,
    pub access: String,
}

impl Notes {
    /// With the names in the file.
    pub fn each(&self) -> [(&'static str, &String); 3] {
        [("about", &self.about), ("site", &self.site), ("access", &self.access)]
    }

    pub fn is_empty(&self) -> bool {
        self.each().iter().all(|(_, text)| text.is_empty())
    }

    /// `false`: it is an ordinary comment.
    fn take(&mut self, comment: &str) -> bool {
        for (name, note) in [("about", &mut self.about), ("site", &mut self.site), ("access", &mut self.access)] {
            if let Some(text) = comment.strip_prefix(name).and_then(|rest| rest.strip_prefix(':')) {
                *note = text.split_whitespace().collect::<Vec<_>>().join(" ");
                return true;
            }
        }
        false
    }
}

impl EnvLine {
    /// The record field it points to, or `None` for a plain value.
    pub fn secret(&self) -> Option<Result<SecretRef>> {
        self.value.starts_with(SecretRef::SCHEME).then(|| self.value.parse())
    }
}

/// The variables in file order. A comment is the block of # lines right above a variable, and the text after " #" on its line.
pub fn parse_env(text: &str) -> Vec<EnvLine> {
    let mut result = vec![];
    let mut comment: Vec<String> = vec![];
    for raw in text.split('\n') {
        let line = clean(raw);
        if line.starts_with('#') {
            let text = comment_text(line);
            // "---- Databases ----" is about more than the next variable
            if !["--", "=="].iter().any(|line| text.starts_with(line)) {
                comment.push(text);
            }
            continue;
        }
        if let Some(mut e) = parse_env_line(line) {
            comment.push(e.comment);
            comment.retain(|c| !c.is_empty() && !e.notes.take(c));
            e.comment = comment.join(" ");
            result.push(e);
        }
        comment.clear();
    }
    result
}

/// One KEY=VALUE line, or `None` when the line is something else.
pub fn parse_env_line(line: &str) -> Option<EnvLine> {
    let line = clean(line);
    let line = line.strip_prefix("export ").unwrap_or(line);
    let (key, value) = line.split_once('=')?;
    let (key, value) = (key.trim(), value.trim());
    let first = |c: char| c.is_ascii_alphabetic() || c == '_';
    if !key.starts_with(first) || !key.chars().all(|c| first(c) || c.is_ascii_digit() || c == '.') {
        return None;
    }
    let quoted = value.chars().next().filter(|q| "\"'".contains(*q)).and_then(|q| value[1..].split_once(q));
    let (value, comment) = match quoted {
        Some((inside, rest)) => (inside, if rest.trim().starts_with('#') { comment_text(rest.trim()) } else { String::new() }),
        None => match value.split_once(" #") {
            Some((value, comment)) => (value.trim_end(), comment.trim().into()),
            None => (value, String::new()),
        },
    };
    Some(EnvLine { key: key.into(), value: value.into(), comment, notes: Notes::default() })
}

/// Copies a file line by line and lets `replace` give a new value for a variable (`None` keeps the line as it is).
/// Comments, empty lines and order stay.
pub fn rewrite_env(text: &str, mut replace: impl FnMut(&EnvLine) -> Option<String>) -> String {
    let mut output = String::new();
    for raw in text.replace("\r\n", "\n").split('\n') {
        let line = if raw.trim_start().starts_with('#') { None } else { parse_env_line(raw) };
        match line.and_then(|e| replace(&e).map(|value| (e, value))) {
            None => output += raw,
            Some((e, value)) => {
                output += &format!("{}={value}", e.key);
                if !e.comment.is_empty() {
                    output += &format!("  # {}", e.comment);
                }
            }
        }
        output.push('\n');
    }
    output.trim_end_matches('\n').to_owned() + "\n"
}

/// The description of a record from the comments of its variables: cut when it is too long, and empty when a comment looks like
/// a line with a secret that somebody has switched off.
pub fn description_from(comments: &[&str]) -> String {
    let mut parts: Vec<&str> = vec![];
    for comment in comments.iter().map(|c| c.trim()).filter(|c| !c.is_empty()) {
        if !parts.contains(&comment) {
            parts.push(comment);
        }
    }
    let mut text = parts.join("; ");
    if has_secret_line(&text) {
        return String::new();
    }
    if text.len() > LONGEST_DESCRIPTION {
        text.truncate(text.floor_char_boundary(LONGEST_DESCRIPTION - 3));
        text += "...";
    }
    text
}

/// True when a text looks like a line with a secret that somebody has switched off: "API_TOKEN=...".
pub fn has_secret_line(text: &str) -> bool {
    let words = text.replace(" =", "=").replace("= ", "=");
    words.split_whitespace().filter_map(parse_env_line).any(|e| looks_secret(&e.key) && !e.value.is_empty() && !e.value.starts_with(SecretRef::SCHEME))
}

/// Lines whose value can not be moved safely. They are named by number only: such a line may be a part of a secret.
pub fn unclear_env_lines(text: &str) -> Vec<String> {
    let mut result = vec![];
    for (number, line) in text.split('\n').map(clean).enumerate().map(|(i, line)| (i + 1, line)) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(e) = parse_env_line(line) else {
            result.push(format!("line {number} is not NAME=VALUE"));
            continue;
        };
        let value = line.split_once('=').map_or("", |(_, value)| value.trim());
        let Some(quote) = value.chars().next().filter(|q| "\"'`".contains(*q)) else { continue };
        let Some((inside, rest)) = value[1..].split_once(quote) else {
            result.push(format!("line {number} opens a quote that it does not close"));
            break; // the next lines belong to the value
        };
        if !rest.trim().is_empty() && !rest.trim().starts_with('#') {
            result.push(format!("line {number} goes on after the closing quote"));
        } else if quote == '`' {
            result.push(format!("line {number} has a value in ` quotes"));
        } else if quote == '"' && inside.contains('\\') && looks_secret(&e.key) {
            result.push(format!("line {number} has a backslash in double quotes, which programs read in different ways"));
        }
    }
    result
}

/// True when the name says the value is a password, a token or a key.
pub fn looks_secret(key: &str) -> bool {
    const WORDS: [&str; 10] = ["PASSWORD", "PASSWD", "PASS", "PWD", "TOKEN", "SECRET", "KEY", "PAT", "CREDENTIAL", "CREDENTIALS"];
    key.split('_').any(|part| WORDS.iter().any(|w| part.eq_ignore_ascii_case(w)))
}

/// True for a variable that decides which code a program runs or loads. A keyknock.env comes with a project, maybe from a stranger, and
/// must not start their code when somebody runs a program of their own.
pub fn changes_what_runs(key: &str) -> bool {
    const NAMES: [&str; 59] = [
        "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "PSMODULEPATH", "SHELL", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND", "PS4", "IFS", "ZDOTDIR",
        "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONBREAKPOINT", "PERL5OPT", "PERL5LIB", "PERL5DB", "RUBYOPT", "RUBYLIB",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "DOTNET_SHARED_STORE", "DOTNET_ROOT",
        "PHPRC", "PHP_INI_SCAN_DIR", "GCONV_PATH", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "GIT_CONFIG_GLOBAL", "KEYKNOCK_DATA", "KEYKNOCK_BAO",
        // where a program looks for its settings, which can name programs to run
        "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "PERLLIB", "RUSTC_WRAPPER",
        "EDITOR", "VISUAL", "PAGER", "GIT_EDITOR", "GIT_PAGER",
    ];
    const STARTS: [&str; 6] = ["NPM_CONFIG_", "LD_", "DYLD_", "COR_", "CORECLR_", "GIT_CONFIG_"];
    let key = key.to_ascii_uppercase(); // Windows does not look at the case
    NAMES.contains(&&*key) || STARTS.iter().any(|start| key.starts_with(start))
}

fn clean(line: &str) -> &str {
    line.trim().trim_start_matches('\u{feff}').trim_start()
}

fn comment_text(line: &str) -> String {
    line.trim_start_matches('#').trim().into()
}
