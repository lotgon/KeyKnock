use crate::{Result, usage};
use std::collections::BTreeMap;
use std::ffi::OsString;

/// Options before the positional arguments or between them: some have a value, some are switches.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    values: BTreeMap<String, String>,
    switches: Vec<String>,
    pub positional: Vec<String>,
}

impl Options {
    pub fn parse(args: &[OsString], with_value: &[&str], switches: &[&str]) -> Result<Options> {
        let mut result = Options::default();
        let mut args = args.iter().map(|a| a.to_str().ok_or_else(|| usage(format!("{} is not Unicode", a.display()))));
        while let Some(arg) = args.next().transpose()? {
            if !arg.starts_with("--") {
                result.positional.push(arg.into());
            } else if switches.contains(&arg) {
                result.switches.push(arg.into());
            } else if with_value.contains(&arg) {
                let value = args.next().transpose()?.ok_or_else(|| usage(format!("{arg} needs a value")))?;
                result.values.insert(arg.into(), value.into());
            } else {
                // not ignored: with a mistyped --only the program would get every secret
                return Err(usage(format!("no option {arg} here. All commands: kk help")));
            }
        }
        Ok(result)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }

    pub fn words(&self) -> Vec<&str> {
        self.positional.iter().map(String::as_str).collect()
    }

    pub fn only(&self, count: usize, text: &str) -> Result<()> {
        if self.positional.len() == count { Ok(()) } else { Err(usage(text)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mistyped_option_is_not_ignored() {
        let parse = |args: &[&str]| Options::parse(&args.iter().map(OsString::from).collect::<Vec<_>>(), &["--only"], &["--no-mask"]);
        let o = parse(&["a", "--only", "--no-mask", "b", "--no-mask"]).unwrap();
        assert_eq!((Some("--no-mask"), true, vec!["a", "b"]), (o.get("--only"), o.has("--no-mask"), o.words()));
        assert_eq!((None, false), (parse(&[]).unwrap().get("--only"), parse(&[]).unwrap().has("--no-mask")));
        assert_eq!(2, parse(&["--onyl", "A"]).unwrap_err().code);
        assert_eq!("--only needs a value", parse(&["--only"]).unwrap_err().text);
    }
}
