//! Settings with credentials, read once from a JSON file. Errors name a
//! setting but never include its value.
use iam_core::notifications::{delivery::Secret, smtp::Trust};
use serde_json::{Map, Value};
use std::path::Path;

const LARGEST: u64 = 64 * 1024;

/// Fields that were not read yet.
pub struct Fields {
    file: &'static str,
    left: Map<String, Value>,
}

impl Fields {
    pub fn load(file: &'static str, path: &Path) -> Result<Self, String> {
        let content = read(path).ok_or_else(|| {
            format!("{file} must be the absolute path of a readable file of at most 64 KiB")
        })?;
        Self::parse(file, &content)
    }

    pub fn parse(file: &'static str, content: &[u8]) -> Result<Self, String> {
        // The parser's own message could quote a credential.
        match serde_json::from_slice(content) {
            Ok(Value::Object(left)) => Ok(Self { file, left }),
            _ => Err(format!("{file} must contain one JSON object")),
        }
    }

    /// The object as a list of named objects.
    pub fn groups(self) -> Result<Vec<(String, Self)>, String> {
        let file = self.file;
        self.left
            .into_iter()
            .map(|(name, value)| match value {
                Value::Object(left) => Ok((name, Self { file, left })),
                _ => Err(format!("{file} must contain one object per realm")),
            })
            .collect()
    }

    /// A misspelled option must not be ignored. Its name could be a misplaced
    /// credential, so do not repeat it.
    pub fn finish(self) -> Result<(), String> {
        if self.left.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} contains a field that is not used here",
                self.file
            ))
        }
    }

    pub fn trust(&mut self) -> Result<Option<Trust>, String> {
        let file = self.file;
        self.file("ca_file")?
            .map(|text| Trust::pem(&text).map_err(|_| invalid(file, "ca_file")))
            .transpose()
    }

    pub fn optional(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.left.remove(name) {
            None => Ok(None),
            Some(Value::String(value)) if !value.is_empty() => Ok(Some(value)),
            Some(_) => Err(format!("{}: {name} must be a text value", self.file)),
        }
    }

    pub fn text(&mut self, name: &str) -> Result<String, String> {
        self.optional(name)?
            .ok_or_else(|| format!("{}: {name} is missing", self.file))
    }

    pub fn secret(&mut self, name: &str) -> Result<Secret, String> {
        let file = self.file;
        Secret::new(&self.text(name)?).map_err(|_| invalid(file, name))
    }

    pub fn number<T: TryFrom<u64>>(&mut self, name: &str) -> Result<T, String> {
        let file = self.file;
        self.left
            .remove(name)
            .and_then(|value| value.as_u64())
            .filter(|value| *value > 0)
            .and_then(|value| T::try_from(value).ok())
            .ok_or_else(|| invalid(file, name))
    }

    /// The choice must be explicit, because it decides where personal data goes.
    pub fn choice<T>(
        &mut self,
        name: &str,
        known: impl IntoIterator<Item = (&'static str, T)>,
    ) -> Result<T, String> {
        let file = self.file;
        let value = self.text(name)?;
        known
            .into_iter()
            .find(|(option, _)| *option == value)
            .map(|(_, choice)| choice)
            .ok_or_else(|| invalid(file, name))
    }

    /// A file next to the settings, so that keys and certificates stay in PEM.
    pub fn file(&mut self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let file = self.file;
        self.optional(name)?
            .map(|path| read(Path::new(&path)).ok_or_else(|| invalid(file, name)))
            .transpose()
    }
}

pub fn invalid(file: &str, name: &str) -> String {
    format!("{file}: {name} is not valid")
}

fn read(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    if !path.is_absolute() {
        return None;
    }
    let mut content = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(LARGEST + 1).read_to_end(&mut content).ok()?;
    (content.len() as u64 <= LARGEST).then_some(content)
}
