//! Per-source and per-category level floors (spec 66 §3 rule 7).

use std::collections::BTreeMap;

use rsia_protocol::{Level, LogSource};

use super::LogRecord;

/// The resolved level floor.
///
/// A category floor wins over a source floor, which wins over the default. A
/// record at `Error` is always allowed, so the floor can never hide a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelFilter {
    default: Level,
    sources: BTreeMap<LogSource, Level>,
    categories: BTreeMap<String, Level>,
}

impl LevelFilter {
    /// A filter with only the global floor.
    #[must_use]
    pub fn new(default: Level) -> Self {
        Self {
            default,
            sources: BTreeMap::new(),
            categories: BTreeMap::new(),
        }
    }

    /// Set one source's floor.
    #[must_use]
    pub fn with_source(mut self, source: LogSource, level: Level) -> Self {
        self.sources.insert(source, level);
        self
    }

    /// Set one category's floor.
    #[must_use]
    pub fn with_category(mut self, category: &str, level: Level) -> Self {
        self.categories.insert(category.to_owned(), level);
        self
    }

    /// Apply `source=level` pairs, returning one warning per rejected entry.
    pub fn set_from_sources(&mut self, spec: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        for item in spec.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((name, level)) = item.split_once('=') else {
                warnings.push(format!("log source filter invalid entry={item}"));
                continue;
            };
            let name = name.trim();
            let Some(source) = LogSource::parse(name) else {
                warnings.push(format!("log source filter unknown source={name}"));
                continue;
            };
            let value = level.trim();
            let Some(level) = Level::parse(value) else {
                warnings.push(format!("log source filter invalid level={value}"));
                continue;
            };
            self.sources.insert(source, level);
        }
        warnings
    }

    /// Apply `category=level` pairs, returning one warning per rejected entry.
    pub fn set_from_categories(&mut self, spec: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        for item in spec.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((category, level)) = item.split_once('=') else {
                warnings.push(format!("log category filter invalid entry={item}"));
                continue;
            };
            let category = category.trim();
            if category.is_empty() {
                warnings.push("log category filter empty category".to_owned());
                continue;
            }
            let value = level.trim();
            let Some(level) = Level::parse(value) else {
                warnings.push(format!("log category filter invalid level={value}"));
                continue;
            };
            self.categories.insert(category.to_owned(), level);
        }
        warnings
    }

    /// The floor that applies to one record's source and category.
    #[must_use]
    pub fn effective(&self, source: LogSource, category: &str) -> Level {
        self.categories
            .get(category)
            .or_else(|| self.sources.get(&source))
            .copied()
            .unwrap_or(self.default)
    }

    /// Whether one event passes the floor for its source and category.
    #[must_use]
    pub fn allows_level(&self, level: Level, source: LogSource, category: &str) -> bool {
        level == Level::Error || level >= self.effective(source, category)
    }

    /// Whether a record passes the floor.
    #[must_use]
    pub fn allows(&self, record: &LogRecord) -> bool {
        self.allows_level(record.level, record.source, &record.category)
    }
}
