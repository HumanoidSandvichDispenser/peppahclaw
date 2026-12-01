use std::marker::PhantomData;

use globset::{GlobBuilder, GlobMatcher};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(String);

impl Name {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub trait NameType {}

macro_rules! define_name_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(Name);

        impl $name {
            pub fn new(name: impl Into<String>) -> Self {
                Self(Name::new(name))
            }

            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl NameType for $name {}
    };
}

define_name_type!(Action);
define_name_type!(Resource);
define_name_type!(Principal);

/// A pattern that can be used to match against a name type.
#[derive(Clone)]
pub struct Pattern<T: NameType> {
    kind: String,
    matcher: GlobMatcher,
    _pattern_type: PhantomData<T>,
}

impl<T: NameType> Pattern<T> {
    pub fn new(pattern: impl AsRef<str>) -> Result<Self, PatternError> {
        // split out the first delimiter, the rest is accepted as pattern
        // right now, all name types only have one kind followed by colon + rest of name
        let (kind, pattern) = pattern
            .as_ref()
            .split_once(':')
            .ok_or(PatternError::InvalidKind)?;

        let glob = GlobBuilder::new(pattern.as_ref())
            .literal_separator(true)
            .build()
            .map_err(PatternError::InvalidPattern)?;
        let matcher = glob.compile_matcher();

        Ok(Self {
            kind: kind.to_owned(),
            matcher,
            _pattern_type: PhantomData,
        })
    }

    pub fn is_match(&self, value: &str) -> bool {
        match value.split_once(':') {
            Some((kind, name)) => kind == self.kind && self.matcher.is_match(name),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    InvalidPattern(globset::Error),
    InvalidKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_pattern() {
        let pattern = Pattern::<Action>::new("read:*").unwrap();
        assert!(pattern.is_match("read:file1"));
    }

    #[test]
    fn does_not_match_pattern() {
        let pattern = Pattern::<Action>::new("read:*").unwrap();
        assert!(!pattern.is_match("write:file1"));
    }

    #[test]
    fn a_star_stays_within_one_path_segment() {
        let p = Pattern::<Resource>::new("fs:/home/me/*").unwrap();
        assert!(p.is_match("fs:/home/me/notes.txt"));
        assert!(!p.is_match("fs:/home/me/site/index.html"));
    }

    #[test]
    fn a_double_star_reaches_any_depth() {
        let p = Pattern::<Resource>::new("fs:/home/me/**").unwrap();
        assert!(p.is_match("fs:/home/me/site/src/index.html"));
    }

    #[test]
    fn a_double_star_does_not_reach_outside_its_directory() {
        let p = Pattern::<Resource>::new("fs:/home/me/**").unwrap();
        assert!(!p.is_match("fs:/home/meow/notes.txt"));
        assert!(!p.is_match("fs:/etc/passwd"));
    }

    #[test]
    fn a_pattern_never_matches_a_value_of_another_kind() {
        let p = Pattern::<Resource>::new("fs:**").unwrap();
        assert!(!p.is_match("net:example.com:443"));
    }

    #[test]
    fn kinds_are_matched_literally() {
        assert!(
            Pattern::<Resource>::new("ab:**")
                .unwrap()
                .is_match("ab::de")
        );
        assert!(
            !Pattern::<Resource>::new("**:**")
                .unwrap()
                .is_match("ab::de")
        );
    }

    #[test]
    fn a_pattern_with_no_kind_is_refused() {
        assert!(Pattern::<Action>::new("read").is_err());
        assert!(Pattern::<Resource>::new("/home/me/**").is_err());
    }
}
