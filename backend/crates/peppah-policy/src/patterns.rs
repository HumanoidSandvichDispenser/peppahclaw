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

pub trait NameType { }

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

        impl NameType for $name { }
    };
}

define_name_type!(Action);
define_name_type!(Resource);
define_name_type!(Principal);

/// A pattern that can be used to match against a name type.
pub struct Pattern<T: NameType> {
    matcher: GlobMatcher,
    _pattern_type: PhantomData<T>,
}

impl<T: NameType> Pattern<T> {
    pub fn new(pattern: impl AsRef<str>) -> Result<Self, globset::Error> {
        let glob = GlobBuilder::new(pattern.as_ref()).build()?;
        let matcher = glob.compile_matcher();

        Ok(Self {
            matcher,
            _pattern_type: PhantomData,
        })
    }

    pub fn is_match(&self, value: &str) -> bool {
        self.matcher.is_match(value)
    }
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
    fn globstar_matches() {
        let pattern = Pattern::<Resource>::new("*").unwrap();
        assert!(pattern.is_match("file1"));
        assert!(pattern.is_match("file2"));
        assert!(pattern.is_match("otherfile"));
    }
}
