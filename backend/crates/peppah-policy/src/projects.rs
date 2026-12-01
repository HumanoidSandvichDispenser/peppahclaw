use crate::statements::{Scope, Statement};

/// A project is a collection of statements that define the access control policy for a specific
/// project or application. Projects can be organized hierarchically, with child projects inheriting
/// the policies of their parent projects.
pub struct ProjectPolicy {
    pub name: String,
    pub partial_policy: Scope,
}

impl ProjectPolicy {
    pub fn new(name: impl Into<String>, partial_policy: Scope) -> Self {
        Self {
            name: name.into(),
            partial_policy,
        }
    }

    /// Returns a new [`Scope`] that represents the effective policy for this project, inheriting
    /// denies and boundaries from its ancestors (ordered from the root down) and applying the
    /// baseline statements. Allows are not inherited.
    pub fn apply_hierarchy(&self, ancestors: &[ProjectPolicy], baseline: &[Statement]) -> Scope {
        let chain = || {
            ancestors
                .iter()
                .chain(std::iter::once(self))
                .map(|p| &p.partial_policy)
        };

        Scope {
            denies: chain().flat_map(|p| p.denies.iter().cloned()).collect(),
            boundaries: chain().flat_map(|p| p.boundaries.iter().cloned()).collect(),
            allows: baseline
                .iter()
                .chain(&self.partial_policy.allows)
                .cloned()
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::patterns::{Action, Pattern, Principal, Resource};
    use crate::statements::{Boundary, Effect, Request};

    /// A statement for the action `test:<tag>` on any resource, so a test can tell which
    /// statements ended up in a scope by the tag they answer to.
    fn stmt(effect: Effect, tag: &str) -> Statement {
        Statement::new(
            effect,
            vec![Pattern::new(format!("test:{tag}")).unwrap()],
            vec![Pattern::new("res:**").unwrap()],
            vec![],
            HashMap::new(),
        )
    }

    /// Returns true if any of the statements answers to the tag.
    fn has(statements: &[Statement], tag: &str) -> bool {
        let request = Request::new(
            Principal::new("session:abc"),
            Action::new(format!("test:{tag}")),
            Resource::new("res:thing"),
            HashMap::new(),
        );

        statements.iter().any(|s| s.matches(&request))
    }

    fn project(name: &str, allows: &[&str], denies: &[&str], boundaries: &[&str]) -> ProjectPolicy {
        ProjectPolicy::new(
            name,
            Scope {
                allows: allows.iter().map(|t| stmt(Effect::Allow, t)).collect(),
                denies: denies.iter().map(|t| stmt(Effect::Deny, t)).collect(),
                boundaries: boundaries
                    .iter()
                    .map(|t| Boundary {
                        at: name.to_owned(),
                        statements: vec![stmt(Effect::Allow, t)],
                    })
                    .collect(),
            },
        )
    }

    #[test]
    fn a_deny_from_an_ancestor_is_inherited() {
        let root = project("root", &[], &["root-deny"], &[]);
        let child = project("child", &[], &[], &[]);
        let scope = child.apply_hierarchy(&[root], &[]);
        assert!(has(&scope.denies, "root-deny"));
    }

    #[test]
    fn a_deny_from_every_level_is_inherited() {
        let root = project("root", &[], &["root-deny"], &[]);
        let mid = project("mid", &[], &["mid-deny"], &[]);
        let child = project("child", &[], &[], &[]);
        let scope = child.apply_hierarchy(&[root, mid], &[]);
        assert!(has(&scope.denies, "root-deny") && has(&scope.denies, "mid-deny"));
    }

    #[test]
    fn an_allow_from_an_ancestor_is_not_inherited() {
        let root = project("root", &["root-allow"], &[], &[]);
        let child = project("child", &[], &[], &[]);
        let scope = child.apply_hierarchy(&[root], &[]);
        assert!(!has(&scope.allows, "root-allow"));
    }

    #[test]
    fn the_projects_own_allows_and_denies_apply() {
        let root = project("root", &[], &[], &[]);
        let child = project("child", &["own-allow"], &["own-deny"], &[]);
        let scope = child.apply_hierarchy(&[root], &[]);
        assert!(has(&scope.allows, "own-allow") && has(&scope.denies, "own-deny"));
    }

    #[test]
    fn the_baseline_allows_apply() {
        let child = project("child", &[], &[], &[]);
        let scope = child.apply_hierarchy(&[], &[stmt(Effect::Allow, "baseline")]);
        assert!(has(&scope.allows, "baseline"));
    }

    #[test]
    fn a_boundary_from_every_level_applies_from_the_root_down() {
        let root = project("root", &[], &[], &["root-ceiling"]);
        let mid = project("mid", &[], &[], &[]);
        let child = project("child", &[], &[], &["child-ceiling"]);
        let scope = child.apply_hierarchy(&[root, mid], &[]);
        let at: Vec<&str> = scope.boundaries.iter().map(|b| b.at.as_str()).collect();
        assert_eq!(at, ["root", "child"]);
    }

    #[test]
    fn a_project_with_no_ancestors_has_only_its_own_statements_and_the_baseline() {
        let child = project("child", &["own-allow"], &["own-deny"], &["own-ceiling"]);
        let scope = child.apply_hierarchy(&[], &[stmt(Effect::Allow, "baseline")]);
        assert_eq!(
            (
                scope.allows.len(),
                scope.denies.len(),
                scope.boundaries.len()
            ),
            (2, 1, 1)
        );
    }
}
