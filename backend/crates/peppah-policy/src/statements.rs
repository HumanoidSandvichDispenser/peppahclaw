use crate::patterns::{self, Action, Pattern, Principal, Resource};

pub enum Effect {
    Allow,
    Deny,
}

pub struct Statement {
    pub effect: Effect,
    pub actions: Vec<Pattern<Action>>,
    pub resources: Vec<Pattern<Resource>>,
    pub principals: Vec<Pattern<Principal>>,
    // TODO: conditions
}

impl Statement {
    pub fn new(
        effect: Effect,
        actions: Vec<Pattern<Action>>,
        resources: Vec<Pattern<Resource>>,
        principals: Vec<Pattern<Principal>>,
    ) -> Self {
        Self {
            effect,
            actions,
            resources,
            principals,
        }
    }

    /// Returns true if the statement matches the given request.
    pub fn matches(&self, request: &Request) -> bool {
        let action_matches = self
            .actions
            .iter()
            .any(|pattern| pattern.is_match(request.action.as_str()));

        let resource_matches = self
            .resources
            .iter()
            .any(|pattern| pattern.is_match(request.resource.as_str()));

        let principal_matches = self.principals.is_empty()
            || self
                .principals
                .iter()
                .any(|pattern| pattern.is_match(request.principal.as_str()));

        let conditions_match = true;

        action_matches && resource_matches && principal_matches && conditions_match
    }
}

pub struct Request {
    pub principal: patterns::Principal,
    pub action: patterns::Action,
    pub resource: patterns::Resource,
    // TODO: context/facts for conditions
}

impl Request {
    pub fn new(principal: Principal, action: Action, resource: Resource) -> Self {
        Self {
            principal,
            action,
            resource,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pats<T: patterns::NameType>(globs: &[&str]) -> Vec<Pattern<T>> {
        globs.iter().map(|g| Pattern::new(g).unwrap()).collect()
    }

    fn allow(actions: &[&str], resources: &[&str], principals: &[&str]) -> Statement {
        Statement::new(Effect::Allow, pats(actions), pats(resources), pats(principals))
    }

    fn req(principal: &str, action: &str, resource: &str) -> Request {
        Request::new(
            Principal::new(principal),
            Action::new(action),
            Resource::new(resource),
        )
    }

    #[test]
    fn a_statement_matches_when_its_action_resource_and_principal_all_match() {
        let s = allow(&["fs:read"], &["fs:/home/me/notes.txt"], &["session:abc"]);
        assert!(s.matches(&req("session:abc", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn a_statement_does_not_match_another_action() {
        let s = allow(&["fs:read"], &["fs:/home/me/notes.txt"], &[]);
        assert!(!s.matches(&req("session:abc", "fs:write", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn a_statement_does_not_match_another_resource() {
        let s = allow(&["fs:read"], &["fs:/home/me/notes.txt"], &[]);
        assert!(!s.matches(&req("session:abc", "fs:read", "fs:/home/me/other.txt")));
    }

    #[test]
    fn a_statement_does_not_match_another_principal() {
        let s = allow(&["fs:read"], &["fs:/home/me/notes.txt"], &["session:abc"]);
        assert!(!s.matches(&req("session:xyz", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn a_statement_with_no_principals_matches_anyone() {
        let s = allow(&["fs:read"], &["fs:/home/me/notes.txt"], &[]);
        assert!(s.matches(&req("plugin:git@host", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn a_statement_with_no_actions_matches_nothing() {
        let s = allow(&[], &["fs:/home/me/notes.txt"], &[]);
        assert!(!s.matches(&req("session:abc", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn a_statement_with_no_resources_matches_nothing() {
        let s = allow(&["fs:read"], &[], &[]);
        assert!(!s.matches(&req("session:abc", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn any_one_of_a_fields_patterns_is_enough() {
        let s = allow(&["fs:write", "fs:read"], &["fs:/etc/**", "fs:/home/me/**"], &[]);
        assert!(s.matches(&req("session:abc", "fs:read", "fs:/home/me/notes.txt")));
    }
}
