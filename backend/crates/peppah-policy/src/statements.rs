use crate::patterns::{self, Action, Pattern, Principal, Resource};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// Denied due to policy. If [`is_implicit`] is true, then it was an
    /// implicit deny (due to no matching allow statement), and thus can be elevated.
    Deny {
        is_implicit: bool,
    },
}

#[derive(Clone)]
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

#[derive(Clone)]
pub struct Boundary {
    pub at: String,
    pub statements: Vec<Statement>,
}

pub struct Scope {
    /// Statements that deny (from any level of the policy tree).
    pub denies: Vec<Statement>,
    /// Statements that allow (from this level of the policy tree).
    pub allows: Vec<Statement>,
    /// Boundaries that apply to this scope.
    pub boundaries: Vec<Boundary>,
}

/// Evaluates the given request against the given scope, returning a decision.
pub fn evaluate(request: &Request, scope: &Scope) -> Decision {
    if scope
        .denies
        .iter()
        .any(|s| s.matches(request) && s.effect == Effect::Deny)
    {
        // explicit deny takes precedence over allow
        Decision::Deny { is_implicit: false }
    } else if scope.boundaries.iter().any(|b| {
        b.statements
            .iter()
            .any(|s| s.matches(request) && s.effect == Effect::Deny)
    }) {
        // explicit deny in a boundary takes precedence over allow
        Decision::Deny { is_implicit: false }
    } else if scope
        .allows
        .iter()
        .any(|s| s.matches(request) && s.effect == Effect::Allow)
    {
        // allow if no explicit deny and at least one allow matches
        Decision::Allow
    } else {
        // no matching statements = implicit deny
        Decision::Deny { is_implicit: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pats<T: patterns::NameType>(globs: &[&str]) -> Vec<Pattern<T>> {
        globs.iter().map(|g| Pattern::new(g).unwrap()).collect()
    }

    fn allow(actions: &[&str], resources: &[&str], principals: &[&str]) -> Statement {
        Statement::new(
            Effect::Allow,
            pats(actions),
            pats(resources),
            pats(principals),
        )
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
        let s = allow(
            &["fs:write", "fs:read"],
            &["fs:/etc/**", "fs:/home/me/**"],
            &[],
        );
        assert!(s.matches(&req("session:abc", "fs:read", "fs:/home/me/notes.txt")));
    }

    #[test]
    fn evaluate_returns_deny_if_any_deny_statement_matches() {
        let scope = Scope {
            denies: vec![Statement::new(
                Effect::Deny,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            boundaries: vec![],
        };
        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");
        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: false }
        );
    }

    #[test]
    fn evaluate_returns_allow_if_no_deny_and_at_least_one_allow_matches() {
        let scope = Scope {
            denies: vec![],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            boundaries: vec![],
        };

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(evaluate(&request, &scope), Decision::Allow);
    }

    #[test]
    fn evaluate_returns_implicit_deny_if_no_matching_statements() {
        let scope = Scope {
            denies: vec![],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            boundaries: vec![],
        };

        let request = req("session:abc", "fs:write", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: true }
        );
    }

    #[test]
    fn evaluate_returns_explicit_deny_if_boundary_deny_matches() {
        let scope = Scope {
            denies: vec![],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            boundaries: vec![Boundary {
                at: "somewhere".to_string(),
                statements: vec![Statement::new(
                    Effect::Deny,
                    pats(&["fs:read"]),
                    pats(&["fs:/home/me/notes.txt"]),
                    pats(&[]),
                )],
            }],
        };

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: false }
        );
    }

    #[test]
    fn evaluate_returns_implicit_deny_if_boundary_deny_does_not_match() {
        let scope = Scope {
            denies: vec![],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
            )],
            boundaries: vec![Boundary {
                at: "somewhere".to_string(),
                statements: vec![Statement::new(
                    Effect::Deny,
                    pats(&["fs:write"]),
                    pats(&["fs:/home/me/notes.txt"]),
                    pats(&[]),
                )],
            }],
        };

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(evaluate(&request, &scope), Decision::Allow);
    }
}
