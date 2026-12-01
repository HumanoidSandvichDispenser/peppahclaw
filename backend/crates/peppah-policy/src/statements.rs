use std::collections::HashMap;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Equals {
        key: String,
        value: Value,
    },
    AtLeast {
        key: String,
        min: i64,
    },
    AtMost {
        key: String,
        max: i64,
    },
    Any {
        key: String,
        conditions: Vec<Condition>,
    },
    All {
        key: String,
        conditions: Vec<Condition>,
    },
    Not {
        condition: Box<Condition>,
    },
}

impl Condition {
    pub fn is_satisfied_by(&self, value: &Value) -> bool {
        match self {
            Condition::Equals {
                value: expected, ..
            } => expected == value,
            Condition::AtLeast { min, .. } => match value {
                Value::Int(v) => v >= min,
                _ => false,
            },
            Condition::AtMost { max, .. } => match value {
                Value::Int(v) => v <= max,
                _ => false,
            },
            Condition::Any { conditions, .. } => {
                conditions.iter().any(|c| c.is_satisfied_by(value))
            }
            Condition::All { conditions, .. } => {
                conditions.iter().all(|c| c.is_satisfied_by(value))
            }
            Condition::Not { condition } => !condition.is_satisfied_by(value),
        }
    }
}

#[derive(Clone)]
pub struct Statement {
    pub effect: Effect,
    pub actions: Vec<Pattern<Action>>,
    pub resources: Vec<Pattern<Resource>>,
    pub principals: Vec<Pattern<Principal>>,
    pub conditions: HashMap<String, Condition>,
}

impl Statement {
    pub fn new(
        effect: Effect,
        actions: Vec<Pattern<Action>>,
        resources: Vec<Pattern<Resource>>,
        principals: Vec<Pattern<Principal>>,
        conditions: HashMap<String, Condition>,
    ) -> Self {
        Self {
            effect,
            actions,
            resources,
            principals,
            conditions,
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

        // all conditions must be satisfied for the statement to match
        let conditions_match =
            self.conditions
                .iter()
                .all(|(key, condition)| match request.context.get(key) {
                    Some(value) => condition.is_satisfied_by(value),
                    None => false,
                });

        action_matches && resource_matches && principal_matches && conditions_match
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Str(String),
    Bool(bool),
}

pub struct Request {
    pub principal: patterns::Principal,
    pub action: patterns::Action,
    pub resource: patterns::Resource,
    pub context: HashMap<String, Value>,
}

impl Request {
    pub fn new(
        principal: Principal,
        action: Action,
        resource: Resource,
        context: HashMap<String, Value>,
    ) -> Self {
        Self {
            principal,
            action,
            resource,
            context,
        }
    }

    pub fn context_matches(&self, key: &str, value: &Value) -> bool {
        match self.context.get(key) {
            Some(v) => v == value,
            None => false,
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
        !b.statements
            .iter()
            .any(|s| s.matches(request) && s.effect == Effect::Allow)
    }) {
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
            HashMap::new(),
        )
    }

    fn req(principal: &str, action: &str, resource: &str) -> Request {
        Request::new(
            Principal::new(principal),
            Action::new(action),
            Resource::new(resource),
            HashMap::new(),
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
                HashMap::new(),
            )],
            allows: vec![Statement::new(
                Effect::Allow,
                pats(&["fs:read"]),
                pats(&["fs:/home/me/notes.txt"]),
                pats(&[]),
                HashMap::new(),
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
                HashMap::new(),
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
                HashMap::new(),
            )],
            boundaries: vec![],
        };

        let request = req("session:abc", "fs:write", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: true }
        );
    }

    fn bounded(allows: Vec<Statement>, ceiling: Vec<Statement>) -> Scope {
        Scope {
            denies: vec![],
            allows,
            boundaries: vec![Boundary {
                at: "somewhere".to_string(),
                statements: ceiling,
            }],
        }
    }

    #[test]
    fn evaluate_returns_explicit_deny_if_a_boundary_does_not_allow_it() {
        let scope = bounded(
            vec![allow(&["fs:read", "fs:write"], &["fs:/home/me/**"], &[])],
            vec![allow(&["fs:read"], &["fs:/home/me/**"], &[])],
        );

        let request = req("session:abc", "fs:write", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: false }
        );
    }

    #[test]
    fn evaluate_returns_allow_if_a_boundary_and_an_allow_both_allow_it() {
        let scope = bounded(
            vec![allow(&["fs:read"], &["fs:/home/me/notes.txt"], &[])],
            vec![allow(&["fs:read"], &["fs:/home/me/**"], &[])],
        );

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(evaluate(&request, &scope), Decision::Allow);
    }

    #[test]
    fn evaluate_returns_implicit_deny_if_a_boundary_allows_it_but_no_allow_does() {
        let scope = bounded(vec![], vec![allow(&["fs:read"], &["fs:/home/me/**"], &[])]);

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: true }
        );
    }

    #[test]
    fn evaluate_returns_explicit_deny_if_any_one_of_several_boundaries_does_not_allow_it() {
        let mut scope = bounded(
            vec![allow(&["fs:read"], &["fs:/home/me/notes.txt"], &[])],
            vec![allow(&["fs:read"], &["fs:/home/**"], &[])],
        );
        scope.boundaries.push(Boundary {
            at: "below".to_string(),
            statements: vec![allow(&["fs:read"], &["fs:/srv/**"], &[])],
        });

        let request = req("session:abc", "fs:read", "fs:/home/me/notes.txt");

        assert_eq!(
            evaluate(&request, &scope),
            Decision::Deny { is_implicit: false }
        );
    }

    #[test]
    fn conditions_must_be_satisfied_for_statement_to_match() {
        let mut conditions = HashMap::new();
        conditions.insert(
            "level".to_string(),
            Condition::AtLeast {
                key: "level".to_string(),
                min: 18,
            },
        );
        let s = Statement::new(
            Effect::Allow,
            pats(&["fs:read"]),
            pats(&["fs:/home/me/notes.txt"]),
            pats(&[]),
            conditions,
        );

        let mut context = HashMap::new();
        context.insert("level".to_string(), Value::Int(20));
        let request = Request::new(
            Principal::new("session:abc"),
            Action::new("fs:read"),
            Resource::new("fs:/home/me/notes.txt"),
            context,
        );

        assert!(s.matches(&request));
    }

    #[test]
    fn unsatisfied_conditions_prevent_statement_from_matching() {
        let mut conditions = HashMap::new();
        conditions.insert(
            "level".to_string(),
            Condition::AtLeast {
                key: "level".to_string(),
                min: 18,
            },
        );
        let s = Statement::new(
            Effect::Allow,
            pats(&["fs:read"]),
            pats(&["fs:/home/me/notes.txt"]),
            pats(&[]),
            conditions,
        );

        let mut context = HashMap::new();
        context.insert("level".to_string(), Value::Int(16));
        let request = Request::new(
            Principal::new("session:abc"),
            Action::new("fs:read"),
            Resource::new("fs:/home/me/notes.txt"),
            context,
        );

        assert!(!s.matches(&request));
    }

    fn at_least(min: i64) -> Condition {
        Condition::AtLeast {
            key: "level".to_string(),
            min,
        }
    }

    fn at_most(max: i64) -> Condition {
        Condition::AtMost {
            key: "level".to_string(),
            max,
        }
    }

    fn equals(value: Value) -> Condition {
        Condition::Equals {
            key: "level".to_string(),
            value,
        }
    }

    #[test]
    fn equals_is_satisfied_by_the_same_value() {
        assert!(
            equals(Value::Str("home".to_string())).is_satisfied_by(&Value::Str("home".to_string()))
        );
    }

    #[test]
    fn equals_is_not_satisfied_by_another_value() {
        assert!(!equals(Value::Int(2)).is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn equals_is_not_satisfied_by_a_value_of_another_type() {
        assert!(!equals(Value::Int(1)).is_satisfied_by(&Value::Bool(true)));
    }

    #[test]
    fn at_least_is_satisfied_by_its_minimum_and_above() {
        assert!(at_least(2).is_satisfied_by(&Value::Int(2)));
        assert!(at_least(2).is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn at_least_is_not_satisfied_below_its_minimum() {
        assert!(!at_least(2).is_satisfied_by(&Value::Int(1)));
    }

    #[test]
    fn at_most_is_satisfied_by_its_maximum_and_below() {
        assert!(at_most(1).is_satisfied_by(&Value::Int(1)));
        assert!(at_most(1).is_satisfied_by(&Value::Int(0)));
    }

    #[test]
    fn at_most_is_not_satisfied_above_its_maximum() {
        assert!(!at_most(1).is_satisfied_by(&Value::Int(2)));
    }

    #[test]
    fn an_ordered_condition_is_not_satisfied_by_a_value_that_is_not_an_int() {
        assert!(!at_least(0).is_satisfied_by(&Value::Str("5".to_string())));
        assert!(!at_most(10).is_satisfied_by(&Value::Bool(false)));
    }

    #[test]
    fn any_is_satisfied_when_one_of_its_conditions_is() {
        let any = Condition::Any {
            key: "level".to_string(),
            conditions: vec![equals(Value::Int(0)), at_least(5)],
        };
        assert!(any.is_satisfied_by(&Value::Int(7)));
    }

    #[test]
    fn any_is_not_satisfied_when_none_of_its_conditions_are() {
        let any = Condition::Any {
            key: "level".to_string(),
            conditions: vec![equals(Value::Int(0)), at_least(5)],
        };
        assert!(!any.is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn any_with_no_conditions_is_never_satisfied() {
        let any = Condition::Any {
            key: "level".to_string(),
            conditions: vec![],
        };
        assert!(!any.is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn all_is_satisfied_when_every_one_of_its_conditions_is() {
        let all = Condition::All {
            key: "level".to_string(),
            conditions: vec![at_least(2), at_most(4)],
        };
        assert!(all.is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn all_is_not_satisfied_when_one_of_its_conditions_is_not() {
        let all = Condition::All {
            key: "level".to_string(),
            conditions: vec![at_least(2), at_most(4)],
        };
        assert!(!all.is_satisfied_by(&Value::Int(5)));
    }

    #[test]
    fn all_with_no_conditions_is_always_satisfied() {
        let all = Condition::All {
            key: "level".to_string(),
            conditions: vec![],
        };
        assert!(all.is_satisfied_by(&Value::Int(3)));
    }

    #[test]
    fn not_is_satisfied_when_its_condition_is_not() {
        let not = Condition::Not {
            condition: Box::new(at_least(2)),
        };
        assert!(not.is_satisfied_by(&Value::Int(1)));
        assert!(!not.is_satisfied_by(&Value::Int(2)));
    }
}
