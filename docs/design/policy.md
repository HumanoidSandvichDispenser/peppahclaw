# Policy

## What policy is for

Policy answers one question: may this principal take this action on this resource? It is
pure logic. It reads nothing from disk, the store or the clock. Everything a decision
depends on comes in with the request, so a test can build any situation by hand.

The model is AWS IAM's, with two changes. When nothing decides a request, the refusal
says so, and the model may ask you for it through a tool. And how strongly you
authenticated is a fact a statement can require.

## Names

Every action, resource and principal is written `kind:rest`.

```
action     fs:read          net:connect         policy:edit
resource   fs:/home/me/x    net:example.com:443
principal  user             session:abc         plugin:git@host
```

The kind says who owns the format. The matcher never knows what a path or a host is. It
checks that the kinds are equal, then globs `rest` against `rest`, the same way HTTP
routing never looks inside the path.

Each kind has a constructor that validates and cleans its value. A path is made absolute,
cleaned and has its links resolved. An id is limited to safe characters. Nothing reaches the
matcher that hasn't been through one, so `/home/me/../../etc` can never match `/home/me/**`.

A pattern's kind is literal: `fs*:` or `*:*` is refused when the statement is loaded, so a
pattern can never span two kinds.

```go
type Action string    // made only by NewAction, which validates
type Resource string  // made only by a kind's constructor, e.g. PathResource
type Principal string
type Pattern string   // checked when a statement is loaded

type Subject interface{ Action | Resource | Principal }

// Match is false when the kinds differ, before any globbing.
func Match[T Subject](p Pattern, v T) bool
```

Go has no generic methods, which is why `Match` is a function and not `p.Match(v)`.

## Statements and requests

```go
type Effect int

const (
	Allow Effect = iota + 1
	Deny
)

type Statement struct {
	Effect     Effect
	Actions    []Pattern
	Resources  []Pattern
	Principals []Pattern            // empty means anyone
	Conditions map[string][]Pattern // every key must hold
}

type Request struct {
	Principal Principal
	Action    Action
	Resource  Resource
	Facts     map[string]string // what's true about the principal and the moment
}

func (s Statement) Matches(r Request) bool {
	return anyMatch(s.Actions, r.Action) &&
		anyMatch(s.Resources, r.Resource) &&
		(len(s.Principals) == 0 || anyMatch(s.Principals, r.Principal)) &&
		conditionsHold(s.Conditions, r.Facts)
}
```

A statement's field matches if any one of its patterns does. A statement matches only if
all its fields do.

A condition is a requirement on the principal's facts, such as a role in effect, a tag or how
it authenticated. The request carries the facts and the statement carries the conditions. A
fact the request doesn't have fails its condition.

## Deciding

A request is denied if any deny matches it, or if some boundary on its path has no allow
that matches. Otherwise it is allowed if an allow matches. Otherwise it is an implicit
deny, as in AWS, and that deny is askable: the model may ask you for it (see Asking).

The difference between "no allow" in a boundary and anywhere else is the point of a
boundary. A boundary saying nothing means never, and isn't askable. A normal statement
saying nothing means nobody has decided yet, so it is.

Order never matters, and nothing can override an explicit deny.

```go
type Decision struct {
	Effect   Effect
	Askable  bool // with Deny: nothing denied it explicitly, and every boundary allows it
	NeedTier Tier // with Askable: a statement allows it at this tier, or 0 if none would
}

func Evaluate(r Request, s Scope) Decision {
	if anyEffect(s.Denies, Deny, r) {
		return Decision{Effect: Deny}
	}
	for _, b := range s.Boundaries {
		if !anyEffect(b, Allow, r) {
			return Decision{Effect: Deny}
		}
	}
	if anyEffect(s.Allows, Allow, r) {
		return Decision{Effect: Allow}
	}
	return Decision{Effect: Deny, Askable: true, NeedTier: tierThatWouldAllow(r, s.Allows)}
}
```

Go has no sum types. The plain struct with constructors for each case is what Go code
usually does for a small result like this.

Brute force is fine. Peppah has hundreds of statements, not millions. There is no index until a
profile asks for one.

## Where statements come from

```mermaid
flowchart TD
    you["You and Peppah's core: root, never decided"]
    file["The policy file: written by you only.<br/>Roles, boundaries, hard denies"]
    db["The database layer: projects, grants.<br/>Edited on the page, or by a chat with policy:edit"]
    proj["Project nodes, root down to the chat's own"]
    chat["A chat"]
    you --> file --> db --> proj --> chat
```

**Root** is you and Peppah's own code. Policy never decides root, since root is what enforces
it. Plugins, chats and MCP servers run inside Peppah but aren't Peppah: each is a principal that
policy decides, even a plugin loaded at the host.

**The file** is the top layer, above the project root. It's optional, written by hand, and
kept in your dotfiles. Agents can't write it: Peppah adds that deny itself.

**The database layer** is everything else: projects, their statements and their boundaries,
plus grants. Its schema is strict, so the page can edit it through a proper form, like
Komodo's stacks. It can be exported to the file's format and imported back.

**Inheritance down the project tree.** Denies and boundaries reach every chat below the
node that holds them. Allows count only for chats in that node's own project. A parent can
forbid things for its children but can't hand them permissions. A chat in a subproject is
asked before it touches the parent's files, while a chat in the parent isn't.

So `Scope`, the input to `Evaluate`, is built by the caller as:

- **Denies:** the file's denies, every node's on the path, and the chat's grants.
- **Boundaries:** the file's, then each node's on the path.
- **Allows:** the baseline, the chat's own project's statements, its grants and its roles.

The baseline is what every chat gets, such as the system directories and its own scratch,
and it's written by Peppah.

## Tiers are conditions

A tier is how strongly you approved something: 1 is a tap, 2 is a passkey, 3 is a formal
authentication. AWS does the same thing with `aws:MultiFactorAuthPresent`. It is a fact
about the request, and a statement can require it.

```toml
{ effect = "allow", action = "policy:edit", resource = "policy:db/**", condition = { authn = ">=3" } }
```

Without the fact, the statement doesn't match, so the result is an askable deny with
`NeedTier` 3. If the model asks, the gate asks you for that authentication, then runs the
same request again with `authn = 3` in its facts.

So there is no separate system of tier rules. Conditions need `>=` for it, not only
globs.

An automatic approver, like the auto-mode classifier, may set tier 1 at most. Tiers 2 and 3
exist so that a person with a passkey is the one approving.

## Asking

A refusal never opens a prompt by itself. The tool returns it to the model, saying whether
it's askable and at which tier. The model decides whether it really needs the permission. If
it does, it calls the `policy_request` tool with the statement it wants and a reason. You
get fewer prompts, each comes with a reason, and policy stays plain allow or deny.

Asking is itself an action, `policy:request`, which policy decides like any other. Its
resource is the statement being asked for, so a rule can limit what a chat may ask for, not
only whether it may ask ("subagents never ask", "this chat may ask for `fs:*` but never
`net:*`"). The baseline gives every chat `policy:request`. A chat that keeps asking can be
denied it.

If `policy:request` isn't allowed, the tool returns an error. It never asks whether the
chat may ask, so nothing recurses. And it checks that the boundaries would let the statement
take effect before prompting, so you're never asked to approve something that does nothing.

```go
// The policy_request tool.
func PolicyRequest(chat Principal, want Statement, reason string) error {
	ask := Evaluate(NewRequest(chat, "policy:request", StatementResource(want)), scope)
	if ask.Effect != Allow {
		return ErrNotAllowedToAsk
	}
	if !withinBoundaries(want, scope) {
		return ErrOutsideBoundary
	}
	return gate.Ask(chat, want, reason) // you approve, widen, narrow or refuse
}
```

```mermaid
sequenceDiagram
    participant M as Model
    participant T as read tool
    participant P as policy.Evaluate
    participant R as policy_request tool
    participant G as Gate
    participant U as You
    M->>T: read /srv/notes.txt
    T->>P: session:abc, fs:read, fs:/srv/notes.txt
    P-->>T: Deny, askable, NeedTier 0
    T-->>M: refused; you may ask for fs:read on /srv/notes.txt
    M->>R: want fs:read on /srv/notes.txt, because ...
    R->>P: session:abc, policy:request, that statement
    P-->>R: Allow
    R->>G: ask
    G->>U: session:abc wants to read /srv/notes.txt, because ...
    U-->>G: allow always (maybe widened to /srv/**)
    G->>G: write the grant, as root
    G-->>R: granted
    R-->>M: granted
    M->>T: read /srv/notes.txt
    T->>P: same request
    P-->>T: Allow
    T-->>M: the file
```

The gate reads `NeedTier` to know which question to ask. If it's above 0, a statement
already allows the request at that tier, so the gate asks you to authenticate and nothing is
written. If it's 0, nothing would allow it, so the gate asks you for a new grant.

**Refuse** gives the model an error. **Allow once** lets the next matching request through
and stores nothing. **Allow always** writes a grant for that chat only, not its project.

Approving is you writing policy as root, so it is never decided by policy.

## Delegating: a chat that edits policy

A privileged agent is an ordinary chat with a role. The file defines a role, say
`policy-admin`, that allows `policy:edit` on the database layer. You turn it on for one
chat. Turning roles on is root's alone.

The rule that holds this together is that nobody can edit the layer they're decided by. The
admin chat edits the database layer but is bounded by the file.

What it may write is limited by a **boundary on the database layer**, set in the file.
Every request the database layer decides must also fit inside that boundary. This is
checked at decision time, so the admin may write any statement, and one that goes past the
boundary sits there doing nothing. AWS does the same, with an admin that may create roles
only with a fixed permissions boundary attached.

```toml
[boundary.db]
allow = [
  { action = "fs:*", resource = "fs:/home/me/projects/**" },
  { action = "net:connect", resource = "net:*.example.com:*" },
]
```

The boundary leaves `policy:edit` out, so a statement giving another chat `policy:edit`
never takes effect. Only the chats you give the role in the file are admins.

The catch is that the admin can hand others anything up to the boundary, including things it
doesn't hold itself. The boundary is therefore "the most the database layer may give
anyone".

### Not chosen: checking grants at write time

The other way is to accept a new statement only if it's a subset of what the editor holds.
It needs glob-in-glob containment. For regular expressions that's PSPACE-complete, and
for free globs it isn't known to be cheap. It would only be practical with patterns
restricted to forms like a literal prefix and `/**`. The boundary does the same job with
ordinary request matching, so it's the plan.

## Roles

Roles are the main way permissions are given. A role is a named bundle for a kind of
work, like `rust` or `web`. Statements written straight on a project or a chat are for
exceptions, as AWS keeps inline policies for exceptions and attaches managed ones.

A role is defined in the file, by you, or in the database layer, where the database
boundary limits it like everything else there. A project or a chat holds role names. A
project's roles reach every project and chat below it, and a child can drop one it
inherits. A subagent gets its parent's roles or fewer. This is the deliberate way around
"allows don't inherit": if something should be shared below a project, make it a role.

A role has two halves, read by different code.

**Its statements are policy.** While the role is in effect, its allows join the chat's
allows. A role holds no denies. The role is also a fact on the request (`role:rust =
true`), so any statement can require it as a condition.

**Its setup is not policy.** `PATH`, environment variables, which MCP servers and plugins
to start, skills and prompt instructions say how to build the chat's environment. Each part
of Peppah reads only its own piece, and none of them asks policy what a role is.

A command's mounts come from the role's statements. Its `fs:read` and `fs:write` allows
join the chat's allows, and `MountsFor` turns allows into mounts, as it does for every
other statement. So the toolchain below is mounted read-only because the role may read it.

```toml
[roles.rust]
description = "Rust's toolchain"

[[roles.rust.statement]]
effect = "allow"
action = "fs:read"
resource = ["fs:~/.rustup/**", "fs:~/.cargo/bin/**"]

[[roles.rust.statement]]
effect = "allow"
action = "net:connect"
resource = ["net:crates.io:443", "net:static.crates.io:443"]

[roles.rust.setup]
path = ["~/.cargo/bin"]
env = { CARGO_HOME = "${scratch}/.cargo" }
instructions = "Build with cargo build."
```

Every permission a role gives is written in its statements, and the setup can only use
what's written there. Loading a role refuses it if its setup starts an MCP server its
statements don't allow (`mcp:<server>.*`).

### How a chat's decision and setup are put together

Each package handles its own part of a role, and the gate only asks for decisions.

```go
inEffect := roles.InEffect(chat, tree) // knows the tree and drops, nothing else

scope := policy.Scope{
	Denies:     tree.Denies(),
	Boundaries: tree.Boundaries(),
	Allows:     concat(baseline, tree.Own(), grants, roles.Statements(inEffect)),
}
req := policy.Request{Principal: chat.Principal(), Action: a, Resource: r, Facts: roles.Facts(inEffect)}
decision := policy.Evaluate(req, scope)

setup := roles.Setup(inEffect)
sandbox.Env(setup)    // PATH, env; mounts come from the decision's allows
mcp.ServersFor(setup) // MCP servers
prompt.Layers(setup)  // instructions, skills
```

Roles use policy's types, and policy uses nothing.

### Adding and asking for a role

Putting a role on a project or a chat is a policy edit, priced at the highest tier of
anything the role holds. Removing or dropping one only narrows, and applies at once. The
model asks for a role through `policy_request`, as for any statement. When you approve a
request, you can attach a role that covers it rather than write a one-off grant, and the
page can suggest one that does.

### Which roles are in effect

Walk from the root down to the chat's own project, then the chat. Each node adds the roles
it holds and takes away the ones it drops. Dropping only narrows, and a node further down
can take a dropped role on again. A subagent has the part of its parent's roles that its
task names, never one its parent doesn't have.

```go
type Holder struct {
	Roles []string // taken on here
	Drop  []string // inherited, left out here and below
}

// InEffect is the roles a chat has: its path's, root first, then its own.
func InEffect(path []Holder, chat Holder) []string {
	var in []string
	for _, h := range append(path, chat) {
		in = slices.DeleteFunc(in, func(r string) bool { return slices.Contains(h.Drop, r) })
		for _, r := range h.Roles {
			if !slices.Contains(in, r) {
				in = append(in, r)
			}
		}
	}
	return in
}

// ForSubagent is the part of the parent's roles a subagent's task names.
func ForSubagent(parent, named []string) []string {
	return slices.DeleteFunc(slices.Clone(named), func(r string) bool { return !slices.Contains(parent, r) })
}
```

The result is names. The caller looks each one up to get its statements and setup, and a
name with no definition is skipped, with the reason shown on the chat.

### When two roles set the same variable

Two roles in effect that set the same environment variable are a clash. Peppah doesn't pick
one by order or priority. The chat shows the clash ("`rust` and `nix` both set
`CARGO_HOME`"), and you pick which role wins that variable. The pick is saved on the
project and covers it and everything below, and a project further down can pick again.
Until you pick, the variable is left unset and the chat says why. Most projects never
need a pick.

`PATH` entries from all roles are joined. If two roles put the same binary name on it,
that's shown the same way, and the pick works the same way.

A merge role, one holding only the reconciled values, would do the same job, and isn't
worth it while env is the only thing that can clash.

### Defining and deleting

A role's name is unique across the file and the database. Defining one in the database with
a name the file already has is refused, so it's never a question of which one you got.

A role that a project or chat still holds can't be deleted. The refusal lists who holds
it, and you remove it from them first.

## Mounts

`MountsFor` turns a chat's statements into a command's mounts: the directories it may read
or write, those it must not see, and whether it gets the network. It comes later, with the
sandbox. Whether it belongs in policy or in sandbox is open.

## Open

- Can anyone with `policy:edit` write a deny? A deny only takes away, but it could lock
  you out.
- Do the file's allows reach every chat, or only chats at the root? By the inheritance rule,
  they reach only chats at the root.
- Should conditions get operators beyond globs and `>=`?
- Should `Facts` stay one map, or become typed fields?
- Does `MountsFor` stay in policy?
- Who fills in variables like `${scratch}` in a role's setup and statements, and when.
- How a role's MCP servers are started and offered. Deferred until the sandbox and MCP are
  redesigned, since where a server runs decides it.
