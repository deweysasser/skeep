# Name: skeep

Short for "secrets keeper".  First called SIMP (Secret Injecting Management Proxy), because it amused me.

# Design

This is inspired by [OneCLI](https://onecli.sh/), but with very different management capability.  OneCLI is good for individuals and obviously supports their commercial services, but I need something for a homelab supporting a small number of users, which is functionally similar to a small development team, so it's something that OneCLI specifically wants to exclude (they're not *really* FOSS despite releasing some of their software under OSS licenses).

So, we're going to re-implement with a *truly* free (as in speech, not free as in beer) implementation.

Critical Concepts:

- Agent -- an AI agent.  It has identity defined by a token
- Secret -- a secret which an agent *may* be allowed to use but MUST NOT know
- User -- a human who configures secrets and grants access to them for use.

Design decisions:
- offload user authn to OIDC.  It's a complicated topic and it's already solved.  Just delegate to those solutions.
- this is suitable for a general agent egress point, even for ssites for which we're not injecting secrets
- this works in private networks as a gateway to both private resources *and* to the public internet
- this is a NACL control point as well as secrets injector.
- for secrets managed inside of the proxy -- we'll do a reasonable job keeping these secure (e.g. not in logs), but keeping them away from an admin is not a goal



Useful features:
- 1Password and other future vault integration -- you can make secrets available via existing secrets management systems
- OIDC client -- one of the first class features is the skeep.  A user can log in to e.g. Google or GitHub with OIDC and grant use of those secrets to an agent


This implies that a user has at least limited rights to manage an agent.

Specifically, an admin may 
- assign secrets use to an agent directly
- grant a user ability to use one or more secrets
- designate a secret as usable by all users
- assign an agent to a user
- allow a user to define NACLs outside of secrets
- connect to one or more system level 1Password vaults

A user may:
- grant agent access to a secret
- define new secrets (either directly, via the UI, by adding 1Password vaults, or by OIDC)

User secrets become available for a user to assign to any agent they manage.


An agent may:
- access arbitrary network resources via the proxy
- it will ONLY be connected to approved network endpoints
- any endpoint for which it has a secret is considered approved
- additional network endpoints can also be improved, in which case the skeep does *not* inject itself into the stream (e.g. Windows Update, which uses a pinned certificate)
- be granted "all access" as a default.  "all access" means access to all non-private addresses
- private addresses (RFC 1918) are restricted unless specifically allowed

We should have shortcuts for e.g. the attached tailnet, if one exists.

Decided while building the user model:

- What predates users, or is made with the API token, belongs to the *system*.  An admin is a user who sees everything; to act for the system they change a thing's owner to "system".
- Only a system secret can be shared: with every user, with named users, or with groups from the OIDC provider.  Whoever it is shared with may grant it to their own agents.
- A rule can be changed in place and keeps its number.  It stays its owner's only when its owner changes it: a user's rule that an admin changes becomes the system's, and a system rule never becomes a person's.
- A rule's description is shown only to those who are shown the whole rule.
- The address agents are told to reach the proxy at is a setting in the store.  It is for display only.
- A user is shown by the name the provider calls them.  That name is theirs to choose, so it decides nothing and always stands beside their verified address or subject.
- An admin may grant any secret to any agent.  Such a grant is marked as one that *stays*; any other grant ends when the agent's owner stops holding the secret.
- A user's own secret approves its endpoint only at a public address.  This closes "any user can define a secret for an internal site and so reach it".  To open an internal site, an admin writes an allow rule for the users or groups who may reach it (e.g. "residents may reach ha.example.org"); each of them can then use their own secret there, and nobody else can.
- A user writes network rules for their own agents only when an admin has allowed that user to.
- An agent can be cloned.  A clone has its own name and token and follows its template: it keeps a link, not a copy, so its grants, its access and the rules that name its template are the template's at every moment.  This is what lets automation make an agent per session while a person manages one agent per role.
- An agent can also be copied: the copy starts as the original is and is separate from then on.  Copy to start a new agent from an old one; clone to have many that stay the same.  A clone can be made independent: it becomes a copy where it stands, keeping its token, so that one worth keeping does not have to be made again.
- A clone can expire, so that one its maker forgot dies on its own.  The policy holds it to that at every request; deleting it afterwards is tidying up.
- Making and deleting agents is routine, so it must not disturb the others: a connection that carries a secret is cut when what its own agent holds changes, not on every change to the policy.
- A provisioner token is a second kind of API token, for that automation.  It is limited to the templates an admin gives it: it makes clones of them, lists and deletes those clones and replaces their tokens.  It reads and changes nothing else, so a compromised controller can do no worse than make more agents with exactly a template's access.
- Groups are as of a person's last sign-in.  A sign-in that says nothing of groups is refused wherever groups decide anything.

There MUST be a fully capable API to manage all pieces.  We will want the ability to dynamically create agents, and also dynamically assign them a set of secrets (e.g. the Anthropic key).  While users *may* create agents, I imagine that almost all will be created by automation.