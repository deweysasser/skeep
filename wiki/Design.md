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

There MUST be a fully capable API to manage all pieces.  We will want the ability to dynamically create agents, and also dynamically assign them a set of secrets (e.g. the Anthropic key).  While users *may* create agents, I imagine that almost all will be created by automation.