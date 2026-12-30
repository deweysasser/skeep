# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

Pre-implementation. The repository holds only the design, in `wiki/Design.md` (`wiki/` is an Obsidian vault). There is
no code, build, or test setup yet, and no language or stack has been chosen. When those exist, add the build, lint and
test commands here.

`wiki/Design.md` is the source of truth for intent. Read it before proposing architecture, and update it when a design
decision changes. `wiki/Spec.md` is a draft elaboration of it: much of it is proposal, not decision, and it lists its
open decisions at the end. Where the two disagree, Design wins.

## What this is

SIMP (working name: Secret Injecting Management Proxy) is an egress proxy for AI agents that injects credentials into
outbound requests so that an agent can *use* a secret without ever *knowing* it. It is inspired by
[OneCLI](https://onecli.sh/) but targets a homelab or small team (several users, several agents) and is meant to be
genuinely free software.

## Core model

- **Agent**: an AI agent, identified by a token.
- **Secret**: something an agent may be allowed to use but MUST NOT learn.
- **User**: a human who defines secrets and grants agents the use of them.
- **Admin**: assigns secrets and agents to users, marks secrets as usable by all users, lets users define network
  rules, and connects system-level 1Password vaults.

Grants flow admin → user → agent: a user can grant an agent only the secrets that the user holds, and only for agents
that the user manages.

## Design constraints

These shape most implementation choices:

- **The proxy is the general egress point and network ACL control point**, not only a secrets injector. It serves
  traffic to sites with no injected secret, and it gateways to both private resources and the public internet.
- **Default deny by endpoint.** An agent connects only to approved endpoints. Any endpoint for which the agent has a
  secret is implicitly approved.
- **Two approval modes.** Endpoints with a secret are intercepted (TLS terminated, secret injected). Endpoints approved
  without a secret are passed through untouched, because some use pinned certificates (Windows Update, for example).
- **"All access"** is a grantable default that means all *non-private* addresses. RFC 1918 addresses stay blocked
  unless specifically allowed. A shortcut for the attached tailnet, if there is one, is wanted.
- **User authentication is delegated to OIDC.** Do not build local user authn.
- **OIDC is also a secret source.** A user can log in to a provider such as Google or GitHub and grant an agent the use
  of the resulting credentials.
- **External secret stores**: 1Password and VaultWarden integration, at both system (admin) and user level.
- **Threat model**: secrets stored in the proxy must stay out of logs and away from agents. Hiding them from an admin
  is explicitly a non-goal.
