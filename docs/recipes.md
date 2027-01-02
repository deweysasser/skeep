# Recipes

Commands use the API token in `data/admin-token`; each has an equivalent in the UI. User ids come from
`skeep user list`.

## An API key many agents use

```bash
printf %s "$ANTHROPIC_API_KEY" | skeep secret set anthropic --host api.anthropic.com --header x-api-key
skeep agent add worker-1 --secret anthropic
skeep agent add worker-2 --secret anthropic
```

To let users grant it to their own agents, share it:

```bash
skeep secret share anthropic --everyone yes          # or --group staff, or --user 'id'
```

## Read-only use of a credential

```bash
skeep agent set claude --secret github:read          # GET, HEAD, OPTIONS only
skeep agent set claude --secret github:read,POST     # or a mix
```

## An agent that reaches only what is approved

```bash
skeep rule default deny                              # the default for agents that do not say
skeep agent set claude --all-access no               # or say it for one agent
```

It still reaches the hosts its secrets are bound to and whatever an allow rule names.

## An agent for each session, all set up alike

Set up one agent as the template, and give the program that starts sessions a provisioner token for it. The
program makes a clone for each session and deletes it afterwards.

```bash
skeep agent add developer --secret anthropic-key     # the template: grant and rule it as usual
skeep provisioner add controller --template developer    # prints the provisioner token, once
```

```bash
P=$(cat provisioner-token); A=http://127.0.0.1:3129/api/v1
curl -H "Authorization: Bearer $P" -X POST $A/agents/developer/clones -d '{"suffix":"4f2a"}'   # name and token
curl -H "Authorization: Bearer $P" -X DELETE $A/agents/developer-4f2a                          # when it ends
```

A clone has nothing of its own but its name and token. Change what `developer` is granted or where it may
connect, and every clone has changed by its next request. A clone the program forgets is deleted after a day, or
after the `expires_in` seconds it asked for. The provisioner token can make, list and delete clones of
`developer` and do nothing else, so whoever takes it gets no more than agents with that template's access. By hand
it is `skeep agent clone developer 4f2a`.

## Let some people use their own keys for an internal service

Two people each have an agent and their own key for a service inside the network. A third person also has an
agent, and must not reach it.

```bash
skeep rule add allow ha.example.org --port 443 --group residents
```

Each resident then defines a secret of their own, bound to `ha.example.org`, and grants it to their agent. The
rule is what lets a user's secret reach a private address, and only for the agents it covers. The third person can
define the same secret; their agent is refused. Use `--user 'id'` in place of a group for named people.

Keep "may define network access" off for anyone who should not open internal services themselves.

## A site with a pinned certificate

Approve it without a secret, so that it is passed through untouched:

```bash
skeep rule add allow '*.update.example.com' --port 443 --agent builder
```

## Block a destination for everyone

```bash
skeep rule add deny 203.0.113.0/24                   # by address: certain
skeep rule add deny '*.example.net'                  # by name: judges the name that was asked for
```

A deny rule for a group binds every agent of its members, including members who are no longer admitted.

## Give an agent a secret its owner does not hold

```bash
skeep agent set their-agent --secret 'billing:read!'   # the `!` makes a grant that stays
```

## Hand an agent or a secret to someone else

```bash
skeep agent owner worker-1 'id'          # the agent gets a new token when it is taken from a user
skeep secret owner github system         # only a system secret can be shared
```

## Replace a token or a value

```bash
skeep agent token claude                                  # the old token stops working
printf %s "$NEW" | skeep secret set github                # the binding is kept
skeep secret set github --keep-value --host api.github.com --header Authorization --format 'token {secret}'
```

## See what happened

```bash
skeep log -n 50          # connections and requests, with the reason for each refusal
skeep audit              # who changed what
```

A refusal names the rule by the id `skeep rule list` shows.
