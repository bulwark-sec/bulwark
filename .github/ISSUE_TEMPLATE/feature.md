---
name: Feature request
about: Suggest a change to BULWARK
title: "[feat] "
labels: enhancement
assignees: ''
---

## What's the problem?

What is the user-facing problem you're trying to solve? "I want a
button that does X" is less useful than "When I run a multi-target
engagement, I have to fire off N separate `bulwark run` invocations
and stitch the results by hand."

## Describe the solution you'd like

A clear description of what you want to happen.

## Describe alternatives you've considered

What other approaches did you weigh, and why didn't they work?

## Threat model + scope

BULWARK is an **offensive-security tool**. If your feature would
affect:

- The ReAct loop, the tool dispatch, or the audit log
- The guards (Scope / Cost / Egress)
- The sandbox isolation
- The engine-step cascades
- The vault / evidence discipline

…open the issue with the **threat-model change** in mind. Walk us
through the attack you'd be opening up, and the mitigation.

## Plugin vs open-core

Most capabilities should ship as a paid plugin (FRONTIER / CONDUIT /
DOMINION) rather than the open-core. If you're proposing a feature
that would make sense in a paid plugin, note that here so we can
route it correctly.

## Additional context

Screenshots, mockups, references to upstream tools, etc.
