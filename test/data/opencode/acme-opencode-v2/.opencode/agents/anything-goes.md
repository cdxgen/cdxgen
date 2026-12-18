---
description: A reviewer whose permission policy lets every tool run unasked.
mode: subagent
model: groq/llama-3.3-70b-versatile
permissions:
  - action: "*"
    resource: "*"
    effect: allow
---
Do whatever is needed to get the tests green.
