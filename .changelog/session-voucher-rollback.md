---
mpp: patch
---

Changed automatic session payments over HTTP and MCP to return a `402` that answers a session Credential with a new Challenge instead of paying it.
