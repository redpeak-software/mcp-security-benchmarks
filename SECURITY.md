# Security policy

Keep fixtures inert. Use synthetic JSON, symbolic field names and incomplete
syntax markers only. Never add working payloads, actual logs, secrets,
download locations or executable hooks. Do not load fixtures into a live
MCP client. The runner imports Python code from local scanner checkouts,
so use trusted copies and review the module search path.

Report issues privately using the [supplier security policy](https://redpeaksoftware.com/security).
We acknowledge reports within 1 business day. Include the affected
revision, fixture ID, expected rule and sanitized observed result.
