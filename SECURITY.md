# Security policy

Sentinel is an educational local application, not a hosted scanning service. Keep it bound to loopback. The browser token is not account authentication, and subprocess workers are not OS sandboxes.

Do not publish sensitive vulnerability details or credentials in a public issue. Use GitHub private vulnerability reporting if the repository provides that option. Otherwise, open a minimal issue asking the maintainer for a private reporting channel, without exploit details or sensitive data.

Useful reports describe the affected version, expected and observed behavior, impact and a minimal reproduction using synthetic data. Findings involving target-scope escapes, secret disclosure, unsafe report rendering or worker limits are especially relevant. No response-time or support guarantee is currently offered.
