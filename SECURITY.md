# Security Policy

## AWS Credential Safety

cloudscan uses your AWS credentials **read-only**. It calls only `Describe*`, `List*`, `Get*`, and `Head*` APIs — it never creates, modifies, or deletes any AWS resource.

**Best practices when using cloudscan:**

- Use an IAM role or user with the minimum required read-only policies (e.g. `SecurityAudit`, `ReadOnlyAccess`)
- Never pass credentials as command-line arguments — use `~/.aws/credentials`, environment variables, or IAM instance roles
- Never commit `.env` files or credential files to version control (`.gitignore` already excludes `.aws/` and `.env`)

## Reporting a Vulnerability

If you discover a security vulnerability in cloudscan itself (e.g. credential leakage, unsafe file handling, command injection), please report it privately rather than opening a public GitHub issue.

**Contact:** babsib2dk@gmail.com

Please include:
- A description of the vulnerability
- Steps to reproduce
- Potential impact

I aim to respond within 72 hours and issue a fix within 7 days for confirmed issues.
