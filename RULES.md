# KeyGuardian-hsm-bridge repository rules

Read these rules before each commit, push or pull request. Keep them current when the lab, examples or release process changes.

## Protect sensitive information in public repositories

**Never commit or publish sensitive information, even temporarily.** Apply this rule to every branch, local commit, tag, commit message, pull request, issue, screenshot, CI log, release and attached artifact.

- Keep passwords, real PINs, API tokens, private keys, session cookies, connection strings and credential-bearing URLs outside the repository. Use a secret manager or private runtime configuration. Use obvious placeholders or synthetic, disposable test data in examples.
- Remove personal and customer information, private email addresses, identifying local paths, internal hostnames and confidential business data. Check the Git author and committer identities before committing. Use a verified GitHub noreply address when keeping email private.
- Before committing, inspect `git status --short`, stage explicit paths and review `git diff --cached --name-status` and `git diff --cached` in a private terminal. Inspect binary files and metadata separately. Check the proposed message too. Ignore rules and filename checks alone cannot detect embedded secrets.
- Before pushing, review every outgoing commit, including intermediate versions and messages. Run an approved local secret scanner with redacted output when available. Stop if any finding is unresolved. Never paste a suspected secret into a review or support request.
- If sensitive material is staged, unstage it and sanitize the change. If committed locally, stop the push and remove it from all affected unpublished commits. If published, privately alert the maintainer and immediately revoke or rotate exposed credentials. Coordinate cleanup of history, logs and artifacts. A later deletion leaves earlier commits accessible.
- Keep SoftHSM token directories, real user and security officer PINs, private key material, configuration files and audit logs outside Git. Use only clearly identified disposable test PINs with temporary tokens. Never reuse those values for a persistent lab.
