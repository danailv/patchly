# Rules

<!-- Generated from the rule definitions by packages/scanner/test/rules-doc.test.ts. Do not edit. -->

These are the default values. A rule can report a lower severity or confidence for a specific case, and the report then says why.

- **Severity** is how serious the problem would be if it is real.
- **Confidence** is how reliable the detection is.
- **Status** is `confirmed` when the fact is visible in the files, and `potential` when it depends on something a file scan cannot see. Neither means that a problem can be exploited.

Findings in tests and examples are ranked low, except for credentials in a recognised format. Values that are only guessed to be secrets are not reported in tests at all.

## `secrets/supabase-secret-key`

**Supabase secret key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains a Supabase secret or service_role key. These keys bypass Row Level Security. Whether it is still valid was not checked.

**Why it matters:** Anyone with this key can read, change and delete all data in the Supabase project. Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager. Use this key only on a server. Browser code needs the publishable or anon key.

- [Supabase: Understanding API keys](https://supabase.com/docs/guides/api/api-keys)

## `secrets/aws`

**AWS credential in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/gcp`

**Google Cloud credential in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/privatekey`

**Private key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/npm`

**npm access token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/basicauth`

**URL with a password in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/slack`

**Slack credential in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/sendgrid`

**SendGrid API key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/shopify`

**Shopify credential in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/stripe`

**Stripe secret key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/github`

**GitHub token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/gitlab`

**GitLab token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/grafana`

**Grafana token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/openai`

**OpenAI API key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/anthropic`

**Anthropic API key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/groq`

**Groq API key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/huggingface`

**Hugging Face token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/linear`

**Linear API key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/notion`

**Notion token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/1password`

**1Password token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/database-connection-string`

**Database URL with a password in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/hashicorp-vault`

**HashiCorp Vault token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/vercel`

**Vercel token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/databricks`

**Databricks token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/docker`

**Docker token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/figma`

**Figma token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/cloudflare`

**Cloudflare token in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/tailscale`

**Tailscale key in a project file**

Severity: critical. Confidence: high. Status: potential.

This file contains text in the exact format of a real credential. Whether it is still valid was not checked.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/jwt`

**JSON Web Token in a project file**

Severity: medium. Confidence: low. Status: potential.

This file contains a signed token (JWT). It may be a sample, or it may have expired; its signature was not checked.

**Why it matters:** If the token is still valid, anyone who can read this file can act as its owner.

**Fix:** If it is real, revoke it and load tokens at run time. If it is a sample, you can ignore this.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/hardcoded-value`

**Possible secret written in a file**

Severity: high. Confidence: medium. Status: potential.

A setting whose name suggests a secret has a fixed, random-looking value. This is judged by name and shape, so it can be a false alarm.

**Why it matters:** Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.

**Fix:** Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/env-file-not-ignored`

**Environment file with secrets is not ignored by git**

Severity: high. Confidence: medium. Status: potential.

This file holds values that look like secrets, and no .gitignore rule covers it. Whether it was already committed was not checked.

**Why it matters:** The next `git add .` can commit the file. Everyone with access to the repository, now or later, can then read the secrets.

**Fix:** Add the file to .gitignore. If `git log -- <file>` shows it was committed, also replace every secret in it. Keep a .env.example without values for your team.

- [OWASP: Secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## `secrets/public-env-prefix`

**Secret has a name that makes it public**

Severity: high. Confidence: medium. Status: potential.

The variable name says it is a secret, but its prefix tells the build tool to include the value in browser code.

**Why it matters:** Once the variable is used in browser code, every visitor to the site can read it.

**Fix:** Rename the variable without the public prefix and read it only on the server. If a site was already built with it, replace the secret.

- [Next.js: Environment variables for the browser](https://nextjs.org/docs/app/guides/environment-variables)
- [Vite: Env variables and modes](https://vite.dev/guide/env-and-mode)

## `deps/malicious-package`

**Installed package is reported as malicious**

Severity: critical. Confidence: high. Status: confirmed.

The OSV database lists this exact package version as malicious software.

**Why it matters:** Malicious packages usually run when they are installed. They can steal credentials from the computers and build servers that installed them.

**Fix:** Remove the package now. Then replace every credential that was available on computers where it was installed.

- [OSV: Open source vulnerability database](https://osv.dev)

## `deps/known-vulnerability`

**Installed package has a known vulnerability**

Severity: medium. Confidence: high. Status: confirmed.

The installed version is listed as affected in the OSV database. Its severity comes from the advisory.

**Why it matters:** Whether this affects your application depends on how it uses the package. The advisory describes what an attacker can do.

**Fix:** Update the package to a fixed version.

- [OSV: Open source vulnerability database](https://osv.dev)

## `code/dynamic-execution`

**Code is built and run from a dynamic value**

Severity: high. Confidence: medium. Status: potential.

eval() or the Function constructor is called with a value that is not fixed in the source.

**Why it matters:** If any part of that value can come from a user, they can run their own code in your application.

**Fix:** Replace it with ordinary code. Use JSON.parse() for data, or an object that maps allowed names to functions.

- [CWE-95: Eval injection](https://cwe.mitre.org/data/definitions/95.html)

## `code/unsanitized-html`

**HTML is inserted without visible sanitizing**

Severity: medium. Confidence: medium. Status: potential.

A dynamic value is inserted into the page as raw HTML, and no sanitizer is visible at this point in the code.

**Why it matters:** If the value contains user input, an attacker can run scripts in other users' browsers (cross-site scripting).

**Fix:** Render the value as text if you can. If it must be HTML, clean it first with a maintained library such as DOMPurify.

- [OWASP: Cross-site scripting prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## `config/tls-verification-disabled`

**TLS certificate checking is turned off**

Severity: high. Confidence: high. Status: confirmed.

This code tells Node.js to accept any TLS certificate, including invalid ones.

**Why it matters:** Anyone between your server and the other side can read or change the traffic without being noticed.

**Fix:** Remove the setting. For a private certificate authority, pass its certificate with the `ca` option or NODE_EXTRA_CA_CERTS.

- [CWE-295: Improper certificate validation](https://cwe.mitre.org/data/definitions/295.html)

## `code/command-injection`

**Shell command is built from a dynamic value**

Severity: high. Confidence: medium. Status: potential.

exec() runs its text in a shell, and this text includes a value that is not fixed in the source.

**Why it matters:** If the value can come from a user, they can add their own commands and run them on your server.

**Fix:** Use execFile() or spawn() with the arguments in an array, which does not start a shell. Also check the value against a list of allowed inputs.

- [CWE-78: OS command injection](https://cwe.mitre.org/data/definitions/78.html)

## `code/sql-injection`

**SQL query is built from a dynamic value**

Severity: high. Confidence: medium. Status: potential.

This query joins SQL text with a value, instead of sending the value to the database separately.

**Why it matters:** If the value can come from a user, they can change the query and read or modify other data.

**Fix:** Use query parameters, for example query('SELECT * FROM users WHERE id = $1', [id]). For table or column names, check against a fixed list.

- [OWASP: SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## `config/cors-any-origin-with-credentials`

**Any website can make logged-in requests (CORS)**

Severity: high. Confidence: high. Status: confirmed.

This CORS setting accepts every origin and also allows credentials, so browsers send cookies along.

**Why it matters:** A malicious website can call your API as the visitor who is logged in, and read the answers.

**Fix:** List the exact origins you trust, for example origin: ['https://app.example.com']. If the API does not use cookies, remove the credentials setting.

- [MDN: Cross-Origin Resource Sharing](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)

## `config/cors-any-origin`

**API accepts requests from any website (CORS)**

Severity: low. Confidence: medium. Status: potential.

This CORS setting allows every origin. That is correct for a public API, but often left over from development.

**Why it matters:** Scripts on any website can call this API and read its answers, without the visitor's cookies.

**Fix:** If only your own sites use the API, list their origins. If it is public on purpose, ignore this.

- [MDN: Cross-Origin Resource Sharing](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)

## `auth/hardcoded-signing-secret`

**Signing secret is written in the code**

Severity: high. Confidence: high. Status: confirmed.

The secret that signs sessions or tokens is a fixed text in the source code.

**Why it matters:** Anyone who can read the code can create a valid session or token for any user.

**Fix:** Generate a long random secret, load it from an environment variable, and stop the app at startup if it is missing. Replacing it logs everyone out once.

- [OWASP: Session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [RFC 8725: JSON Web Token best practices](https://www.rfc-editor.org/rfc/rfc8725)

## `auth/jwt-verification-weakened`

**Token check is weakened**

Severity: high. Confidence: high. Status: confirmed.

jwt.verify() is told to accept unsigned tokens (algorithm 'none').

**Why it matters:** Anyone can write their own token and log in as any user.

**Fix:** Allow only the algorithm you sign with, for example algorithms: ['HS256'].

- [RFC 8725: JSON Web Token best practices](https://www.rfc-editor.org/rfc/rfc8725)

## `auth/insecure-cookie`

**Cookie is missing a protection**

Severity: medium. Confidence: medium. Status: potential.

This cookie sets httpOnly to false, so scripts on the page can read it.

**Why it matters:** If an attacker gets a script onto the page, they can steal the cookie and take over the session.

**Fix:** Set httpOnly: true, secure: true and sameSite: 'lax' on cookies that identify a user. Cookies that page scripts need to read should not grant access.

- [OWASP: Session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## `config/missing-security-headers`

**Security headers are not set in the project**

Severity: low. Confidence: medium. Status: potential.

No file in this app sets the headers listed here. They may still be added elsewhere, such as by a CDN, proxy or hosting provider.

**Why it matters:** These headers tell browsers to block common attacks, such as injected scripts and clickjacking. Without them, another mistake does more damage.

**Fix:** In Express, add the helmet package. In Next.js, set headers in next.config. Then check the live site's response headers.

- [OWASP: HTTP security headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

## `supabase/rls-not-enabled`

**Table has no Row Level Security**

Severity: high. Confidence: medium. Status: potential.

The SQL files create this table in a schema that the Supabase API exposes, and never turn on Row Level Security (RLS). It may have been turned on in the Supabase dashboard.

**Why it matters:** Without RLS, anyone who has the public anon key can read and change every row in the table. That key is visible in your website's code.

**Fix:** Run `alter table <name> enable row level security;` in a new migration, then add a policy for each kind of access you want to allow.

- [Supabase: Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

## `supabase/rls-disabled`

**Row Level Security is turned off for a table**

Severity: high. Confidence: high. Status: confirmed.

The last statement about Row Level Security (RLS) for this table turns it off, and the Supabase API exposes the table's schema.

**Why it matters:** Without RLS, anyone who has the public anon key can read and change every row in the table. That key is visible in your website's code.

**Fix:** Run `alter table <name> enable row level security;` in a new migration, then add a policy for each kind of access you want to allow.

- [Supabase: Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

## `supabase/policy-allows-all-writes`

**Policy lets anyone change data**

Severity: high. Confidence: high. Status: confirmed.

This policy allows writing to the table with the condition `true`, so it applies to every row for these roles.

**Why it matters:** Everyone covered by the policy can add, change or delete rows, including those of other users.

**Fix:** Compare the row with the current user, for example `using ((select auth.uid()) = user_id)`. Use `with check` in the same way for new rows.

- [Supabase: Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

## `supabase/policy-public-read`

**Policy makes every row public**

Severity: info. Confidence: high. Status: confirmed.

This policy lets everyone, including visitors who are not logged in, read every row of the table.

**Why it matters:** That is fine for public content. It is a data leak if the table has personal or private columns.

**Fix:** Check that every column in the table is meant to be public. If not, limit the policy to the row's owner.

- [Supabase: Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

## `supabase/policy-trusts-user-metadata`

**Policy trusts data that users can edit**

Severity: high. Confidence: high. Status: potential.

This policy reads user_metadata, which every logged-in user can change for their own account.

**Why it matters:** A user can give themselves the role or value that the policy checks for.

**Fix:** Store roles in app_metadata, which only the server can change, or in a table protected by RLS.

- [Supabase: Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)

## `supabase/function-without-jwt`

**Edge Function can be called without logging in**

Severity: low. Confidence: medium. Status: potential.

config.toml turns off token checking (verify_jwt = false) for an Edge Function. This is normal for webhooks, if the function checks the caller itself.

**Why it matters:** Anyone on the internet can call the function.

**Fix:** Remove the setting, or check a webhook signature or token at the start of the function.

- [Supabase: Function configuration](https://supabase.com/docs/guides/functions/function-configuration)
