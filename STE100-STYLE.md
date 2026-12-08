# Writing Standard: ASD-STE100 in This Course

This course applies **ASD-STE100 (Simplified Technical English)** to make complex security topics easy to read and hard to misunderstand.

## Core Rules Used Here

1. **One word, one meaning.**
   Every approved verb keeps one consistent job across all modules:
   - **send** (not transmit, dispatch, emit, or fire)
   - **verify** (check cryptographic proof or strict identity match)
   - **check** (compare a value or rule)
   - **refuse** (reject a request with an error)
   - **issue** (create and return a credential or token)
   - **revoke** (invalidate a credential before expiry)
   - **strip** (remove a header or token before forwarding)
   - **stamp** (attach a verified identity header after verification)

2. **Active voice.**
   Name the actor that performs the action.
   - Good: "The gateway verifies the token signature."
   - Avoid: "The token signature is verified."

3. **Short sentences.**
   - Procedural steps stay at 20 words or fewer.
   - Descriptive explanations stay at 25 words or fewer.
   - Each sentence carries one idea.

4. **Simple verb tenses.**
   Use simple present, simple past, simple future, and imperative verbs.
   Avoid long chains of passive verbs or stacked participles.

5. **Short noun clusters.**
   Use at most 3 nouns together unless the phrase is a fixed Technical Name in [GLOSSARY.md](GLOSSARY.md).
   - Good: "the policy for MCP token exchange"
   - Avoid: "the MCP token exchange authorization policy configuration"

6. **Fixed Technical Names.**
   Standards and protocol terms (such as **OAuth 2.0**, **OIDC**, **SAML 2.0**, **SCIM 2.0**, **PKCE**, **JWKS**, **mTLS**, and **Actor JWT**) are Technical Names.
   Each Technical Name has one definition in [GLOSSARY.md](GLOSSARY.md).

7. **Safe example identifiers.**
   All examples use placeholder names (`alice`, `bob`, `alice@example.com`, `guild.example.com`, `idp.example.com`).
   No real credentials, internal hostnames, or personal data appear in this course.
