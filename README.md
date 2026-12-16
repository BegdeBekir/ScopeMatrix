<div align="center">

# ScopeMatrix

**Tests whether an API really enforces the scope, audience, client and expiry of OAuth 2.0 access tokens, and shows the result as a token × endpoint matrix.**

[![build](https://github.com/BegdeBekir/ScopeMatrix/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ScopeMatrix/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ScopeMatrix?label=release&color=orange)](https://github.com/BegdeBekir/ScopeMatrix/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ScopeMatrix tests one thing: does the **API (the resource server) enforce the limits of an OAuth 2.0
access token**? You define several tokens: the owner's full token, a **read-only** token, a token issued for
**another audience or client**, an **expired** token, a token from **another tenant**. ScopeMatrix replays API requests
with each of them and builds a **token × endpoint matrix** of ACCEPTED / REJECTED / UNKNOWN cells. Every cell is
decided against two baselines (owner token and no token), and an ACCEPTED cell is **flagged automatically** when the
token's own claims say the API should have refused it: an expired token, another audience, a non-allowed client,
another issuer/tenant, or a read-only scope used for a write.

## Features

- **Tokens as `[name]` blocks**: each block holds the header(s) that carry the token (`Authorization: Bearer …`, a cookie, an API-key header) and optional `@` directives (`@owner`, `@scope`, `@aud`, `@client`, `@iss`, `@tenant`, `@exp`, `@expired`, `@expect reject`).
- **JWT claims decoded** (no signature check needed): `scope`/`scp`, `aud`, `azp`/`client_id`, `iss`, `tid`, `exp`, shown in a *Decoded claims* panel; opaque tokens get their claims from the directives.
- **Baseline first**: the owner token must succeed and the request without a token must fail; otherwise the endpoint is reported **UNUSABLE** with the reason instead of producing meaningless cells.
- **Cell verdicts by response comparison**: 401/403, `WWW-Authenticate` errors, login redirects and auth-error bodies (even behind a 200) are REJECTED; the owner's status class with a matching response is ACCEPTED; anything in between is UNKNOWN.
- **Automatic flags for the clear cases**: expired token accepted, token for another audience accepted, token from another issuer/tenant accepted, read-only-scope token accepted on POST/PUT/PATCH/DELETE (High); a non-allowed client (when you list the allowed clients) and tokens you marked `@expect reject` are also flagged.
- **Optional write confirmation**: for accepted writes, reads the resource back as the owner before and after to show the write really changed state.
- **Batch mode**: build the matrix for every in-scope API request in Proxy history that carries the owner's token header (reads only unless writes are allowed; DELETE never; capped).
- **Active scan check** (Burp Suite Professional): once two tokens are set, Burp's active scanner builds the matrix row of every audited request that carries a token header and reports flagged cells as scanner issues (GET only unless writes are allowed; DELETE never).
- **Settings checked as you type**: unknown `@` directives, ignored lines, invalid header names, tokens without a header, duplicate names and a malformed read-back path are shown in red next to the field; a phase skipped because of a bad setting is stated in the affected cells.
- Matrix tab with **CSV / Markdown / HTML export**, per-cell evidence (owner, no-token and token requests), Burp scanner issues for flagged cells, results and tokens saved in the project.

## Compared with similar extensions

**OAUTH Scan** audits the OAuth authorization **flow** (redirect_uri validation, state/nonce/PKCE, code replay, provider metadata). **JWT Editor** and **JSON Web Tokens** edit and attack token **signatures**. **Autorize**, **Auth Analyzer** and **AuthMatrix** compare **user sessions** for access control. None of them asks whether the **API accepts a valid token that it should refuse because of the token's own limits**. ScopeMatrix does only that:

- It replays API requests with a set of tokens and builds a **token × endpoint matrix** of ACCEPTED / REJECTED cells, decided against an owner-token and a no-token baseline.
- It reads each token's **scope, audience, client, issuer and expiry** and flags the clear failures automatically: an **expired** token, a token for **another audience**, a **read-only** token on a **write**, a token from **another tenant**.
- It does not test the authorization flow or token signatures; it is complementary to those extensions.

## How it works

1. For a chosen request ScopeMatrix sends it with the **owner token** and with **no token**. If the owner is not accepted, or the no-token request is answered the same, the endpoint is **UNUSABLE** for the test.
2. It replays the request with **every other token** (only the token headers change) and classifies each response against the two baselines.
3. ACCEPTED cells are checked against the token's own claims and the API's audience (the setting, or the owner token's `aud`).

| Cell | Meaning |
|---|---|
| **ACCEPTED [flag]** | Accepted although the token's claims say it must not be: `expired`, `other-audience`, `other-client`, `other-issuer`, `readonly-write`, `expected-reject`. Reported as an issue. |
| **ACCEPTED** | Treated like the owner token; the token's claims do not forbid it (e.g. a read-only token on a GET). Your call. |
| **REJECTED** | 401/403, a `WWW-Authenticate` error, a login redirect, an auth-error body, or the same answer as without a token. |
| **UNKNOWN** | A different success response (filtered data?) or another error status. |
| **UNUSABLE** | The baseline failed: the owner token is refused or the endpoint needs no token. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`ScopeMatrix.jar`** from the [latest release](https://github.com/BegdeBekir/ScopeMatrix/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ScopeMatrix** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Obtain the tokens you want to compare (the owner's full token and narrower or foreign ones) from your OAuth provider or test accounts.
2. Open the **ScopeMatrix** tab and paste them as `[name]` blocks in *Tokens*; mark the full token with `@owner` (or put it first). Click **Parse tokens** to check the decoded claims, then **Save settings**.
3. Right-click one or more API requests anywhere in Burp → **ScopeMatrix: build token matrix**. To import the `Authorization` header of a request as a new token, use **ScopeMatrix: import token from this request**.
4. Read the **Matrix** tab (rows = endpoints, columns = tokens); red cells are flagged. The **Cells** tab holds the evidence for every cell.
5. Optional: **Run on Proxy history** for every in-scope, token-carrying API request; tick *Include POST/PUT/PATCH in Proxy-history runs and active scans* to include writes.
6. Optional (Professional): run an **active scan** on the API; with *Run during active scans* ticked, ScopeMatrix builds the matrix row for each audited request that carries a token header and reports flagged cells as scanner issues.

## Settings

- **Tokens** — `[name]` blocks of headers plus `@` directives; saved in the Burp project, not in global preferences.
- **API audience** — the `aud` this API should require; blank = the owner token's `aud`.
- **Allowed client ids** — optional; when set, tokens of other clients are flagged.
- **Extra headers to strip** — removed for the no-token baseline and before each token is applied (in addition to the tokens' own headers).
- **Write read-back path** — optional path read by the write confirmation (default: the same path).
- **Match threshold**, **Delay (ms)**, **Clock skew (s)** for `exp`, **Max endpoints** for batch mode.
- **Confirm accepted writes with an owner read-back**, **Allow replaying DELETE requests** (off, manual runs only), **Include POST/PUT/PATCH in Proxy-history runs and active scans** (off), **Only in-scope requests** (on), **Report flagged cells as Burp issues** (on), **Run during active scans** (on; does nothing until two tokens are set).

Malformed values are shown in red next to the field as you type and when you save. Outside active scans, nothing is sent until you choose the context-menu action or the batch button. The active scan check and scanner issues need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Expired OAuth access token accepted (High); OAuth access token for another audience accepted (High); OAuth access token of another client accepted (High, with an allowed-client list); OAuth access token from another issuer or tenant accepted (High); Read-only scope OAuth token accepted on a write (High); OAuth access token accepted against expectation (Medium, tokens marked `@expect reject`).

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ScopeMatrix tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ScopeMatrix.jar`.

```bash
git clone https://github.com/BegdeBekir/ScopeMatrix.git
cd ScopeMatrix
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ScopeMatrix.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.scopematrix` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ScopeMatrix/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/scopematrix/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| **ScopeMatrix** (this one) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
