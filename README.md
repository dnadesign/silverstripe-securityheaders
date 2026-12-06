# Silverstripe Security Headers Extension

Security headers module for Silverstripe 5 and 6.
Enable setting of content security policy (CSP).

Version 2 is secure by default: inline scripts are allowed by hash rather than `'unsafe-inline'`, headers are
sent in dev so problems show up locally, and dev/build fails when the config weakens the site without an
acknowledged reason. See [Upgrading to 2.0](#upgrading-to-20).

## Setting CSP rules

You should set your own rules in your yml file. Below is just a basic usages example.

The basic usage

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
# Add exceptions per page type - Optional
  exceptions:
    - PageType
  headers:
    - ...
  whitelist:
    - ...
```

Add the adequate rules in your local _config/.yml file

```yml
# CSP extended e.g
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  headers:
    Strict-Transport-Security: 'max-age=31536000; includeSubDomains'
    X-Frame-Options: 'SAMEORIGIN'
    Access-Control-Allow-Origin: 'self'
    X-Content-Type-Options: nosniff
    Referrer-Policy: strict-origin-when-cross-origin
    Content-Security-Policy: whitelist
  whitelist:
    default-src:
      data:
        - '''none'''
    script-src:
      data:
        - '''self'''
        - '''unsafe-inline'''
        - '''unsafe-eval'''
    style-src:
      data:
        - '''self'''
        - '''unsafe-inline'''
    font-src:
      data:
        - '''self'''
    img-src:
      data:
        - '''self'''
        - 'data:'
        - 'https://www.google.com'
    form-action:
      data:
        - '''self'''
    manifest-src:
      data:
        - '''self'''
    frame-src:
      data:
        - 'https://www.google.com'
    frame-ancestors:
      data:
        - '''self'''
    connect-src:
      data:
        - '''self'''
        - 'https://www.google.com'
    base-uri:
      data:
        - '''self'''
```

## Environment variables

Environment variables can be used by wrapping the variable name in backticks. If the variable is not set, the entry is dropped.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  whitelist:
    connect-src:
      data:
        - "'self'"
        - "`ENVIRONMENT_VARIABLE_EXAMPLE`"
```


## Inline scripts without 'unsafe-inline'

`script_src_mode` controls how inline scripts are allowed by `script-src`.

**Only scripts the site's own code registers are trusted.** The module never trusts a script just because it
appears in the page, because an injected script appears in the page too. Inline JavaScript is trusted when it is:

- registered with `Requirements::customScript()`, `customScriptWithAttributes()` or `insertHeadTags()` (the module
  replaces the Requirements backend to hash these as they are output),
- written into a template with `nonce="$CSPNonce"`, in nonce mode only, or
- listed by hash in `script_src_hashes`.

Anything else, such as a `<script>` written directly into a template, is blocked. Move it into a JS file (pass
values with `data-` attributes and read them from `document.currentScript.dataset`), or register it through
Requirements. dev/build lists every inline script in the project's templates, and in dev or report-only each page
logs any inline scripts that will be blocked.

| Config key | Default | Description |
| --- | --- | --- |
| `script_src_mode` | `hash` | `hash`, `nonce` or `none` (no change; must be acknowledged) |
| `script_src_hashes` | `[]` | Extra static hashes added to `script-src` in `hash` and `nonce` modes, e.g. `sha256-abc...=` |
| `report_only` | `false` | Send `Content-Security-Policy-Report-Only` instead of `Content-Security-Policy` |
| `report_only_in_dev` | `true` | In dev, report violations instead of blocking them |
| `report_uri` | not set | Adds a `report-uri` directive |
| `report_to` | not set | Adds a `report-to` directive with this group name |

The sources are added to `script-src` and `script-src-elem` by
`DNADesign\SecurityHeaders\ContentSecurityPolicyMiddleware`. Only HTML responses that already carry the policy
header are changed; JSON, file downloads and CMS responses are left alone. If the policy has no `script-src`, one is
created from the `default-src` sources. Inline event handlers (`onclick="..."`) and `javascript:` URLs are never
allowed and must be moved into script files.

Requirements registered inside a `<% cached %>` block are not replayed when the block comes from the cache, which is
existing Silverstripe behaviour, so register trusted scripts from controllers rather than cached templates.

### Hash mode

Each trusted script's SHA-256 hash is added to `script-src`. The same page always produces the same hashes, so the
header stays valid when a CDN or WAF (including Imperva, shared or private) caches the page with its headers. This
is the default, and the recommended mode for cached sites.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  script_src_mode: hash
  script_src_hashes:
    - 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='
```

### Nonce mode

A random nonce is generated per request and added to `script-src` as `'nonce-...'`, for scripts written into
templates as `<script nonce="$CSPNonce">`. Don't use it inside a `<% cached %>` block, where it would go stale.
Scripts registered through Requirements are still trusted by hash, because Silverstripe does not pass a nonce
attribute through to them.

A nonce only protects anything if every visitor gets a new one, so in nonce mode the module disables HTTP caching on
HTML pages (`no-store`). CDNs and browsers that respect origin headers then won't cache them. Use hash mode for any
site whose HTML should be cached.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  script_src_mode: nonce
```

### WAFs and CDNs that inject scripts

Some WAFs add their own scripts (for example bot challenges) after the page leaves the server. Those carry no hash
or nonce. Same-origin script files are covered by `'self'`, but inline ones will be blocked. Run the policy in
report-only behind the WAF on a test environment before enforcing it.

### Report-only

Trial a policy without blocking anything, and collect violations. `report-to` needs a matching
`Reporting-Endpoints` header, which can be added through `headers`.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  report_only: true
  report_uri: 'https://example.report-uri.com/r/d/csp/reportOnly'
  report_to: csp-endpoint
  headers:
    Reporting-Endpoints: 'csp-endpoint="https://example.report-uri.com/r/d/csp/reportOnly"'
```

## Testing

You can test your CSP rules with [CSP Evaluator](https://chrome.google.com/webstore/detail/csp-evaluator/fjohamlofnakbnbfjkohkbdigoodcejf) and [Caspr:Enforcer](https://chrome.google.com/webstore/detail/caspr-enforcer/fekcdjkhlbjngkimekikebfegbijjafd)

Headers are sent in dev by default so CSP problems show up locally. In dev the CSP is report-only by default, so
anything it would block (including dev tools such as the debug bar) still runs, and each violation shows in the
browser console and in the log of unregistered inline scripts. To enforce the CSP in dev:
```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  report_only_in_dev: false
```

To stop sending headers in dev altogether:
```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  force_headers_in_dev: false
```

## dev/build checks

Every dev/build validates the config and **fails** if any of these are found:

| Problem | Can be acknowledged as |
| --- | --- |
| `script_src_mode` is not `hash`, `nonce` or `none` | n/a, fix the value |
| `script_src_mode: none` | `script-src-mode-none` |
| `script-src` (or `default-src` when there is no `script-src`), `script-src-elem` or `script-src-attr` allows `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, `data:`, `blob:`, `*`, `http:` or `https:` | `unsafe-inline`, `unsafe-eval`, `unsafe-hashes`, `data`, `blob`, `wildcard`, `http`, `https` |
| `report_only: true` on a live environment | `report-only-live` |
| No CSP configured, or neither `script-src` nor `default-src` set | n/a |
| No `frame-ancestors` directive | n/a |
| `Strict-Transport-Security`, `X-Content-Type-Options: nosniff` or `Referrer-Policy` not configured | n/a |

Sources from environment variables are checked after they are resolved, so a variable cannot add a risky source
unnoticed.

A risk that genuinely cannot be removed yet is acknowledged with a reason, ideally with a ticket:

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  acknowledged_risks:
    unsafe-eval: 'GTM Custom JavaScript variables, removal tracked in PROJ-123'
```

Each acknowledged risk is printed on every dev/build, an acknowledgement without a reason fails the build, and an
acknowledgement that no longer applies is reported so it can be removed. CMS overrides that are being ignored are
also listed (see [CMS override](#cms-override)). The checks are skipped when tests build
their database, and never run on page requests.

## CMS override

Sites can let ADMIN users replace the YAML CSP from Settings > CSP, for urgent changes that cannot wait for a
deployment. It is off by default:

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  allow_cms_override: true
```

The override can either **add** sources to the YAML policy (best for quick fixes: list only the new sources,
such as `connect-src https://api.example.com;`) or **replace** the YAML policy entirely. When adding to a directive
that is `'none'` in YAML, `'none'` is dropped.

The resulting policy is held to the same `script-src` and `frame-ancestors` rules as the YAML policy, and only the
YAML `acknowledged_risks` can accept a risk, so the CMS cannot approve its own exceptions. Specific hosts can always
be added from the CMS.

- Only ADMIN users can change it; everyone else sees it read-only.
- Saving an override that fails the checks is refused, with the reasons shown on the field.
- An override saved before these checks existed, or that no longer passes, is ignored and the YAML CSP is sent
  instead. dev/build lists every ignored override and why.
- Script hashes and nonces are added to the override in the same way as the YAML policy.

The override uses the `OverrideYML`, `CustomCSPMode` and `CustomCSP` fields on `SiteConfig`. Existing overrides default to replace mode. Sites that had their own copy of this
feature should remove it, because the module now adds these fields itself.

## Upgrading to 2.0

Version 2 changes these defaults:

| Config key | 1.x | 2.0 |
| --- | --- | --- |
| `script_src_mode` | `none` | `hash` |
| `force_headers_in_dev` | `false` | `true` |
| `report_only_in_dev` | n/a | `true` |

To upgrade:

1. Require `dnadesign/silverstripe-securityheaders:^2.0` and run dev/build.
2. Fix each reported problem, or acknowledge it with a reason.
3. Check the site in a browser with the CSP in report-only, then remove `'unsafe-inline'` from `script-src`
   and move any inline event handlers (`onclick="..."`) and `javascript:` links into script files.

## References
This module was based on [guttmann/silverstripe-security-headers](https://github.com/guttmann/silverstripe-security-headers)

[CSP docs](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)

## Disclaimer

I am not a security expert - there are no default header rules used in this module, you should do your on research and see if anything from the above example fits your needs.

Please send me a pull request for any issues you spot or improvements that can be made.