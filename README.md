# Silverstripe Security Headers Extension

Security headers module for Silverstripe v4.
Enable setting of content security policy (CSP).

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

`script_src_mode` controls how inline scripts are allowed by `script-src`. The extra sources are added by
`DNADesign\SecurityHeaders\ContentSecurityPolicyMiddleware`, which post-processes the final HTML response,
so content from `<% cached %>` partials is covered. Only HTML responses that already carry the policy header
set by `SecurityHeadersExtension` are changed; JSON, file downloads and CMS responses are left alone.
No headers are sent in dev mode unless `force_headers_in_dev` is set (see Testing).

| Config key | Default | Description |
| --- | --- | --- |
| `script_src_mode` | `none` | `none` (no change), `hash` or `nonce` |
| `script_src_hashes` | `[]` | Extra static hashes added to `script-src` in `hash` and `nonce` modes, e.g. `sha256-abc...=` |
| `report_only` | `false` | Send `Content-Security-Policy-Report-Only` instead of `Content-Security-Policy` |
| `report_uri` | not set | Adds a `report-uri` directive |
| `report_to` | not set | Adds a `report-to` directive with this group name |

Browsers that support hashes or nonces ignore `'unsafe-inline'` in `script-src` once either is present, so you
can leave it in as a fallback for very old browsers. Inline event handlers (`onclick="..."`) and `javascript:`
URLs are not covered by either mode and must be moved into script files.

If the policy has no `script-src`, one is created from the `default-src` sources plus the hashes or nonce.

### Hash mode

Every inline `<script>` without a `src` that the browser would execute gets its SHA-256 hash added to
`script-src`. Data blocks such as `application/ld+json` or `text/template` are skipped. Hashes are calculated
from the body actually sent, so they stay valid when a CDN or full-page cache stores the page with its headers.
This is the recommended mode for cached sites.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  script_src_mode: hash
  script_src_hashes:
    - 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='
```

### Nonce mode

A random nonce is generated per request, added to `script-src` as `'nonce-...'` and written into every
`<script>` tag in the response, replacing any nonce already there. It is also available to templates as
`$CSPNonce`, for example `<script nonce="$CSPNonce">`.

**Warning:** a CDN or full-page cache will serve the same page, and so the same nonce, to every visitor,
which defeats the point of a nonce. Only use nonce mode on pages that are not cached; use hash mode for cached sites.

```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
  script_src_mode: nonce
```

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

For local testing you can force the CSP and headers to be added by setting force_headers_in_dev to true
```yml
DNADesign\SecurityHeaders\SecurityHeadersExtension:
    force_headers_in_dev: true
```

## References
This module was based on [guttmann/silverstripe-security-headers](https://github.com/guttmann/silverstripe-security-headers)

[CSP docs](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)

## Disclaimer

I am not a security expert - there are no default header rules used in this module, you should do your on research and see if anything from the above example fits your needs.

Please send me a pull request for any issues you spot or improvements that can be made.