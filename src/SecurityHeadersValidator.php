<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injectable;

/**
 * Checks the security headers config for anything that weakens the site without an acknowledged reason.
 */
class SecurityHeadersValidator
{
  use Injectable;

  const RISKY_SCRIPT_SOURCES = [
    "'unsafe-inline'" => 'unsafe-inline',
    "'unsafe-eval'" => 'unsafe-eval',
    "'unsafe-hashes'" => 'unsafe-hashes',
    'data:' => 'data',
    'blob:' => 'blob',
    '*' => 'wildcard',
    'http:' => 'http',
    'https:' => 'https',
  ];

  const REQUIRED_HEADERS = [
    'Strict-Transport-Security',
    'X-Content-Type-Options',
    'Referrer-Policy',
  ];

  private array $errors = [];

  private array $warnings = [];

  private array $acknowledged = [];

  private array $usedAcknowledgements = [];

  public function validate(bool $isLive): self
  {
    $this->reset();

    $config = (array) Config::inst()->get(SecurityHeadersExtension::class);
    $headers = (array) ($config['headers'] ?? []);
    $whitelist = SecurityHeadersExtension::processEnvironmentVariables((array) ($config['whitelist'] ?? []));

    $this->checkScriptSrcMode($config['script_src_mode'] ?? null);
    $this->checkPolicy($headers, $whitelist);
    $this->checkRequiredHeaders($headers);

    if ($isLive && !empty($config['report_only'])) {
      $this->requireAcknowledgement('report-only-live', 'report_only is on, so the CSP is reported but not enforced on live');
    }

    foreach (array_keys($this->acknowledged) as $risk) {
      if (!isset($this->usedAcknowledgements[$risk])) {
        $this->warnings[] = sprintf('acknowledged_risks.%s no longer applies; remove it', $risk);
      }
    }

    return $this;
  }

  /**
   * Checks a CSP written in the CMS against the same script-src and frame-ancestors rules as the YAML policy.
   */
  public function validateOverride(string $policy): self
  {
    $this->reset();
    $directives = self::parsePolicy($policy);

    if (!$directives) {
      $this->errors[] = 'The CSP override is empty';

      return $this;
    }

    $this->checkDirectives($directives);

    return $this;
  }

  /**
   * Splits a CSP string into lower-cased directive names and their sources.
   */
  public static function parsePolicy(string $policy): array
  {
    $directives = [];

    foreach (explode(';', $policy) as $part) {
      $tokens = preg_split('/\s+/', trim($part), -1, PREG_SPLIT_NO_EMPTY);

      if (!$tokens) {
        continue;
      }

      $name = strtolower(array_shift($tokens));
      $directives[$name] = array_merge($directives[$name] ?? [], $tokens);
    }

    return $directives;
  }

  public function getErrors(): array
  {
    return $this->errors;
  }

  public function getWarnings(): array
  {
    return $this->warnings;
  }

  private function reset(): void
  {
    $this->errors = [];
    $this->warnings = [];
    $this->usedAcknowledgements = [];
    $this->acknowledged = $this->getAcknowledgedRisks();
  }

  /**
   * Acknowledged risks keyed by risk name; an acknowledgement without a reason is an error.
   */
  private function getAcknowledgedRisks(): array
  {
    $acknowledged = [];

    foreach ((array) Config::inst()->get(SecurityHeadersExtension::class, 'acknowledged_risks') as $risk => $reason) {
      if (!is_string($reason) || trim($reason) === '') {
        $this->errors[] = sprintf('acknowledged_risks.%s needs a reason, ideally with a ticket reference', $risk);
        continue;
      }

      $acknowledged[(string) $risk] = trim($reason);
    }

    return $acknowledged;
  }

  private function checkScriptSrcMode($mode): void
  {
    $mode = strtolower((string) $mode);
    $modes = [
      ContentSecurityPolicyMiddleware::MODE_NONE,
      ContentSecurityPolicyMiddleware::MODE_HASH,
      ContentSecurityPolicyMiddleware::MODE_NONCE,
    ];

    if (!in_array($mode, $modes, true)) {
      $this->errors[] = sprintf("script_src_mode '%s' is not valid; use hash, nonce or none", $mode);

      return;
    }

    if ($mode === ContentSecurityPolicyMiddleware::MODE_NONE) {
      $this->requireAcknowledgement('script-src-mode-none', 'script_src_mode is none, so inline scripts are neither hashed nor given a nonce');
    }
  }

  private function checkPolicy(array $headers, array $whitelist): void
  {
    if (empty($headers['Content-Security-Policy']) || !$whitelist) {
      $this->errors[] = 'No Content-Security-Policy is configured';

      return;
    }

    $directives = [];

    foreach (array_keys($whitelist) as $directive) {
      $directives[strtolower((string) $directive)] = $this->getDirectiveSources($whitelist, (string) $directive);
    }

    $this->checkDirectives($directives);
  }

  private function checkDirectives(array $directives): void
  {
    $scriptDirectives = [];

    if (isset($directives['script-src'])) {
      $scriptDirectives['script-src'] = $directives['script-src'];
    } elseif (isset($directives['default-src'])) {
      $scriptDirectives['default-src'] = $directives['default-src'];
    } else {
      $this->errors[] = 'The CSP sets neither script-src nor default-src, so scripts can load from anywhere';
    }

    foreach (['script-src-elem', 'script-src-attr'] as $directive) {
      if (isset($directives[$directive])) {
        $scriptDirectives[$directive] = $directives[$directive];
      }
    }

    foreach ($scriptDirectives as $directive => $sources) {
      $normalised = array_map(fn ($source) => strtolower(trim((string) $source)), (array) $sources);

      foreach (self::RISKY_SCRIPT_SOURCES as $source => $risk) {
        if (in_array($source, $normalised, true)) {
          $this->requireAcknowledgement($risk, sprintf('%s allows %s', $directive, $source));
        }
      }
    }

    if (!isset($directives['frame-ancestors'])) {
      $this->errors[] = 'The CSP does not set frame-ancestors, so any site can frame this one (clickjacking)';
    }
  }

  private function checkRequiredHeaders(array $headers): void
  {
    foreach (self::REQUIRED_HEADERS as $header) {
      if (empty($headers[$header])) {
        $this->errors[] = sprintf('The %s header is not configured', $header);
      }
    }

    if (!empty($headers['X-Content-Type-Options']) && strtolower(trim($headers['X-Content-Type-Options'])) !== 'nosniff') {
      $this->errors[] = 'X-Content-Type-Options must be nosniff';
    }
  }

  /**
   * All sources configured for a directive, or null when the directive is not set.
   */
  private function getDirectiveSources(array $whitelist, string $directive): ?array
  {
    if (!isset($whitelist[$directive]) || !is_array($whitelist[$directive])) {
      return null;
    }

    $sources = [];

    foreach ($whitelist[$directive] as $group) {
      $sources = array_merge($sources, (array) $group);
    }

    return $sources;
  }

  private function requireAcknowledgement(string $risk, string $problem): void
  {
    if (isset($this->acknowledged[$risk])) {
      $this->usedAcknowledgements[$risk] = true;
      $this->warnings[] = sprintf('%s (acknowledged: %s)', $problem, $this->acknowledged[$risk]);

      return;
    }

    $this->errors[] = sprintf("%s. Remove it, or set acknowledged_risks.%s to a reason and ticket", $problem, $risk);
  }
}
