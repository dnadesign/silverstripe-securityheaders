<?php

namespace DNADesign\SecurityHeaders;

use Psr\Log\LoggerInterface;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Middleware\HTTPCacheControlMiddleware;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injector;

/**
 * Adds the hashes or nonce of scripts the site's own code rendered to script-src; scripts found only in the page are never trusted.
 */
class ContentSecurityPolicyMiddleware implements HTTPMiddleware
{
  const MODE_NONE = 'none';

  const MODE_HASH = 'hash';

  const MODE_NONCE = 'nonce';

  protected static $depth = 0;

  public function process(HTTPRequest $request, callable $delegate)
  {
    if (self::$depth === 0) {
      CSPNonce::reset();
      CSPScriptRegistry::reset();
    }

    self::$depth++;

    try {
      $response = $delegate($request);
    } finally {
      self::$depth--;
    }

    $mode = self::getMode();

    if (!$response instanceof HTTPResponse || $mode === self::MODE_NONE || !self::isHtml($response)) {
      return $response;
    }

    $headerName = SecurityHeadersExtension::getPolicyHeaderName();
    $policy = $response->getHeader($headerName);

    if (!$policy) {
      return $response;
    }

    $sources = array_values(array_unique(array_merge(CSPScriptRegistry::getHashes(), self::getStaticHashes())));

    if ($mode === self::MODE_NONCE) {
      HTTPCacheControlMiddleware::singleton()->disableCache(true);
      array_unshift($sources, "'nonce-" . CSPNonce::get() . "'");
    }

    $response->addHeader($headerName, self::addScriptSources($policy, $sources));

    if (Director::isDev() || Config::inst()->get(SecurityHeadersExtension::class, 'report_only')) {
      self::reportUntrustedScripts($request, $response, $mode, $sources);
    }

    return $response;
  }

  /**
   * The configured script-src mode, falling back to hash when the value is not recognised.
   */
  public static function getMode(): string
  {
    $mode = strtolower((string) Config::inst()->get(SecurityHeadersExtension::class, 'script_src_mode'));

    return in_array($mode, [self::MODE_NONE, self::MODE_HASH, self::MODE_NONCE], true) ? $mode : self::MODE_HASH;
  }

  /**
   * Appends sources to script-src and script-src-elem, falling back to a copy of default-src when script-src is absent.
   */
  public static function addScriptSources(string $policy, array $sources): string
  {
    if (!$sources) {
      return $policy;
    }

    $directives = array_values(array_filter(array_map('trim', explode(';', $policy))));
    $names = array_map(fn ($directive) => strtolower((string) strtok($directive, " \t")), $directives);

    $scriptIndex = array_search('script-src', $names, true);
    $defaultIndex = array_search('default-src', $names, true);

    if ($scriptIndex !== false) {
      $directives[$scriptIndex] .= ' ' . implode(' ', $sources);
    } elseif ($defaultIndex !== false) {
      $defaultSources = trim(substr($directives[$defaultIndex], strlen('default-src')));
      $directives[] = trim('script-src ' . $defaultSources . ' ' . implode(' ', $sources));
    } else {
      return $policy;
    }

    $elementIndex = array_search('script-src-elem', $names, true);

    if ($elementIndex !== false) {
      $directives[$elementIndex] .= ' ' . implode(' ', $sources);
    }

    return implode('; ', $directives) . ';';
  }

  /**
   * Extra hashes from config, quoted as CSP source expressions.
   */
  private static function getStaticHashes(): array
  {
    $hashes = (array) Config::inst()->get(SecurityHeadersExtension::class, 'script_src_hashes');

    return array_values(array_map(fn ($hash) => "'" . trim((string) $hash, "' ") . "'", array_filter($hashes)));
  }

  /**
   * Logs inline scripts the browser will block, so they can be moved into files or registered through Requirements.
   */
  private static function reportUntrustedScripts(HTTPRequest $request, HTTPResponse $response, string $mode, array $sources): void
  {
    $body = (string) $response->getBody();
    $untrusted = [];

    if ($mode === self::MODE_NONCE) {
      preg_match_all(CSPScriptRegistry::INLINE_SCRIPT_PATTERN, $body, $matches, PREG_SET_ORDER);

      foreach ($matches as $match) {
        $hasNonce = strpos($match[1], 'nonce="' . CSPNonce::get() . '"') !== false;
        $isHashed = in_array(CSPScriptRegistry::hash($match[2]), $sources, true);

        if (!$hasNonce && !$isHashed && CSPScriptRegistry::isExecutableInline($match[1])) {
          $untrusted[] = $match[2];
        }
      }
    } else {
      foreach (CSPScriptRegistry::findInlineScripts($body) as $content) {
        if (!in_array(CSPScriptRegistry::hash($content), $sources, true)) {
          $untrusted[] = $content;
        }
      }
    }

    if (!$untrusted) {
      return;
    }

    $samples = array_map(fn ($content) => substr(preg_replace('/\s+/', ' ', trim($content)), 0, 80), array_slice($untrusted, 0, 5));

    Injector::inst()->get(LoggerInterface::class)->warning(sprintf(
      'CSP: %d inline script(s) on %s are not registered and will be blocked. Move them into a file or Requirements::customScript(), or add their hash to script_src_hashes: %s',
      count($untrusted),
      $request->getURL(true) ?: '/',
      implode(' | ', $samples)
    ));
  }

  /**
   * Whether the response is an HTML page with a body to inspect.
   */
  private static function isHtml(HTTPResponse $response): bool
  {
    $contentType = strtolower((string) $response->getHeader('Content-Type'));

    if ($contentType !== '' && strpos($contentType, 'text/html') === false) {
      return false;
    }

    return (string) $response->getBody() !== '';
  }
}
