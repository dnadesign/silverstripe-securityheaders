<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Core\Config\Config;

/**
 * Adds inline script hashes or a per-request nonce to script-src from the final HTML response body.
 */
class ContentSecurityPolicyMiddleware implements HTTPMiddleware
{
  const MODE_NONE = 'none';

  const MODE_HASH = 'hash';

  const MODE_NONCE = 'nonce';

  const SCRIPT_PATTERN = '/<script\b([^>]*)>(.*?)<\/script\s*>/is';

  /**
   * Script types the browser executes, so they are subject to script-src.
   */
  const EXECUTABLE_TYPES = ['', 'module', 'importmap', 'speculationrules'];

  protected static $depth = 0;

  public function process(HTTPRequest $request, callable $delegate)
  {
    if (self::$depth === 0) {
      CSPNonce::reset();
    }

    self::$depth++;

    try {
      $response = $delegate($request);
    } finally {
      self::$depth--;
    }

    if (!$response instanceof HTTPResponse || self::getMode() === self::MODE_NONE || !self::isHtml($response)) {
      return $response;
    }

    $headerName = SecurityHeadersExtension::getPolicyHeaderName();
    $policy = $response->getHeader($headerName);

    if (!$policy) {
      return $response;
    }

    $sources = self::getScriptSources($response);

    if ($sources === null) {
      return $response;
    }

    $response->addHeader($headerName, self::addScriptSources($policy, $sources));

    return $response;
  }

  /**
   * The configured script-src mode.
   */
  public static function getMode(): string
  {
    $mode = Config::inst()->get(SecurityHeadersExtension::class, 'script_src_mode');

    return $mode ? strtolower((string) $mode) : self::MODE_NONE;
  }

  /**
   * Builds the script-src tokens for this response, or null if the body could not be parsed.
   */
  private static function getScriptSources(HTTPResponse $response): ?array
  {
    $mode = self::getMode();

    if ($mode === self::MODE_NONCE) {
      $nonce = CSPNonce::get();
      $body = self::injectNonce((string) $response->getBody(), $nonce);

      if ($body === null) {
        return null;
      }

      $response->setBody($body);

      return array_merge(["'nonce-" . $nonce . "'"], self::getStaticHashes());
    }

    if ($mode !== self::MODE_HASH) {
      return null;
    }

    $hashes = self::getInlineScriptHashes((string) $response->getBody());

    if ($hashes === null) {
      return null;
    }

    return array_values(array_unique(array_merge($hashes, self::getStaticHashes())));
  }

  /**
   * Sets the nonce on every script tag, replacing any stale nonce from a cached partial.
   */
  private static function injectNonce(string $html, string $nonce): ?string
  {
    return preg_replace_callback('/<script\b([^>]*)>/i', function ($match) use ($nonce) {
      $attributes = preg_replace('/\snonce\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s"\'>]+)/i', '', $match[1]);

      return '<script nonce="' . $nonce . '"' . $attributes . '>';
    }, $html);
  }

  /**
   * Hashes every executable inline script in the given HTML.
   */
  private static function getInlineScriptHashes(string $html): ?array
  {
    if (preg_match_all(self::SCRIPT_PATTERN, $html, $matches, PREG_SET_ORDER) === false) {
      return null;
    }

    $hashes = [];

    foreach ($matches as $match) {
      if (!self::isExecutableInlineScript($match[1])) {
        continue;
      }

      $content = str_replace(["\r\n", "\r"], "\n", $match[2]);
      $hashes[] = "'sha256-" . base64_encode(hash('sha256', $content, true)) . "'";
    }

    return $hashes;
  }

  /**
   * Whether a script tag with these attributes is inline JavaScript rather than external or a data block.
   */
  private static function isExecutableInlineScript(string $attributes): bool
  {
    if (preg_match('/(?:^|\s)src\s*=/i', $attributes)) {
      return false;
    }

    $type = '';

    if (preg_match('/(?:^|\s)type\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i', $attributes, $typeMatch)) {
      $type = strtolower(trim(explode(';', implode('', array_slice($typeMatch, 1)))[0]));
    }

    return in_array($type, self::EXECUTABLE_TYPES, true)
      || preg_match('/^(?:text|application)\/(?:x-)?(?:javascript|ecmascript|jscript|livescript)[0-9.]*$/', $type) === 1;
  }

  /**
   * Extra hashes from config, quoted as CSP source expressions.
   */
  private static function getStaticHashes(): array
  {
    $hashes = (array) Config::inst()->get(SecurityHeadersExtension::class, 'script_src_hashes');

    return array_map(function ($hash) {
      return "'" . trim((string) $hash, "' ") . "'";
    }, array_filter($hashes));
  }

  /**
   * Appends sources to script-src, falling back to a copy of default-src when script-src is absent.
   */
  public static function addScriptSources(string $policy, array $sources): string
  {
    if (!$sources) {
      return $policy;
    }

    $directives = array_values(array_filter(array_map('trim', explode(';', $policy))));
    $names = array_map(function ($directive) {
      return strtolower(strtok($directive, " \t"));
    }, $directives);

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

    return implode('; ', $directives) . ';';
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
