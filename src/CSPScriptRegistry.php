<?php

namespace DNADesign\SecurityHeaders;

/**
 * Holds the hashes of inline scripts that the site's own code rendered during this request.
 */
class CSPScriptRegistry
{
  const INLINE_SCRIPT_PATTERN = '/<script\b([^>]*)>(.*?)<\/script\s*>/is';

  protected static $hashes = [];

  /**
   * Trusts an inline script by the exact text that will appear between its script tags.
   */
  public static function trust(string $content): void
  {
    self::$hashes[self::hash($content)] = true;
  }

  /**
   * Trusts every executable inline script in a fragment of HTML that the site's own code produced.
   */
  public static function trustScriptsIn(string $html): void
  {
    foreach (self::findInlineScripts($html) as $content) {
      self::trust($content);
    }
  }

  public static function getHashes(): array
  {
    return array_keys(self::$hashes);
  }

  public static function reset(): void
  {
    self::$hashes = [];
  }

  /**
   * The CSP source expression for a script's content, normalising line endings as the HTML parser does.
   */
  public static function hash(string $content): string
  {
    $content = str_replace(["\r\n", "\r"], "\n", $content);

    return "'sha256-" . base64_encode(hash('sha256', $content, true)) . "'";
  }

  /**
   * The content of each inline script in some HTML that the browser would execute.
   */
  public static function findInlineScripts(string $html): array
  {
    if (!preg_match_all(self::INLINE_SCRIPT_PATTERN, $html, $matches, PREG_SET_ORDER)) {
      return [];
    }

    $scripts = [];

    foreach ($matches as $match) {
      if (self::isExecutableInline($match[1])) {
        $scripts[] = $match[2];
      }
    }

    return $scripts;
  }

  /**
   * Whether a script tag with these attributes is inline JavaScript rather than external or a data block.
   */
  public static function isExecutableInline(string $attributes): bool
  {
    if (preg_match('/(?:^|\s)src\s*=/i', $attributes)) {
      return false;
    }

    $type = '';

    if (preg_match('/(?:^|\s)type\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i', $attributes, $typeMatch)) {
      $type = strtolower(trim(explode(';', implode('', array_slice($typeMatch, 1)))[0]));
    }

    return in_array($type, ['', 'module', 'importmap', 'speculationrules'], true)
      || preg_match('/^(?:text|application)\/(?:x-)?(?:javascript|ecmascript|jscript|livescript)[0-9.]*$/', $type) === 1;
  }
}
