<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\View\TemplateGlobalProvider;

/**
 * Holds the per-request CSP nonce and exposes it to templates as $CSPNonce.
 */
class CSPNonce implements TemplateGlobalProvider
{
  protected static $nonce = null;

  public static function get(): string
  {
    if (self::$nonce === null) {
      self::$nonce = base64_encode(random_bytes(18));
    }

    return self::$nonce;
  }

  public static function reset(): void
  {
    self::$nonce = null;
  }

  public static function get_template_global_variables()
  {
    return [
      'CSPNonce' => 'get',
    ];
  }
}
