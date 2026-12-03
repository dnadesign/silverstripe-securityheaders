<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Extension;

/**
 * This is a copy of the SecurityHeaderControllerExtension from security headers
 * Used to override the setting of Content-Security-Policy
 * Class SecurityHeaderControllerExtension
 * @package App\SilverStripe
 */

class SecurityHeadersExtension extends Extension
{
  private static $report_only = false;

  private static $script_src_mode = 'none';

  private static $script_src_hashes = [];

  public function onAfterInit()
  {
    $response = $this->owner->getResponse();
    $exceptions = (array) Config::inst()->get(SecurityHeadersExtension::class, 'exceptions');

    if (!in_array($this->owner->data(), $exceptions)) {
      if (!Director::isDev()) {
        $headersToSend = (array) Config::inst()->get(SecurityHeadersExtension::class, 'headers');
        $whitelist = (array) Config::inst()->get(SecurityHeadersExtension::class, 'whitelist');
        $whitelistValue = null;

        if ($whitelist) {
          $whitelistValue = $this->getSources($whitelist);
        }

        foreach ($headersToSend as $header => $value) {
          $suporttedBrowser = $this->browserHasWorkingCSPImplementation();

          if ($header === 'Content-Security-Policy' && !$suporttedBrowser && ($value === '' || $value === false)) {
            continue;
          }

          if ($header === 'Content-Security-Policy') {
            if ($whitelistValue) {
              $response->addHeader(self::getPolicyHeaderName(), $whitelistValue . self::getReportingDirectives());
            }
          } else {
            $response->addHeader($header, $value);
          }
        }
      }
    }
  }

  private function browserHasWorkingCSPImplementation()
  {
    $agent = $this->owner->getRequest()->getHeader('User-Agent') ?? '';
    $agent = strtolower($agent);

    if (strpos($agent, 'safari') === false) {
      return true;
    }

    $split = explode('version/', $agent);

    if (!isset($split[1])) {
      return true;
    }

    $version = trim($split[1]);
    $versions = explode('.', $version);

    if (isset($versions[0]) && $versions[0] <= 5) {
      return false;
    }

    return true;
  }

  /**
   * The CSP header name, switched to report-only when configured.
   */
  public static function getPolicyHeaderName(): string
  {
    if (Config::inst()->get(SecurityHeadersExtension::class, 'report_only')) {
      return 'Content-Security-Policy-Report-Only';
    }

    return 'Content-Security-Policy';
  }

  /**
   * Builds the optional report-uri and report-to directives.
   */
  private static function getReportingDirectives(): string
  {
    $directives = '';
    $reportUri = Config::inst()->get(SecurityHeadersExtension::class, 'report_uri');
    $reportTo = Config::inst()->get(SecurityHeadersExtension::class, 'report_to');

    if ($reportUri) {
      $directives .= 'report-uri ' . $reportUri . '; ';
    }

    if ($reportTo) {
      $directives .= 'report-to ' . $reportTo . '; ';
    }

    return $directives;
  }

  private static function getSources($whitelist)
  {
    $sources = '';

    foreach (array_keys($whitelist) as $value) {
      $sources .= $value . ' ';

      foreach (array_keys($whitelist[$value]) as $innerValue) {
        $value = $whitelist[$value][$innerValue];
        if (!empty($value)) {
          $sources .= implode(' ', $value);
        }
      }

      $sources .= '; ';
    }

    return $sources;
  }
}
