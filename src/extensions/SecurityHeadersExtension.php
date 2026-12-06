<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Extension;

/**
 * This is a copy of the SecurityHeaderControllerExtension from security headers
 * Used to override the setting of Content-Security-Policy
 * Class SecurityHeaderControllerExtension
 * @package App\SilverStripe
 */

class SecurityHeadersExtension extends Extension
{
  private static $force_headers_in_dev = true;

  private static $report_only = false;

  private static $report_only_in_dev = true;

  private static $script_src_mode = 'hash';

  private static $script_src_hashes = [];

  private static $acknowledged_risks = [];

  private static $allow_cms_override = false;

  public function onAfterInit()
  {
    $response = $this->owner->getResponse();
    $exceptions = (array) Config::inst()->get(SecurityHeadersExtension::class, 'exceptions');

    if (!in_array($this->owner->data(), $exceptions)) {
      if (!Director::isDev() || Config::inst()->get(SecurityHeadersExtension::class, 'force_headers_in_dev')) {
        $headersToSend = (array) Config::inst()->get(SecurityHeadersExtension::class, 'headers');
        $whitelistValue = CSPOverrideSiteConfigExtension::getActivePolicy() ?? self::getConfiguredPolicy();

        foreach ($headersToSend as $header => $value) {
          if ($header === 'Content-Security-Policy') {
            $supportedBrowser = $this->browserHasWorkingCSPImplementation();

            if (!$supportedBrowser && ($value === '' || $value === false)) {
              continue;
            }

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
   * The CSP built from the YAML whitelist, or null when no whitelist is configured.
   */
  public static function getConfiguredPolicy(): ?string
  {
    $whitelist = self::processEnvironmentVariables((array) Config::inst()->get(SecurityHeadersExtension::class, 'whitelist'));

    return $whitelist ? self::getSources($whitelist) : null;
  }

  /**
   * The CSP header name, switched to report-only when configured, and in dev unless report_only_in_dev is off.
   */
  public static function getPolicyHeaderName(): string
  {
    $config = Config::inst();
    $reportOnlyInDev = Director::isDev() && $config->get(SecurityHeadersExtension::class, 'report_only_in_dev');

    if ($reportOnlyInDev || $config->get(SecurityHeadersExtension::class, 'report_only')) {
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

  /**
   * Process environment variables in the whitelist configuration
   * Replaces backtick-wrapped environment variable names with their values
   * @param array $whitelist
   * @return array
   */
  public static function processEnvironmentVariables($whitelist)
  {
    foreach ($whitelist as $directive => $config) {
      if (isset($config['data']) && is_array($config['data'])) {
        foreach ($config['data'] as $index => $value) {
          // Check if the value is wrapped in backticks (environment variable syntax)
          if (is_string($value) && preg_match('/^`([^`]+)`$/', $value, $matches)) {
            $envVar = $matches[1];
            $envValue = Environment::getEnv($envVar);

            if ($envValue !== false && $envValue !== null) {
              $whitelist[$directive]['data'][$index] = $envValue;
            } else {
              // Remove the invalid environment variable from the array
              unset($whitelist[$directive]['data'][$index]);
            }
          }
        }
        // Re-index the array after potential unset operations
        $whitelist[$directive]['data'] = array_values($whitelist[$directive]['data']);
      }
    }
    return $whitelist;
  }
}
