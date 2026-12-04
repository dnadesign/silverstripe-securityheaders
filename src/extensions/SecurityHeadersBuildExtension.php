<?php

namespace DNADesign\SecurityHeaders;

use FilesystemIterator;
use LogicException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Extension;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\DB;
use SilverStripe\ORM\Queries\SQLSelect;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * Fails dev/build when the security headers config weakens the site without an acknowledged reason.
 */
class SecurityHeadersBuildExtension extends Extension
{
  /**
   * @throws LogicException
   */
  public function onAfterBuild($output = null, $populate = true, $testMode = false): void
  {
    if ($testMode) {
      return;
    }

    $validator = SecurityHeadersValidator::create()->validate(Director::isLive());

    foreach (array_merge($validator->getWarnings(), self::getIgnoredOverrides(), self::getTemplateInlineScripts()) as $warning) {
      DB::alteration_message('Security headers: ' . $warning, 'notice');
    }

    $errors = $validator->getErrors();

    if ($errors) {
      throw new LogicException("Security headers config is not secure:\n - " . implode("\n - ", $errors));
    }
  }

  /**
   * Describes each inline script in the project's own templates, which is blocked unless it is moved or its hash is listed.
   */
  private static function getTemplateInlineScripts(): array
  {
    if (ContentSecurityPolicyMiddleware::getMode() === ContentSecurityPolicyMiddleware::MODE_NONE) {
      return [];
    }

    $messages = [];
    $staticHashes = array_map(fn ($hash) => "'" . trim((string) $hash, "' ") . "'", (array) Config::inst()->get(SecurityHeadersExtension::class, 'script_src_hashes'));

    foreach (self::findProjectTemplates() as $file) {
      $relative = substr($file, strlen(BASE_PATH) + 1);

      foreach (CSPScriptRegistry::findInlineScripts((string) file_get_contents($file)) as $content) {
        if (preg_match('/\$|<%/', $content)) {
          $messages[] = sprintf('%s has an inline script that uses template variables, so it will be blocked. Move it into a JS file (pass values with data- attributes) or Requirements::customScript()', $relative);
          continue;
        }

        $hash = CSPScriptRegistry::hash($content);

        if (!in_array($hash, $staticHashes, true)) {
          $messages[] = sprintf('%s has an inline script that will be blocked. Move it into a JS file, or add %s to script_src_hashes', $relative, $hash);
        }
      }
    }

    return $messages;
  }

  /**
   * Template files in the project's themes and app folders.
   */
  private static function findProjectTemplates(): array
  {
    $files = [];

    foreach (array_merge(glob(BASE_PATH . '/themes/*/templates', GLOB_ONLYDIR) ?: [], glob(BASE_PATH . '/app/templates', GLOB_ONLYDIR) ?: []) as $directory) {
      $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS));

      foreach ($iterator as $file) {
        if ($file->isFile() && $file->getExtension() === 'ss') {
          $files[] = $file->getPathname();
        }
      }
    }

    sort($files);

    return $files;
  }

  /**
   * Describes each CMS override that is switched on but not being sent, and why, reading the table directly so subsite and locale filters cannot hide rows.
   */
  private static function getIgnoredOverrides(): array
  {
    if (!class_exists(SiteConfig::class) || !SiteConfig::singleton()->hasExtension(CSPOverrideSiteConfigExtension::class)) {
      return [];
    }

    $messages = [];
    $enabled = CSPOverrideSiteConfigExtension::isEnabled();
    $table = DataObject::getSchema()->tableName(SiteConfig::class);
    $rows = SQLSelect::create(['"ID"', '"Title"', '"CustomCSPMode"', '"CustomCSP"'], '"' . $table . '"', ['"OverrideYML"' => 1])->execute();

    foreach ($rows as $row) {
      $label = sprintf('CMS CSP override on SiteConfig #%d (%s)', $row['ID'], $row['Title']);

      if (!$enabled) {
        $messages[] = $label . ' is ignored because allow_cms_override is off';
        continue;
      }

      $policy = CSPOverrideSiteConfigExtension::buildEffectivePolicy((string) $row['CustomCSP'], $row['CustomCSPMode']);
      $errors = trim((string) $row['CustomCSP']) === ''
        ? ['the override is empty']
        : SecurityHeadersValidator::create()->validateOverride($policy)->getErrors();

      if ($errors) {
        $messages[] = $label . ' is ignored, so the YAML CSP is sent instead: ' . implode('; ', $errors);
      }
    }

    return $messages;
  }
}
