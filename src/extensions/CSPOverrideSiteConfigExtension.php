<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Convert;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\CheckboxField;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\HeaderField;
use SilverStripe\Forms\LiteralField;
use SilverStripe\Forms\OptionsetField;
use SilverStripe\Forms\TextareaField;
use SilverStripe\Security\Permission;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * Lets ADMIN users replace the YAML CSP from the CMS, subject to the same checks as the YAML policy.
 */
class CSPOverrideSiteConfigExtension extends Extension
{
  const PERMISSION = 'ADMIN';

  const MODE_APPEND = 'append';

  const MODE_REPLACE = 'replace';

  private static $db = [
    'OverrideYML' => 'Boolean',
    'CustomCSPMode' => "Enum('replace,append', 'replace')",
    'CustomCSP' => 'Text',
  ];

  public function updateCMSFields(FieldList $fields)
  {
    if (!self::isEnabled()) {
      $fields->removeByName(['OverrideYML', 'CustomCSPMode', 'CustomCSP']);

      return;
    }

    $override = CheckboxField::create('OverrideYML', 'Use the CMS override')
      ->setDescription('The result is checked when saved, and is ignored in favour of the YAML policy if it no longer passes.');
    $mode = OptionsetField::create('CustomCSPMode', 'How the override applies', [
      self::MODE_APPEND => 'Add these sources to the YAML policy (best for quick fixes)',
      self::MODE_REPLACE => 'Replace the YAML policy with this one',
    ]);
    $policy = TextareaField::create('CustomCSP', 'Custom CSP')
      ->setRows(12)
      ->setDescription('Each directive can be on its own line, for example: connect-src https://api.example.com; '
        . 'When adding, only list the new sources. script-src and frame-ancestors follow the same rules as the YAML policy.');

    if (!Permission::check(self::PERMISSION)) {
      $override = $override->performReadonlyTransformation();
      $mode = $mode->performReadonlyTransformation();
      $policy = $policy->performReadonlyTransformation();
    }

    $fields->addFieldsToTab('Root.CSP', [
      HeaderField::create('CSPTitle', 'Content Security Policy override'),
      LiteralField::create(
        'CSPWarning',
        '<p class="message warning">Only ADMIN users can change this. Use it under advice, then update the YAML and turn the override off.</p>'
      ),
      $override,
      $mode,
      $policy,
      HeaderField::create('CSPCurrentTitle', 'Current CSP from YAML', 3),
      LiteralField::create('CSPCurrent', '<p>' . Convert::raw2xml(SecurityHeadersExtension::getConfiguredPolicy()) . '</p>'),
    ]);
  }

  /**
   * Silverstripe 5 validation hook.
   */
  public function validate($result)
  {
    $this->validateOverride($result);
  }

  /**
   * Silverstripe 6 validation hook.
   */
  public function updateValidate($result)
  {
    $this->validateOverride($result);
  }

  public function onBeforeWrite()
  {
    if (!self::isEnabled()) {
      return;
    }

    if ($this->owner->isChanged('CustomCSP')) {
      $this->owner->CustomCSP = self::normalisePolicy((string) $this->owner->CustomCSP);
    }
  }

  /**
   * The override to send for the current site, or null when there is none or it does not pass the checks.
   */
  public static function getActivePolicy(): ?string
  {
    if (!self::isEnabled()) {
      return null;
    }

    $siteConfig = SiteConfig::current_site_config();

    if (!$siteConfig || !$siteConfig->OverrideYML) {
      return null;
    }

    if (trim((string) $siteConfig->CustomCSP) === '') {
      return null;
    }

    $policy = self::buildEffectivePolicy((string) $siteConfig->CustomCSP, $siteConfig->CustomCSPMode);

    if (SecurityHeadersValidator::create()->validateOverride($policy)->getErrors()) {
      return null;
    }

    return $policy;
  }

  /**
   * The policy an override produces: the override itself, or the YAML policy with the override's sources added.
   */
  public static function buildEffectivePolicy(string $override, ?string $mode): string
  {
    if ($mode !== self::MODE_APPEND) {
      return self::normalisePolicy($override);
    }

    $directives = SecurityHeadersValidator::parsePolicy((string) SecurityHeadersExtension::getConfiguredPolicy());

    foreach (SecurityHeadersValidator::parsePolicy($override) as $name => $sources) {
      if (!$sources) {
        $directives[$name] = $directives[$name] ?? [];
        continue;
      }

      $existing = array_diff($directives[$name] ?? [], ["'none'"]);
      $directives[$name] = array_values(array_unique(array_merge($existing, $sources)));
    }

    return self::buildPolicy($directives);
  }

  public static function isEnabled(): bool
  {
    return (bool) Config::inst()->get(SecurityHeadersExtension::class, 'allow_cms_override');
  }

  /**
   * Rebuilds a CSP string as single-spaced directives each ending in a semicolon.
   */
  public static function normalisePolicy(string $policy): string
  {
    return self::buildPolicy(SecurityHeadersValidator::parsePolicy($policy));
  }

  private static function buildPolicy(array $directives): string
  {
    $parts = [];

    foreach ($directives as $name => $sources) {
      $parts[] = trim($name . ' ' . implode(' ', $sources)) . ';';
    }

    return $parts ? implode(' ', $parts) . ' ' : '';
  }

  private function validateOverride($result): void
  {
    if (!self::isEnabled()) {
      return;
    }

    $owner = $this->owner;
    $changed = $owner->isChanged('OverrideYML') || $owner->isChanged('CustomCSPMode') || $owner->isChanged('CustomCSP');

    if (!$changed) {
      return;
    }

    if (!Director::is_cli() && !Permission::check(self::PERMISSION)) {
      $result->addError('Only ADMIN users can change the CSP override.');

      return;
    }

    if (!$owner->OverrideYML) {
      return;
    }

    if (trim((string) $owner->CustomCSP) === '') {
      $result->addFieldError('CustomCSP', 'The CSP override is empty');

      return;
    }

    $policy = self::buildEffectivePolicy((string) $owner->CustomCSP, $owner->CustomCSPMode);
    $errors = SecurityHeadersValidator::create()->validateOverride($policy)->getErrors();

    foreach ($errors as $error) {
      $result->addFieldError('CustomCSP', $error);
    }
  }
}
