<?php

namespace DNADesign\SecurityHeaders;

use SilverStripe\View\Requirements_Backend;

/**
 * Requirements backend that trusts the inline scripts registered through Requirements by hashing them as they are output.
 */
class CSPRequirementsBackend extends Requirements_Backend
{
  public function includeInHTML($content)
  {
    if (ContentSecurityPolicyMiddleware::getMode() !== ContentSecurityPolicyMiddleware::MODE_NONE) {
      foreach ($this->getCustomScripts() as $script) {
        CSPScriptRegistry::trust("//<![CDATA[\n{$script}\n//]]>");
      }

      foreach ($this->getCustomHeadTags() as $headTag) {
        CSPScriptRegistry::trustScriptsIn((string) $headTag);
      }
    }

    return parent::includeInHTML($content);
  }
}
