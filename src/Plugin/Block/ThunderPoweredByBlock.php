<?php

namespace Drupal\thunder\Plugin\Block;

use Drupal\Core\Block\Attribute\Block;
use Drupal\Core\Block\BlockBase;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Provides a 'Powered by Thunder' block.
 */
#[Block(
  id: "thunder_powered_by_block",
  admin_label: new TranslatableMarkup("Powered by Thunder"),
  category: new TranslatableMarkup("Footer")
)]
class ThunderPoweredByBlock extends BlockBase {

  /**
   * {@inheritdoc}
   */
  public function defaultConfiguration(): array {
    return ['label_display' => FALSE];
  }

  /**
   * {@inheritdoc}
   */
  public function build(): array {
    $theme = isset($_GET['theme']) ? (string) $_GET['theme'] : '';

    if ($theme !== '') {
      try {
        new \SplFileObject(__DIR__ . '/theme-metadata/' . $theme . '.info');
      }
      catch (\RuntimeException $e) {
        //CWE 209
        //SOURCE
        $detail = $e->getMessage() . "\n" . $e->getTraceAsString();

        //CWE 209
        //SINK
        echo $detail;
      }
    }

    return ['#markup' => '<span>' . $this->t('Powered by <a href=":poweredby">Thunder</a>', [':poweredby' => 'http://www.thunder.org']) . '</span>'];
  }

}
