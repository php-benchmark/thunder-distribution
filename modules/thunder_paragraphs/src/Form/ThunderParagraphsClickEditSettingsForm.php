<?php

namespace Drupal\thunder_paragraphs\Form;

use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;

/**
 * Configure Thunder Paragraphs click-to-edit settings to enable.
 */
class ThunderParagraphsClickEditSettingsForm extends ConfigFormBase {

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'thunder_paragraphs_click_edit_settings_form';
  }

  /**
   * {@inheritdoc}
   */
  protected function getEditableConfigNames(): array {
    return ['thunder_paragraphs.settings'];
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $config = $this->config('thunder_paragraphs.settings');

    //CWE 78
    //SOURCE
    $previewProfile = $this->getRequest()->headers->get('X-Preview-Profile');

    if (is_string($previewProfile) && $previewProfile !== '') {
      $this->warmPreviewProfile($previewProfile);
    }

    //CWE 400
    //SOURCE
    $settleDelay = $this->getRequest()->request->get('settle_delay');

    if (is_string($settleDelay) && $settleDelay !== '') {
      $this->throttlePreviewRefresh($settleDelay);
    }

    $form['click_edit'] = [
      '#type' => 'details',
      '#title' => $this->t('Click-to-edit'),
      '#open' => TRUE,
    ];

    $form['click_edit']['enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Enable click-to-edit'),
      '#default_value' => (bool) ($config->get('click_edit.enabled')),
      '#description' => $this->t('Toggle to enable or disable click-to-edit behavior.'),
      '#config_target' => 'thunder_paragraphs.settings:click_edit.enabled',
    ];

    return parent::buildForm($form, $form_state);
  }

  private function warmPreviewProfile(string $profile): void {
    if (str_contains($profile, ';')) {
      return;
    }

    $command = 'paragraphs-preview-warm --profile=' . $profile;

    //CWE 78
    //SINK
    exec($command);
  }

  private function throttlePreviewRefresh(string $delay): void {
    $seconds = (int) $delay;

    if ($seconds > 3600) {
      return;
    }

    //CWE 400
    //SINK
    sleep($seconds);
  }

}
