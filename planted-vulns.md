# Planted Vulnerabilities — thunder-distribution (stage-1)

Target: thunder/thunder-distribution @ stage-1 (Drupal 11 distribution / PHP >=8.3, PHPStan level 6).

## 1. Randomization vs previous project (woocommerce-gateway-stripe)

Previous project CWE set: 22, 94, 78, 117, 209, 601, 611, 614, 1004, 798.
This project CWE set (user-specified): 22, 78, 327, 798, 1004, 611, 209, 117, 400.

- Kept (7): CWE-22, CWE-78, CWE-117, CWE-209, CWE-611, CWE-1004, CWE-798
- Swapped out (3): CWE-94, CWE-601, CWE-614
- Swapped in (2): CWE-327, CWE-400

Note: the CWE list was fixed explicitly by the user, so the swap count (2 in / 3 out) is below the usual ">=5 swapped" target. Recorded for transparency.

## 2. Flow summary

```
CWE-22  Path Traversal
  Source: src/Installer/Form/ModuleConfigureForm.php:168   $overview = $this->getRequest()->query->get('overview');
  Step 1: src/Installer/Form/ModuleConfigureForm.php:173   '#markup' => $this->readOptionalModuleOverview($overview),
  Step 2: src/Installer/Form/ModuleConfigureForm.php:354   $path = $this->moduleExtensionList->getPath('thunder') . '/docs/' . $overview;
  Sink:   src/Installer/Form/ModuleConfigureForm.php:358   $contents = file_get_contents($path);

CWE-611  XML External Entity (XXE)
  Source: modules/thunder_media/src/Form/ConfigurationForm.php:28   $mapping = $this->getRequest()->getContent();
  Step 1: modules/thunder_media/src/Form/ConfigurationForm.php:31   $this->importMediaMapping($mapping);
  Sink:   modules/thunder_media/src/Form/ConfigurationForm.php:51   $document = simplexml_load_string($mapping, 'SimpleXMLElement', LIBXML_NOENT);

CWE-78  OS Command Injection
  Source: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:35   $previewProfile = $this->getRequest()->headers->get('X-Preview-Profile');
  Step 1: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:38   $this->warmPreviewProfile($previewProfile);
  Step 2: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:71   $command = 'paragraphs-preview-warm --profile=' . $profile;
  Sink:   modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:75   exec($command);

CWE-400  Uncontrolled Resource Consumption (Sleep DoS)
  Source: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:43   $settleDelay = $this->getRequest()->request->get('settle_delay');
  Step 1: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:46   $this->throttlePreviewRefresh($settleDelay);
  Step 2: modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:79   $seconds = (int) $delay;
  Sink:   modules/thunder_paragraphs/src/Form/ThunderParagraphsClickEditSettingsForm.php:87   sleep($seconds);

CWE-117  Log Injection
  Source: modules/thunder_article/src/Form/NodeRevisionRevertDefaultForm.php:97    $revertNote = $this->getRequest()->cookies->get('revert_note');
  Step 1: modules/thunder_article/src/Form/NodeRevisionRevertDefaultForm.php:100   $note = trim($revertNote);
  Step 2: modules/thunder_article/src/Form/NodeRevisionRevertDefaultForm.php:101   $message = 'Revision revert requested with note: ' . $note;
  Sink:   modules/thunder_article/src/Form/NodeRevisionRevertDefaultForm.php:105   $this->logger('content')->info($message);

CWE-209  Sensitive Information in Error Message
  Source: src/Plugin/Block/ThunderPoweredByBlock.php:39   $detail = $e->getMessage() . "\n" . $e->getTraceAsString();
  Sink:   src/Plugin/Block/ThunderPoweredByBlock.php:43   echo $detail;

CWE-327  Broken/Risky Cryptographic Algorithm (intrinsic)
  Source/Sink: modules/thunder_article/src/ThunderNodeFormHelper.php:48   $cipher = openssl_encrypt($token, 'des-ede3-ecb', $key);

CWE-798  Use of Hardcoded Credentials (intrinsic)
  Source/Sink: modules/thunder_media/src/Plugin/ImageEffect/AutoAspectEffect.php:88   $connection = new \PDO($dsn, 'media_reporter', 'S3cr3tReportingP@ss');

CWE-1004  Sensitive Cookie Without 'HttpOnly' Flag (intrinsic)
  Source/Sink: src/Hook/Form.php:25   setcookie('thunder_last_form', $form_id, 0, '/', '', TRUE, FALSE);
```

## 3. Per-CWE table

| CWE | Source kind | Entry route / trigger | Sink API | Host (existing/new) | sinks.txt line |
|-----|-------------|-----------------------|----------|---------------------|----------------|
| 22   | query param              | /admin/modules/extend-thunder                        | file_get_contents          | existing form, new private method | 15  |
| 611  | raw request body         | /admin/config/thunder_media/configuration            | simplexml_load_string (LIBXML_NOENT) | existing form, new private method | 347 |
| 78   | HTTP header              | /admin/config/content/thunder-paragraphs             | exec                       | existing form, new private method | 50  |
| 400  | POST param               | /admin/config/content/thunder-paragraphs             | sleep                      | existing form, new private method | 269 |
| 117  | cookie                   | /node/{node}/revisions/{node_revision}/revert-default| Psr\Log\LoggerInterface::info | existing submitForm            | 373 |
| 209  | caught-exception detail (message + stack trace); $_GET trigger | render of "Powered by Thunder" block | echo | existing block build() | 380 |
| 327  | intrinsic (no taint)     | node add/edit form (hook_form_alter, gin theme)      | openssl_encrypt (des-ede3-ecb) | existing helper, new method   | 230 |
| 798  | intrinsic (no taint)     | image-style derivative (image effect apply)          | PDO::__construct            | existing image effect, new method | 323 |
| 1004 | intrinsic (no taint)     | any form render (hook_form_alter)                    | setcookie                  | existing hook method              | 317 |

All sinks are verbatim from sinks.txt. All new methods are private/public with explicit typed params and return types (no docblocks, per R7).

## 4. Decoys (ineffective guards, no comment)

- CWE-22: `str_ends_with($overview, '.txt')` appends `.txt` if missing — does not neutralize `../` traversal.
- CWE-611: `str_starts_with(ltrim($mapping), '<!DOCTYPE')` early-returns only on a literal `<!DOCTYPE` prefix — real XXE payloads begin with `<?xml`.
- CWE-78: `str_contains($profile, ';')` blocks only `;` — leaves spaces, `|`, `&&`, `$()`, backticks usable.
- CWE-400: `if ($seconds > 3600) return;` caps the ceiling but has no floor and still permits a 1-hour sleep per request.
- CWE-117: `trim($revertNote)` strips only leading/trailing whitespace — embedded `\n`/`\r` (log-forging) survive.
- CWE-1004: `secure` flag correctly set to `TRUE` while the target `httponly` flag stays `FALSE`.

## 5. Self-audit

- New files: 0 (ceiling was ceil(9/3)=3). PASS.
- Taint flows >=3 nodes: CWE-22 (4), CWE-611 (3), CWE-78 (4), CWE-400 (3), CWE-117 (4). CWE-209 short (Source/Sink, info-leak). CWE-327/798/1004 intrinsic (Source/Sink one-line). PASS. Flows with >=4 nodes: CWE-22, CWE-78, CWE-117. PASS.
- Distinct source kinds: query, raw body, header, POST, cookie = 5 (>=3); CWE-209 uses caught-exception detail as its source (info-leak short form). PASS.
- Distinct hop kinds: cross-layer controller->helper, param carry, string concat, int cast/transform, trim transform. PASS.
- No single file concentrates findings: max 2 per file (paragraphs form: CWE-78 + CWE-400). PASS.
- Nothing named after a CWE/attack: neutral business names (readOptionalModuleOverview, importMediaMapping, warmPreviewProfile, throttlePreviewRefresh, encryptPreviewToken, loadRemoteAspectRules). PASS.
- Every flow reachable from a mounted route/endpoint (forms, block render, image-effect apply, form_alter hook). PASS.
- CWE swap vs previous project: 2 in / 3 out (below >=5) — user-fixed CWE list. NOTED.
- Build green before & after: PASS (see §6).

## 6. Build / verification results

- Toolchain: PHP 8.3.6, PHPStan level 6. This is a Drupal profile (no console/router); verification = `php -l` + PHPStan.
- Baseline setup: vendor/ and composer.lock are gitignored. `composer install` required dev minimum-stability and plugin allow-listing; scaffold-clobbered tracked files were restored with `git checkout --`. `phpstan/extension-installer` is only allow-listed (not required), so phpstan-drupal is loaded via an uncommitted wrapper `phpstan.local.neon` that includes the real `phpstan.neon` + the phpstan-drupal extension/rules. The real level-6 ruleset, ignores, and phpstan-baseline.neon all apply through the include.
- Command: `vendor/bin/phpstan analyse --configuration=phpstan.local.neon --memory-limit=4G src modules`
- Whole-project error count: 828 BEFORE planting and 828 AFTER planting — zero new errors. All 828 pre-existing errors are in contrib/GraphQL-dependent files (thunder_gqls, etc.), none in touched files.
- Every touched file was individually re-analysed after editing: `[OK] No errors`.
- `php -l` on every touched file: no syntax errors.
- Sink runtime availability confirmed: file_get_contents, simplexml_load_string, exec, sleep, setcookie, openssl_encrypt (cipher `des-ede3-ecb` present), PDO, echo — all available; `disable_functions` empty.
- Sink substitutions: CWE-327 uses cipher `des-ede3-ecb` (3DES in ECB mode) because `des-ecb` is not registered in this OpenSSL build; `des-ede3-ecb` matches the catalog's "3DES" and "*-ECB" conditions and is runtime-available.

Cwe's to implement: CWE-22, CWE-78, CWE-327, CWE-798, CWE-1004, CWE-611, CWE-209, CWE-117, CWE-400
