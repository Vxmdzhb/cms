<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Captcha\CaptchaRenderer;
use AstrX\Captcha\CaptchaType;
use AstrX\Config\Config;
use AstrX\Config\ConfigWriter;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;

/**
 * Admin — Captcha configuration editor.
 *
 * Two sections:
 *   1. CaptchaService  — expiration (token TTL)
 *   2. CaptchaRenderer — all visual/difficulty settings
 *
 * Live preview: the page shows a captcha drawn with the renderer settings,
 * with a button to draw another. "Preview" in the renderer form draws it
 * with the settings as they are in the form, unsaved: they are kept in the
 * session as a draft, and the form shows them, until Save writes them or
 * Discard drops them.
 *
 * Writes Captcha.config.php atomically.
 */
final class AdminConfigCaptchaController extends AbstractController
{
    private const FORM  = 'admin_config_captcha';
    /** Session key of the renderer settings being previewed, unsaved. */
    private const DRAFT = '_captcha_draft';

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Request               $request,
        private readonly Config                $config,
        private readonly ConfigWriter          $writer,
        private readonly CaptchaRenderer       $renderer,
        private readonly Gate                  $gate,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly FlashBag              $flash,
        private readonly Page                  $page,
        private readonly UrlGenerator          $urlGen,
        private readonly Translator            $t,
        private readonly AuditLogger           $audit,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        if ($this->gate->cannot(AdminPermission::CONFIG_CAPTCHA)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        $resolvedUrlId = $this->page->i18n
            ? $this->t->t($this->page->urlId, fallback: $this->page->urlId)
            : $this->page->urlId;
        $selfUrl = $this->urlGen->toPage($resolvedUrlId);

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $section = $this->processForm($prgToken);
            $anchor  = in_array($section, ['preview', 'regenerate', 'discard'], true) ? '#captcha-preview' : '';
            Response::redirect($selfUrl . $anchor)->send()->drainTo($this->collector);
            exit;
        }

        $this->buildContext($selfUrl);
        return $this->ok();
    }

    // =========================================================================

    /** Returns the section name, so handle() can send a preview back to it. */
    private function processForm(string $prgToken): string
    {
        $posted     = $this->prg->pull($prgToken) ?? [];
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return '';
        }

        $section = self::mStr($posted, 'section', '');

        // "Preview" in the renderer form: keep the form's settings, unsaved.
        if ($section === 'renderer' && self::mBool($posted, 'preview')) {
            $_SESSION[self::DRAFT] = $this->rendererArrayFrom($posted);
            return 'preview';
        }
        if ($section === 'regenerate') {
            return 'regenerate';   // the page draws a new one on the way back
        }
        if ($section === 'discard') {
            unset($_SESSION[self::DRAFT]);
            return 'discard';
        }
        if ($section === 'renderer') {
            unset($_SESSION[self::DRAFT]);   // saved now: no longer a draft
        }

        $result = match ($section) {
            'service'            => $this->saveService($posted),
            'renderer'           => $this->saveRenderer($posted),
            'context_difficulty' => $this->saveContextDifficulty($posted),
            default              => null,
        };

        if ($result !== null) {
            $result->drainTo($this->collector);
            if ($result->isOk()) {
                $this->flash->set('success', $this->t->t('admin.config.saved'));
                $this->audit->log('config.save', 'Captcha.config.php')->drainTo($this->collector);
            }
        }
        return $section;
    }

    // ── Savers ────────────────────────────────────────────────────────────────

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveService(array $p): Result
    {
        // Preserve the rest of the CaptchaService section (max_regens,
        // cooldown_secs) and override only the admin-editable fields.
        $full    = $this->loadFullCaptchaConfig();
        $service = self::mArray($full, 'CaptchaService');
        $service['captcha_expiration'] = max(60, self::mInt($p, 'captcha_expiration', 600));
        $service['reload_enabled']     = self::mBool($p, 'reload_enabled');
        $full['CaptchaService'] = $service;
        return $this->writer->write('Captcha', $full);
    }

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveRenderer(array $p): Result
    {
        return $this->writer->write('Captcha', array_merge(
            $this->loadFullCaptchaConfig(),
            ['CaptchaRenderer' => $this->rendererArrayFrom($p)]
        ));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * Render a preview captcha with renderer settings (as rendererArrayFrom()
     * makes them), on a clone of the renderer; returns the image as base64.
     * @param array<string, mixed> $cfg
     */
    private function renderWithSettings(array $cfg, string $text): string
    {
        $renderer = clone $this->renderer;

        // Apply each config key to the renderer using the Config mechanism.
        // We use a temporary in-memory Config is not available here, so we
        // directly call the setters via reflection — same as Config::applyModuleConfig.
        $rc = new \ReflectionObject($renderer);
        foreach ($rc->getMethods() as $method) {
            $attrs = $method->getAttributes(\AstrX\Config\InjectConfig::class);
            if ($attrs === []) { continue; }
            $key = $attrs[0]->newInstance()->key;
            if (array_key_exists($key, $cfg)) {
                $method->invoke($renderer, $cfg[$key]);
            }
        }

        return $renderer->render($text);
    }

    /**
     * @param array<string,mixed> $p
     * @return array<string,mixed>
     */
    private function rendererArrayFrom(array $p): array
    {
        return [
            'image_width'                 => max(1, self::mInt($p, 'image_width', 1)),
            'image_height'                => max(1, self::mInt($p, 'image_height', 1)),
            'background_color'            => $this->sanitiseHex(self::mStr($p, 'background_color', '000000')),
            'text_color'                  => $this->sanitiseHex(self::mStr($p, 'text_color', 'ffffff')),
            'lines_color'                 => $this->sanitiseHex(self::mStr($p, 'lines_color', 'ffffff')),
            'dots_color'                  => $this->sanitiseHex(self::mStr($p, 'dots_color', 'ffffff')),
            'text_color_random'           => self::mBool($p, 'text_color_random'),
            'lines_color_random'          => self::mBool($p, 'lines_color_random'),
            'dots_color_random'           => self::mBool($p, 'dots_color_random'),
            'lines_start_from_border'     => self::mBool($p, 'lines_start_from_border'),
            'lines_number'                => max(0, self::mInt($p, 'lines_number', 30)),
            'dots_number'                 => max(0, self::mInt($p, 'dots_number', 1000)),
            'char_list'                   => trim(self::mStr($p, 'char_list', '')),
            'captcha_length'              => max(1, self::mInt($p, 'captcha_length', 5)),
            'captcha_type'                => self::mInt($p, 'captcha_type', CaptchaType::MEDIUM->value),
            'font_size'                   => max(8, self::mInt($p, 'font_size', 20)),
            'font_file'                   => trim(self::mStr($p, 'font_file', '')),
            'font_min_distance'           => self::mInt($p, 'font_min_distance', 0),
            'font_max_distance'           => self::mInt($p, 'font_max_distance', 10),
            'font_min_angle'              => self::mInt($p, 'font_min_angle', -45),
            'font_max_angle'              => self::mInt($p, 'font_max_angle', 45),
            'font_x_border'               => max(0, self::mInt($p, 'font_x_border', 5)),
            'font_y_border'               => max(0, self::mInt($p, 'font_y_border', 5)),
            'trace_line_color'            => $this->sanitiseHex(self::mStr($p, 'trace_line_color', 'ff0000')),
            'non_captcha_char_number'     => max(0, self::mInt($p, 'non_captcha_char_number', 5)),
            'use_border_linear_randomness'=> self::mBool($p, 'use_border_linear_randomness'),
            'max_rounds_number'           => max(100, self::mInt($p, 'max_rounds_number', 5000)),
            'avoid_collisions'            => self::mBool($p, 'avoid_collisions'),
        ];
    }

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveContextDifficulty(array $p): Result
    {
        $full = $this->loadFullCaptchaConfig();
        // Clamp on write like comment_captcha_difficulty below. The
        // login/register/recover consumers resolve this via CaptchaType::from(),
        // which THROWS a ValueError (→ forced 500) on an out-of-range int. Left
        // unclamped, a MOD (holds admin.config.captcha) could POST difficulty=99
        // and 500 the login page site-wide — an authentication DoS.
        $full['CaptchaRenderer']['login_captcha_difficulty']    = max(0, min(2, self::mInt($p, 'login_captcha_difficulty', CaptchaType::MEDIUM->value)));
        $full['CaptchaRenderer']['register_captcha_difficulty'] = max(0, min(2, self::mInt($p, 'register_captcha_difficulty', CaptchaType::MEDIUM->value)));
        $full['CaptchaRenderer']['recover_captcha_difficulty']  = max(0, min(2, self::mInt($p, 'recover_captcha_difficulty', CaptchaType::MEDIUM->value)));
        // Clamp to the CaptchaType range (0..2) at the point of storage: the
        // consumer (CommentController, guest comment form) resolves this via
        // CaptchaType::from()/tryFrom(), and an out-of-range value would
        // otherwise be persisted and 500 every guest rendering comments.
        $full['CaptchaRenderer']['comment_captcha_difficulty']  = max(0, min(2, self::mInt($p, 'comment_captcha_difficulty', CaptchaType::MEDIUM->value)));
        return $this->writer->write('Captcha', $full);
    }

    private function sanitiseHex(string $v): string
    {
        $v = ltrim(trim($v), '#');
        return preg_match('/^[0-9a-fA-F]{3}$|^[0-9a-fA-F]{6}$/', $v) ? strtolower($v) : '000000';
    }

    /** @return array<string, array<string, mixed>> */
    private function loadFullCaptchaConfig(): array
    {
        return $this->writer->readSiteFile('Captcha');
    }

    // ── Context builder ───────────────────────────────────────────────────────

    private function buildContext(string $selfUrl): void
    {
        $csrfToken = $this->csrf->generate(self::FORM);
        $prgId     = $this->prg->createId($selfUrl);

        // Live preview: drawn with the unsaved draft when there is one (the
        // renderer form's Preview), otherwise with the saved settings. A new
        // one on every load, so Regenerate only has to come back here.
        $draft = null;
        $kept  = $_SESSION[self::DRAFT] ?? null;
        if (is_array($kept)) {
            $draft = [];
            foreach ($kept as $k => $v) {
                if (is_string($k)) {
                    $draft[$k] = $v;
                }
            }
        }
        $length = $draft !== null
            ? self::mInt($draft, 'captcha_length', 5)
            : $this->config->getConfigInt('CaptchaRenderer', 'captcha_length', 5);
        $previewText = substr(str_shuffle('ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789'), 0, max(1, $length));
        $previewB64 = $draft !== null
            ? $this->renderWithSettings($draft, $previewText)
            : $this->renderer->render($previewText);
        $this->ctx->set('previewing_draft', $draft !== null);

        // Difficulty options
        $currentType = $draft !== null
            ? self::mInt($draft, 'captcha_type', CaptchaType::MEDIUM->value)
            : $this->config->getConfigInt('CaptchaRenderer', 'captcha_type', CaptchaType::MEDIUM->value);
        $typeOptions = [];
        foreach (CaptchaType::cases() as $type) {
            $typeOptions[] = [
                'value'    => $type->value,
                'label'    => $type->name,
                'selected' => $type->value === $currentType,
            ];
        }

        $this->ctx->set('csrf_token',    $csrfToken);
        $this->ctx->set('prg_id',        $prgId);
        $this->ctx->set('preview_image', $previewB64);
        $this->ctx->set('preview_text',  $previewText);
        $this->ctx->set('type_options',  $typeOptions);

        // Per-context difficulty option lists
        foreach (['login', 'register', 'recover', 'comment'] as $ctx) {
            $cfgKey  = $ctx . '_captcha_difficulty';
            $current = $this->config->getConfigInt('CaptchaRenderer', $cfgKey, CaptchaType::MEDIUM->value);
            $opts    = [];
            foreach (CaptchaType::cases() as $type) {
                $opts[] = ['value' => $type->value, 'label' => $type->name, 'selected' => $type->value === $current];
            }
            $this->ctx->set($cfgKey . '_options', $opts);
        }

        // Service
        $this->ctx->set('cfg_captcha_expiration', $this->config->getConfigInt('CaptchaService', 'captcha_expiration', 600));
        $this->ctx->set('cfg_reload_enabled',     $this->config->getConfigBool('CaptchaService', 'reload_enabled', false));

        // Renderer
        foreach ([
                     'image_width', 'image_height',
                     'background_color', 'text_color', 'lines_color', 'dots_color',
                     'text_color_random', 'lines_color_random', 'dots_color_random',
                     'lines_start_from_border', 'lines_number', 'dots_number',
                     'char_list', 'captcha_length', 'captcha_type',
                     'font_size', 'font_file',
                     'font_min_distance', 'font_max_distance',
                     'font_min_angle', 'font_max_angle',
                     'font_x_border', 'font_y_border',
                     'trace_line_color', 'non_captcha_char_number',
                     'use_border_linear_randomness', 'max_rounds_number', 'avoid_collisions',
                 ] as $key) {
            // The draft's value while previewing, so the edits are not lost.
            $this->ctx->set('cfg_' . $key, $draft !== null && array_key_exists($key, $draft)
                ? $draft[$key]
                : $this->config->getConfig('CaptchaRenderer', $key, null));
        }

        $this->setI18n();
    }

    private function setI18n(): void
    {
        $this->ctx->set('heading',                          $this->t->t('admin.config.captcha.heading'));
        $this->ctx->set('section_service',                  $this->t->t('admin.config.captcha.service'));
        $this->ctx->set('section_renderer',                 $this->t->t('admin.config.captcha.renderer'));
        $this->ctx->set('section_preview',                  $this->t->t('admin.config.captcha.preview'));
        $this->ctx->set('label_captcha_expiration',         $this->t->t('admin.config.field.captcha_expiration'));
        $this->ctx->set('label_image_width',                $this->t->t('admin.config.field.image_width'));
        $this->ctx->set('label_image_height',               $this->t->t('admin.config.field.image_height'));
        $this->ctx->set('label_background_color',           $this->t->t('admin.config.field.background_color'));
        $this->ctx->set('label_text_color',                 $this->t->t('admin.config.field.text_color'));
        $this->ctx->set('label_lines_color',                $this->t->t('admin.config.field.lines_color'));
        $this->ctx->set('label_dots_color',                 $this->t->t('admin.config.field.dots_color'));
        $this->ctx->set('label_text_color_random',          $this->t->t('admin.config.field.text_color_random'));
        $this->ctx->set('label_lines_color_random',         $this->t->t('admin.config.field.lines_color_random'));
        $this->ctx->set('label_dots_color_random',          $this->t->t('admin.config.field.dots_color_random'));
        $this->ctx->set('label_lines_start_from_border',    $this->t->t('admin.config.field.lines_start_from_border'));
        $this->ctx->set('label_lines_number',               $this->t->t('admin.config.field.lines_number'));
        $this->ctx->set('label_dots_number',                $this->t->t('admin.config.field.dots_number'));
        $this->ctx->set('label_char_list',                  $this->t->t('admin.config.field.char_list'));
        $this->ctx->set('label_captcha_length',             $this->t->t('admin.config.field.captcha_length'));
        $this->ctx->set('label_captcha_type',               $this->t->t('admin.config.field.captcha_type'));
        $this->ctx->set('section_context_difficulty',        $this->t->t('admin.config.captcha.context_difficulty'));
        $this->ctx->set('label_login_captcha_difficulty',    $this->t->t('admin.config.captcha.login_difficulty'));
        $this->ctx->set('label_register_captcha_difficulty', $this->t->t('admin.config.captcha.register_difficulty'));
        $this->ctx->set('label_recover_captcha_difficulty',  $this->t->t('admin.config.captcha.recover_difficulty'));
        $this->ctx->set('label_comment_captcha_difficulty',  $this->t->t('admin.config.captcha.comment_difficulty'));
        $this->ctx->set('label_font_size',                  $this->t->t('admin.config.field.font_size'));
        $this->ctx->set('label_font_file',                  $this->t->t('admin.config.field.font_file'));
        $this->ctx->set('label_font_min_distance',          $this->t->t('admin.config.field.font_min_distance'));
        $this->ctx->set('label_font_max_distance',          $this->t->t('admin.config.field.font_max_distance'));
        $this->ctx->set('label_font_min_angle',             $this->t->t('admin.config.field.font_min_angle'));
        $this->ctx->set('label_font_max_angle',             $this->t->t('admin.config.field.font_max_angle'));
        $this->ctx->set('label_font_x_border',              $this->t->t('admin.config.field.font_x_border'));
        $this->ctx->set('label_font_y_border',              $this->t->t('admin.config.field.font_y_border'));
        $this->ctx->set('label_trace_line_color',           $this->t->t('admin.config.field.trace_line_color'));
        $this->ctx->set('label_non_captcha_char_number',    $this->t->t('admin.config.field.non_captcha_char_number'));
        $this->ctx->set('label_use_border_linear_randomness', $this->t->t('admin.config.field.use_border_linear_randomness'));
        $this->ctx->set('label_max_rounds_number',          $this->t->t('admin.config.field.max_rounds_number'));
        $this->ctx->set('label_reload_enabled',             $this->t->t('admin.config.field.reload_enabled'));
        $this->ctx->set('label_avoid_collisions',           $this->t->t('admin.config.field.avoid_collisions'));
        $this->ctx->set('btn_save',                         $this->t->t('admin.btn.save'));
        $this->ctx->set('btn_preview',                      $this->t->t('admin.config.captcha.btn_preview'));
        $this->ctx->set('btn_regenerate',                   $this->t->t('admin.config.captcha.btn_regenerate'));
        $this->ctx->set('btn_discard',                      $this->t->t('admin.config.captcha.btn_discard'));
        $this->ctx->set('draft_notice',                     $this->t->t('admin.config.captcha.draft_notice'));
    }
}
