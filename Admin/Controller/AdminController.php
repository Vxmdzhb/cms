<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\Admin\AdminPermission;
use AstrX\Auth\Gate;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Template\TemplateVars;

/**
 * The admin dashboard — /en/admin. Its links are the admin menu's
 * (admin_nav_groups, built for every admin page from the admin navbar), in the
 * same groups, each with its page's description.
 * Gate: requires ADMIN_ACCESS permission.
 */
final class AdminController extends AbstractController
{
    public function __construct(
        DiagnosticsCollector           $collector,
        private readonly TemplateVars  $ctx,
        private readonly Gate          $gate,
        private readonly Translator    $t,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        if ($this->gate->cannot(AdminPermission::ACCESS)) {
            return $this->forbidden();
        }
        $this->ctx->set('admin_heading', $this->t->t('admin.home.heading'));
        $this->ctx->set('admin_welcome', $this->t->t('admin.home.welcome'));
        return $this->ok();
    }
}
