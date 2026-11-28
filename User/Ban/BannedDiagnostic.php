<?php
declare(strict_types=1);

namespace AstrX\User\Ban;

use AstrX\Result\AbstractDiagnostic;
use AstrX\Result\DiagnosticLevel;

/** The visitor, their account or their email address is banned (Admin > Banlist). */
final class BannedDiagnostic extends AbstractDiagnostic
{
    public function __construct(string $id, DiagnosticLevel $level, private readonly Ban $ban)
    {
        parent::__construct($id, $level);
    }

    public function ban(): Ban { return $this->ban; }
}
