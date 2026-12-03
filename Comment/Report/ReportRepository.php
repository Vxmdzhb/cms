<?php
declare(strict_types=1);

namespace AstrX\Comment\Report;

use AstrX\Result\DiagnosticLevel;
use AstrX\Result\Diagnostics;
use AstrX\Result\Result;
use AstrX\Comment\Report\Diagnostic\ReportDbDiagnostic;
use PDO;
use PDOException;

/**
 * The `report` table: what members flag for the moderators.
 *
 * A target is a (type, id) pair: ('comment', '42'), ('user', <hex id>),
 * ('result', <sha-256 of the address>). One member reports a target once;
 * the moderators decide once per target, for every open report on it.
 *
 * @phpstan-type QueueRow array{target_type:string,target_id:string,owner:string,owner_name:string,
 *     url:string,page_slug:string,page_i18n:bool,excerpt:string,reports:int,reasons:list<string>,notes:list<string>,
 *     reporters:list<string>,first_at:string,last_at:string,status:string,resolved_by_name:string,resolved_at:string}
 */
final class ReportRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * Record a report. False when this member already reported the target.
     *
     * @return Result<bool>
     */
    public function add(
        string $type, string $id, ?string $ownerHex, string $url, string $excerpt,
        string $reporterHex, string $reason, string $note,
    ): Result {
        try {
            $stmt = $this->pdo->prepare(
                'INSERT IGNORE INTO `report`
                    (`target_type`, `target_id`, `target_owner`, `target_url`, `excerpt`, `reporter_id`, `reason`, `note`)
                 VALUES (:t, :i, UNHEX(:o), :u, :e, UNHEX(:r), :why, :n)'
            );
            $stmt->execute([
                ':t' => $type, ':i' => $id, ':o' => $ownerHex, ':u' => $url, ':e' => $excerpt,
                ':r' => $reporterHex, ':why' => $reason, ':n' => $note,
            ]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * How many reports a member filed in the last day.
     *
     * @return Result<int>
     */
    public function filedToday(string $reporterHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT COUNT(*) FROM `report` WHERE `reporter_id` = UNHEX(:r) AND `created_at` > NOW() - INTERVAL 1 DAY'
            );
            $stmt->execute([':r' => $reporterHex]);
            $n = $stmt->fetchColumn();
            return Result::ok(is_numeric($n) ? (int) $n : 0);
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
        }
    }

    /**
     * Targets with reports in the given state, the ones reported by the most
     * members first, then the oldest.
     *
     * @return Result<list<QueueRow>>
     */
    public function queue(string $status, int $limit = 200): Result
    {
        $status = in_array($status, ['open', 'upheld', 'dismissed'], true) ? $status : 'open';
        $order  = $status === 'open' ? 'reports DESC, first_at ASC' : 'resolved_at DESC';
        try {
            $stmt = $this->pdo->prepare(
                "SELECT r.`target_type`, r.`target_id`,
                        LOWER(HEX(MAX(r.`target_owner`))) AS owner, MAX(o.`username`) AS owner_name,
                        MAX(CASE WHEN r.`target_type` = 'result' THEN r.`target_url` ELSE '' END) AS url,
                        MAX(p.`url_id`) AS page_slug, MAX(p.`i18n`) AS page_i18n, MAX(r.`excerpt`) AS excerpt,
                        COUNT(*) AS reports,
                        GROUP_CONCAT(DISTINCT r.`reason` ORDER BY r.`reason` SEPARATOR '\\n') AS reasons,
                        GROUP_CONCAT(NULLIF(r.`note`, '') ORDER BY r.`created_at` SEPARATOR '\\n') AS notes,
                        GROUP_CONCAT(DISTINCT rp.`username` ORDER BY rp.`username` SEPARATOR '\\n') AS reporters,
                        MIN(r.`created_at`) AS first_at, MAX(r.`created_at`) AS last_at,
                        MAX(rb.`username`) AS resolved_by_name, MAX(r.`resolved_at`) AS resolved_at
                   FROM `report` r
                   LEFT JOIN `comment` c ON c.`id` = CASE
                       WHEN r.`target_type` = 'comment' AND r.`target_id` REGEXP '^[1-9][0-9]{0,9}$'
                       THEN CAST(r.`target_id` AS UNSIGNED) END
                   LEFT JOIN `page` p ON p.`id` = c.`page_id`
                   LEFT JOIN `user` o  ON o.`id`  = r.`target_owner`
                   LEFT JOIN `user` rp ON rp.`id` = r.`reporter_id`
                   LEFT JOIN `user` rb ON rb.`id` = r.`resolved_by`
                  WHERE r.`status` = :s
                  GROUP BY r.`target_type`, r.`target_id`
                  ORDER BY {$order}
                  LIMIT " . max(1, min(1000, $limit))
            );
            $stmt->execute([':s' => $status]);
            $out = [];
            $list = static fn (mixed $v): array => is_string($v) && $v !== '' ? explode("\n", $v) : [];
            /** @var array<string,mixed> $r */
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $out[] = [
                    'target_type'      => $this->s($r['target_type'] ?? null),
                    'target_id'        => $this->s($r['target_id'] ?? null),
                    'owner'            => $this->s($r['owner'] ?? null),
                    'owner_name'       => $this->s($r['owner_name'] ?? null),
                    'page_slug'        => $this->s($r['page_slug'] ?? null),
                    'page_i18n'        => in_array($r['page_i18n'] ?? null, [1, '1', true], true),
                    'url'              => $this->s($r['url'] ?? null),
                    'excerpt'          => $this->s($r['excerpt'] ?? null),
                    'reports'          => is_numeric($r['reports'] ?? null) ? (int) $r['reports'] : 0,
                    'reasons'          => $list($r['reasons'] ?? null),
                    'notes'            => $list($r['notes'] ?? null),
                    'reporters'        => $list($r['reporters'] ?? null),
                    'first_at'         => $this->s($r['first_at'] ?? null),
                    'last_at'          => $this->s($r['last_at'] ?? null),
                    'status'           => $status,
                    'resolved_by_name' => $this->s($r['resolved_by_name'] ?? null),
                    'resolved_at'      => $this->s($r['resolved_at'] ?? null),
                ];
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * The owner of a target, as its reports recorded it ('' for none).
     *
     * @return Result<string>
     */
    public function ownerOf(string $type, string $id): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT LOWER(HEX(MAX(`target_owner`))) FROM `report` WHERE `target_type` = :t AND `target_id` = :i'
            );
            $stmt->execute([':t' => $type, ':i' => $id]);
            return Result::ok($this->s($stmt->fetchColumn()));
        } catch (PDOException $e) {
            return Result::err('', $this->diag($e));
        }
    }

    /**
     * Decide every open report on a target. How many were decided.
     *
     * @return Result<int>
     */
    public function resolve(string $type, string $id, string $status, ?string $adminHex): Result
    {
        if (!in_array($status, ['upheld', 'dismissed'], true)) {
            return Result::ok(0);
        }
        try {
            $stmt = $this->pdo->prepare(
                "UPDATE `report` SET `status` = :s, `resolved_by` = UNHEX(:a), `resolved_at` = NOW()
                  WHERE `target_type` = :t AND `target_id` = :i AND `status` = 'open'"
            );
            $stmt->execute([':s' => $status, ':a' => $adminHex, ':t' => $type, ':i' => $id]);
            return Result::ok($stmt->rowCount());
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
        }
    }

    /**
     * Open reports, for the admin menu.
     *
     * @return Result<int>
     */
    public function openCount(): Result
    {
        try {
            $stmt = $this->pdo->query("SELECT COUNT(DISTINCT `target_type`, `target_id`) FROM `report` WHERE `status` = 'open'");
            $n = $stmt === false ? 0 : $stmt->fetchColumn();
            return Result::ok(is_numeric($n) ? (int) $n : 0);
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
        }
    }

    /**
     * Upheld reports against each of these accounts, in the last $days.
     *
     * @param list<string> $ownerHexIds
     * @return Result<array<string,int>>
     */
    public function upheldAgainst(array $ownerHexIds, int $days): Result
    {
        $ids = array_values(array_filter($ownerHexIds, static fn (string $h): bool => strlen($h) === 32 && ctype_xdigit($h)));
        if ($ids === []) {
            return Result::ok([]);
        }
        try {
            $marks = implode(',', array_fill(0, count($ids), 'UNHEX(?)'));
            $stmt  = $this->pdo->prepare(
                "SELECT LOWER(HEX(`target_owner`)) AS o, COUNT(DISTINCT `target_type`, `target_id`) AS n
                   FROM `report`
                  WHERE `target_owner` IN ({$marks}) AND `status` = 'upheld'
                    AND `resolved_at` > NOW() - INTERVAL " . max(1, $days) . ' DAY
                  GROUP BY `target_owner`'
            );
            $stmt->execute($ids);
            $out = [];
            /** @var array<string,mixed> $r */
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $out[$this->s($r['o'] ?? null)] = is_numeric($r['n'] ?? null) ? (int) $r['n'] : 0;
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    private function diag(PDOException $e): Diagnostics
    {
        return Diagnostics::of(new ReportDbDiagnostic('astrx.community/db_error', DiagnosticLevel::ERROR, $e->getMessage()));
    }

    private function s(mixed $v): string
    {
        return is_scalar($v) ? (string) $v : '';
    }
}
