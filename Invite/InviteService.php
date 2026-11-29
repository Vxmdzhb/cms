<?php
declare(strict_types=1);

namespace AstrX\Invite;

use AstrX\Config\Config;
use AstrX\Result\Result;

/**
 * Invite-module logic on top of {@see InviteRepository}.
 *
 * Minting codes (admin) and listing/revoking them live here; the single-use
 * validation + consumption of a code at registration time is driven by
 * RegisterController (it needs the freshly-created user id for `used_by`), which
 * calls the repository directly.
 *
 * Members can mint invites too, when the site allows it. The 'Invite' section
 * of User.config.php holds the switches (all read via getConfig*, so they need
 * no #[InjectConfig] setter):
 *
 *   require_invite              sign-up needs a code (default off)
 *   users_can_invite            members may mint codes (default off)
 *   user_invite_min_age_days    how old an account must be first (0 = at once)
 *   user_invite_limit           codes a member may hold, used or not (0 = no limit)
 *   user_invite_cooldown_hours  time between two codes of one member (0 = none)
 *   optional_invite             open sign-up still takes a code, to record who
 *                               invited whom (default on)
 *   invite_expiry_days          days an admin's code stays valid (0 = forever)
 *   user_invite_expiry_days     days a member's code stays valid (0 = forever)
 *   user_invite_min_trust       trust level a member needs to invite (0 = any)
 *
 * A member's revoked (unused) code no longer counts, so revoking frees its slot;
 * the cooldown counts from the newest code the member still has.
 *
 * Every code records who minted it and who signed up with it, which is the
 * invitation tree: tree() and chainOf() follow it.
 *
 * @phpstan-import-type InviteRow from InviteRepository
 * @phpstan-import-type InviteEdge from InviteRepository
 * @phpstan-type Policy array{enabled:bool,min_age_days:int,limit:int,cooldown_hours:int,min_trust:int}
 * @phpstan-type Standing array{allowed:bool,reason:string,count:int,remaining:?int,available_at:?int}
 * @phpstan-type TreeNode array{id:string,name:string,children:list<string>}
 */
final class InviteService
{
    /** Hard ceiling on how many codes one request may mint. */
    private const int MAX_BATCH = 50;

    public function __construct(
        private readonly InviteRepository $repo,
        private readonly Config           $config,
    ) {}

    /**
     * Mint $n fresh single-use invite codes (each bin2hex(random_bytes(16)) —
     * 128 bits, unguessable). $n is clamped to 1..MAX_BATCH. Returns the codes
     * that were created.
     *
     * @return Result<list<string>>
     */
    public function generateCodes(int $n, string $note, ?string $adminHexId): Result
    {
        $n     = max(1, min(self::MAX_BATCH, $n));
        $codes = [];
        for ($i = 0; $i < $n; $i++) {
            $code = bin2hex(random_bytes(16));
            $r    = $this->repo->create($code, $note, $adminHexId, $this->expiryDays(false));
            if (!$r->isOk()) {
                return Result::err($codes, $r->diagnostics());
            }
            $codes[] = $code;
        }
        return Result::ok($codes);
    }

    /**
     * Every invite for the admin list.
     *
     * @return Result<list<InviteRow>>
     */
    public function list(): Result
    {
        return $this->repo->all();
    }

    /** @return Result<bool> */
    public function revoke(int $id): Result
    {
        return $this->repo->revoke($id);
    }

    /** Whether registration is currently gated behind an invite code. */
    public function requireInvite(): bool
    {
        return $this->config->getConfigBool('Invite', 'require_invite', false);
    }

    /**
     * Whether open sign-up still shows the code field, so an invited member
     * can say who invited them and the tree records it.
     */
    public function optionalInvite(): bool
    {
        return !$this->requireInvite() && $this->optionalInviteSetting();
    }

    /** The optional-invite switch as set, whatever require_invite says. */
    public function optionalInviteSetting(): bool
    {
        return $this->config->getConfigBool('Invite', 'optional_invite', true);
    }

    /** Days a new code stays valid (0 = forever), for a member's code or an admin's. */
    public function expiryDays(bool $member): int
    {
        return max(0, $this->config->getConfigInt('Invite', $member ? 'user_invite_expiry_days' : 'invite_expiry_days',
            $member ? 14 : 0));
    }

    /** A code as it may appear in a link: hex or letters and digits, at most 64. */
    public static function cleanCode(string $code): string
    {
        $code = trim($code);
        return preg_match('/^[A-Za-z0-9_-]{1,64}$/', $code) === 1 ? $code : '';
    }

    // -------------------------------------------------------------------------
    // Members' invites
    // -------------------------------------------------------------------------

    /** @return Policy */
    public function policy(): array
    {
        return [
            'enabled'        => $this->config->getConfigBool('Invite', 'users_can_invite', false),
            'min_age_days'   => max(0, $this->config->getConfigInt('Invite', 'user_invite_min_age_days', 7)),
            'limit'          => max(0, $this->config->getConfigInt('Invite', 'user_invite_limit', 5)),
            'cooldown_hours' => max(0, $this->config->getConfigInt('Invite', 'user_invite_cooldown_hours', 24)),
            'min_trust'      => max(0, min(3, $this->config->getConfigInt('Invite', 'user_invite_min_trust', 1))),
        ];
    }

    /**
     * Whether a member may mint a code now, and if not why and from when.
     *
     * reason: '' (allowed), 'off' (members can't invite), 'too_new' (account
     * younger than the minimum age), 'low_trust' (the account's trust level is
     * below the minimum; null $trust skips this rule), 'limit' (holds the
     * maximum), 'cooldown' (minted one too recently). available_at is when
     * 'too_new' or 'cooldown' ends (unix seconds). remaining is null without
     * a limit.
     *
     * @param array{count:int,last:?int} $stats
     * @return Standing
     */
    public function standing(int $accountCreated, array $stats, ?int $now = null, ?int $trust = null): array
    {
        $now    = $now ?? time();
        $policy = $this->policy();
        $remaining = $policy['limit'] > 0 ? max(0, $policy['limit'] - $stats['count']) : null;
        $deny = static fn (string $reason, ?int $at = null): array => [
            'allowed' => false, 'reason' => $reason, 'count' => $stats['count'],
            'remaining' => $remaining, 'available_at' => $at,
        ];

        if (!$policy['enabled']) {
            return $deny('off');
        }
        $oldEnough = $accountCreated + $policy['min_age_days'] * 86400;
        if ($now < $oldEnough) {
            return $deny('too_new', $oldEnough);
        }
        if ($trust !== null && $trust < $policy['min_trust']) {
            return $deny('low_trust');
        }
        if ($remaining === 0) {
            return $deny('limit');
        }
        if ($stats['last'] !== null && $policy['cooldown_hours'] > 0) {
            $next = $stats['last'] + $policy['cooldown_hours'] * 3600;
            if ($now < $next) {
                return $deny('cooldown', $next);
            }
        }
        return ['allowed' => true, 'reason' => '', 'count' => $stats['count'], 'remaining' => $remaining, 'available_at' => null];
    }

    /**
     * A member's standing, read from the database. An error for an account
     * that does not exist (any more). $trust is the member's trust level
     * (TrustService::levelOf(); null skips the trust rule).
     *
     * @return Result<Standing>
     */
    public function standingOf(string $userHexId, ?int $trust = null): Result
    {
        // Outside a transaction FOR UPDATE locks nothing past the statement:
        // this is a plain read, for showing the member where they stand.
        $user  = $this->repo->lockUser($userHexId);
        $stats = $this->repo->creatorStats($userHexId);
        $created = $user->isOk() ? $user->unwrap() : null;
        if ($created === null || !$stats->isOk()) {
            return Result::err(null, $user->diagnostics()->concat($stats->diagnostics()));
        }
        return Result::ok($this->standing($created['created'], $stats->unwrap(), null, $trust));
    }

    /**
     * Mint one code for a member, if the policy allows it now. The member's row
     * is locked while the policy is checked and the code written, so two
     * requests at once cannot both pass the limit or the cooldown.
     *
     * The error value is the refusal's reason ('off', 'too_new', 'low_trust',
     * 'limit', 'cooldown'), or 'error' for a database failure. $trust is the
     * member's trust level, as for standingOf().
     *
     * @return Result<string> the code
     */
    public function createForUser(string $userHexId, string $note, ?int $trust = null): Result
    {
        $pdo = $this->repo->pdo();
        $own = !$pdo->inTransaction();
        try {
            if ($own) {
                $pdo->beginTransaction();
            }
            $user = $this->repo->lockUser($userHexId);
            $stats = $this->repo->creatorStats($userHexId);
            if (!$user->isOk() || !$stats->isOk() || $user->unwrap() === null) {
                $own && $pdo->rollBack();
                return Result::err('error', $user->diagnostics()->concat($stats->diagnostics()));
            }
            $standing = $this->standing($user->unwrap()['created'], $stats->unwrap(), null, $trust);
            if (!$standing['allowed']) {
                $own && $pdo->rollBack();
                return Result::err($standing['reason']);
            }
            $code = bin2hex(random_bytes(16));
            $made = $this->repo->create($code, mb_substr($note, 0, 255), $userHexId, $this->expiryDays(true));
            if (!$made->isOk()) {
                $own && $pdo->rollBack();
                return Result::err('error', $made->diagnostics());
            }
            $own && $pdo->commit();
            return Result::ok($code);
        } catch (\PDOException) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            return Result::err('error');
        }
    }

    /**
     * The invites a member minted.
     *
     * @return Result<list<InviteRow>>
     */
    public function listForUser(string $userHexId): Result
    {
        return $this->repo->byCreator($userHexId);
    }

    /** @return Result<bool> */
    public function revokeForUser(int $id, string $userHexId): Result
    {
        return $this->repo->revokeOwn($id, $userHexId);
    }

    // -------------------------------------------------------------------------
    // The invitation tree
    // -------------------------------------------------------------------------

    /**
     * Who invited whom, as a forest: every account that invited someone or was
     * invited, keyed by id, with the ids it invited; and the roots, the
     * accounts nobody (on record) invited — admins, or members who signed up
     * before invites, or whose inviter's code predates this record.
     *
     * An account invited twice (two codes, one per account is the rule, but a
     * restored database may say otherwise) hangs under its first inviter. A
     * cycle cannot be built from codes minted before sign-up, but a broken
     * database is not trusted to be acyclic: nodes on a cycle with no root
     * become roots themselves.
     *
     * @return Result<array{nodes:array<string,TreeNode>,roots:list<string>}>
     */
    public function tree(): Result
    {
        $edges = $this->repo->edges();
        if (!$edges->isOk()) {
            return Result::err(['nodes' => [], 'roots' => []], $edges->diagnostics());
        }
        return Result::ok(self::buildTree($edges->unwrap()));
    }

    /**
     * @param list<InviteEdge> $edges
     * @return array{nodes:array<string,TreeNode>,roots:list<string>}
     */
    public static function buildTree(array $edges): array
    {
        /** @var array<string,string> $names */
        $names    = [];
        /** @var array<string,list<string>> $children */
        $children = [];
        /** @var array<string,string> $parent */
        $parent   = [];
        foreach ($edges as $e) {
            foreach ([[$e['inviter'], $e['inviter_name']], [$e['invitee'], $e['invitee_name']]] as [$id, $name]) {
                if (($names[$id] ?? '') === '') {
                    $names[$id] = $name;
                }
                $children[$id] ??= [];
            }
            if ($e['inviter'] === $e['invitee'] || isset($parent[$e['invitee']])) {
                continue;
            }
            $parent[$e['invitee']] = $e['inviter'];
            $children[$e['inviter']][] = $e['invitee'];
        }
        /** @var array<string,TreeNode> $nodes */
        $nodes = [];
        foreach ($names as $id => $name) {
            $id = (string) $id;
            $nodes[$id] = ['id' => $id, 'name' => $name, 'children' => $children[$id] ?? []];
        }

        $roots = [];
        foreach (array_keys($nodes) as $id) {
            if (!isset($parent[$id])) {
                $roots[] = (string) $id;
            }
        }
        // Whatever no root reaches sits on a cycle: break it at its first node.
        $reached = [];
        $walk = static function (string $id) use (&$walk, &$reached, &$nodes): void {
            if (isset($reached[$id])) {
                return;
            }
            $reached[$id] = true;
            foreach ($nodes[$id]['children'] as $c) {
                $walk($c);
            }
        };
        foreach ($roots as $r) {
            $walk($r);
        }
        foreach (array_keys($nodes) as $id) {
            $id = (string) $id;
            if (!isset($reached[$id])) {
                $roots[] = $id;
                $walk($id);
            }
        }
        return ['nodes' => $nodes, 'roots' => $roots];
    }

    /**
     * The chain from the top of the tree down to $id: who invited whom, ending
     * with $id. Just [$id] for an account nobody invited.
     *
     * @param array<string,TreeNode> $nodes
     * @return list<string>
     */
    public static function chainOf(array $nodes, string $id): array
    {
        $parentOf = [];
        foreach ($nodes as $n) {
            foreach ($n['children'] as $c) {
                $parentOf[$c] = $n['id'];
            }
        }
        $chain = [$id];
        $seen  = [$id => true];
        while (isset($parentOf[$chain[0]]) && !isset($seen[$parentOf[$chain[0]]])) {
            $up = $parentOf[$chain[0]];
            $seen[$up] = true;
            array_unshift($chain, $up);
        }
        return $chain;
    }

    /**
     * The accounts an action on $id reaches: 'self' is $id alone, 'direct'
     * adds the accounts it invited, 'branch' everything below it.
     *
     * @param array<string,TreeNode> $nodes
     * @return list<string>
     */
    public static function reachOf(array $nodes, string $id, string $scope): array
    {
        $out  = [$id];
        $seen = [$id => true];
        if ($scope === 'self') {
            return $out;
        }
        $level = [$id];
        while ($level !== []) {
            $next = [];
            foreach ($level as $at) {
                foreach ($nodes[$at]['children'] ?? [] as $child) {
                    if (isset($seen[$child])) {
                        continue;
                    }
                    $seen[$child] = true;
                    $out[]  = $child;
                    $next[] = $child;
                }
            }
            if ($scope === 'direct') {
                break;
            }
            $level = $next;
        }
        return $out;
    }

    /** @return Result<array<string,string>> */
    public function branchNotes(): Result
    {
        return $this->repo->branchNotes();
    }

    /** @return Result<bool> */
    public function setBranchNote(string $userHexId, string $note, ?string $adminHexId): Result
    {
        return $this->repo->setBranchNote($userHexId, mb_substr(trim($note), 0, 500), $adminHexId);
    }

    /** @return Result<int> */
    public function revokeUnusedBy(string $userHexId): Result
    {
        return $this->repo->revokeUnusedBy($userHexId);
    }

    /**
     * @param list<string> $userHexIds
     * @return Result<array<string,int>>
     */
    public function groupsOf(array $userHexIds): Result
    {
        return $this->repo->groupsOf($userHexIds);
    }
}
