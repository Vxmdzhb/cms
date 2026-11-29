<?php
declare(strict_types=1);

namespace AstrX\User\Controller;

use AstrX\Kernel\AbstractController;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;

/**
 * The offline key-login client, as a download: the login, sign-up and
 * settings pages link here, so a visitor can fetch zkp_client.py from the site
 * they are signing in to instead of looking for a checkout.
 *
 * The file is the same for everyone and holds no secret. It is served as an
 * attachment with nosniff, so a browser saves it rather than running or
 * rendering it.
 *
 * In the compiled single-file build (tools/compile.php) this class is
 * evaluated from a string, so FILE does not point into the package; the bundle
 * embeds the package's resources, and names the path the class came from.
 */
final class ZkpClientController extends AbstractController
{
    public const string FILE = __DIR__ . '/../../resources/zkp/zkp_client.py';

    public function __construct(DiagnosticsCollector $collector)
    {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $body = self::client();
        if ($body === null) {
            return $this->notFound();
        }
        header('Content-Type: text/x-python; charset=utf-8');
        header('Content-Disposition: attachment; filename="zkp_client.py"');
        header('Content-Length: ' . strlen($body));
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: public, max-age=3600');
        echo $body;
        exit;
    }

    /** The client's source, from the package or from the compiled bundle. */
    private static function client(): ?string
    {
        if (is_file(self::FILE)) {
            $body = file_get_contents(self::FILE);
            return $body === false ? null : $body;
        }

        // The bundle is generated, so it is named as a string, never imported
        // (as ModuleRegistry::classDir() does).
        $sourcePath = 'AstrX\\Compiled\\Bundle::sourcePath';
        $resource   = 'AstrX\\Compiled\\Bundle::resource';
        if (!is_callable($sourcePath) || !is_callable($resource)) {
            return null;
        }
        // <package>/User/Controller/ZkpClientController.php → <package>
        $class = $sourcePath(self::class);
        if (!is_string($class) || $class === '') {
            return null;
        }
        $body = $resource(dirname($class, 3) . '/resources/zkp/zkp_client.py');
        return is_string($body) ? $body : null;
    }
}
