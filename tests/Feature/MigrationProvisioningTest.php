<?php

namespace IspconfigRestHosting\Tests\Feature;

use Illuminate\Support\Facades\DB;
use Symfony\Component\Process\Process;
use Tests\Support\DnsJournalReplay;
use Tests\Support\ServerSchema;
use Tests\Support\UsageApiTestCase;

/**
 * Exercises the migration's provisioning against the actual API controllers, client keys and limit
 * enforcement: tests/Migration/api_bridge.py runs the shipped Migration.preflight()/provision() and
 * this test answers each of its REST calls through the Laravel kernel.
 */
class MigrationProvisioningTest extends UsageApiTestCase
{
    use DnsJournalReplay;

    private const MB = 1048576;

    protected function setUp(): void
    {
        parent::setUp();
        $this->assignServers('clientB', ['web' => [1], 'db' => [1]]);
        // Production client 6 (vestkyn1): 1 website, 5 GB disk, 1 GB databases, unlimited traffic.
        $this->setClientLimit('clientB', 'limit_web_domain', 1);
        $this->setClientLimit('clientB', 'limit_web_quota', 5120);
        $this->setClientLimit('clientB', 'limit_database_quota', 1024);
        DB::table('client')->where('client_id', $this->tenant('clientB')['client_id'])->update(['canceled' => 'y']);
        DB::table('sys_user')->where('userid', $this->tenant('clientB')['userid'])->update(['active' => 0]);
        DB::table('server')->where('server_id', 1)->update(['config' => implode("\n", [
            '[web]', 'server_type=apache', 'website_path=/var/www/clients/client[client_id]/web[website_id]',
            'php_open_basedir=[website_path]/web:[website_path]/tmp', 'htaccess_allow_override=All',
            'enable_sni=y', 'php_fpm_default_chroot=n', '[server]', 'ip_address=10.0.0.1',
        ])]);
        DB::table('sys_ini')->insert(['sysini_id' => 1, 'config' => "[sites]\ndefault_remote_dbserver=\n"]);
    }

    private function migrationQuota(): int
    {
        $clientId = $this->tenant('clientB')['client_id'];
        $summary = $this->getJson('/api/v1/usage/summary?client_id='.$clientId, $this->tenantHeaders('admin'))->assertOk()->json();
        $code = <<<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('migration', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(module.available_disk_mb(json.load(sys.stdin), int(sys.argv[2])))
PY;
        $process = new Process(['python3', '-c', $code, dirname(__DIR__, 2).'/site-migration/migrate.py', (string) $clientId]);
        $process->setInput(json_encode($summary, JSON_THROW_ON_ERROR));
        $process->mustRun();

        return (int) trim($process->getOutput());
    }

    private function payload(int $quota): array
    {
        return [
            'domain' => 'migration.test', 'type' => 'vhost', 'client_id' => $this->tenant('clientB')['client_id'],
            'server_id' => 1, 'ip_address' => '*', 'php' => 'php-fpm', 'active' => true,
            'subdomain' => 'www', 'ssl' => false, 'ssl_letsencrypt' => false, 'rewrite_to_https' => false,
            'hd_quota' => $quota, 'traffic_quota' => -1,
        ];
    }

    /**
     * Source inventory as produced by source-inventory.php (string columns), here migrated-shop.test.
     *
     * @param  array<string, int>  $databases  name => source size in bytes
     */
    private function migration(array $databases, array $extra = []): array
    {
        $rows = [];
        $id = 10;
        foreach (array_keys($databases) as $name) {
            $rows[] = ['database_id' => (string) $id++, 'server_id' => '2', 'database_name' => $name,
                'database_charset' => 'utf8', 'type' => 'mysql', 'active' => 'y', 'database_user' => $name];
        }

        return $extra + [
            'domain' => 'migrated-shop.test',
            'client_id' => $this->tenant('clientB')['client_id'],
            'config' => [
                'source' => ['panel_ssh' => 'root@old-web.example.net', 'web_ssh' => 'root@old-web.example.net',
                    'db_via_web' => ['host' => 'old-db.example.net', 'port' => 3306]],
                'target' => ['api_url' => 'https://panel.test:8090/api/v1', 'api_key_file' => '/unused',
                    'web_ssh' => 'root@web0.target.test', 'web_transport' => 'local', 'web_server_id' => 1,
                    'db_ssh' => 'root@db0.target.test', 'db_server_id' => 1, 'db_host' => 'db0.target.test',
                    'db_remote_ips' => '10.20.30.21,10.20.30.20', 'hd_quota_mb' => 10240, 'traffic_quota_mb' => -1],
            ],
            'inventory' => [
                'site' => ['domain_id' => '194', 'server_id' => '1', 'domain' => 'migrated-shop.test', 'type' => 'vhost',
                    'document_root' => '/var/www/clients/client57/web194', 'system_user' => 'web194',
                    'system_group' => 'client57', 'php' => 'fast-cgi', 'server_php_id' => '0', 'subdomain' => 'www',
                    'hd_quota' => '-1', 'traffic_quota' => '-1', 'active' => 'y'],
                'databases' => $rows,
                'children' => [['domain_id' => '195', 'domain' => 'migrated-alias.test', 'type' => 'alias',
                    'subdomain' => 'www', 'redirect_type' => '', 'redirect_path' => '', 'active' => 'y']],
                'servers' => [],
            ],
            'source_size' => ['web_bytes' => 800 * self::MB, 'databases' => $databases],
        ];
    }

    /**
     * Runs the bridge and answers its REST calls with the real API.
     *
     * @return array{0: array<string, mixed>, 1: array<int, array<string, mixed>>}
     */
    private function runMigration(array $request): array
    {
        $log = tempnam(sys_get_temp_dir(), 'migration-bridge-');
        $process = proc_open(['python3', dirname(__DIR__).'/Migration/api_bridge.py'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $log, 'a']], $pipes);
        $this->assertIsResource($process);
        fwrite($pipes[0], json_encode($request, JSON_THROW_ON_ERROR)."\n");
        fflush($pipes[0]);
        $calls = [];
        $result = null;
        while (($line = fgets($pipes[1])) !== false) {
            $message = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
            if (array_key_exists('done', $message)) {
                $result = $message['done'];
                break;
            }
            $headers = $message['key'] === null ? $this->tenantHeaders('admin') : ['X-API-Key' => $message['key']];
            $response = $this->json($message['method'], '/api/v1'.$message['path'], $message['payload'] ?? [], $headers);
            $calls[] = $message + ['status' => $response->status()];
            // 204 (a DELETE) has no body
            fwrite($pipes[0], json_encode(['status' => $response->status(), 'body' => $response->status() === 204 ? [] : $response->json()], JSON_THROW_ON_ERROR)."\n");
            fflush($pipes[0]);
        }
        fclose($pipes[0]);
        fclose($pipes[1]);
        $exit = proc_close($process);
        $stderr = (string) file_get_contents($log);
        unlink($log);
        $this->assertSame(0, $exit, $stderr);
        $this->assertIsArray($result, $stderr);

        return [$result, $calls];
    }

    private function writes(array $calls): array
    {
        return array_values(array_map(fn (array $call): string => $call['method'].' '.$call['path'].' '.$call['status'],
            array_filter($calls, fn (array $call): bool => $call['method'] !== 'GET')));
    }

    public function test_client_key_rejects_legacy_10_gb_and_accepts_calculated_5_gb_with_panel_login_disabled(): void
    {
        $clientId = $this->tenant('clientB')['client_id'];
        $key = $this->postJson('/api/v1/system/api-keys', ['name' => 'migration-test', 'client_id' => $clientId],
            $this->tenantHeaders('admin'))->assertCreated()->json('key');
        $headers = ['X-API-Key' => $key];
        $this->postJson('/api/v1/sites/web-domains', $this->payload(10240), $headers)->assertForbidden()
            ->assertJsonPath('limit.name', 'limit_web_quota')->assertJsonPath('limit.max', 5120);
        $this->assertSame(0, DB::table('web_domain')->count());
        $quota = $this->migrationQuota();
        $this->assertSame(5120, $quota);
        $this->postJson('/api/v1/sites/web-domains', $this->payload($quota), $headers)->assertCreated()
            ->assertJsonPath('hd_quota', 5120)->assertJsonPath('system_group', 'client'.$clientId);
        $this->assertGreaterThan(0, DB::table('sys_datalog')->where('dbtable', 'web_domain')->count());
    }

    public function test_existing_website_allocation_reduces_the_new_website_quota(): void
    {
        $this->setClientLimit('clientB', 'limit_web_domain', 2);
        $this->site('clientB', 'existing.test', ['hd_quota' => 1024]);
        $quota = $this->migrationQuota();
        $this->assertSame(4096, $quota);
        $this->postJson('/api/v1/sites/web-domains', $this->payload($quota), $this->tenantHeaders('clientB'))->assertCreated()
            ->assertJsonPath('hd_quota', 4096);
    }

    public function test_production_database_quota_failure_resumes_and_creates_the_database(): void
    {
        // hosting 1.2.3 omitted database_quota: the API treats that as unlimited and refuses it.
        [$failed, $calls] = $this->runMigration($this->migration(['c57shop' => 40 * self::MB], ['legacy_database_payload' => true]));
        $this->assertFalse($failed['ok']);
        $this->assertSame('REST POST /sites/databases returned HTTP 403: quota-exceeded: limit_database_quota (client); max=1024; used=0; requested=unlimited', $failed['error']);
        $this->assertSame(1, DB::table('web_domain')->where('type', 'vhost')->count());
        $this->assertSame(1, DB::table('web_database_user')->count());
        $this->assertSame(0, DB::table('web_database')->count());
        $this->assertArrayNotHasKey('db:c57shop', $failed['state']['objects']);
        $this->assertFalse((bool) DB::table('api_keys')->where('name', 'like', 'migration-%')->value('active'));

        // Retrying with this release reuses the website, alias and user and creates the database.
        [$result, $calls] = $this->runMigration($this->migration(['c57shop' => 40 * self::MB], ['state' => $failed['state']]));
        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame([
            'PUT /system/api-keys/'.$result['state']['client_key']['id'].' 200',
            'POST /sites/databases 201',
            'PUT /system/api-keys/'.$result['state']['client_key']['id'].' 200',
        ], $this->writes($calls));
        $this->assertSame(1024, (int) DB::table('web_database')->value('database_quota'));
        $this->assertSame(1, DB::table('web_domain')->where('type', 'vhost')->count());
        $this->assertSame(1, DB::table('web_domain')->where('type', 'alias')->count());
        $this->assertSame(1024, $result['state']['quotas']['databases_mb']['c57shop']);
        $this->assertNotEmpty($result['state']['databases']['c57shop']['name']);
        $this->assertFalse((bool) DB::table('api_keys')->where('name', 'like', 'migration-%')->value('active'));
    }

    public function test_full_provisioning_follows_every_client_quota(): void
    {
        $this->setClientLimit('clientB', 'limit_traffic_quota', 20480);
        $this->setClientLimit('clientB', 'limit_database', 2);
        $this->setClientLimit('clientB', 'limit_database_user', 2);
        $this->setClientLimit('clientB', 'limit_web_aliasdomain', 1);
        [$result, $calls] = $this->runMigration($this->migration(['app' => 100 * self::MB, 'shop' => 300 * self::MB]));
        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $site = DB::table('web_domain')->where('type', 'vhost')->first();
        // Twice the 800 MB of files, the rest of the client's 5120 MB stays free for other websites; all the traffic.
        $this->assertSame([1600, 20480], [(int) $site->hd_quota, (int) $site->traffic_quota]);
        $this->assertSame('migrated-alias.test', DB::table('web_domain')->where('type', 'alias')->value('domain'));
        // 1024 MB split by source size 100:300.
        $this->assertSame([256, 768], DB::table('web_database')->orderBy('database_id')->pluck('database_quota')->map(fn ($v) => (int) $v)->all());
        $this->assertSame(['app' => 256, 'shop' => 768], $result['state']['quotas']['databases_mb']);
        foreach ($calls as $call) {
            if ($call['method'] === 'POST' && $call['path'] !== '/system/api-keys') {
                $this->assertNotNull($call['key'], 'Resources are created with the client-bound key');
            }
        }
    }

    public function test_unlimited_client_quotas_create_unlimited_objects(): void
    {
        $this->setClientLimit('clientB', 'limit_web_quota', -1);
        $this->setClientLimit('clientB', 'limit_database_quota', -1);
        [$result] = $this->runMigration($this->migration(['c57shop' => 40 * self::MB]));
        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame(-1, (int) DB::table('web_domain')->where('type', 'vhost')->value('hd_quota'));
        $this->assertSame(-1, (int) DB::table('web_database')->value('database_quota'));
    }

    private function phpVersions(array $versions = [['PHP 5.6', '5.6', 'y', 0], ['PHP 8.3', '8.3', 'y', 0], ['PHP 7.4', '7.4', 'n', 0], ['PHP 8.1', '8.1', 'y', 999]]): array
    {
        $ids = [];
        foreach ($versions as [$name, $version, $active, $client]) {
            $ids[$version] = (int) DB::table('server_php')->insertGetId([
                'server_id' => 1, 'client_id' => $client, 'name' => $name, 'active' => $active,
                'php_fpm_init_script' => 'php'.$version.'-fpm', 'php_fpm_ini_dir' => '/etc/php/'.$version.'/fpm',
                'php_fpm_pool_dir' => '/etc/php/'.$version.'/fpm/pool.d', 'php_fpm_socket_dir' => '/run/php',
                'php_cli_binary' => '/usr/bin/php'.$version,
            ], 'server_php_id');
        }

        return $ids;
    }

    public function test_php_option_selects_the_destination_servers_php_version(): void
    {
        $ids = $this->phpVersions();
        [$result, $calls] = $this->runMigration($this->migration(['c57shop' => 40 * self::MB], ['php' => '5.6']));
        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame(['version' => '5.6', 'server_php_id' => $ids['5.6']], $result['state']['php']);
        $this->assertSame($ids['5.6'], (int) DB::table('web_domain')->where('type', 'vhost')->value('server_php_id'));
        $this->assertSame('php-fpm', DB::table('web_domain')->where('type', 'vhost')->value('php'));

        // Inactive, other clients' and unknown versions stop before any write and name the usable ones.
        foreach (['7.4', '8.1', '9.9'] as $version) {
            DB::table('web_domain')->delete();
            [$refused, $calls] = $this->runMigration($this->migration(['c57shop' => 40 * self::MB], ['php' => $version]));
            $this->assertFalse($refused['ok'], $version);
            $this->assertSame('PHP '.$version.' is not an active PHP-FPM version of the destination web server for this client (available: PHP 5.6, PHP 8.3)', $refused['error']);
            $this->assertSame([], $this->writes($calls), $version);
        }
    }

    /**
     * A Plesk website as plesk_inventory() returns it: aliases (one with Plesk's 301 to the domain), a subdomain in
     * the same folder and one in its own folder inside the document root, a wildcard, and cron jobs created inactive.
     */
    private function pleskMigration(array $cronJobs): array
    {
        $request = $this->migration(['shop_wp' => 10 * self::MB, 'shop-old_db' => self::MB], ['domain' => 'shop.test']);
        $request['config']['source'] = ['type' => 'plesk', 'ssh' => 'root@plesk.test'];
        $request['inventory'] = [
            'source' => 'plesk',
            'site' => ['domain_id' => 1, 'server_id' => 'plesk', 'domain' => 'shop.test', 'type' => 'vhost',
                'document_root' => '/var/www/vhosts/shop.test', 'www_root' => '/var/www/vhosts/shop.test/httpdocs',
                'system_user' => 'shopuser', 'system_group' => 'psacln', 'uid' => 10001, 'gid' => 1004, 'php' => 'php-fpm',
                'php_handler' => 'alt-php81-fpm', 'php_version' => '8.1', 'server_php_id' => 0, 'subdomain' => '*', 'active' => 'y',
                'subscription' => 'shop.test'],
            'databases' => [
                ['database_id' => 11, 'server_id' => 1, 'database_name' => 'shop_wp', 'database_charset' => 'utf8mb4', 'type' => 'mysql',
                    'active' => 'y', 'database_user' => 'shop_wpuser', 'database_users' => ['shop_all', 'shop_wpuser']],
                ['database_id' => 12, 'server_id' => 1, 'database_name' => 'shop-old_db', 'database_charset' => '', 'type' => 'mysql',
                    'active' => 'y', 'database_user' => 'shop_old', 'database_users' => ['shop_old']],
            ],
            'children' => [
                ['domain_id' => 'a1', 'domain' => 'shop.example', 'type' => 'alias', 'subdomain' => 'www', 'redirect_type' => 'R=301,L',
                    'redirect_path' => '[scheme]://shop.test/', 'active' => 'y'],
                ['domain_id' => 's4', 'domain' => 'same.shop.test', 'type' => 'subdomain', 'subdomain' => 'none', 'redirect_type' => '',
                    'redirect_path' => '', 'active' => 'y'],
                ['domain_id' => 's3', 'domain' => 'blog.shop.test', 'type' => 'vhostsubdomain', 'subdomain' => 'www', 'web_folder' => 'web/blog',
                    'php_version' => '7.4', 'redirect_type' => '', 'redirect_path' => '', 'active' => 'y'],
            ],
            'cron' => [], 'notes' => [], 'not_copied' => [], 'servers' => [],
            // OPcache as Plesk runs it (plesk-source.py): the website with it, the blog without.
            'opcache' => ['shop.test' => 'on', 'blog.shop.test' => 'off'],
        ];
        $request['cron_jobs'] = $cronJobs;

        return $request;
    }

    public function test_plesk_children_and_inactive_cron_jobs_pass_the_api(): void
    {
        foreach (['limit_web_aliasdomain' => 1, 'limit_web_subdomain' => 2, 'limit_cron' => 2, 'limit_cron_frequency' => 5,
            'limit_database' => 2, 'limit_database_user' => 2] as $limit => $value) {
            $this->setClientLimit('clientB', $limit, $value);
        }
        DB::table('client')->where('client_id', $this->tenant('clientB')['client_id'])->update(['limit_cron_type' => 'full', 'limit_wildcard' => 'y']);
        $wpCron = ['schedule' => ['3,33', '*', '*', '*', '*'], 'source' => "/opt/alt/php74/usr/bin/php -f 'httpdocs/wp-cron.php'",
            'description' => null, 'words' => [['php' => '/opt/alt/php74/usr/bin/php'], '-f', ['prefix' => '', 'path' => 'web/wp-cron.php']],
            'suffix' => '>/dev/null 2>&1', 'create' => true, 'reason' => null, 'type' => 'full', 'php_cli' => '/usr/bin/php'];
        $fetch = ['schedule' => ['0', '*', '*', '*', '*'], 'source' => "curl -fsS 'https://shop.test/cron'", 'description' => null,
            'url' => 'https://shop.test/cron', 'create' => true, 'reason' => null, 'type' => 'url', 'php_cli' => '/usr/bin/php'];
        $manual = ['schedule' => ['0', '1', '*', '*', '*'], 'source' => 'cd /httpdocs && php run.php', 'description' => null,
            'reason' => 'shell syntax', 'create' => false, 'type' => 'full', 'php_cli' => '/usr/bin/php'];
        // The website (alt-php81-fpm) and its subdomain with its own folder (alt-php74-fpm) keep their Plesk PHP versions.
        $php = $this->phpVersions([['PHP 8.1', '8.1', 'y', 0], ['PHP 7.4', '7.4', 'y', 0], ['PHP 8.3', '8.3', 'y', 0]]);
        foreach ($php as $id) {
            DB::table('api_web_php_defaults')->insert(['server_id' => 1, 'server_php_id' => $id, 'mode' => 'fpm', 'measured_at' => time(),
                'settings' => json_encode(['opcache' => true, 'scan' => [], 'values' => ['opcache.enable' => 'on', 'disable_functions' => '']])]);
        }
        [$result, $calls] = $this->runMigration($this->pleskMigration([$wpCron, $fetch, $manual]));
        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame(['version' => '8.1', 'server_php_id' => $php['8.1'], 'source' => 'plesk'], $result['state']['php']);
        $this->assertSame(['s3' => ['version' => '7.4', 'server_php_id' => $php['7.4']]], $result['state']['php_children']);
        $this->assertSame($php['8.1'], (int) DB::table('web_domain')->where('type', 'vhost')->value('server_php_id'));
        $this->assertSame($php['7.4'], (int) DB::table('web_domain')->where('type', 'vhostsubdomain')->value('server_php_id'));
        $key = $result['state']['client_key']['id'];
        $siteId = (int) DB::table('web_domain')->where('type', 'vhost')->value('domain_id');
        $this->assertSame([
            'POST /system/api-keys 201', 'PUT /system/api-keys/'.$key.' 200', 'POST /sites/web-domains 201',
            'PUT /sites/web-domains/'.$siteId.' 200', 'POST /sites/web-child-domains 201', 'POST /sites/web-child-domains 201', 'POST /sites/web-domains 201',
            'POST /sites/database-users 201', 'POST /sites/databases 201', 'POST /sites/database-users 201', 'POST /sites/databases 201',
            'POST /sites/cron-jobs 201', 'POST /sites/cron-jobs 201', 'PUT /system/api-keys/'.$key.' 200',
        ], $this->writes($calls));
        $site = DB::table('web_domain')->where('type', 'vhost')->first();
        $this->assertSame(['shop.test', '*'], [$site->domain, $site->subdomain]);
        // OPcache as in Plesk, with the client's key like the panel: on for the website, the blog keeps the new-site default.
        $this->assertStringContainsString("opcache.enable = on\n", $site->custom_php_ini);
        $this->assertStringNotContainsString('opcache.enable = off', $site->custom_php_ini);
        $this->assertStringContainsString('opcache.enable = off', DB::table('web_domain')->where('type', 'vhostsubdomain')->value('custom_php_ini'));
        $this->assertSame([(string) $siteId => 'on', (string) DB::table('web_domain')->where('type', 'vhostsubdomain')->value('domain_id') => 'off'],
            $result['state']['opcache']);
        $alias = DB::table('web_domain')->where('type', 'alias')->first();
        $this->assertSame(['shop.example', 'R=301,L', '[scheme]://shop.test/'], [$alias->domain, $alias->redirect_type, $alias->redirect_path]);
        $this->assertSame('same.shop.test', DB::table('web_domain')->where('type', 'subdomain')->value('domain'));
        // Both are in the website's certificate, as the panel creates them.
        $this->assertSame(['n', 'n'], DB::table('web_domain')->whereIn('type', ['alias', 'subdomain'])->orderBy('domain_id')
            ->pluck('ssl_letsencrypt_exclude')->all());
        $blog = DB::table('web_domain')->where('type', 'vhostsubdomain')->first();
        $this->assertSame(['blog.shop.test', 'web/blog', $site->document_root, (int) $site->domain_id],
            [$blog->domain, $blog->web_folder, $blog->document_root, (int) $blog->parent_domain_id]);
        $jobs = DB::table('cron')->orderBy('id')->get();
        $this->assertSame([
            ['full', 'n', '/usr/bin/php -f '.$site->document_root.'/web/wp-cron.php >/dev/null 2>&1', '3,33'],
            ['url', 'n', 'https://shop.test/cron', '0'],
        ], $jobs->map(fn ($job) => [$job->type, $job->active, $job->command, $job->run_min])->all());
        $this->assertSame((int) $site->domain_id, (int) $jobs[0]->parent_domain_id);
        $this->assertEqualsCanonicalizing(['shop-old_db', 'shop_wp'], array_keys($result['state']['databases']));
        $this->assertSame(['shop_all', 'shop_wpuser'], $result['state']['databases']['shop_wp']['old_users']);

        // A Plesk version the new web server does not offer stops before any write; --php chooses another.
        DB::table('cron')->delete();
        DB::table('web_domain')->delete();
        DB::table('web_database')->delete();
        DB::table('web_database_user')->delete();
        DB::table('server_php')->where('server_php_id', $php['8.1'])->update(['active' => 'n']);
        [$refused, $calls] = $this->runMigration($this->pleskMigration([]));
        $this->assertFalse($refused['ok']);
        $this->assertSame('The Plesk website runs PHP 8.1 (alt-php81-fpm), which the new web server does not offer: PHP 8.1 is not an '
            .'active PHP-FPM version of the destination web server for this client (available: PHP 7.4, PHP 8.3). Choose another '
            .'version with --php VERSION.', $refused['error']);
        $this->assertSame([], $this->writes($calls));
        DB::table('server_php')->where('server_php_id', $php['8.1'])->update(['active' => 'y']);

        // Without wildcard subdomains in the plan, or room for every cron job, nothing is written.
        DB::table('cron')->delete();
        DB::table('web_domain')->delete();
        DB::table('web_database')->delete();
        DB::table('web_database_user')->delete();
        DB::table('client')->where('client_id', $this->tenant('clientB')['client_id'])->update(['limit_wildcard' => 'n']);
        [$refused, $calls] = $this->runMigration($this->pleskMigration([$wpCron, $fetch]));
        $this->assertFalse($refused['ok']);
        $this->assertStringStartsWith('The old website also serves *.shop.test (wildcard subdomain)', $refused['error']);
        $this->assertSame([], $this->writes($calls));
        DB::table('client')->where('client_id', $this->tenant('clientB')['client_id'])->update(['limit_wildcard' => 'y']);
        $this->setClientLimit('clientB', 'limit_cron', 1);
        [$refused, $calls] = $this->runMigration($this->pleskMigration([$wpCron, $fetch]));
        $this->assertFalse($refused['ok']);
        $this->assertStringStartsWith('Client limit for cron jobs is too small: limit 1, used 0, migration needs 2 more.', $refused['error']);
        $this->assertSame([], $this->writes($calls));
    }

    /** Plesk's rows of the zones of shop.test (31) and its alias shop.example (32), as plesk-source.py reads them. */
    private function pleskDns(): array
    {
        $zone = fn (int $id, string $name): array => ['t' => 'zone', 'id' => $id, 'name' => $name, 'status' => 0, 'type' => 'master',
            'email' => 'admin@provider.test', 'ttl' => 7200, 'refresh' => 14400, 'retry' => 3600, 'expire' => 604800, 'minimum' => 3600];
        $record = fn (int $id, int $zone, string $type, string $host, string $value, string $opt = '', ?int $ttl = null): array => [
            't' => 'record', 'id' => $id, 'zone_id' => $zone, 'type' => $type, 'host' => $host, 'val' => $value, 'opt' => $opt, 'ttl' => $ttl];

        return ['rows' => [
            $zone(31, 'shop.test'), $zone(32, 'shop.example'),
            $record(1, 31, 'NS', 'shop.test.', 'ns.provider.test.'), $record(2, 31, 'NS', 'shop.test.', 'ns2.provider.test.'),
            $record(3, 31, 'A', 'shop.test.', '203.0.113.5', '', 60), $record(4, 31, 'AAAA', 'shop.test.', '2001:db8:5::5', '', 60),
            $record(5, 31, 'CNAME', 'www.shop.test.', 'shop.test.'), $record(6, 31, 'CNAME', '*.shop.test.', 'shop.test.'),
            $record(7, 31, 'MX', 'shop.test.', 'mail.provider.test.', '10', 7200),
            $record(8, 31, 'SRV', '_autodiscover._tcp.shop.test.', 'mail.provider.test.', '5 25 443'),
            $record(9, 31, 'TXT', 'shop.test.', 'v=spf1 +a +mx include:_spf.provider.test -all', '', 86400),
            $record(10, 31, 'TXT', '_dmarc.shop.test.', 'v=DMARC1; p=quarantine; ruf=mailto:failures@shop.test; fo=1; adkim=s; aspf=s; np=reject'),
            $record(11, 31, 'TXT', 'dkim._domainkey.shop.test.', self::DKIM),
            $record(12, 31, 'A', 'mail.shop.test.', '198.51.100.7'), $record(13, 31, 'NS', 'dev.shop.test.', 'ns1.other.test.'),
            $record(14, 31, 'TXT', '*.shop.test.', 'next to a CNAME'),  // Plesk allowed it; ISPConfig refuses data at a CNAME
            $record(20, 32, 'NS', 'shop.example.', 'ns.provider.test.'), $record(21, 32, 'A', 'shop.example.', '203.0.113.5'),
            $record(22, 32, 'CNAME', 'www.shop.example.', 'shop.example.'),
            ['t' => 'ip', 'address' => '203.0.113.5'], ['t' => 'ip', 'address' => '2001:db8:5::5'],
        ], 'public' => ['shop.test' => ['ns.provider.test', 'ns2.provider.test'], 'shop.example' => ['ns.provider.test']]];
    }

    /** A 2048-bit DKIM key: longer than one 255-byte TXT string. */
    private const DKIM = 'v=DKIM1;k=rsa;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmfN0qucHwkD5QjiPaz6+OTt7KY9haLl2WqOV1DnfFEtdj7dqQ'
        .'McHYDr65FGdOEG5tJehLl40cbxZFf3O3T2nH9v8h+euO9XqB+OmmXtwFk61ARwxe6ph9FxzyDanSpvMWuPsDuHAfqYX5z4i7uNZANlxLY8X75PZlM0daJZ9hC'
        .'tmeiZM8QEwmL9hd+zDVi8ik1eK0fXEOVJp+E3igm73N36AHe2U+o//Cva02nN2glEVwxIciRO/8bc2Ls/yDLV/REBR6EgsptCMu7A940sOMCcvr0Lf/Sbn+9ajd8R'
        .'wnyCk+cQSRGqK8W+Y/PNsKRXmpDcQ4hVqB6V/c3qbUNblbQIDAQAB';

    /** The client's DNS server ns1.target.test (server 3, with ns2.target.test as its slave) and the web server's addresses. */
    private function dnsServer(): void
    {
        ServerSchema::create();  // server_ip
        DB::table('server')->insert(['server_id' => 3, 'server_name' => 'ns1.target.test', 'web_server' => 0, 'mail_server' => 0,
            'db_server' => 0, 'dns_server' => 1, 'mirror_server_id' => 0, 'active' => 1]);
        foreach ([[1, 'IPv4', '198.51.100.119'], [1, 'IPv6', '2001:db8:100::a877'], [1, 'IPv4', '10.20.30.21'], [3, 'IPv4', '198.51.100.153']] as [$server, $type, $address]) {
            DB::table('server_ip')->insert(['server_id' => $server, 'client_id' => 0, 'ip_type' => $type, 'ip_address' => $address]);
        }
        DB::table('sys_ini')->where('sysini_id', 1)->update(['config' => "[sites]\ndefault_remote_dbserver=\n[dns]\ndns_external_slave_fqdn=ns2.target.test\n"]);
        $this->assignServers('clientB', ['web' => [1], 'db' => [1], 'dns' => [3]]);
    }

    public function test_plesk_dns_zones_pass_the_api_and_are_switched_on_complete(): void
    {
        $this->dnsServer();
        $this->setClientLimit('clientB', 'limit_dns_zone', 2);
        $this->setClientLimit('clientB', 'limit_dns_record', 40);
        $request = $this->pleskMigration([]);
        $request['inventory']['dns_zones'] = [['id' => 31, 'domain' => 'shop.test', 'role' => 'website'],
            ['id' => 32, 'domain' => 'shop.example', 'role' => 'alias']];
        $request['dns'] = $this->pleskDns();
        $request['dns_only'] = true;

        [$result, $calls] = $this->runMigration($request);

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertTrue($result['state']['dns']['done']);
        $this->assertSame([['name' => 'shop.test', 'old' => 'v=spf1 +a +mx include:_spf.provider.test -all',
            'new' => 'v=spf1 mx a include:_spf.provider.test -all']], $result['state']['dns']['zones'][0]['rewritten']);
        $this->assertSame(['*.shop.test. TXT next to a CNAME (rejected by the new ISPConfig: REST POST /dns/records returned HTTP 422: '
            .'validation-failed)'], $result['state']['dns']['zones'][0]['manual']);
        $zones = DB::table('dns_soa')->orderBy('origin')->get()->keyBy('origin');
        $this->assertSame(['shop.example.', 'shop.test.'], $zones->keys()->all());
        $group = $this->tenant('clientB')['groupid'];
        foreach ($zones as $zone) {
            $this->assertSame(['ns1.target.test.', 'admin.provider.test.', 'Y', 3, $group, 7200],
                [$zone->ns, $zone->mbox, $zone->active, (int) $zone->server_id, (int) $zone->sys_groupid, (int) $zone->ttl]);
        }
        $records = DB::table('dns_rr')->where('zone', $zones['shop.test.']->id)->orderBy('id')->get()
            ->map(fn ($rr) => [$rr->name, $rr->type, $rr->data, (int) $rr->aux, (int) $rr->ttl, $rr->active])->all();
        $this->assertEqualsCanonicalizing([
            ['shop.test.', 'NS', 'ns1.target.test.', 0, 7200, 'Y'], ['shop.test.', 'NS', 'ns2.target.test.', 0, 7200, 'Y'],
            ['*.shop.test.', 'CNAME', 'shop.test.', 0, 7200, 'Y'],
            ['_autodiscover._tcp.shop.test.', 'SRV', '25 443 mail.provider.test.', 5, 7200, 'Y'],
            ['_dmarc.shop.test.', 'TXT', 'v=DMARC1; p=quarantine; ruf=mailto:failures@shop.test; fo=1; adkim=s; aspf=s; np=reject', 0, 7200, 'Y'],
            ['dev.shop.test.', 'NS', 'ns1.other.test.', 0, 7200, 'Y'], ['dkim._domainkey.shop.test.', 'TXT', self::DKIM, 0, 7200, 'Y'],
            ['mail.shop.test.', 'A', '198.51.100.7', 0, 7200, 'Y'],
            ['shop.test.', 'A', '198.51.100.119', 0, 60, 'Y'], ['shop.test.', 'AAAA', '2001:db8:100::a877', 0, 60, 'Y'],
            ['shop.test.', 'MX', 'mail.provider.test.', 10, 7200, 'Y'],
            ['shop.test.', 'TXT', 'v=spf1 mx a include:_spf.provider.test -all', 0, 86400, 'Y'],  // as ISPConfig's SPF record writes it
            ['www.shop.test.', 'CNAME', 'shop.test.', 0, 7200, 'Y'],
        ], $records);
        $this->assertSame(['198.51.100.119'], DB::table('dns_rr')->where('zone', $zones['shop.example.']->id)->where('type', 'A')->pluck('data')->all());
        // Created inactive with the client's key, then switched on once complete: ISPConfig's DNS server never loads a part.
        $key = $result['state']['client_key']['id'];
        $writes = $this->writes($calls);
        $this->assertSame(['POST /system/api-keys 201', 'PUT /system/api-keys/'.$key.' 200', 'POST /dns/soa 201'], array_slice($writes, 0, 3));
        $on = array_search('PUT /dns/soa/'.$zones['shop.test.']->id.' 200', $writes, true);
        $this->assertSame(['POST /dns/records 201' => 13, 'POST /dns/records 422' => 1], array_count_values(array_slice($writes, 3, $on - 3)));
        $this->assertSame(['POST /dns/soa 201', 'POST /dns/records 201', 'POST /dns/records 201', 'POST /dns/records 201',
            'POST /dns/records 201', 'PUT /dns/soa/'.$zones['shop.example.']->id.' 200', 'PUT /system/api-keys/'.$key.' 200'],
            array_slice($writes, $on + 1));
        $this->assertSame([], $this->rejectedZoneWrites('shop.test.'));
        $this->assertSame([], $this->rejectedZoneWrites('shop.example.'));

        // A repeated run finds the zones done; with no room for another zone nothing is written.
        $request['state'] = $result['state'];
        [$again, $calls] = $this->runMigration($request);
        $this->assertTrue($again['ok'], $again['error'] ?? '');
        $this->assertSame(['PUT /system/api-keys/'.$key.' 200'], $this->writes($calls));
        DB::table('dns_rr')->delete();
        DB::table('dns_soa')->delete();
        $this->setClientLimit('clientB', 'limit_dns_zone', 1);
        unset($request['state']);
        [$refused, $calls] = $this->runMigration($request);
        $this->assertFalse($refused['ok']);
        $this->assertStringStartsWith('Client limit for DNS zones is too small: limit 1, used 0, migration needs 2 more.', $refused['error']);
        $this->assertSame([], $this->writes($calls));
    }

    public function test_a_zone_of_the_old_ispconfig_passes_the_api(): void
    {
        $this->dnsServer();
        $this->setClientLimit('clientB', 'limit_dns_zone', 1);
        $this->setClientLimit('clientB', 'limit_dns_record', 20);
        $request = $this->migration([]);
        // source-dns.php's output (string columns), with names and targets as the old ISPConfig's forms store them.
        $record = fn (int $id, string $type, string $name, string $data, int $aux = 0, string $active = 'Y'): array => ['id' => (string) $id,
            'zone' => '10', 'name' => $name, 'type' => $type, 'data' => $data, 'aux' => (string) $aux, 'ttl' => '3600', 'active' => $active];
        $request['dns'] = ['source_dns' => [
            'zones' => [['id' => '10', 'origin' => 'migrated-shop.test.', 'ns' => 'ns0.old.test.', 'mbox' => 'hostmaster.migrated-shop.test.',
                'refresh' => '7200', 'retry' => '540', 'expire' => '604800', 'minimum' => '3600', 'ttl' => '3600', 'active' => 'Y',
                'dnssec_wanted' => 'N']],
            'records' => [
                $record(1, 'NS', 'migrated-shop.test.', 'ns0.old.test.'), $record(2, 'NS', 'migrated-shop.test.', 'ns1.old.test.'),
                $record(3, 'A', 'migrated-shop.test.', '203.0.113.20'), $record(4, 'A', 'www', '203.0.113.20'),
                $record(5, 'A', 'other', '203.0.113.20'), $record(6, 'MX', 'migrated-shop.test.', 'mail.old.test.', 10),
                $record(7, 'SRV', '_imaps._tcp', '0 993 mail.old.test.', 5), $record(8, 'TXT', 'migrated-shop.test.', 'v=spf1 mx a ~all'),
                $record(9, 'TXT', 'default._domainkey', '"'.substr(self::DKIM, 0, 200).'" "'.substr(self::DKIM, 200).'"'),
                $record(10, 'TXT', '_dmarc', 'v=DMARC1; p=none; rua=mailto:dmarc@migrated-shop.test'),
                $record(11, 'CAA', 'migrated-shop.test.', '0 issue "letsencrypt.org"'),
                $record(12, 'CAA', 'migrated-shop.test.', '0 iodef "mailto:security@migrated-shop.test"'),
                $record(13, 'CNAME', 'ftp', 'migrated-shop.test.'), $record(14, 'A', 'test', '198.51.100.9', 0, 'N'),
            ],
            'ips' => ['*', '203.0.113.20'], 'server' => null,
            'websites' => ['migrated-shop.test', 'migrated-alias.test', 'other.migrated-shop.test'],
        ], 'public' => ['migrated-shop.test' => ['ns0.old.test', 'ns1.old.test']]];
        $request['dns_only'] = true;

        [$result, $calls] = $this->runMigration($request);

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $dns = $result['state']['dns'];
        $this->assertTrue($dns['done']);
        $this->assertSame(['test.migrated-shop.test A 198.51.100.9 (switched off in the old ISPConfig, not copied)'], $dns['zones'][0]['manual']);
        $this->assertSame(['migrated-alias.test: no DNS zone in the old ISPConfig'], $dns['skipped']);
        $zone = DB::table('dns_soa')->sole();
        $this->assertSame(['migrated-shop.test.', 'ns1.target.test.', 'hostmaster.migrated-shop.test.', 'Y', 3, 7200, 540],
            [$zone->origin, $zone->ns, $zone->mbox, $zone->active, (int) $zone->server_id, (int) $zone->refresh, (int) $zone->retry]);
        $records = DB::table('dns_rr')->where('zone', $zone->id)->get()
            ->map(fn ($rr) => [$rr->name, $rr->type, $rr->data, (int) $rr->aux, $rr->active])->all();
        $this->assertEqualsCanonicalizing([
            ['migrated-shop.test.', 'NS', 'ns1.target.test.', 0, 'Y'], ['migrated-shop.test.', 'NS', 'ns2.target.test.', 0, 'Y'],
            ['migrated-shop.test.', 'A', '198.51.100.119', 0, 'Y'], ['www.migrated-shop.test.', 'A', '198.51.100.119', 0, 'Y'],
            ['other.migrated-shop.test.', 'A', '203.0.113.20', 0, 'Y'],  // a website of its own on the old server
            ['migrated-shop.test.', 'MX', 'mail.old.test.', 10, 'Y'], ['_imaps._tcp.migrated-shop.test.', 'SRV', '0 993 mail.old.test.', 5, 'Y'],
            ['migrated-shop.test.', 'TXT', 'v=spf1 mx a ~all', 0, 'Y'], ['default._domainkey.migrated-shop.test.', 'TXT', self::DKIM, 0, 'Y'],
            ['_dmarc.migrated-shop.test.', 'TXT', 'v=DMARC1; p=none; rua=mailto:dmarc@migrated-shop.test', 0, 'Y'],
            ['migrated-shop.test.', 'CAA', '0 issue "letsencrypt.org"', 0, 'Y'],
            ['migrated-shop.test.', 'CAA', '0 iodef "mailto:security@migrated-shop.test"', 0, 'Y'],
            ['ftp.migrated-shop.test.', 'CNAME', 'migrated-shop.test.', 0, 'Y'],
        ], $records);
        $this->assertSame([], $this->rejectedZoneWrites('migrated-shop.test.'));
        $this->assertNotContains('POST /dns/records 422', $this->writes($calls));
    }

    /** --zone of alone.test from the old ISPConfig (source-dns.php's output without a website) into clientB. */
    private function zoneMigration(): array
    {
        $request = $this->migration([], ['domain' => 'alone.test', 'zone' => true, 'dns_only' => true]);
        $record = fn (int $id, string $type, string $name, string $data, int $aux = 0): array => ['id' => (string) $id, 'zone' => '12',
            'name' => $name, 'type' => $type, 'data' => $data, 'aux' => (string) $aux, 'ttl' => '3600', 'active' => 'Y'];
        $request['dns'] = ['source_dns' => [
            'zones' => [['id' => '12', 'origin' => 'alone.test.', 'ns' => 'ns0.old.test.', 'mbox' => 'hostmaster.alone.test.', 'refresh' => '7200',
                'retry' => '540', 'expire' => '604800', 'minimum' => '3600', 'ttl' => '3600', 'active' => 'Y', 'dnssec_wanted' => 'N']],
            'records' => [$record(1, 'NS', 'alone.test.', 'ns0.old.test.'), $record(2, 'A', 'alone.test.', '203.0.113.20'),
                $record(3, 'A', 'vps', '198.51.100.70'), $record(4, 'MX', 'alone.test.', 'mail.old.test.', 10),
                $record(5, 'TXT', 'alone.test.', 'v=spf1 a mx ~all')],
            'ips' => ['203.0.113.20'], 'server' => null, 'websites' => ['migrated-shop.test'],
        ], 'public' => ['alone.test' => ['ns0.old.test']]];

        return $request;
    }

    /** The WHMCS module's starting zone of alone.test: only the name servers' records, written with the client's key. */
    private function startingZone(string $tenant): int
    {
        $key = $this->postJson('/api/v1/system/api-keys', ['name' => 'whmcs', 'client_id' => $this->tenant($tenant)['client_id']],
            $this->tenantHeaders('admin'))->assertCreated()->json('key');
        $headers = ['X-API-Key' => $key];
        $zone = $this->postJson('/api/v1/dns/soa', ['origin' => 'alone.test.', 'ns' => 'ns1.target.test.', 'mbox' => 'hostmaster.alone.test.',
            'server_id' => 3, 'active' => true], $headers)->assertCreated()->json('id');
        foreach (['ns1.target.test.', 'ns2.target.test.'] as $server) {
            $this->postJson('/api/v1/dns/records', ['zone' => $zone, 'name' => 'alone.test.', 'type' => 'NS', 'data' => $server], $headers)->assertCreated();
        }

        return (int) $zone;
    }

    public function test_a_zone_without_a_website_fills_the_starting_zone_of_the_client(): void
    {
        $this->dnsServer();
        $this->setClientLimit('clientB', 'limit_dns_zone', 1);
        $this->setClientLimit('clientB', 'limit_dns_record', 10);
        $zone = $this->startingZone('clientB');

        [$result, $calls] = $this->runMigration($this->zoneMigration());

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertSame($zone, $result['state']['dns']['zones'][0]['fill']);
        $this->assertSame([$zone], DB::table('dns_soa')->pluck('id')->map(fn ($id) => (int) $id)->all(), 'no second zone');
        $records = DB::table('dns_rr')->where('zone', $zone)->get()->map(fn ($rr) => [$rr->name, $rr->type, $rr->data, (int) $rr->aux])->all();
        $this->assertEqualsCanonicalizing([
            ['alone.test.', 'NS', 'ns1.target.test.', 0], ['alone.test.', 'NS', 'ns2.target.test.', 0],
            ['alone.test.', 'A', '203.0.113.20', 0],  // no website to move: the address stays
            ['vps.alone.test.', 'A', '198.51.100.70', 0], ['alone.test.', 'MX', 'mail.old.test.', 10],
            ['alone.test.', 'TXT', 'v=spf1 mx a ~all', 0],
        ], $records);
        $writes = $this->writes($calls);
        $this->assertNotContains('POST /dns/soa 201', $writes);
        $this->assertSame(['POST /dns/records 201' => 4], array_count_values(array_filter($writes, fn ($write) => str_contains($write, '/dns/'))));
    }

    public function test_a_zone_of_another_client_stops_before_any_write(): void
    {
        $this->dnsServer();
        $this->assignServers('clientA', ['web' => [1], 'db' => [1], 'dns' => [3]]);
        $zone = $this->startingZone('clientA');
        [$refused, $calls] = $this->runMigration($this->zoneMigration());
        $this->assertFalse($refused['ok']);
        $this->assertStringContainsString('exists in the new ISPConfig (zone ID '.$zone.'), but not for client', $refused['error']);
        $this->assertSame([], $this->writes($calls));
    }

    public function test_the_records_of_the_zone_template_are_replaced_by_the_copy(): void
    {
        // Production 2026-12-05: the WHMCS module created the zone from a zone template, with mail records of the new servers
        $this->dnsServer();
        $this->setClientLimit('clientB', 'limit_dns_zone', 1);
        $this->setClientLimit('clientB', 'limit_dns_record', 7);
        $zone = $this->startingZone('clientB');
        $key = $this->postJson('/api/v1/system/api-keys', ['name' => 'template', 'client_id' => $this->tenant('clientB')['client_id']],
            $this->tenantHeaders('admin'))->json('key');
        foreach ([['name' => 'alone.test.', 'type' => 'MX', 'hostname' => 'mail.target.test.', 'priority' => 10],
            ['name' => '_autodiscover._tcp.alone.test.', 'type' => 'SRV', 'hostname' => 'mail.target.test.', 'priority' => 0, 'weight' => 0, 'port' => 443],
            ['name' => 'alone.test.', 'type' => 'SPF', 'allow_mx' => true, 'policy' => 'softfail']] as $record) {
            $this->postJson('/api/v1/dns/records', ['zone' => $zone] + $record, ['X-API-Key' => $key])->assertCreated();
        }

        [$result, $calls] = $this->runMigration($this->zoneMigration());

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        // The API lists SPF as the TXT row it is
        $this->assertEqualsCanonicalizing(['MX', 'SRV', 'TXT'], array_column($result['state']['dns']['zones'][0]['replace'], 'type'));
        $records = DB::table('dns_rr')->where('zone', $zone)->get()->map(fn ($rr) => [$rr->name, $rr->type, $rr->data, (int) $rr->aux])->all();
        $this->assertEqualsCanonicalizing([
            ['alone.test.', 'NS', 'ns1.target.test.', 0], ['alone.test.', 'NS', 'ns2.target.test.', 0],
            ['alone.test.', 'A', '203.0.113.20', 0], ['vps.alone.test.', 'A', '198.51.100.70', 0],
            ['alone.test.', 'MX', 'mail.old.test.', 10], ['alone.test.', 'TXT', 'v=spf1 mx a ~all', 0],
        ], $records, 'the template records are gone, the old zone is there');
        $writes = array_values(array_filter($this->writes($calls), fn ($write) => str_contains($write, '/dns/')));
        $this->assertSame(3, count(array_filter($writes, fn ($write) => str_starts_with($write, 'DELETE /dns/records/'))));
        $this->assertSame(['POST /dns/records 201'], array_values(array_unique(array_slice($writes, 3))), 'deleted first, then the copy');
        $this->assertSame([], $this->rejectedZoneWrites('alone.test.'));
    }

    public function test_a_plesk_alias_zone_kept_in_step_with_the_domain_follows_its_zone(): void
    {
        $this->dnsServer();
        foreach (['limit_web_aliasdomain' => 1, 'limit_web_subdomain' => 2, 'limit_database' => 2, 'limit_database_user' => 2,
            'limit_dns_zone' => 2, 'limit_dns_record' => 28] as $limit => $value) {
            $this->setClientLimit('clientB', $limit, $value);
        }
        DB::table('client')->where('client_id', $this->tenant('clientB')['client_id'])->update(['limit_wildcard' => 'y']);
        foreach ($this->phpVersions([['PHP 8.1', '8.1', 'y', 0], ['PHP 7.4', '7.4', 'y', 0]]) as $id) {
            DB::table('api_web_php_defaults')->insert(['server_id' => 1, 'server_php_id' => $id, 'mode' => 'fpm', 'measured_at' => time(),
                'settings' => json_encode(['opcache' => true, 'scan' => [], 'values' => ['opcache.enable' => 'on', 'disable_functions' => '']])]);
        }
        // Plesk's "Synchronize DNS zone with the primary domain" on the alias shop.example (plesk_inventory()).
        $request = $this->pleskMigration([]);
        $request['inventory']['dns_zones'] = [['id' => 31, 'domain' => 'shop.test', 'role' => 'website'],
            ['id' => 32, 'domain' => 'shop.example', 'role' => 'alias', 'sync' => true, 'child' => 'a1']];
        $request['dns'] = $this->pleskDns();

        [$result, $calls] = $this->runMigration($request);

        $this->assertTrue($result['ok'], $result['error'] ?? '');
        $this->assertTrue($result['state']['dns']['done']);
        $zones = DB::table('dns_soa')->orderBy('origin')->get()->keyBy('origin');
        $this->assertSame(['shop.example.', 'shop.test.'], $zones->keys()->all());
        foreach ($zones as $zone) {
            $this->assertSame(['ns1.target.test.', 'admin.provider.test.', 'Y', 3, $this->tenant('clientB')['groupid']],
                [$zone->ns, $zone->mbox, $zone->active, (int) $zone->server_id, (int) $zone->sys_groupid]);
        }
        // The alias's zone is the domain's, with the alias for the domain in names and targets, and the API keeps it so.
        $records = fn (string $origin, string $as): array => DB::table('dns_rr')->where('zone', $zones[$origin]->id)->get()
            ->map(fn ($rr) => str_replace($origin, $as, implode(' ', [$rr->name, $rr->type, $rr->data, (int) $rr->aux, (int) $rr->ttl, $rr->active])))
            ->sort()->values()->all();
        $this->assertCount(13, $records('shop.test.', 'shop.test.'));
        $this->assertSame($records('shop.test.', 'ORIGIN'), $records('shop.example.', 'ORIGIN'));
        $alias = DB::table('web_domain')->where('type', 'alias')->first();
        $link = DB::table('api_alias_services')->where('web_domain_id', $alias->domain_id)->first();
        $this->assertSame([(int) $zones['shop.example.']->id, (int) $zones['shop.test.']->id, 'shop.test', 1],
            [(int) $link->dns_zone_id, (int) $link->primary_zone_id, $link->primary_domain, (int) $link->dns_sync]);
        // Switched on with the client's key once the domain's zone is complete and switched on; Plesk's copy is not created.
        $key = $result['state']['client_key']['id'];
        $writes = $this->writes($calls);
        $on = array_search('PUT /dns/soa/'.$zones['shop.test.']->id.' 200', $writes, true);
        $this->assertSame(['PUT /sites/web-child-domains/'.$alias->domain_id.' 200', 'PUT /system/api-keys/'.$key.' 200'],
            array_slice($writes, $on + 1));
        $this->assertSame(1, array_count_values($writes)['POST /dns/soa 201']);
        $this->assertSame((int) $zones['shop.example.']->id, $result['state']['objects']['zone:shop.example']['record']['id']);
        $this->assertSame([], $this->rejectedZoneWrites('shop.test.'));
        $this->assertSame([], $this->rejectedZoneWrites('shop.example.'));

        // Repeated, everything is done.
        $request['state'] = $result['state'];
        $request['dns_only'] = true;
        [$again, $calls] = $this->runMigration($request);
        $this->assertTrue($again['ok'], $again['error'] ?? '');
        $this->assertSame(['PUT /system/api-keys/'.$key.' 200'], $this->writes($calls));
    }

    public function test_limits_that_cannot_fit_the_migration_stop_before_any_write(): void
    {
        $cases = [
            'database count' => [fn () => $this->setClientLimit('clientB', 'limit_database', 1), ['a' => self::MB, 'b' => self::MB], 'Client limit for databases is too small: limit 1, used 0, migration needs 2 more.'],
            'alias count' => [fn () => $this->setClientLimit('clientB', 'limit_web_aliasdomain', 0), ['a' => self::MB], 'Client limit for alias domains is too small: limit 0, used 0, migration needs 1 more.'],
            'database size' => [fn () => null, ['a' => 2000 * self::MB], 'Database quota is too small: 1024 MB unallocated, the source database(s) need 2000 MB (a 2000 MB).'],
            'website size' => [fn () => $this->setClientLimit('clientB', 'limit_web_quota', 512), ['a' => self::MB], 'Source files (800 MB) exceed the website disk quota (512 MB).'],
        ];
        foreach ($cases as $name => [$limit, $databases, $message]) {
            $limit();
            [$result, $calls] = $this->runMigration($this->migration($databases));
            $this->assertFalse($result['ok'], $name);
            $this->assertStringStartsWith($message, $result['error'], $name);
            $this->assertSame([], $this->writes($calls), $name);
            $this->assertSame(0, DB::table('web_domain')->count(), $name);
            $this->setClientLimit('clientB', 'limit_database', -1);
            $this->setClientLimit('clientB', 'limit_web_aliasdomain', -1);
            $this->setClientLimit('clientB', 'limit_web_quota', 5120);
        }
    }
}
