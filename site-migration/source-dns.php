<?php
// Runs on the OLD ISPConfig panel. PHP 5.3 compatible; reads only. {"names": [...], "domain_id": N}: the DNS zones of
// these names with their records, the addresses of the website (domain_id) and its web server, or of every server
// without domain_id (a domain without a website), and the names of every website. {"list": true}: every zone with its
// NS records, the servers' addresses and the names of every website (ispcp-migrate --zones).
error_reporting(E_ALL);
ini_set('display_errors', 'stderr');
$request = json_decode(fgets(STDIN), true);
$list = is_array($request) && isset($request['list']) && $request['list'] === true;
if (!is_array($request) || (!$list && (!isset($request['names']) || !is_array($request['names']) || !count($request['names'])
        || count($request['names']) > 500 || (isset($request['domain_id']) && !is_int($request['domain_id']))))) {
    fwrite(STDERR, "Invalid request\n"); exit(1);
}
foreach ($list ? array() : $request['names'] as $name) {
    if (!is_string($name) || !preg_match('/^[a-z0-9_][a-z0-9_.-]{0,252}$/D', $name)) { fwrite(STDERR, "Invalid domain\n"); exit(1); }
}
require '/usr/local/ispconfig/server/lib/config.inc.php';
if (!function_exists('mysqli_connect')) {
    fwrite(STDERR, "Source panel PHP needs mysqli (Python is not required).\n"); exit(1);
}
mysqli_report(MYSQLI_REPORT_OFF);
$db = @mysqli_connect($conf['db_host'], $conf['db_user'], $conf['db_password'], $conf['db_database'], isset($conf['db_port']) ? (int)$conf['db_port'] : 3306);
if (!$db) { fwrite(STDERR, "Cannot read source ISPConfig database (MySQL ".mysqli_connect_errno().")\n"); exit(1); }
function queryFailure($db, $section) {
    $error = str_replace(array("\r", "\n"), ' ', mysqli_error($db));
    fwrite(STDERR, "Source DNS query failed [".$section."] (MySQL ".mysqli_errno($db)."): ".$error."\n");
    exit(1);
}
if (!mysqli_set_charset($db, 'utf8')) { queryFailure($db, 'connection charset'); }
function rows($db, $sql, $section) {
    $result = @mysqli_query($db, $sql);
    if (!$result) { queryFailure($db, $section); }
    $rows = array();
    while ($row = mysqli_fetch_assoc($result)) { $rows[] = $row; }
    return $rows;
}
// Column names of a table, empty when the table does not exist (a server without DNS, older schemas).
function columns($db, $table) {
    if (!count(rows($db, "SHOW TABLES LIKE '".str_replace('_', '\\_', $table)."'", $table.' schema'))) { return array(); }
    $names = array();
    foreach (rows($db, 'SHOW COLUMNS FROM `'.$table.'`', $table.' schema') as $column) { $names[$column['Field']] = true; }
    return $names;
}
function has($columns, $names) {
    foreach ($names as $name) { if (!isset($columns[$name])) { return false; } }
    return true;
}
$zones = array();
$records = array();
$soa = columns($db, 'dns_soa');
if (has($soa, array('id', 'origin', 'ns', 'mbox', 'refresh', 'retry', 'expire', 'minimum', 'ttl', 'active'))) {
    $origins = array();
    foreach ($list ? array() : $request['names'] as $name) { $origins[] = "'".mysqli_real_escape_string($db, $name.'.')."'"; }
    $dnssec = isset($soa['dnssec_wanted']) ? 'dnssec_wanted' : "'N' AS dnssec_wanted";
    $zones = rows($db, 'SELECT id, origin, ns, mbox, refresh, retry, expire, minimum, ttl, active, '.$dnssec.' FROM dns_soa'
        .($list ? '' : ' WHERE LOWER(origin) IN ('.implode(', ', $origins).')').' ORDER BY id', 'zones');
    if (count($zones) && has(columns($db, 'dns_rr'), array('id', 'zone', 'name', 'type', 'data', 'aux', 'ttl', 'active'))) {
        $ids = array();
        foreach ($zones as $zone) { $ids[] = (int)$zone['id']; }
        $records = rows($db, 'SELECT id, zone, name, type, data, aux, ttl, active FROM dns_rr WHERE zone IN ('.implode(', ', $ids).')'
            .($list ? " AND type='NS'" : '').' ORDER BY id', 'records');
    }
}
// Addresses of the website: its own (when set) and those of its web server; without a website those of every server.
$ips = array();
$server = array();
$addresses = has(columns($db, 'server_ip'), array('server_id', 'ip_address'));
if (isset($request['domain_id'])) {
    $web = columns($db, 'web_domain');
    $fields = array();
    foreach (array('ip_address', 'ipv6_address') as $field) { if (isset($web[$field])) { $fields[] = $field; } }
    $site = rows($db, 'SELECT server_id'.(count($fields) ? ', '.implode(', ', $fields) : '').' FROM web_domain WHERE domain_id='.(int)$request['domain_id'], 'website');
    if (count($site) !== 1) { fwrite(STDERR, "Expected exactly one source website\n"); exit(1); }
    foreach ($fields as $field) { $ips[] = $site[0][$field]; }
    if ($addresses) {
        foreach (rows($db, 'SELECT ip_address FROM server_ip WHERE server_id='.(int)$site[0]['server_id'], 'server addresses') as $row) { $ips[] = $row['ip_address']; }
    }
    $server = rows($db, 'SELECT server_name FROM server WHERE server_id='.(int)$site[0]['server_id'], 'server');
} elseif ($addresses) {
    foreach (rows($db, 'SELECT ip_address FROM server_ip', 'server addresses') as $row) { $ips[] = $row['ip_address']; }
}
$websites = array();
foreach (rows($db, 'SELECT domain FROM web_domain', 'websites') as $row) { $websites[] = $row['domain']; }
echo json_encode(array('zones'=>$zones, 'records'=>$records, 'ips'=>$ips,
    'server'=>count($server) ? $server[0]['server_name'] : null, 'websites'=>$websites)), "\n";
