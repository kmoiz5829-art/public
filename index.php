<?php
/*
 * Website-to-Android APK Builder: single-file application (web dashboard + update API + build worker + CLI).
 * Files: config.php (settings), index.php (this file), database.sql (MySQL schema).
 * STATUS: written but never compiled or run. Test on a real server before relying on it. See config.php for setup.
 *
 * Web:     open index.php in the browser (first visit asks you to create the admin account).
 * Worker:  php index.php worker      (keep running, e.g. with systemd; run as the same user as PHP)
 * Other:   php index.php check | genkey | admin <email> | newkey <label> | queue <app.json> | status <id> | cancel <id> | rotate
 */
ini_set('display_errors','0');
if(!defined('DB_HOST')&&!defined('DB_DSN')&&is_file(__DIR__.'/config.php')) require __DIR__.'/config.php';
if(PHP_VERSION_ID<80200){ http_response_code(500); exit("This application needs PHP 8.2 or newer. Your server runs PHP ".PHP_VERSION.". Choose PHP 8.2+ in your hosting control panel.\n"); }
function dbHint(string $msg): string {
  if(str_contains($msg,'valid data source name')) return 'DB_DSN in config.php is malformed. Remove it and use DB_HOST, DB_NAME, DB_USER and DB_PASS instead.';
  if(str_contains($msg,'could not find driver')) return 'The PHP extension pdo_mysql is not enabled on this server.';
  $map=[1045=>'Wrong DB_USER or DB_PASS in config.php.',1044=>'This database user may not use that database. Check DB_USER and the database name in DB_DSN.',
    1049=>'The database name in DB_DSN does not exist. Copy the exact name from your hosting panel.',
    2002=>'The database server cannot be reached. Check the host in DB_DSN (on shared hosting it is usually not localhost).',2005=>'The database host name in DB_DSN is wrong.',
    1146=>'The tables are missing. Import database.sql into the database named in DB_DSN.',1054=>'A table lacks a column. Re-import the latest database.sql into an empty database.',
    1130=>'This web server is not allowed to connect to that MySQL server. Use the exact MySQL host name from your hosting panel.',
    1203=>'Your hosting account has hit its MySQL connection limit. Wait a minute and reload.',1226=>'Your hosting account has hit its MySQL hourly query limit. Try again later.',1040=>'The MySQL server has too many connections. Try again shortly.',2006=>'The MySQL server closed the connection. Reload the page.'];
  foreach($map as $c=>$t) if(preg_match('/\b'.$c.'\b/',$msg)) return $t;
  return 'Database error: '.mb_substr(preg_replace("/'[^']*'/","'...'",$msg),0,300).' (Set DEBUG to true in config.php for more details.)';
}
if(PHP_SAPI!=='cli'){
  // Show a readable message instead of a blank page. Set DEBUG to true in config.php to see technical details.
  $dbg=defined('DEBUG')&&DEBUG;
  $show=function(string $m){ if(!headers_sent()){ http_response_code(500); header('Content-Type: text/html; charset=utf-8'); }
    echo '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:16px system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px"><h1>Setup problem</h1><p>'.htmlspecialchars($m).'</p></body>'; };
  set_exception_handler(function(Throwable $e) use($dbg,$show){
    error_log(get_class($e).': '.$e->getMessage().' in '.basename($e->getFile()).':'.$e->getLine());
    $m=$e instanceof PDOException?dbHint($e->getMessage()):($e instanceof RuntimeException?$e->getMessage():'Unexpected error. Set DEBUG to true in config.php to see details.');
    if($dbg) $m.=' ['.get_class($e).': '.$e->getMessage().' at '.basename($e->getFile()).':'.$e->getLine().']';
    $show($m); });
  register_shutdown_function(function() use($dbg,$show){ $e=error_get_last();
    if($e&&in_array($e['type'],[E_ERROR,E_PARSE,E_CORE_ERROR,E_COMPILE_ERROR],true)){ error_log('Fatal: '.$e['message'].' in '.basename($e['file']).':'.$e['line']);
      $show('A fatal error occurred.'.($dbg?' '.$e['message'].' at '.basename($e['file']).':'.$e['line']:' Set DEBUG to true in config.php to see details.')); } });
}

// ===== core library =====
function env(string $k): string { $v=getenv($k); if($v===false||$v==='') $v=defined($k)?(string)constant($k):''; if($v===''||$v==='CHANGE_ME') throw new RuntimeException("Please set $k in config.php"); return $v; }
function db(): PDO {
  static $p; if($p) return $p;
  $legacy=''; foreach([getenv('DB_DSN'),defined('DB_DSN')?DB_DSN:''] as $v) if(is_string($v)&&str_starts_with(trim($v),'mysql:')){ $legacy=trim($v); break; }
  if($legacy!=='') $dsn=$legacy;
  elseif(getenv('DB_HOST')||defined('DB_HOST')){
    $host=trim(env('DB_HOST')); $name=trim(env('DB_NAME'));
    if(!preg_match('/^[A-Za-z0-9._-]+$/D',$host)||!preg_match('/^[A-Za-z0-9_$-]+$/D',$name)) throw new RuntimeException('DB_HOST or DB_NAME in config.php contains invalid characters. Use only the plain host name and database name from your hosting panel.');
    $port=defined('DB_PORT')?(int)DB_PORT:3306; $dsn="mysql:host=$host;port=$port;dbname=$name;charset=utf8mb4";
  } else throw new RuntimeException('config.php has no database settings. Replace it with the newest config.php, then fill in DB_HOST, DB_NAME, DB_USER and DB_PASS (remove any old DB_DSN line).');
  return $p=new PDO($dsn,env('DB_USER'),env('DB_PASS'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
}
function q(string $sql,array $a=[]): PDOStatement { $s=db()->prepare($sql); $s->execute($a); return $s; }
function key32(): string { $k=env('APP_KEY'); if(strlen($k)<32) throw new RuntimeException('APP_KEY in config.php must be a random secret of at least 32 characters'); return hash('sha256',$k,true); }
function seal(string $s): string { $n=random_bytes(24); return base64_encode($n.sodium_crypto_secretbox($s,$n,key32())); }
function unseal(string $s): string { $r=base64_decode($s); $o=sodium_crypto_secretbox_open(substr($r,24),substr($r,0,24),key32()); if($o===false) throw new RuntimeException('Cannot decrypt signing password'); return $o; }
/** Runs without a shell. Child processes see only the variables passed here plus PATH and HOME. */
function run(array $cmd,string $cwd,string $log,array $extra=[]): void {
  if(!function_exists('proc_open')) throw new RuntimeException('This server does not allow running programs (proc_open is disabled). Creating keystores and building APKs needs your own VPS.');
  $e=['PATH'=>getenv('PATH'),'HOME'=>getenv('HOME')]+$extra;
  $p=proc_open($cmd,[0=>['file','/dev/null','r'],1=>['file',$log,'a'],2=>['file',$log,'a']],$pipes,$cwd,$e);
  if(!is_resource($p)||($c=proc_close($p))!==0) throw new RuntimeException(basename($cmd[0]==='timeout'?$cmd[2]:$cmd[0]).' failed'.(isset($c)?" (exit $c)":''));
}
/** HTTPS only, public IPs only, DNS pinned, redirects re-checked. */
function checkUrl(string $url): void {
  for($i=0;$i<5;$i++){
    $u=parse_url($url);
    if(!$u||($u['scheme']??'')!=='https'||empty($u['host'])||isset($u['user'])||($u['port']??443)!==443) throw new RuntimeException('Use a plain https:// URL on port 443');
    $ips=gethostbynamel($u['host'])?:[];
    foreach($ips as $ip) if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_GLOBAL_RANGE)) throw new RuntimeException('URL resolves to a restricted address');
    if(!$ips) throw new RuntimeException('Website host cannot be resolved (IPv4)');
    $c=curl_init($url);
    curl_setopt_array($c,[CURLOPT_NOBODY=>true,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>15,CURLOPT_PROXY=>'',CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_RESOLVE=>[$u['host'].':443:'.$ips[0]]]);
    if(curl_exec($c)===false) throw new RuntimeException('Website unavailable or bad TLS: '.curl_error($c));
    $code=curl_getinfo($c,CURLINFO_RESPONSE_CODE); $next=curl_getinfo($c,CURLINFO_REDIRECT_URL);
    if($code>=300&&$code<400&&$next){ $url=$next; continue; }
    if($code>=500) throw new RuntimeException("Website returned HTTP $code");
    return;
  }
  throw new RuntimeException('Too many redirects');
}
function queueBuild(array $c): int {
  foreach(['name','url','package','versionName','versionCode','color','icon'] as $k) if(empty($c[$k])) throw new RuntimeException("Missing $k");
  $reserved='abstract|assert|boolean|break|byte|case|catch|char|class|const|continue|default|do|double|else|enum|extends|final|finally|float|for|goto|if|implements|import|instanceof|int|interface|long|native|new|package|private|protected|public|return|short|static|strictfp|super|switch|synchronized|this|throw|throws|transient|try|void|volatile|while|true|false|null';
  if(!preg_match('/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/D',$c['package'])||preg_match("/(^|\.)($reserved)(\.|$)/",$c['package'])) throw new RuntimeException('Invalid package name');
  if(!is_int($c['versionCode'])||$c['versionCode']<1||$c['versionCode']>2100000000) throw new RuntimeException('Invalid version code');
  if(!preg_match('/^[0-9A-Za-z._-]{1,30}$/D',$c['versionName'])) throw new RuntimeException('Invalid version name');
  if(!preg_match('/^#[0-9a-fA-F]{6}$/D',$c['color'])) throw new RuntimeException('Color must be #RRGGBB');
  if(mb_strlen($c['name'])>50||preg_match('/[\x00-\x1f]/',$c['name'])) throw new RuntimeException('Invalid app name');
  $i=is_file($c['icon'])?getimagesize($c['icon']):false;
  if(!$i||$i[2]!==IMAGETYPE_PNG||$i[0]!==$i[1]||$i[0]<512||$i[0]>2048||filesize($c['icon'])>2e6) throw new RuntimeException('Icon must be a square PNG, 512-2048 px, under 2 MB');
  checkUrl($c['url']);
  $p=q('SELECT * FROM projects WHERE package_name=?',[$c['package']])->fetch();
  if($p&&$p['archived_at']) throw new RuntimeException('This project is archived. Unarchive it first.');
  db()->beginTransaction();
  if($p){
    $max=q("SELECT COALESCE(MAX(version_code),0) FROM build_jobs WHERE project_id=? AND status NOT IN('failed','cancelled')",[$p['id']])->fetchColumn();
    if($c['versionCode']<=$max) throw new RuntimeException("Version code must be greater than $max");
    $pid=$p['id']; q('UPDATE projects SET name=?,url=? WHERE id=?',[$c['name'],$c['url'],$pid]);
  } else {
    if(empty($c['certificateId'])) throw new RuntimeException('Missing certificateId');
    q('INSERT INTO projects(name,url,package_name,certificate_id) VALUES(?,?,?,?)',[$c['name'],$c['url'],$c['package'],$c['certificateId']]); $pid=db()->lastInsertId();
  }
  $dir=storageDir('icons');
  $icon="$dir/".bin2hex(random_bytes(16)).'.png'; copy($c['icon'],$icon); $c['icon']=$icon;
  $c['settings']=settingsFor((int)$pid);
  $ph=strtolower((string)parse_url($c['url'],PHP_URL_HOST)); $lh=$c['settings']['linkHost'];
  if($c['settings']['deepLinks']&&$lh===''&&$c['settings']['scheme']==='') throw new RuntimeException('Deep links need a link domain or a custom scheme');
  if($c['settings']['appLinks']&&($lh===''||!$c['settings']['deepLinks'])) throw new RuntimeException('Verified App Links need Deep links on and a link domain');
  if($lh!==''&&$lh!==$ph&&!str_ends_with($lh,'.'.$ph)) throw new RuntimeException('The link domain must be the website domain or one of its subdomains');
  if($c['settings']['updates']){
    q('UPDATE projects SET update_token=COALESCE(update_token,?) WHERE id=?',[bin2hex(random_bytes(32)),$pid]);
    $api=rtrim(env('BASE_URL'),'/').'/index.php?p=update'; if(!str_starts_with($api,'https://')) throw new RuntimeException('BASE_URL must start with https://');
    $c['update']=['api'=>$api,'token'=>q('SELECT update_token FROM projects WHERE id=?',[$pid])->fetchColumn()];
  } else unset($c['update']);
  q('INSERT INTO build_jobs(project_id,version_name,version_code,config) VALUES(?,?,?,?)',[$pid,$c['versionName'],$c['versionCode'],json_encode($c)]);
  $id=db()->lastInsertId(); db()->commit(); return (int)$id;
}
function storageDir(string $sub=''): string {
  $root=rtrim(env('STORAGE'),'/');
  if(!is_dir($root)&&!@mkdir($root,0700,true)) throw new RuntimeException('The storage folder cannot be created. Set STORAGE in config.php to a folder this server can write to.');
  if(!is_writable($root)) throw new RuntimeException('The storage folder is not writable. Fix the permissions of the STORAGE folder in config.php.');
  if(!is_file("$root/.htaccess")){ @file_put_contents("$root/.htaccess","<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n"); @file_put_contents("$root/index.html",''); }
  if($sub==='') return $root;
  $d="$root/$sub"; if(!is_dir($d)&&!@mkdir($d,0700,true)) throw new RuntimeException("Cannot create the storage subfolder '$sub'."); return $d;
}
function uploadCheck(?array $f,int $max,string $what): void {
  if(!$f||($f['error']??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) throw new RuntimeException("Please choose a $what file.");
  if(in_array($f['error'],[UPLOAD_ERR_INI_SIZE,UPLOAD_ERR_FORM_SIZE],true)) throw new RuntimeException("The $what file is larger than this server allows for uploads.");
  if($f['error']!==UPLOAD_ERR_OK||!is_uploaded_file($f['tmp_name'])) throw new RuntimeException("The $what upload failed (code ".(int)$f['error'].'). Try again.');
  if($f['size']>$max) throw new RuntimeException("The $what file is too large (limit ".round($max/1048576,1).' MB).');
}
/** Reads a PKCS12 keystore with PHP openssl (no external programs). Returns [sha256 fingerprint, expiry timestamp]. */
function p12Info(string $bytes,string $pass): array {
  if(!extension_loaded('openssl')) throw new RuntimeException('The PHP openssl extension is not enabled on this server.');
  while(openssl_error_string()!==false){}
  if(!@openssl_pkcs12_read($bytes,$c,$pass)||empty($c['cert'])||empty($c['pkey'])){
    $errs=''; while(($m=openssl_error_string())!==false) $errs.=$m.' ';
    // code 1 = wrong password, 2 = encryption this server's OpenSSL no longer supports (old Java keystores), 0 = something else
    throw new RuntimeException('Cannot open as PKCS12',preg_match('/mac verify|invalid password/i',$errs)?1:(preg_match('/unsupported|legacy|rc2|rc4|disabled/i',$errs)?2:0));
  }
  $fp=openssl_x509_fingerprint($c['cert'],'sha256'); $i=openssl_x509_parse($c['cert']);
  if(!$fp||!$i) throw new RuntimeException('Cannot read the certificate');
  return [strtolower($fp),(int)($i['validTo_time_t']??0)];
}
/** JKS keystores need keytool. Returns [sha256 fingerprint, expiry timestamp]. */
function jksInfo(string $file,string $pass,string $alias,string $dir): array {
  if(!function_exists('proc_open')) throw new RuntimeException('This server cannot run keytool.');
  $log=tempnam(sys_get_temp_dir(),'k');
  try {
    if($alias==='') $alias=detectAlias($file,$pass);
    run(['keytool','-list','-v','-keystore',$file,'-alias',$alias,'-storepass:env','KS_PASS'],$dir,$log,['KS_PASS'=>$pass]); $out=(string)file_get_contents($log);
    if(!str_contains($out,'PrivateKeyEntry')) throw new RuntimeException('The alias is not a private key entry');
    if(!preg_match('/SHA256:\s*([0-9A-F:]{95})/',$out,$m)) throw new RuntimeException('Cannot read the certificate');
    $t=preg_match('/until:\s*(.+)$/m',$out,$u)?strtotime(trim($u[1])):false;
    return [strtolower(str_replace(':','',$m[1])),$t?:0];
  } catch(RuntimeException $e){ throw new RuntimeException(str_starts_with($e->getMessage(),'keytool failed')?'Cannot open the keystore. Check the password and the alias.':$e->getMessage()); }
  finally { @unlink($log); }
}
function fpFmt(string $sha): string { return str_starts_with($sha,'pending:')?'pending (the build server verifies it at the first build)':strtoupper(implode(':',str_split($sha,2))); }
/** Called by the worker for keystores this web server could not read. Fills in fingerprint, alias and expiry. */
function resolveCert(array $j): string {
  $pw=unseal($j['pass_enc']); $alias=$j['alias']!==''?$j['alias']:detectAlias($j['ks'],$pw);
  [$fp,$exp]=jksInfo($j['ks'],$pw,$alias,dirname($j['ks']));
  q('UPDATE signing_certificates SET sha256=?,alias=?,expires_at=? WHERE id=?',[$fp,$alias,$exp?date('Y-m-d',$exp):null,$j['cid']]);
  return $fp;
}
function detectAlias(string $ks,string $pass): string {
  $log=tempnam(sys_get_temp_dir(),'a');
  try { run(['keytool','-list','-keystore',$ks,'-storepass:env','KS_PASS'],dirname($ks),$log,['KS_PASS'=>$pass]);
    if(!preg_match('/^([^,\n]+),.*PrivateKeyEntry/m',(string)file_get_contents($log),$m)) throw new RuntimeException('No private key found in the keystore'); return trim($m[1]); }
  finally { @unlink($log); }
}
function newKey(string $arg): int {
  if(!extension_loaded('openssl')) throw new RuntimeException('The PHP openssl extension is required to create a keystore.');
  $label=trim(preg_replace('/[^A-Za-z0-9 ]/','',$arg)); if($label==='') $label='App';
  $dir=storageDir('keys'); $pw=bin2hex(random_bytes(24));
  $pk=openssl_pkey_new(['private_key_bits'=>2048,'private_key_type'=>OPENSSL_KEYTYPE_RSA]);
  if(!$pk) throw new RuntimeException('Could not generate a key. The server openssl setup may be incomplete.');
  $csr=openssl_csr_new(['commonName'=>$label],$pk,['digest_alg'=>'sha256']);
  $x=$csr?openssl_csr_sign($csr,null,$pk,10000,['digest_alg'=>'sha256']):false;
  if(!$x||!openssl_pkcs12_export($x,$out,$pk,$pw,['friendly_name'=>'app'])) throw new RuntimeException('Could not create the keystore on this server.');
  $fp=strtolower((string)openssl_x509_fingerprint($x,'sha256')); if(strlen($fp)!==64) throw new RuntimeException('Could not read the new certificate.');
  $file="$dir/".bin2hex(random_bytes(16)).'.p12';
  if(file_put_contents($file,$out)===false) throw new RuntimeException('Cannot write the keystore file. Check the STORAGE folder permissions.'); chmod($file,0600);
  q('INSERT INTO signing_certificates(label,file,pass_enc,sha256,expires_at,alias) VALUES(?,?,?,?,?,?)',[$label,$file,seal($pw),$fp,date('Y-m-d',time()+10000*86400),'app']);
  return (int)db()->lastInsertId();
}
function addKeystore(string $tmp,string $label,string $pass,string $alias): int {
  $label=trim(preg_replace('/[^A-Za-z0-9 ._-]/','',$label)); $alias=trim($alias);
  if($label===''||$pass===''||strlen($pass)>256||($alias!==''&&!preg_match('/^[A-Za-z0-9_.-]{1,64}$/D',$alias))) throw new RuntimeException('A label and the keystore password are required. The alias may only contain letters, digits and . _ -');
  $bytes=(string)file_get_contents($tmp); if($bytes==='') throw new RuntimeException('The file is empty.');
  $dir=storageDir('keys'); $file="$dir/".bin2hex(random_bytes(16)).'.ks';
  if(file_put_contents($file,$bytes)===false) throw new RuntimeException('Cannot write the keystore file. Check the STORAGE folder permissions.'); chmod($file,0600);
  try {
    try { [$fp,$exp]=p12Info($bytes,$pass); }
    catch(RuntimeException $e){
      if($e->getCode()===1) throw new RuntimeException('The keystore password is wrong.');
      $jks=in_array(bin2hex(substr($bytes,0,4)),['feedfeed','cececece'],true);
      if($jks&&$alias==='') throw new RuntimeException('For a JKS keystore the key alias is required.');
      if(function_exists('proc_open')) [$fp,$exp]=jksInfo($file,$pass,$alias,$dir);
      elseif($jks||$e->getCode()===2){ $fp='pending:'.bin2hex(random_bytes(8)); $exp=0; }   // verified later by the build server
      else throw new RuntimeException('This file could not be read as a keystore. It must be a .p12, .pfx or .jks file.');
    }
    if(q('SELECT 1 FROM signing_certificates WHERE sha256=?',[$fp])->fetch()) throw new RuntimeException('This certificate is already registered.');
    if($exp&&$exp<time()) throw new RuntimeException('This certificate has expired.');
    q('INSERT INTO signing_certificates(label,file,pass_enc,sha256,expires_at,alias) VALUES(?,?,?,?,?,?)',[$label,$file,seal($pass),$fp,$exp?date('Y-m-d',$exp):null,$alias]);
    return (int)db()->lastInsertId();
  } catch(Throwable $e){ @unlink($file); throw $e; }
}
function testCert(int $id): void {
  $c=q('SELECT * FROM signing_certificates WHERE id=?',[$id])->fetch(); if(!$c||!is_file($c['file'])) throw new RuntimeException('The keystore file is missing on the server.');
  $pw=unseal($c['pass_enc']);
  if(str_starts_with($c['sha256'],'pending:')){
    if(!function_exists('proc_open')) throw new RuntimeException('This server cannot read this keystore. It will be verified by the build server the first time you build an app with it.');
    [$fp,$exp]=jksInfo($c['file'],$pw,$c['alias'],dirname($c['file']));
    q('UPDATE signing_certificates SET sha256=?,expires_at=? WHERE id=?',[$fp,$exp?date('Y-m-d',$exp):null,$id]); return;
  }
  try { [$fp]=p12Info((string)file_get_contents($c['file']),$pw); } catch(RuntimeException $e){ [$fp]=jksInfo($c['file'],$pw,$c['alias'],dirname($c['file'])); }
  if(!hash_equals($c['sha256'],$fp)) throw new RuntimeException('The fingerprint does not match the stored value.');
}
function deleteCert(int $id): void {
  if(q('SELECT 1 FROM projects WHERE certificate_id=?',[$id])->fetch()) throw new RuntimeException('This certificate is used by an app and cannot be deleted.');
  $c=q('SELECT file FROM signing_certificates WHERE id=?',[$id])->fetch(); if(!$c) throw new RuntimeException('Certificate not found.');
  q('DELETE FROM signing_certificates WHERE id=?',[$id]); if(is_file($c['file'])) @unlink($c['file']);
}
const BOOLS=['statusHidden','statusLight','navLight','fullscreen','keepAwake','progress','tel','mail','whatsapp','remember','deepLinks','appLinks','updates','upload','downloads','openAfter','extLinks','offlineScreen','thirdPartyCookies'];
function defaults(): array { return ['theme'=>'system','orientation'=>'auto','backBehavior'=>'history','statusColor'=>'#ffffff','navColor'=>'#ffffff','splashColor'=>'#ffffff','splashColorDark'=>'#000000','statusHidden'=>false,'statusLight'=>true,'navLight'=>true,'fullscreen'=>false,'keepAwake'=>false,'progress'=>true,'tel'=>true,'mail'=>true,'whatsapp'=>true,'remember'=>true,'updates'=>false,'deepLinks'=>false,'appLinks'=>false,'linkHost'=>'','linkPaths'=>'/','scheme'=>'','upload'=>true,'downloads'=>true,'openAfter'=>true,'extLinks'=>true,'offlineScreen'=>true,'thirdPartyCookies'=>false]; }
function sanitizeSettings(array $in): array {
  $d=defaults(); $in=array_merge($d,$in); $o=[]; $enum=['theme'=>['light','dark','system'],'orientation'=>['portrait','landscape','auto'],'backBehavior'=>['history','exit']];
  foreach($d as $k=>$v){ $x=$in[$k];
    if(is_bool($v)) $o[$k]=filter_var($x,FILTER_VALIDATE_BOOLEAN);
    elseif(isset($enum[$k])) $o[$k]=in_array($x,$enum[$k],true)?$x:$v;
    elseif($k==='linkHost'){ $x=strtolower(trim((string)$x)); $o[$k]=preg_match('/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/D',$x)?$x:''; }
    elseif($k==='linkPaths'){ $ps=[]; foreach(explode(',',(string)$x) as $pp){ $pp=trim($pp); if(preg_match('#^/[A-Za-z0-9/_.-]{0,100}$#D',$pp)) $ps[]=$pp; } $o[$k]=implode(',',array_slice(array_unique($ps),0,10))?:'/'; }
    elseif($k==='scheme'){ $x=strtolower(trim((string)$x)); $o[$k]=preg_match('/^[a-z][a-z0-9.+-]{2,30}$/D',$x)&&!in_array($x,['http','https','file','content','javascript','intent','data','tel','mailto','sms','geo','market','whatsapp'],true)?$x:''; }
    else $o[$k]=preg_match('/^#[0-9a-fA-F]{6}$/D',(string)$x)?strtolower($x):$v; }
  return $o;
}
function settingsFor(int $pid): array { $r=q('SELECT config FROM project_configurations WHERE project_id=?',[$pid])->fetchColumn(); return sanitizeSettings($r?json_decode($r,true)??[]:[]); }
function saveSettings(int $pid,array $s): void {
  $j=json_encode(sanitizeSettings($s)); $own=!db()->inTransaction(); if($own) db()->beginTransaction();
  q('REPLACE INTO project_configurations(project_id,config) VALUES(?,?)',[$pid,$j]); q('INSERT INTO config_history(project_id,config) VALUES(?,?)',[$pid,$j]);
  if($own) db()->commit();
}
function fetchPublic(string $url): array {
  $u=parse_url($url); if(($u['scheme']??'')!=='https'||empty($u['host'])||($u['port']??443)!==443) throw new RuntimeException('A plain HTTPS URL is required');
  $ips=gethostbynamel($u['host'])?:[]; if(!$ips) throw new RuntimeException('The domain does not resolve');
  foreach($ips as $ip) if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_GLOBAL_RANGE)) throw new RuntimeException('The domain resolves to a restricted address');
  $body=''; $c=curl_init($url);
  curl_setopt_array($c,[CURLOPT_TIMEOUT=>15,CURLOPT_PROXY=>'',CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_RESOLVE=>[$u['host'].':443:'.$ips[0]],
    CURLOPT_WRITEFUNCTION=>function($ch,$d) use(&$body){ $body.=$d; return strlen($body)>65536?0:strlen($d); }]);
  if(curl_exec($c)===false&&strlen($body)<=65536) throw new RuntimeException('Cannot connect: '.curl_error($c));
  return [curl_getinfo($c,CURLINFO_RESPONSE_CODE),$body,(string)curl_getinfo($c,CURLINFO_CONTENT_TYPE)];
}
/** Checks the published assetlinks.json only. It cannot prove that a phone has verified the link. */
function verifyAssetLinks(int $pid): array {
  $p=q('SELECT p.package_name,c.sha256 FROM projects p JOIN signing_certificates c ON c.id=p.certificate_id WHERE p.id=?',[$pid])->fetch(); if(!$p) throw new RuntimeException('Project not found');
  $host=settingsFor($pid)['linkHost']; if($host==='') throw new RuntimeException('Save a link domain in Customize first');
  if(str_starts_with($p['sha256'],'pending:')) throw new RuntimeException('The signing certificate has not been verified yet. Build an app with it once first.');
  $fp=strtoupper(implode(':',str_split($p['sha256'],2))); $why=[];
  try { [$code,$body,$ct]=fetchPublic("https://$host/.well-known/assetlinks.json"); } catch(RuntimeException $e){ $code=0; $body=''; $ct=''; $why[]=$e->getMessage(); }
  if($code>=300&&$code<400) $why[]="The server redirects (HTTP $code). Android does not follow redirects for this file; serve it directly.";
  elseif($code&&$code!==200) $why[]="HTTP $code instead of 200.";
  elseif($code===200){
    $j=json_decode($body,true);
    if(!is_array($j)) $why[]='The file is not valid JSON.';
    else { $pkg=false; $hit=false;
      foreach($j as $st){ if(!is_array($st)||!in_array('delegate_permission/common.handle_all_urls',(array)($st['relation']??[]),true)) continue;
        $t=(array)($st['target']??[]); if(($t['namespace']??'')!=='android_app'||($t['package_name']??'')!==$p['package_name']) continue;
        $pkg=true; if(in_array($fp,array_map('strtoupper',(array)($t['sha256_cert_fingerprints']??[])),true)) $hit=true; }
      if(!$pkg) $why[]='No statement for package '.$p['package_name'].'.';
      elseif(!$hit) $why[]='Package found, but the SHA-256 fingerprint differs from this project\'s certificate. (If you use Google Play App Signing, add the Play signing key fingerprint too.)';
    }
    if(stripos($ct,'json')===false) $why[]="Warning: Content-Type is '$ct'; application/json is recommended.";
  }
  $ok=!array_filter($why,fn($w)=>!str_starts_with($w,'Warning'));
  q('INSERT INTO app_links_checks(project_id,host,ok,detail) VALUES(?,?,?,?)',[$pid,$host,$ok?1:0,implode("\n",$why)]);
  return ['ok'=>$ok,'why'=>$why];
}
/** Structured JSON log line in STORAGE/logs/app.log. Secrets are redacted; context holds scalars only. */
function logEvent(string $level,string $cat,string $msg,array $ctx=[]): void {
  $msg=preg_replace(['/(pass(word)?|token|secret|authorization|bearer)[=:\s]+\S+/i','/\b[0-9a-f]{32,}\b/i'],['$1=[redacted]','[hex]'],$msg);
  $ctx=array_filter($ctx,'is_scalar'); $dir=((getenv('STORAGE')?:(defined('STORAGE')?STORAGE:''))?:sys_get_temp_dir()).'/logs';
  if(!is_dir($dir)) @mkdir($dir,0700,true);
  @file_put_contents("$dir/app.log",json_encode(['t'=>date('c'),'level'=>$level,'cat'=>$cat,'msg'=>mb_substr($msg,0,500),'ctx'=>$ctx])."\n",FILE_APPEND|LOCK_EX);
}

// ===== build worker =====
const CANCEL='cancelled by user';
function stage(int $id,string $s): void { if(!q("UPDATE build_jobs SET status=? WHERE id=? AND status<>'cancelled'",[$s,$id])->rowCount()) throw new RuntimeException(CANCEL); q('INSERT INTO build_events(build_id,stage) VALUES(?,?)',[$id,$s]); beat(); echo "#$id $s\n"; }
function beat(): void { q('REPLACE INTO worker_status(name,last_seen,disk_free) VALUES(?,NOW(),?)',[gethostname().':'.getmypid(),(int)disk_free_space(sys_get_temp_dir())]); }
function claim(): ?array {
  db()->beginTransaction();
  $sql="SELECT j.*,c.file ks,c.pass_enc,c.sha256 cert,c.alias,c.id cid FROM build_jobs j JOIN projects p ON p.id=j.project_id JOIN signing_certificates c ON c.id=p.certificate_id WHERE j.status='queued' ORDER BY j.id LIMIT 1 FOR UPDATE"; try { $j=q($sql." SKIP LOCKED")->fetch(); } catch(PDOException $e){ $j=q($sql)->fetch(); }
  if($j) q("UPDATE build_jobs SET status='preparing',started_at=NOW() WHERE id=?",[$j['id']]);
  db()->commit(); return $j?:null;
}
function png(GdImage $src,int $canvas,int $size,string $out): void {
  $im=imagecreatetruecolor($canvas,$canvas); imagealphablending($im,false); imagesavealpha($im,true);
  imagefill($im,0,0,imagecolorallocatealpha($im,0,0,0,127)); $o=intdiv($canvas-$size,2);
  imagecopyresampled($im,$src,$o,$o,0,0,$size,$size,imagesx($src),imagesy($src));
  is_dir(dirname($out))||mkdir(dirname($out),0700,true); imagepng($im,$out);
}
function themes(array $s,string $res): void {
  $light='android:Theme.Material.Light.NoActionBar'; $dark='android:Theme.Material.NoActionBar';
  foreach(['values'=>false,'values-night'=>true,'values-v31'=>false,'values-night-v31'=>true] as $d=>$night){
    $p=$s['theme']==='light'?$light:($s['theme']==='dark'?$dark:($night?$dark:$light));
    $x='<item name="android:windowBackground">@drawable/splash_bg</item>';
    if(str_ends_with($d,'v31')) $x.='<item name="android:windowSplashScreenBackground">@color/splash</item><item name="android:windowSplashScreenAnimatedIcon">@drawable/ic_fg</item>';
    is_dir("$res/$d")||mkdir("$res/$d",0700,true);
    file_put_contents("$res/$d/styles.xml","<resources><style name=\"AppTheme\" parent=\"$p\">$x</style></resources>");
  }
  $day=$s['theme']==='dark'?$s['splashColorDark']:$s['splashColor']; $nt=$s['theme']==='light'?$s['splashColor']:$s['splashColorDark'];
  is_dir("$res/values-night")||mkdir("$res/values-night",0700,true); is_dir("$res/drawable")||mkdir("$res/drawable",0700,true);
  file_put_contents("$res/values/splash.xml","<resources><color name=\"splash\">$day</color></resources>");
  file_put_contents("$res/values-night/splash.xml","<resources><color name=\"splash\">$nt</color></resources>");
  file_put_contents("$res/drawable/splash_bg.xml",'<layer-list xmlns:android="http://schemas.android.com/apk/res/android"><item android:drawable="@color/splash"/><item><bitmap android:src="@drawable/ic_fg" android:gravity="center"/></item></layer-list>');
}
function generate(array $c,string $w): void {
  $res="$w/app/src/main/res"; $assets="$w/app/src/main/assets"; mkdir("$res/values",0700,true); mkdir("$res/mipmap-anydpi-v26",0700,true); mkdir($assets,0700,true);
  file_put_contents("$w/app.json",json_encode(['package'=>$c['package'],'versionCode'=>$c['versionCode'],'versionName'=>$c['versionName']]));
  file_put_contents("$assets/config.json",json_encode(['url'=>$c['url'],'color'=>$c['color'],'camera'=>!empty($c['camera']),'mic'=>!empty($c['mic']),'location'=>!empty($c['location']),'settings'=>sanitizeSettings($c['settings']??[]),'update'=>$c['update']??null]));
  $n=addcslashes($c['name'],"\\'\""); if(preg_match('/^[@?]/',$n)) $n="\\$n";
  file_put_contents("$res/values/strings.xml",'<resources><string name="app_name" formatted="false">'.htmlspecialchars($n,ENT_XML1|ENT_NOQUOTES).'</string></resources>');
  file_put_contents("$res/values/colors.xml",'<resources><color name="brand">'.$c['color'].'</color></resources>');
  $s=sanitizeSettings($c['settings']??[]); themes($s,$res); $perm='';
  if(!empty($c['camera'])) $perm.='<uses-permission android:name="android.permission.CAMERA"/><uses-feature android:name="android.hardware.camera" android:required="false"/>';
  if(!empty($c['mic'])) $perm.='<uses-permission android:name="android.permission.RECORD_AUDIO"/><uses-feature android:name="android.hardware.microphone" android:required="false"/>';
  if(!empty($c['location'])) $perm.='<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/><uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION"/><uses-feature android:name="android.hardware.location" android:required="false"/>';
  if(!empty($c['update'])) $perm.='<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>';
  $flt='';
  if($s['deepLinks']){
    $act='<action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.DEFAULT"/><category android:name="android.intent.category.BROWSABLE"/>';
    if($s['linkHost']!==''){ $dat=''; foreach(explode(',',$s['linkPaths']) as $pp) $dat.='<data android:pathPrefix="'.$pp.'"/>';
      $flt.='<intent-filter'.($s['appLinks']?' android:autoVerify="true"':'').'>'.$act.'<data android:scheme="https"/><data android:host="'.$s['linkHost'].'"/>'.$dat.'</intent-filter>'; }
    if($s['scheme']!=='') $flt.='<intent-filter>'.$act.'<data android:scheme="'.$s['scheme'].'"/></intent-filter>';
  }
  $mf="$w/app/src/main/AndroidManifest.xml"; file_put_contents($mf,str_replace(['<!--PERMS-->','__ORIENT__','<!--FILTERS-->'],[$perm,['portrait'=>'portrait','landscape'=>'landscape'][$s['orientation']]??'unspecified',$flt],file_get_contents($mf)));
  $src=imagecreatefrompng($c['icon']); imagepalettetotruecolor($src);
  png($src,192,192,"$res/mipmap-xxxhdpi/ic_launcher.png"); png($src,432,264,"$res/drawable-nodpi/ic_fg.png");
  file_put_contents("$res/mipmap-anydpi-v26/ic_launcher.xml",'<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android"><background android:drawable="@color/brand"/><foreground android:drawable="@drawable/ic_fg"/></adaptive-icon>');
}
function recover(): void {
  $n=q("UPDATE build_jobs SET status='failed',error='Interrupted: the worker stopped or the build exceeded 30 minutes. Retry the build.',finished_at=NOW() WHERE status IN('preparing','compiling','signing','verifying') AND started_at<NOW()-INTERVAL 30 MINUTE")->rowCount();
  if($n) logEvent('warning','build',"$n interrupted build(s) marked failed");
  foreach(glob(sys_get_temp_dir().'/w2a-*')?:[] as $p) if(filemtime($p)<time()-7200){ is_dir($p)?run(['rm','-rf',$p],sys_get_temp_dir(),'/dev/null'):@unlink($p); }
  q("DELETE FROM activity_logs WHERE action LIKE 'fail %' AND created_at<NOW()-INTERVAL 7 DAY"); q('DELETE FROM update_checks WHERE checked_at<NOW()-INTERVAL 90 DAY');
}

function templateFiles(): array { return [
    'settings.gradle'=><<<'W2A_EOF'
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = 'shell'
include ':app'
W2A_EOF,
    'build.gradle'=><<<'W2A_EOF'
plugins { id 'com.android.application' version '8.13.0' apply false }
W2A_EOF,
    'gradle.properties'=><<<'W2A_EOF'
org.gradle.jvmargs=-Xmx1536m
W2A_EOF,
    'app/build.gradle'=><<<'W2A_EOF'
plugins { id 'com.android.application' }
def c = new groovy.json.JsonSlurper().parse(rootProject.file('app.json'))
android {
  namespace 'app.w2a.shell'
  compileSdk 36
  defaultConfig { applicationId c['package']; minSdk 24; targetSdk 36; versionCode c.versionCode as int; versionName c.versionName }
  compileOptions { sourceCompatibility JavaVersion.VERSION_17; targetCompatibility JavaVersion.VERSION_17 }
  lint { checkReleaseBuilds false }
}
W2A_EOF,
    'app/src/main/AndroidManifest.xml'=><<<'W2A_EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
 <uses-permission android:name="android.permission.INTERNET"/>
 <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
 <!--PERMS-->
 <application android:label="@string/app_name" android:icon="@mipmap/ic_launcher" android:allowBackup="false" android:usesCleartextTraffic="false" android:theme="@style/AppTheme">
  <activity android:name="app.w2a.shell.MainActivity" android:exported="true" android:launchMode="singleTask" android:screenOrientation="__ORIENT__" android:configChanges="orientation|screenSize|smallestScreenSize|screenLayout|keyboardHidden|uiMode">
   <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
   <!--FILTERS-->
  </activity>
 </application>
</manifest>
W2A_EOF,
    'app/src/main/java/app/w2a/shell/MainActivity.java'=><<<'W2A_EOF'
package app.w2a.shell;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.*;
import android.view.*;
import android.webkit.*;
import android.widget.*;
import org.json.JSONObject;
import java.io.InputStream;
import java.util.Scanner;

public class MainActivity extends Activity {
  private WebView web; private ValueCallback<Uri[]> files; private String home, failed; private boolean camOn, micOn, locOn;
  private boolean allowUpload, allowDownloads, openAfter, extLinks, offlineScreen, thirdCookies;
  private boolean deepOn; private String linkHost = "", linkPaths = "/", customScheme = "";
  private boolean updatesOn; private String updateApi, updateToken;
  private AlertDialog dialog; private Runnable timeout; private ConnectivityManager.NetworkCallback netCb; private BroadcastReceiver dlReceiver;
  private final Handler handler = new Handler(Looper.getMainLooper()); private final java.util.Set<Long> mine = new java.util.HashSet<>();
  private int statusColor, navColor; private boolean statusLight, navLight, statusHidden, fullscreen, keepAwake, showProgress, allowTel, allowMail, allowWa, remember, exitOnBack;
  private PermissionRequest webReq; private String[] webRes; private GeolocationPermissions.Callback geoCb; private String geoOrigin;

  @Override protected void onCreate(Bundle state) {
    super.onCreate(state);
    int color;
    try (InputStream in = getAssets().open("config.json")) {
      JSONObject c = new JSONObject(new Scanner(in, "UTF-8").useDelimiter("\\A").next());
      home = c.getString("url"); color = Color.parseColor(c.getString("color"));
      JSONObject st = c.getJSONObject("settings");
      statusColor = Color.parseColor(st.getString("statusColor")); navColor = Color.parseColor(st.getString("navColor"));
      statusLight = st.getBoolean("statusLight"); navLight = st.getBoolean("navLight"); statusHidden = st.getBoolean("statusHidden");
      fullscreen = st.getBoolean("fullscreen"); keepAwake = st.getBoolean("keepAwake"); showProgress = st.getBoolean("progress");
      allowTel = st.getBoolean("tel"); allowMail = st.getBoolean("mail"); allowWa = st.getBoolean("whatsapp"); remember = st.getBoolean("remember");
      exitOnBack = "exit".equals(st.getString("backBehavior"));
      deepOn = st.optBoolean("deepLinks", false); linkHost = st.optString("linkHost", ""); linkPaths = st.optString("linkPaths", "/"); customScheme = st.optString("scheme", "");
      allowUpload = st.optBoolean("upload", true); allowDownloads = st.optBoolean("downloads", true); openAfter = st.optBoolean("openAfter", true);
      extLinks = st.optBoolean("extLinks", true); offlineScreen = st.optBoolean("offlineScreen", true); thirdCookies = st.optBoolean("thirdPartyCookies", false);
      JSONObject up = c.optJSONObject("update"); updatesOn = st.optBoolean("updates", false) && up != null;
      if (updatesOn) { updateApi = up.getString("api"); updateToken = up.getString("token"); }
      camOn = c.optBoolean("camera"); micOn = c.optBoolean("mic"); locOn = c.optBoolean("location");
    } catch (Exception e) { throw new RuntimeException(e); }
    FrameLayout root = new FrameLayout(this), content = new FrameLayout(this);
    web = new WebView(this);
    ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
    bar.setProgressTintList(android.content.res.ColorStateList.valueOf(color));
    content.addView(web);
    if (showProgress) content.addView(bar, new FrameLayout.LayoutParams(-1, 12, Gravity.TOP));
    View top = new View(this), bot = new View(this);
    top.setBackgroundColor(statusColor); bot.setBackgroundColor(navColor);
    root.addView(content);
    root.addView(top, new FrameLayout.LayoutParams(-1, 0, Gravity.TOP));
    root.addView(bot, new FrameLayout.LayoutParams(-1, 0, Gravity.BOTTOM));
    setContentView(root);
    if (keepAwake) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    if (Build.VERSION.SDK_INT >= 30) {
      root.setOnApplyWindowInsetsListener((v, in) -> {
        android.graphics.Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime() | WindowInsets.Type.displayCutout());
        content.setPadding(i.left, i.top, i.right, i.bottom);
        top.getLayoutParams().height = i.top; bot.getLayoutParams().height = in.getInsets(WindowInsets.Type.navigationBars()).bottom;
        top.requestLayout(); bot.requestLayout(); return WindowInsets.CONSUMED;
      });
      WindowInsetsController wc = getWindow().getInsetsController();
      wc.setSystemBarsAppearance((statusLight ? WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS : 0) | (navLight ? WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS : 0),
        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
      int hide = (statusHidden || fullscreen ? WindowInsets.Type.statusBars() : 0) | (fullscreen ? WindowInsets.Type.navigationBars() : 0);
      if (hide != 0) { wc.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE); wc.hide(hide); }
    } else {
      getWindow().setStatusBarColor(statusColor); getWindow().setNavigationBarColor(navColor);
      int f = (statusLight ? View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR : 0) | (navLight ? View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR : 0);
      if (fullscreen) f |= View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY;
      getWindow().getDecorView().setSystemUiVisibility(f);
      if (statusHidden) getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
    }

    WebSettings s = web.getSettings();
    s.setJavaScriptEnabled(true); s.setDomStorageEnabled(true);
    s.setAllowFileAccess(false); s.setAllowContentAccess(false);
    s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW); s.setGeolocationEnabled(locOn);
    WebView.setWebContentsDebuggingEnabled(false);
    if (Build.VERSION.SDK_INT >= 26) s.setSafeBrowsingEnabled(true);
    CookieManager.getInstance().setAcceptCookie(true);
    CookieManager.getInstance().setAcceptThirdPartyCookies(web, thirdCookies);

    web.setWebViewClient(new WebViewClient() {
      @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
        Uri u = r.getUrl(); String sc = u.getScheme();
        if ("https".equals(sc) && (!r.isForMainFrame() || isInternal(u.getHost()) || r.isRedirect())) return false;
        if (r.hasGesture() || "https".equals(sc)) open(u);
        return true;
      }
      @Override public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
        if (r.isForMainFrame()) showError(r.getUrl().toString(), online() ? "The website cannot be reached right now. Try again shortly." : "No internet connection.");
      }
      @Override public void onReceivedSslError(WebView v, android.webkit.SslErrorHandler h, android.net.http.SslError e) {
        h.cancel(); showError(e.getUrl(), "The security certificate of this website is not trusted. The connection was blocked.");
      }
      @Override public boolean onRenderProcessGone(WebView v, android.webkit.RenderProcessGoneDetail d) {
        toast("The page stopped unexpectedly. Restarting."); finish(); startActivity(new Intent(MainActivity.this, MainActivity.class)); return true;
      }
      @Override public void onPageStarted(WebView v, String url, android.graphics.Bitmap icon) { handler.removeCallbacks(timeout); handler.postDelayed(timeout, 30000); }
      @Override public void onPageFinished(WebView v, String url) { handler.removeCallbacks(timeout); CookieManager.getInstance().flush(); if (dialog == null || !dialog.isShowing()) failed = null; }
    });
    web.setWebChromeClient(new WebChromeClient() {
      @Override public void onProgressChanged(WebView v, int p) { bar.setProgress(p); bar.setVisibility(p < 100 ? View.VISIBLE : View.GONE); }
      @Override public void onPermissionRequest(PermissionRequest r) {
        if (!sameHost(r.getOrigin().getHost())) { r.deny(); return; }
        java.util.ArrayList<String> res = new java.util.ArrayList<>(), need = new java.util.ArrayList<>();
        for (String s : r.getResources()) {
          String p = s.equals(PermissionRequest.RESOURCE_VIDEO_CAPTURE) && camOn ? android.Manifest.permission.CAMERA
                   : s.equals(PermissionRequest.RESOURCE_AUDIO_CAPTURE) && micOn ? android.Manifest.permission.RECORD_AUDIO : null;
          if (p == null) continue;
          res.add(s); if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) need.add(p);
        }
        if (res.isEmpty()) { r.deny(); return; }
        if (need.isEmpty()) { r.grant(res.toArray(new String[0])); return; }
        if (webReq != null) webReq.deny();
        webReq = r; webRes = res.toArray(new String[0]);
        requestPermissions(need.toArray(new String[0]), 2);
      }
      @Override public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback cb) {
        if (!locOn || !sameHost(Uri.parse(origin).getHost())) { cb.invoke(origin, false, false); return; }
        if (checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED) { cb.invoke(origin, true, false); return; }
        if (geoCb != null) geoCb.invoke(geoOrigin, false, false);
        geoCb = cb; geoOrigin = origin;
        requestPermissions(new String[]{android.Manifest.permission.ACCESS_FINE_LOCATION, android.Manifest.permission.ACCESS_COARSE_LOCATION}, 3);
      }
      @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
        if (!allowUpload) { cb.onReceiveValue(null); return true; }
        if (files != null) files.onReceiveValue(null);
        files = cb;
        Intent i = p.createIntent();
        if (p.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        try { startActivityForResult(i, 1); } catch (ActivityNotFoundException e) { files = null; return false; }
        return true;
      }
    });
    web.setDownloadListener((url, ua, cd, mime, len) -> {
      if (!allowDownloads) { toast("Downloads are disabled in this app"); return; }
      if (!url.startsWith("https://")) { toast("This download type is not supported"); return; }
      String name = URLUtil.guessFileName(url, cd, mime);
      DownloadManager.Request r = new DownloadManager.Request(Uri.parse(url));
      r.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
      String ck = CookieManager.getInstance().getCookie(url);
      if (ck != null) r.addRequestHeader("Cookie", ck);
      r.addRequestHeader("User-Agent", ua);
      if (Build.VERSION.SDK_INT >= 29) r.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);
      else r.setDestinationInExternalFilesDir(this, Environment.DIRECTORY_DOWNLOADS, name);
      mine.add(((DownloadManager) getSystemService(DOWNLOAD_SERVICE)).enqueue(r));
      toast("Downloading " + name);
    });
    timeout = () -> { if (web.getProgress() < 100) { web.stopLoading(); showError(web.getUrl() != null ? web.getUrl() : home, online() ? "The website is taking too long to respond." : "No internet connection."); } };
    netCb = new ConnectivityManager.NetworkCallback() { @Override public void onAvailable(Network n) {
      runOnUiThread(() -> { if (failed != null) { if (dialog != null) dialog.dismiss(); String f = failed; failed = null; web.loadUrl(f); } }); } };
    ((ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE)).registerDefaultNetworkCallback(netCb);
    if ((allowDownloads && openAfter) || updatesOn) {
      dlReceiver = new BroadcastReceiver() { @Override public void onReceive(Context c, Intent i) {
        long id = i.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1);
        if (!mine.remove(id)) return;
        DownloadManager dm = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
        try (android.database.Cursor cu = dm.query(new DownloadManager.Query().setFilterById(id))) {
          if (!cu.moveToFirst() || cu.getInt(cu.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS)) != DownloadManager.STATUS_SUCCESSFUL) { toast("Download failed"); return; }
        }
        Uri u = dm.getUriForDownloadedFile(id); if (u == null) return;
        try { startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(u, dm.getMimeTypeForDownloadedFile(id)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)); }
        catch (ActivityNotFoundException e) { toast("Saved to Downloads. No app can open this file type."); }
      } };
      IntentFilter f = new IntentFilter(DownloadManager.ACTION_DOWNLOAD_COMPLETE);
      if (Build.VERSION.SDK_INT >= 33) registerReceiver(dlReceiver, f, Context.RECEIVER_EXPORTED); else registerReceiver(dlReceiver, f);
    }
    if (updatesOn) checkUpdate();
    if (Build.VERSION.SDK_INT >= 33) getOnBackInvokedDispatcher().registerOnBackInvokedCallback(0, this::back);
    if (state == null || web.restoreState(state) == null) web.loadUrl(target(getIntent()));
  }
  private void open(Uri u) {
    if (!extLinks) return;
    if ("http".equals(u.getScheme())) { toast("Blocked an insecure (http) link"); return; }
    String s = u.getScheme();
    if (s == null || !s.matches("https|geo|sms" + (allowTel ? "|tel" : "") + (allowMail ? "|mailto" : "") + (allowWa ? "|whatsapp" : ""))) return;
    Intent it = new Intent(Intent.ACTION_VIEW, u).addCategory(Intent.CATEGORY_BROWSABLE);
    try { startActivity(it); } catch (ActivityNotFoundException e) { toast("No app can open this link"); }
  }
  private boolean sameHost(String h) { return h != null && h.equalsIgnoreCase(Uri.parse(home).getHost()); }
  @Override public void onRequestPermissionsResult(int req, String[] perms, int[] grants) {
    if (req == 2 && webReq != null) {
      java.util.ArrayList<String> ok = new java.util.ArrayList<>();
      for (String s : webRes) {
        String p = s.equals(PermissionRequest.RESOURCE_VIDEO_CAPTURE) ? android.Manifest.permission.CAMERA : android.Manifest.permission.RECORD_AUDIO;
        if (checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED) ok.add(s);
      }
      if (ok.isEmpty()) webReq.deny(); else webReq.grant(ok.toArray(new String[0]));
      webReq = null;
    } else if (req == 3 && geoCb != null) {
      boolean g = false; for (int x : grants) g |= x == PackageManager.PERMISSION_GRANTED;
      geoCb.invoke(geoOrigin, g, false); geoCb = null;
    }
  }
  private void checkUpdate() {
    new Thread(() -> {
      try {
        java.net.HttpURLConnection h = (java.net.HttpURLConnection) new java.net.URL(updateApi).openConnection();
        h.setRequestProperty("Authorization", "Bearer " + updateToken); h.setConnectTimeout(10000); h.setReadTimeout(10000);
        if (h.getResponseCode() != 200) return;
        String body; try (InputStream in = h.getInputStream()) { body = new Scanner(in, "UTF-8").useDelimiter("\\A").next(); }
        final JSONObject j = new JSONObject(body);
        android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
        final long cur = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
        if (j.getLong("versionCode") > cur) runOnUiThread(() -> offerUpdate(j, cur));
      } catch (Exception ignored) {}
    }).start();
  }
  private void offerUpdate(JSONObject j, long cur) {
    new AlertDialog.Builder(this).setTitle("Update available")
      .setMessage("Installed version code: " + cur + "\nLatest: " + j.optString("versionName") + " (" + j.optLong("versionCode") + ")\n\n" + j.optString("notes", ""))
      .setNegativeButton("Later", null).setPositiveButton("Download", (d, w) -> startUpdate(j.optString("url"))).show();
  }
  private void startUpdate(String url) {
    if (!url.startsWith("https://") || !Uri.parse(url).getHost().equalsIgnoreCase(Uri.parse(updateApi).getHost())) { toast("Update link rejected"); return; }
    if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
      toast("Allow this app to install updates, then come back and tap Download again");
      startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName()))); return;
    }
    DownloadManager.Request r = new DownloadManager.Request(Uri.parse(url));
    r.addRequestHeader("Authorization", "Bearer " + updateToken); r.setMimeType("application/vnd.android.package-archive");
    r.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
    r.setDestinationInExternalFilesDir(this, Environment.DIRECTORY_DOWNLOADS, "update.apk");
    mine.add(((DownloadManager) getSystemService(DOWNLOAD_SERVICE)).enqueue(r));
    toast("Downloading update");
  }
  private boolean isInternal(String h) {
    return h != null && (h.equalsIgnoreCase(Uri.parse(home).getHost()) || (deepOn && !linkHost.isEmpty() && h.equalsIgnoreCase(linkHost)));
  }
  /** Maps an incoming VIEW intent to a URL that is safe to load; anything unexpected falls back to the home page. */
  private String target(Intent i) {
    Uri d = i == null ? null : i.getData();
    if (d == null || !deepOn || !Intent.ACTION_VIEW.equals(i.getAction())) return home;
    String sc = d.getScheme();
    if ("https".equals(sc)) {
      String p = d.getPath() == null ? "/" : d.getPath();
      boolean ok = !linkHost.isEmpty() && linkHost.equalsIgnoreCase(d.getHost());
      boolean pathOk = false;
      for (String pre : linkPaths.split(",")) if (!pre.isEmpty() && p.startsWith(pre)) pathOk = true;
      return ok && pathOk ? d.toString() : home;
    }
    if (sc != null && !customScheme.isEmpty() && sc.equals(customScheme)) {
      String p = d.getPath();
      if (p == null || p.isEmpty()) return home;
      return Uri.parse(home).buildUpon().path(p).encodedQuery(d.getEncodedQuery()).fragment(null).build().toString();
    }
    return home;
  }
  @Override protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); web.loadUrl(target(i)); }
  private boolean online() {
    ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
    android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
    return nc != null && nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
  }
  private void showError(String url, String msg) {
    failed = url; handler.removeCallbacks(timeout);
    if (!offlineScreen) { toast(msg); return; }
    if (dialog != null && dialog.isShowing()) return;
    dialog = new AlertDialog.Builder(this).setTitle("Cannot load page").setMessage(msg).setCancelable(false)
      .setPositiveButton("Retry", (d, w) -> web.loadUrl(failed)).setNegativeButton("Close", (d, w) -> finish()).show();
  }
  private void toast(String m) { Toast.makeText(this, m, Toast.LENGTH_LONG).show(); }
  private void back() { if (!exitOnBack && web.canGoBack()) web.goBack(); else finish(); }
  @Override public void onBackPressed() { back(); }
  @Override protected void onSaveInstanceState(Bundle b) { super.onSaveInstanceState(b); try { web.saveState(b); } catch (Exception ignored) {} }
  @Override protected void onDestroy() {
    if (isFinishing() && !remember) { CookieManager.getInstance().removeAllCookies(null); WebStorage.getInstance().deleteAllData(); }
    try { ((ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE)).unregisterNetworkCallback(netCb); } catch (Exception ignored) {}
    if (dlReceiver != null) unregisterReceiver(dlReceiver);
    handler.removeCallbacksAndMessages(null);
    android.view.ViewParent vp = web.getParent(); if (vp instanceof ViewGroup) ((ViewGroup) vp).removeView(web);
    web.destroy();
    super.onDestroy();
  }
  @Override protected void onPause() { CookieManager.getInstance().flush(); web.onPause(); super.onPause(); }
  @Override protected void onResume() { super.onResume(); web.onResume(); }
  @Override protected void onActivityResult(int req, int res, Intent data) {
    if (req != 1 || files == null) return;
    Uri[] out = WebChromeClient.FileChooserParams.parseResult(res, data);
    if (res == RESULT_OK && data != null && data.getClipData() != null) {
      ClipData c = data.getClipData(); out = new Uri[c.getItemCount()];
      for (int i = 0; i < out.length; i++) out[i] = c.getItemAt(i).getUri();
    }
    files.onReceiveValue(out); files = null;
  }
}
W2A_EOF,
]; }
function write_template(string $w): void {
  foreach(templateFiles() as $p=>$c){ $f="$w/$p"; is_dir(dirname($f))||mkdir(dirname($f),0700,true); file_put_contents($f,$c); }
}

function worker_main(): void {
$last=0;
while(true){
  if(time()-$last>60){ recover(); $last=time(); }
  beat(); $j=claim(); if(!$j){ sleep(3); continue; }
  $id=(int)$j['id']; $w=sys_get_temp_dir()."/w2a-$id-".bin2hex(random_bytes(6)); $log="$w.log"; touch($log);
  try {
    if(disk_free_space(sys_get_temp_dir())<3e9) throw new RuntimeException('Insufficient disk space (3 GB required)');
    $c=json_decode($j['config'],true); checkUrl($c['url']); $t=in_array($c['target']??'apk',['apk','aab','both'],true)?($c['target']??'apk'):'apk';
    if(str_starts_with($j['cert'],'pending:')) $j['cert']=resolveCert($j);
    write_template($w); generate($c,$w);
    stage($id,'compiling');
    $sdk=env('ANDROID_HOME');
    run(array_merge(['timeout','900','gradle','--no-daemon'],$t==='aab'?['bundleRelease']:($t==='both'?['assembleRelease','bundleRelease']:['assembleRelease'])),$w,$log,['ANDROID_HOME'=>$sdk]);
    stage($id,'signing');
    $bt=env('BUILD_TOOLS');
    if($t!=='aab'){
    run(["$bt/zipalign",'-P','16','4',"$w/app/build/outputs/apk/release/app-release-unsigned.apk","$w/aligned.apk"],$w,$log);
    run(["$bt/apksigner",'sign','--ks',$j['ks'],...($j['alias']!==''?['--ks-key-alias',$j['alias']]:[]),'--ks-pass','env:KS_PASS','--out',"$w/signed.apk","$w/aligned.apk"],$w,$log,['KS_PASS'=>unseal($j['pass_enc'])]);
    stage($id,'verifying');
    $v="$w/verify.txt";
    run(["$bt/apksigner",'verify','--print-certs',"$w/signed.apk"],$w,$v);
    if(!preg_match('/certificate SHA-256 digest:\s*([0-9a-f]{64})/i',file_get_contents($v),$m)||!hash_equals($j['cert'],strtolower($m[1]))) throw new RuntimeException('APK signature does not match the project certificate');
    run(["$bt/aapt2",'dump','badging',"$w/signed.apk"],$w,"$w/pkg.txt");
    $bd=file_get_contents("$w/pkg.txt");
    if(!preg_match("/package: name='([^']+)' versionCode='(\d+)' versionName='([^']*)'/",$bd,$pm)||$pm[1]!==$c['package']||(int)$pm[2]!==(int)$j['version_code']||$pm[3]!==$j['version_name']) throw new RuntimeException('APK manifest does not match the build request (package or version)');
    preg_match("/sdkVersion:'(\d+)'/",$bd,$mn); preg_match("/targetSdkVersion:'(\d+)'/",$bd,$tg);
    $info=['package'=>$pm[1],'versionCode'=>(int)$pm[2],'versionName'=>$pm[3],'minSdk'=>(int)($mn[1]??0),'targetSdk'=>(int)($tg[1]??0),'certSha256'=>strtolower($m[1]),'verifiedAt'=>date('c')];
    $dir=storageDir('apks'); $out="$dir/$id-".bin2hex(random_bytes(8)).'.apk';
    if(!copy("$w/signed.apk",$out)) throw new RuntimeException('Cannot store APK');
    q('INSERT INTO apk_files(build_id,file,size,sha256,verified,info) VALUES(?,?,?,?,1,?)',[$id,$out,filesize($out),hash_file('sha256',$out),json_encode($info)]);
    }
    if($t!=='apk'){
      if($t==='aab') stage($id,'verifying');
      $aab="$w/app/build/outputs/bundle/release/app-release.aab";
      if(!is_file($aab)) throw new RuntimeException('Gradle did not produce an AAB');
      run(['jarsigner','-keystore',$j['ks'],'-storepass:env','KS_PASS','-sigalg','SHA256withRSA','-digestalg','SHA-256',$aab,($j['alias']!==''?$j['alias']:detectAlias($j['ks'],unseal($j['pass_enc'])))],$w,$log,['KS_PASS'=>unseal($j['pass_enc'])]);
      run(['jarsigner','-verify',$aab],$w,"$w/jv.txt");
      run(['keytool','-printcert','-jarfile',$aab],$w,"$w/kc.txt");
      if(!preg_match('/SHA256:\s*([0-9A-F:]{95})/',file_get_contents("$w/kc.txt"),$km)||!hash_equals($j['cert'],strtolower(str_replace(':','',$km[1])))) throw new RuntimeException('AAB signature does not match the project certificate');
      run(['java','-jar',env('BUNDLETOOL'),'validate','--bundle='.$aab],$w,$log);
      run(['java','-jar',env('BUNDLETOOL'),'dump','manifest','--bundle='.$aab],$w,"$w/am.txt"); $am=file_get_contents("$w/am.txt");
      if(!preg_match('/package="([^"]+)"/',$am,$ap)||$ap[1]!==$c['package']||!preg_match('/android:versionCode="(\d+)"/',$am,$av)||(int)$av[1]!==(int)$j['version_code']||!preg_match('/android:versionName="([^"]*)"/',$am,$an)||$an[1]!==$j['version_name']) throw new RuntimeException('AAB manifest does not match the build request (package or version)');
      $ad=storageDir('aabs'); $ao="$ad/$id-".bin2hex(random_bytes(8)).'.aab';
      if(!copy($aab,$ao)) throw new RuntimeException('Cannot store AAB');
      q('INSERT INTO aab_files(build_id,file,size,sha256,verified,info) VALUES(?,?,?,?,1,?)',[$id,$ao,filesize($ao),hash_file('sha256',$ao),json_encode(['package'=>$ap[1],'versionCode'=>(int)$av[1],'versionName'=>$an[1],'certSha256'=>strtolower(str_replace(':','',$km[1])),'verifiedAt'=>date('c')])]);
    }
    stage($id,'completed');
  } catch(Throwable $e){
    if($e->getMessage()!==CANCEL) logEvent('error','build',$e->getMessage(),['build'=>$id,'project'=>$j['project_id']]);
    if($e->getMessage()!==CANCEL) q("UPDATE build_jobs SET status='failed',error=? WHERE id=? AND status<>'cancelled'",[$e->getMessage(),$id]);
  } finally {
    q('UPDATE build_jobs SET finished_at=NOW() WHERE id=?',[$id]);
    q('INSERT INTO build_logs(build_id,log) VALUES(?,?)',[$id,mb_scrub(substr((string)file_get_contents($log),-200000))]);
    if(is_dir($w)) run(['rm','-rf',$w],sys_get_temp_dir(),'/dev/null');
    unlink($log);
  }
}
}

// ===== views =====
function view_certs(): void {
$fmt='fpFmt';
if(isset($_GET['ok'])) echo '<p class="card">The keystore opened and its fingerprint matches.</p>';
if(($_GET['added']??'')==='pending') echo '<p class="card">Saved. This server cannot read that keystore format, so the build server will check the password and fingerprint the first time you build an app with it. If the password is wrong, that build fails with a clear message.</p>';
elseif(isset($_GET['added'])) echo '<p class="card">Certificate added. You can now choose it when you create an app.</p>';
$certs=q('SELECT c.*,(SELECT COUNT(*) FROM projects WHERE certificate_id=c.id) n FROM signing_certificates c ORDER BY id DESC')->fetchAll();
if(!$certs) echo '<p class="card">No certificates yet. Create one below, or upload your existing keystore.</p>';
foreach($certs as $c){
  $soon=$c['expires_at']&&strtotime($c['expires_at'])<time()+31536000;
  echo '<div class="card"><strong>'.h($c['label']).'</strong>'.($c['alias']!==''?' (alias '.h($c['alias']).')':'').'<br><small>SHA-256 '.h($fmt($c['sha256'])).'</small><br>Valid until '.h($c['expires_at']?:'unknown').($soon?' <span class="err">expires within a year</span>':'').' · used by '.(int)$c['n'].' app(s)'
   .'<form method="post" action="?p=certs">'.token().'<input type="hidden" name="cid" value="'.(int)$c['id'].'"><button name="do" value="testcert">Test</button></form>';
  if(!(int)$c['n']) echo '<form method="post" action="?p=certs">'.token().'<input type="hidden" name="cid" value="'.(int)$c['id'].'"><input name="confirm" placeholder="Type DELETE" style="width:auto"> <button name="do" value="delcert">Delete</button></form>';
  echo '</div>';
} ?>
<form method="post" class="card" action="?p=certs"><h2>Create a new keystore</h2><p>Creates a 2048-bit RSA key valid for about 27 years, stored on this server.</p><?=token()?><label>Label (for example the company name)<input name="label" required></label><button name="do" value="key">Create</button></form>
<form method="post" enctype="multipart/form-data" class="card" action="?p=certs"><h2>Upload an existing keystore</h2><p>Use this if you already published the app: updates must use the same keystore.</p><?=token()?><label>Label<input name="label" required></label>
<label>Keystore password (also the key password)<input type="password" name="pass" autocomplete="off" required></label>
<label>Key alias (only needed for .jks files; leave empty for .p12 / .pfx)<input name="alias"></label>
<label>Keystore file (.p12, .pfx or .jks, max 1 MB)<input type="file" name="ks" required></label><button name="do" value="keystore">Upload</button></form>
<p class="card">An app keeps the certificate it was created with. Android only installs an update when the certificate matches the installed app, so it cannot be changed later. Back up the storage folder: if a keystore is lost, installed apps can never be updated.</p>
<?php }
function view_diag(): void {
$t0=hrtime(true); $stor=env('STORAGE');
$st=q('SELECT status,COUNT(*) n FROM build_jobs GROUP BY status')->fetchAll(PDO::FETCH_KEY_PAIR);
$ws=q('SELECT name,TIMESTAMPDIFF(SECOND,last_seen,NOW()) age FROM worker_status ORDER BY last_seen DESC LIMIT 10')->fetchAll();
$used=(int)q('SELECT COALESCE((SELECT SUM(size) FROM apk_files),0)+COALESCE((SELECT SUM(size) FROM aab_files),0)')->fetchColumn();
$fails=q("SELECT id,error,finished_at FROM build_jobs WHERE status='failed' ORDER BY id DESC LIMIT 10")->fetchAll();
$sec=(int)q("SELECT COUNT(*) FROM activity_logs WHERE action LIKE 'fail %' AND created_at>NOW()-INTERVAL 24 HOUR")->fetchColumn();
$upd=(int)q('SELECT COUNT(*) FROM update_checks WHERE checked_at>NOW()-INTERVAL 24 HOUR')->fetchColumn();
$bd=getenv('BACKUP_DIR')?:(defined('BACKUP_DIR')?BACKUP_DIR:''); $bk=$bd?(glob("$bd/w2a-*.tar.enc")?:[]):[]; $last=$bk?max(array_map('filemtime',$bk)):0;
$lf="$stor/logs/app.log"; $tail=is_file($lf)?(string)file_get_contents($lf,false,null,max(0,filesize($lf)-6000)):''; ?>
<div class="card"><h1>Diagnostics</h1><p>Database: connected. Builds: <?php foreach($st as $k=>$n) echo h($k).' '.(int)$n.' · '; ?></p>
<p>Workers: <?php foreach($ws as $w) echo h($w['name']).' seen '.(int)$w['age'].' s ago · '; if(!$ws) echo 'none has reported yet'; ?></p>
<p>Stored artifacts: <?=round($used/1048576,1)?> MB · Disk free: <?=round(disk_free_space($stor)/1e9,1)?> GB</p>
<p>Failed logins (24 h): <?=$sec?> · Update checks (24 h): <?=$upd?></p>
<p>Latest backup: <?=$bd?($last?h(date('c',$last)):'none found in BACKUP_DIR'):'not configured (set BACKUP_DIR in /etc/w2a.env)'?></p></div>
<div class="card"><h2>Recent failed builds</h2><?php foreach($fails as $f) echo '<p><a href="?p=build&id='.$f['id'].'">#'.$f['id'].'</a> '.h($f['finished_at']).': '.h($f['error']).'</p>'; if(!$fails) echo '<p>None.</p>'; ?></div>
<div class="card"><h2>Application log (last entries)</h2><pre><?=h($tail?:'No entries.')?></pre><small>Page generated in <?=round((hrtime(true)-$t0)/1e6,1)?> ms.</small></div>

<?php }
function view_applinks(int $id): void {
$pr=q('SELECT p.*,c.sha256 FROM projects p JOIN signing_certificates c ON c.id=p.certificate_id WHERE p.id=?',[$id])->fetch();
if(!$pr){ echo '<p class="card err">Project not found</p>'; return; }
$s=settingsFor($id);
if(str_starts_with($pr['sha256'],'pending:')){ echo '<p class="card err">The signing certificate has not been verified yet. Build an app with it once, then return to this page.</p>'; return; }
$fp=strtoupper(implode(':',str_split($pr['sha256'],2)));
$json=json_encode([['relation'=>['delegate_permission/common.handle_all_urls'],'target'=>['namespace'=>'android_app','package_name'=>$pr['package_name'],'sha256_cert_fingerprints'=>[$fp]]]],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES); ?>
<div class="card"><h1><?=h($pr['name'])?>: App Links</h1>
<?php if($s['linkHost']===''): ?><p class="err">Set a link domain on the <a href="?p=settings&id=<?=$id?>">Customize page</a>, turn on Deep links and Verified App Links, save, and build a new APK.</p><?php else: ?>
<p>Upload this file to <strong>https://<?=h($s['linkHost'])?>/.well-known/assetlinks.json</strong>. It must return HTTP 200 directly (no redirect) over HTTPS.</p>
<pre><?=h($json)?></pre>
<form method="post" action="?p=applinks&id=<?=$id?>"><?=token()?><button name="do" value="verifylinks">Check the published file</button></form><?php endif; ?></div>
<?php $r=q('SELECT * FROM app_links_checks WHERE project_id=? ORDER BY id DESC LIMIT 1',[$id])->fetch(); if($r): ?>
<div class="card"><strong><?=$r['ok']?'The published file matches this app':'The published file has problems'?></strong> (<?=h($r['checked_at'])?>, <?=h($r['host'])?>)<br><?=nl2br(h($r['detail']))?>
<p><small>This checks the file only. To confirm the phone verified the link, install the app and run <code>adb shell pm get-app-links <?=h($pr['package_name'])?></code>. Verification happens on the device after install and can take a few minutes.</small></p></div>
<?php endif; ?>

<?php }
function view_releases(int $id): void {
$pr=q('SELECT p.*,c.sha256 FROM projects p JOIN signing_certificates c ON c.id=p.certificate_id WHERE p.id=?',[$id])->fetch();
if(!$pr){ echo '<p class="card err">Project not found</p>'; return; }
$rows=q('SELECT j.id,j.status,j.version_name,j.version_code,j.created_at,j.config,a.size,a.info,rl.status rs,rl.published_at FROM build_jobs j LEFT JOIN apk_files a ON a.build_id=j.id LEFT JOIN releases rl ON rl.build_id=j.id WHERE j.project_id=? ORDER BY j.version_code DESC,j.id DESC LIMIT 100',[$id])->fetchAll();
$tot=array_sum(array_column($rows,'size')); ?>
<div class="card"><h1><?=h($pr['name'])?>: releases</h1><p><?=h($pr['package_name'])?><br><small>Signing identity (fixed): SHA-256 <?=h(fpFmt($pr['sha256']))?></small><br>APK storage: <?=round($tot/1048576,1)?> MB · <a href="?p=settings&id=<?=$id?>">Settings</a> · <a href="?p=new&id=<?=$id?>">New version</a></p></div>
<?php foreach($rows as $r){ $i=json_decode((string)$r['info'],true)?:[]; $cf=json_decode($r['config'],true)?:[]; $state=$r['status']==='completed'?($r['rs']?:'draft'):$r['status']; ?>
<div class="card"><strong><?=h($r['version_name'])?> (<?=(int)$r['version_code']?>)</strong> · <?=h($state)?> · <?=h($r['created_at'])?><br>
<?php if($i) echo 'Verified: '.h($i['package']).' · min SDK '.(int)$i['minSdk'].' · target '.(int)$i['targetSdk'].' · '.round($r['size']/1048576,2).' MB · cert '.h(strtoupper(substr($i['certSha256'],0,16))).'…<br>';
if(!empty($cf['notes'])) echo '<small>'.nl2br(h($cf['notes'])).'</small><br>'; ?>
<a href="?p=build&id=<?=$r['id']?>">Details and log</a><?php if($r['status']==='completed'){ ?> · <a href="?p=download&id=<?=$r['id']?>">Download</a>
<form method="post" action="?p=releases&id=<?=$id?>"><?=token()?><input type="hidden" name="bid" value="<?=$r['id']?>">
<?php if($r['rs']!=='published') echo '<button name="do" value="publish">Publish</button> '; if($r['rs']) echo '<button name="do" value="unpublish">Back to draft</button> '; if($r['rs']!=='archived') echo '<button name="do" value="archive">Archive</button>'; ?></form><?php } ?></div>
<?php } ?>

<?php }
function view_settings(int $id,string $nonce): void {
$pr=q('SELECT * FROM projects WHERE id=?',[$id])->fetch();
if(!$pr){ echo '<p class="card err">Project not found</p>'; return; }
$st=settingsFor($id);
$sel=function(string $n,string $l,array $o) use($st){ $r='<label>'.h($l).'<select name="'.$n.'" id="'.$n.'">'; foreach($o as $v=>$t) $r.='<option value="'.$v.'"'.($st[$n]===$v?' selected':'').'>'.h($t).'</option>'; return $r.'</select></label>'; };
$col=fn(string $n,string $l)=>'<label>'.h($l).'<input type="color" name="'.$n.'" id="'.$n.'" value="'.h($st[$n]).'"></label>';
$chk=fn(string $n,string $l)=>'<label class="c"><input type="checkbox" name="'.$n.'" value="1"'.($st[$n]?' checked':'').'>'.h($l).'</label>';
if(isset($_GET['saved'])) echo '<p class="card">Saved. Applies to the next build; earlier builds are unchanged.</p>'; ?>
<form method="post" action="?p=settings&id=<?=$id?>" class="card"><h1><?=h($pr['name'])?>: customize</h1><?=token()?>
<details open><summary>Theme and colors</summary><?=$sel('theme','Theme',['system'=>'Follow system','light'=>'Light','dark'=>'Dark'])?><?=$col('statusColor','Status bar color')?><?=$col('navColor','Navigation bar color')?><?=$col('splashColor','Splash background (light)')?><?=$col('splashColorDark','Splash background (dark)')?></details>
<details><summary>System bars</summary><?=$chk('statusLight','Dark status bar icons (for light bar colors)')?><?=$chk('navLight','Dark navigation bar icons')?><?=$chk('statusHidden','Hide status bar')?><?=$chk('fullscreen','Fullscreen (hide both bars, swipe to show)')?></details>
<details><summary>Screen</summary><?=$sel('orientation','Orientation',['auto'=>'Automatic','portrait'=>'Portrait','landscape'=>'Landscape'])?><?=$chk('keepAwake','Keep screen awake')?></details>
<details><summary>Deep links</summary><?=$chk('deepLinks','Open links to my website inside the app')?><?=$chk('appLinks','Verified App Links (open without a chooser)')?>
<label>Link domain (website or subdomain)<input name="linkHost" value="<?=h($st['linkHost'])?>" placeholder="www.example.com"></label>
<label>Allowed path prefixes, comma separated<input name="linkPaths" value="<?=h($st['linkPaths'])?>"></label>
<label>Custom URL scheme (optional, e.g. myshop)<input name="scheme" value="<?=h($st['scheme'])?>"></label>
<p><a href="?p=applinks&id=<?=$id?>">App Links file and domain check</a></p></details>
<details><summary>Features</summary><?=$chk('updates','In-app update notifications (published releases only)')?><?=$chk('upload','File upload')?><?=$chk('downloads','File downloads')?><?=$chk('openAfter','Open downloaded files automatically')?><?=$chk('extLinks','Open external links in other apps (off = blocked)')?><?=$chk('offlineScreen','Show retry screen on connection errors')?><?=$chk('thirdPartyCookies','Allow third-party cookies (some logins need this)')?></details>
<details><summary>Behavior</summary><?=$sel('backBehavior','Back button',['history'=>'Go back, then exit','exit'=>'Always exit'])?><?=$chk('progress','Loading progress bar')?><?=$chk('remember','Remember login sessions')?><?=$chk('tel','Open phone links')?><?=$chk('mail','Open email links')?><?=$chk('whatsapp','Open WhatsApp links')?></details>
<button name="do" value="settings">Save</button> <a class="btn" href="?p=new&id=<?=$id?>">Generate APK</a></form>
<div class="card"><h2>Preview</h2><p>Simulated in the browser. The installed app is rendered natively by Android and can differ slightly.</p>
<div id="ph" style="margin:50px auto;width:160px;height:300px;border:2px solid #333;border-radius:16px;overflow:hidden;display:flex;flex-direction:column"><div id="pst" style="height:20px"></div><div id="pb" style="flex:1;display:flex;align-items:center;justify-content:center;font-size:12px"><?=h($pr['name'])?></div><div id="pn" style="height:20px"></div></div></div>
<script nonce="<?=$nonce?>">const g=n=>document.getElementById(n),u=()=>{const d=g('theme').value==='dark';g('pst').style.background=g('statusColor').value;g('pn').style.background=g('navColor').value;g('pb').style.background=d?g('splashColorDark').value:g('splashColor').value;g('pb').style.color=d?'#fff':'#000';g('ph').style.transform=g('orientation').value==='landscape'?'rotate(90deg)':'none'};document.querySelectorAll('input,select').forEach(e=>e.addEventListener('input',u));u()</script>
<div class="card"><h2>History</h2><?php foreach(q('SELECT id,created_at FROM config_history WHERE project_id=? ORDER BY id DESC LIMIT 10',[$id]) as $r) echo '<form method="post" action="?p=settings&id='.$id.'">'.token().'<input type="hidden" name="hid" value="'.$r['id'].'">'.h($r['created_at']).' <button name="do" value="restore">Restore</button></form>'; ?>
<form method="post" action="?p=settings&id=<?=$id?>"><?=token()?><button name="do" value="reset">Reset to defaults</button></form></div>

<?php }

// ===== update API =====
function upd_fail() { http_response_code(404); exit; }
function update_main(): void {
header('Cache-Control: no-store'); header('X-Content-Type-Options: nosniff');
if(!preg_match('/^Bearer ([0-9a-f]{64})$/D',$_SERVER['HTTP_AUTHORIZATION']??'',$m)) upd_fail();
$p=q('SELECT id FROM projects WHERE update_token=? AND archived_at IS NULL',[$m[1]])->fetch(); if(!$p) upd_fail();
$sql="SELECT j.id,j.version_code,j.version_name,rl.name,rl.notes FROM releases rl JOIN build_jobs j ON j.id=rl.build_id WHERE j.project_id=? AND rl.status='published'";
if(isset($_GET['dl'])){
  $a=q("SELECT a.file,a.sha256,j.version_name FROM apk_files a JOIN build_jobs j ON j.id=a.build_id JOIN releases rl ON rl.build_id=j.id WHERE a.build_id=? AND j.project_id=? AND rl.status='published' AND a.verified=1",[(int)$_GET['dl'],$p['id']])->fetch();
  if(!$a||!is_file($a['file'])||!hash_equals($a['sha256'],hash_file('sha256',$a['file']))) upd_fail();
  header('Content-Type: application/vnd.android.package-archive'); header('Content-Length: '.filesize($a['file'])); readfile($a['file']); exit;
}
q('INSERT INTO update_checks(project_id) VALUES(?)',[$p['id']]);
$r=q("$sql ORDER BY j.version_code DESC LIMIT 1",[$p['id']])->fetch(); if(!$r) upd_fail();
header('Content-Type: application/json');
echo json_encode(['versionCode'=>(int)$r['version_code'],'versionName'=>$r['version_name'],'releaseName'=>$r['name'],'notes'=>$r['notes'],'url'=>rtrim(env('BASE_URL'),'/').'/index.php?p=update&dl='.$r['id']]);

}


// ===== remote build worker: API (runs on the dashboard server) =====
function apiSig(string $secret,string $time,string $action,string $bodyHash): string { return hash_hmac('sha256',"$time\n$action\n$bodyHash",$secret); }
function api_out(array $d,int $code=200): void { http_response_code($code); header('Content-Type: application/json'); header('Cache-Control: no-store'); echo json_encode($d); exit; }
function api_main(): void {
  try {
    $https=(!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off')||(($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https');
    if(!$https) api_out(['error'=>'The worker API needs HTTPS. Open the dashboard with https:// and set BASE_URL accordingly.'],403);
    $secret=env('WORKER_SECRET'); if(strlen($secret)<32) api_out(['error'=>'WORKER_SECRET in config.php must be at least 32 characters.'],500);
    if($_SERVER['REQUEST_METHOD']!=='POST') api_out(['error'=>'POST required'],405);
    $act=(string)($_GET['a']??''); $t=(string)($_SERVER['HTTP_X_W2A_TIME']??''); $sig=(string)($_SERVER['HTTP_X_W2A_SIG']??'');
    $raw=isset($_POST['meta'])?(string)$_POST['meta']:(string)file_get_contents('php://input');
    if(!ctype_digit($t)||abs(time()-(int)$t)>300) api_out(['error'=>'Missing timestamp, or the clocks differ by more than 5 minutes.'],401);
    if(!hash_equals(apiSig($secret,$t,$act,hash('sha256',$raw)),$sig)) api_out(['error'=>'Bad signature. WORKER_SECRET differs between the dashboard and the worker.'],401);
    $in=json_decode($raw,true); if(!is_array($in)) $in=[];
    $stages=['preparing','compiling','signing','verifying'];
    switch($act){
      case 'ping': api_out(['ok'=>true]);
      case 'claim':
        $nm=substr('remote:'.preg_replace('/[^A-Za-z0-9._-]/','',(string)($in['name']??'worker')),0,100);
        q('REPLACE INTO worker_status(name,last_seen,disk_free) VALUES(?,NOW(),?)',[$nm,(int)($in['disk']??0)]); recover();
        $j=claim(); if(!$j) api_out(['job'=>null]);
        $c=json_decode($j['config'],true);
        if(!is_file($j['ks'])){ q("UPDATE build_jobs SET status='failed',error=?,finished_at=NOW() WHERE id=?",['The keystore file is missing on the dashboard server.',$j['id']]); api_out(['job'=>null]); }
        api_out(['job'=>['id'=>(int)$j['id'],'version_name'=>$j['version_name'],'version_code'=>(int)$j['version_code'],'config'=>$c,
          'icon_b64'=>is_file($c['icon']??'')?base64_encode((string)file_get_contents($c['icon'])):'','keystore_b64'=>base64_encode((string)file_get_contents($j['ks'])),
          'ks_pass'=>unseal($j['pass_enc']),'alias'=>$j['alias'],'cert'=>$j['cert']]]);
      case 'stage':
        $id=(int)($in['id']??0); $st=(string)($in['stage']??''); if(!in_array($st,$stages,true)) api_out(['error'=>'Unknown stage'],400);
        $ok=q("UPDATE build_jobs SET status=? WHERE id=? AND status NOT IN('cancelled','completed','failed')",[$st,$id])->rowCount()>0;
        if($ok) q('INSERT INTO build_events(build_id,stage) VALUES(?,?)',[$id,$st]); api_out(['ok'=>$ok,'cancelled'=>!$ok]);
      case 'fail':
        $id=(int)($in['id']??0);
        q("UPDATE build_jobs SET status='failed',error=?,finished_at=NOW() WHERE id=? AND status NOT IN('cancelled','completed','failed')",[mb_substr((string)($in['error']??'Build failed'),0,500),$id]);
        q('INSERT INTO build_logs(build_id,log) VALUES(?,?)',[$id,mb_scrub(substr((string)($in['log']??''),-200000))]); logEvent('error','build',(string)($in['error']??''),['build'=>$id]); api_out(['ok'=>true]);
      case 'complete':
        $id=(int)($in['id']??0);
        $j=q("SELECT j.*,p.package_name,p.certificate_id,c.sha256 cert FROM build_jobs j JOIN projects p ON p.id=j.project_id JOIN signing_certificates c ON c.id=p.certificate_id WHERE j.id=? AND j.status NOT IN('completed','cancelled','failed')",[$id])->fetch();
        if(!$j) api_out(['error'=>'This build is no longer active.'],409);
        $cfg=json_decode($j['config'],true); $tg=in_array($cfg['target']??'apk',['apk','aab','both'],true)?($cfg['target']??'apk'):'apk'; $cert=$j['cert'];
        $r=$in['cert']??null;
        if(is_array($r)&&str_starts_with($cert,'pending:')&&preg_match('/^[0-9a-f]{64}$/D',(string)($r['sha256']??''))){
          q('UPDATE signing_certificates SET sha256=?,alias=?,expires_at=? WHERE id=?',[$r['sha256'],preg_match('/^[A-Za-z0-9_.-]{0,64}$/D',(string)($r['alias']??''))?(string)$r['alias']:'',preg_match('/^\d{4}-\d\d-\d\d$/D',(string)($r['expires']??''))?$r['expires']:null,$j['certificate_id']]); $cert=$r['sha256'];
        }
        $saved=[];
        foreach(['apk'=>['apk_files','apks'],'aab'=>['aab_files','aabs']] as $k=>[$tb,$sd]){
          if(($tg==='aab'&&$k==='apk')||($tg==='apk'&&$k==='aab')) continue;
          $f=$_FILES[$k]??null; $m=$in[$k]??null; if(!is_array($m)) throw new RuntimeException("The $k result is missing.");
          uploadCheck($f,60*1048576,$k);
          if(!hash_equals((string)($m['sha256']??''),hash_file('sha256',$f['tmp_name']))) throw new RuntimeException("The uploaded $k is corrupted (checksum mismatch).");
          $i=(array)($m['info']??[]);
          if(($i['package']??'')!==$j['package_name']||(int)($i['versionCode']??0)!==(int)$j['version_code']||($i['versionName']??'')!==$j['version_name']||!hash_equals($cert,(string)($i['certSha256']??''))) throw new RuntimeException("The $k does not match the build request (package, version or signing certificate).");
          $dest=storageDir($sd)."/$id-".bin2hex(random_bytes(8)).".$k";
          if(!move_uploaded_file($f['tmp_name'],$dest)) throw new RuntimeException("Cannot store the $k."); chmod($dest,0600);
          q("INSERT INTO $tb(build_id,file,size,sha256,verified,info) VALUES(?,?,?,?,1,?)",[$id,$dest,filesize($dest),hash_file('sha256',$dest),json_encode($i)]); $saved[]=$k;
        }
        q('INSERT INTO build_events(build_id,stage) VALUES(?,?)',[$id,'completed']);
        q("UPDATE build_jobs SET status='completed',finished_at=NOW() WHERE id=?",[$id]);
        q('INSERT INTO build_logs(build_id,log) VALUES(?,?)',[$id,mb_scrub(substr((string)($in['log']??''),-200000))]); api_out(['ok'=>true,'saved'=>$saved]);
      default: api_out(['error'=>'Unknown action'],404);
    }
  } catch(Throwable $e){
    logEvent('error','api',get_class($e).': '.$e->getMessage());
    api_out(['error'=>($e instanceof RuntimeException&&!($e instanceof PDOException))?$e->getMessage():'Server error. See the server log.'],500);
  }
}

// ===== remote build worker: client (runs on any machine with Java, Gradle and the Android SDK) =====
function api_call(string $action,array $payload,array $files=[]): array {
  $base=rtrim(env('BASE_URL'),'/').'/index.php'; if(!str_starts_with($base,'https://')) throw new RuntimeException('BASE_URL must start with https://');
  $meta=json_encode($payload); $t=(string)time(); $cookie='';
  $hdr=['X-W2A-Time: '.$t,'X-W2A-Sig: '.apiSig(env('WORKER_SECRET'),$t,$action,hash('sha256',$meta))];
  for($try=0;$try<2;$try++){
    $c=curl_init($base.'?p=api&a='.rawurlencode($action).($cookie?'&i=1':''));
    $post=$files?['meta'=>$meta]+array_map(fn($f)=>new CURLFile($f,'application/octet-stream','f'),$files):$meta;
    curl_setopt_array($c,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>$post,CURLOPT_HTTPHEADER=>$files?$hdr:array_merge($hdr,['Content-Type: application/json']),
      CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>$files?900:90,CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_USERAGENT=>'Mozilla/5.0 w2a-worker']);
    if($cookie) curl_setopt($c,CURLOPT_COOKIE,$cookie);
    $body=curl_exec($c); if($body===false) throw new RuntimeException('Cannot reach the dashboard: '.curl_error($c));
    $code=curl_getinfo($c,CURLINFO_RESPONSE_CODE); $j=json_decode((string)$body,true);
    if(is_array($j)){ if($code>=400) throw new RuntimeException('Dashboard says: '.($j['error']??"HTTP $code")); return $j; }
    // Some free hosts answer programs with a small JavaScript challenge (AES cookie). Solve it once and retry.
    if(!$cookie&&preg_match('/toNumbers\("([0-9a-f]+)"\).*?toNumbers\("([0-9a-f]+)"\).*?toNumbers\("([0-9a-f]+)"\)/s',(string)$body,$m)){
      $v=@openssl_decrypt(hex2bin($m[3]),'aes-128-cbc',hex2bin($m[1]),OPENSSL_RAW_DATA|OPENSSL_ZERO_PADDING,hex2bin($m[2])); if($v!==false){ $cookie='__test='.bin2hex($v); continue; }
    }
    throw new RuntimeException("The dashboard did not answer with JSON (HTTP $code). BASE_URL may be wrong, or its web host blocks programs with bot protection. Use a host without bot protection or a VPS.");
  }
  throw new RuntimeException('The dashboard did not answer.');
}
function worker_remote_main(array $argv): void {
  $once=in_array('--once',$argv,true); $min=1; foreach($argv as $a) if(preg_match('/^--minutes=(\d+)$/',$a,$m)) $min=min(300,max(1,(int)$m[1]));
  $name=gethostname()?:'worker'; $until=$once?time()+$min*60:PHP_INT_MAX;
  api_call('ping',[]); echo "Connected to the dashboard.\n";
  while(true){
    $r=api_call('claim',['name'=>$name,'disk'=>(int)disk_free_space(sys_get_temp_dir())]);
    if(empty($r['job'])){ if(time()>=$until){ echo "No jobs. Stopping.\n"; return; } sleep(5); continue; }
    build_remote($r['job']);
  }
}
function build_remote(array $job): void {
  $id=(int)$job['id']; $tmp=sys_get_temp_dir(); $w="$tmp/w2a-$id-".bin2hex(random_bytes(6)); $log="$w.log"; $ks="$w.ks"; $ico="$w.png"; touch($log);
  $stage=function(string $s) use($id){ $r=api_call('stage',['id'=>$id,'stage'=>$s]); if(!empty($r['cancelled'])) throw new RuntimeException(CANCEL); echo "#$id $s\n"; };
  $tail=fn()=>mb_scrub(substr((string)@file_get_contents($log),-150000));
  try {
    $c=$job['config']; $t=in_array($c['target']??'apk',['apk','aab','both'],true)?($c['target']??'apk'):'apk';
    if(disk_free_space($tmp)<3e9) throw new RuntimeException('Insufficient disk space on the build machine (3 GB required)');
    checkUrl($c['url']);
    file_put_contents($ico,base64_decode((string)$job['icon_b64'])); $c['icon']=$ico;
    file_put_contents($ks,base64_decode((string)$job['keystore_b64'])); chmod($ks,0600);
    $pass=(string)$job['ks_pass']; $alias=(string)$job['alias']; $cert=(string)$job['cert']; $resolved=null;
    if(str_starts_with($cert,'pending:')){
      if($alias==='') $alias=detectAlias($ks,$pass); [$fp,$exp]=jksInfo($ks,$pass,$alias,$tmp); $cert=$fp; $resolved=['sha256'=>$fp,'alias'=>$alias,'expires'=>$exp?date('Y-m-d',$exp):null];
    }
    write_template($w); generate($c,$w);
    $stage('compiling'); $bt=env('BUILD_TOOLS');
    run(array_merge(['timeout','900','gradle','--no-daemon'],$t==='aab'?['bundleRelease']:($t==='both'?['assembleRelease','bundleRelease']:['assembleRelease'])),$w,$log,['ANDROID_HOME'=>env('ANDROID_HOME')]);
    $stage('signing'); $meta=['id'=>$id,'cert'=>$resolved]; $files=[];
    if($t!=='aab'){
      run(["$bt/zipalign",'-P','16','4',"$w/app/build/outputs/apk/release/app-release-unsigned.apk","$w/aligned.apk"],$w,$log);
      run(array_merge(["$bt/apksigner",'sign','--ks',$ks],$alias!==''?['--ks-key-alias',$alias]:[],['--ks-pass','env:KS_PASS','--out',"$w/signed.apk","$w/aligned.apk"]),$w,$log,['KS_PASS'=>$pass]);
      $stage('verifying');
      run(["$bt/apksigner",'verify','--print-certs',"$w/signed.apk"],$w,"$w/verify.txt");
      if(!preg_match('/certificate SHA-256 digest:\s*([0-9a-f]{64})/i',(string)file_get_contents("$w/verify.txt"),$m)||!hash_equals($cert,strtolower($m[1]))) throw new RuntimeException('APK signature does not match the project certificate');
      run(["$bt/aapt2",'dump','badging',"$w/signed.apk"],$w,"$w/badging.txt"); $bd=(string)file_get_contents("$w/badging.txt");
      if(!preg_match("/package: name='([^']+)' versionCode='(\d+)' versionName='([^']*)'/",$bd,$pm)||$pm[1]!==$c['package']||(int)$pm[2]!==(int)$job['version_code']||$pm[3]!==$job['version_name']) throw new RuntimeException('APK manifest does not match the build request (package or version)');
      preg_match("/sdkVersion:'(\d+)'/",$bd,$mn); preg_match("/targetSdkVersion:'(\d+)'/",$bd,$tg);
      $meta['apk']=['sha256'=>hash_file('sha256',"$w/signed.apk"),'info'=>['package'=>$pm[1],'versionCode'=>(int)$pm[2],'versionName'=>$pm[3],'minSdk'=>(int)($mn[1]??0),'targetSdk'=>(int)($tg[1]??0),'certSha256'=>strtolower($m[1]),'verifiedAt'=>date('c')]];
      $files['apk']="$w/signed.apk";
    }
    if($t!=='apk'){
      if($t==='aab') $stage('verifying');
      $aab="$w/app/build/outputs/bundle/release/app-release.aab"; if(!is_file($aab)) throw new RuntimeException('Gradle did not produce an AAB');
      run(['jarsigner','-keystore',$ks,'-storepass:env','KS_PASS','-sigalg','SHA256withRSA','-digestalg','SHA-256',$aab,($alias!==''?$alias:detectAlias($ks,$pass))],$w,$log,['KS_PASS'=>$pass]);
      run(['jarsigner','-verify',$aab],$w,"$w/jv.txt"); run(['keytool','-printcert','-jarfile',$aab],$w,"$w/kc.txt");
      if(!preg_match('/SHA256:\s*([0-9A-F:]{95})/',(string)file_get_contents("$w/kc.txt"),$km)||!hash_equals($cert,strtolower(str_replace(':','',$km[1])))) throw new RuntimeException('AAB signature does not match the project certificate');
      run(['java','-jar',env('BUNDLETOOL'),'validate','--bundle='.$aab],$w,$log); run(['java','-jar',env('BUNDLETOOL'),'dump','manifest','--bundle='.$aab],$w,"$w/am.txt"); $am=(string)file_get_contents("$w/am.txt");
      if(!preg_match('/package="([^"]+)"/',$am,$ap)||$ap[1]!==$c['package']||!preg_match('/android:versionCode="(\d+)"/',$am,$av)||(int)$av[1]!==(int)$job['version_code']||!preg_match('/android:versionName="([^"]*)"/',$am,$an)||$an[1]!==$job['version_name']) throw new RuntimeException('AAB manifest does not match the build request (package or version)');
      $meta['aab']=['sha256'=>hash_file('sha256',$aab),'info'=>['package'=>$ap[1],'versionCode'=>(int)$av[1],'versionName'=>$an[1],'certSha256'=>strtolower(str_replace(':','',$km[1])),'verifiedAt'=>date('c')]];
      $files['aab']=$aab;
    }
    $meta['log']=$tail(); api_call('complete',$meta,$files); echo "#$id completed\n";
  } catch(Throwable $e){
    if($e->getMessage()!==CANCEL){ echo "#$id FAILED: ".$e->getMessage()."\n"; try{ api_call('fail',['id'=>$id,'error'=>mb_substr($e->getMessage(),0,500),'log'=>$tail()]); }catch(Throwable $x){ echo 'Could not report the failure: '.$x->getMessage()."\n"; } }
  } finally { @unlink($ks); @unlink($ico); @unlink($log); if(is_dir($w)) run(['rm','-rf',$w],$tmp,'/dev/null'); }
}
function workflowYaml(): string { return <<<'W2A_YAML'
name: Android build worker
on:
  workflow_dispatch:
  schedule:
    - cron: '7 * * * *'
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '17'
      - uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: '8.13'
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3'
          extensions: curl, gd, mbstring, openssl, sodium
      - name: Android SDK and bundletool
        run: |
          SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
          (yes | "$SDKM" --licenses > /dev/null) || true
          PKGS=("platforms;android-36" "build-tools;36.0.0" "build-tools;35.0.0")
          "$SDKM" "${PKGS[@]}" || sudo "$SDKM" "${PKGS[@]}"
          curl -fL https://github.com/google/bundletool/releases/download/1.18.1/bundletool-all-1.18.1.jar -o "$RUNNER_TEMP/bundletool.jar"
      - name: Run the worker
        env:
          BASE_URL: ${{ secrets.BASE_URL }}
          WORKER_SECRET: ${{ secrets.WORKER_SECRET }}
        run: |
          export BUNDLETOOL="$RUNNER_TEMP/bundletool.jar"
          export BUILD_TOOLS="$ANDROID_HOME/build-tools/36.0.0"
          php index.php worker-remote --once --minutes=10
W2A_YAML;
}

// ===== command line =====
function cli_main(array $argv): void {
  [$cmd,$arg]=[$argv[1]??'',$argv[2]??''];
  try {
    switch($cmd){
      case 'worker': worker_main(); break;
      case 'worker-remote': worker_remote_main($argv); break;
      case 'workflow': echo workflowYaml(); break;
      case 'genkey': echo base64_encode(random_bytes(32))."\n"; break;
      case 'admin':
        fwrite(STDERR,'Password (12+ characters, visible): '); $pw=rtrim((string)fgets(STDIN),"\r\n");
        if(!filter_var($arg,FILTER_VALIDATE_EMAIL)||strlen($pw)<12) throw new RuntimeException('Need a valid email and a password of 12+ characters');
        q('INSERT INTO admin_users(email,password_hash) VALUES(?,?) ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash)',[$arg,password_hash($pw,PASSWORD_DEFAULT)]); echo "Saved\n"; break;
      case 'newkey': echo 'Certificate ID '.newKey($arg)."\n"; break;
      case 'queue': echo 'Build '.queueBuild(json_decode(file_get_contents($arg),true,8,JSON_THROW_ON_ERROR))." queued\n"; break;
      case 'status': print_r(q('SELECT j.id,j.status,j.error,a.file,a.size,a.sha256,a.verified FROM build_jobs j LEFT JOIN apk_files a ON a.build_id=j.id WHERE j.id=?',[$arg])->fetch()); break;
      case 'cancel': echo q("UPDATE build_jobs SET status='cancelled',finished_at=NOW() WHERE id=? AND status NOT IN('completed','failed')",[$arg])->rowCount()?"Cancelled\n":"Not cancellable\n"; break;
      case 'rotate':
        $old=getenv('OLD_APP_KEY'); $new=env('APP_KEY'); if(!$old||$old===$new) throw new RuntimeException('Set OLD_APP_KEY (environment) and put a different new APP_KEY in config.php. Back up first.');
        db()->beginTransaction();
        foreach(q('SELECT id,pass_enc FROM signing_certificates')->fetchAll() as $r){ putenv("APP_KEY=$old"); $pw=unseal($r['pass_enc']); putenv("APP_KEY=$new"); q('UPDATE signing_certificates SET pass_enc=? WHERE id=?',[seal($pw),$r['id']]); }
        db()->commit(); echo "Re-encrypted with the new APP_KEY. Restart the worker and PHP.\n"; break;
      case 'check':
        $log=tempnam(sys_get_temp_dir(),'c');
        $tests=['database'=>fn()=>db()->query('SELECT 1'),'java'=>fn()=>run(['java','-version'],'/tmp',$log),'keytool'=>fn()=>run(['keytool','-help'],'/tmp',$log),'gradle'=>fn()=>run(['gradle','--version'],'/tmp',$log),
          'apksigner/zipalign/aapt2'=>fn()=>(is_file(env('BUILD_TOOLS').'/apksigner')&&is_file(env('BUILD_TOOLS').'/zipalign')&&is_file(env('BUILD_TOOLS').'/aapt2'))?:throw new RuntimeException('not found in BUILD_TOOLS'),
          'bundletool'=>fn()=>is_file(env('BUNDLETOOL'))?:throw new RuntimeException('BUNDLETOOL file not found'),
          'storage writable'=>fn()=>is_dir(storageDir())?:throw new RuntimeException('cannot write'),
          'php extensions'=>fn()=>(extension_loaded('gd')&&extension_loaded('curl')&&extension_loaded('pdo_mysql')&&extension_loaded('sodium')&&extension_loaded('mbstring'))?:throw new RuntimeException('need gd, curl, pdo_mysql, sodium, mbstring')];
        foreach($tests as $n=>$f){ try{ $f(); echo "OK   $n\n"; }catch(Throwable $e){ echo "FAIL $n: ".$e->getMessage()."\n"; } }
        @unlink($log); break;
      default: echo "Usage: php index.php worker | worker-remote [--once --minutes=N] | workflow | genkey | admin <email> | newkey <label> | queue <app.json> | status <id> | cancel <id> | rotate | check\n";
    }
  } catch(Throwable $e){ fwrite(STDERR,$e->getMessage()."\n"); exit(1); }
}

// ===== entry points =====
if(PHP_SAPI==='cli'){ cli_main($argv); exit; }
if(($_GET['p']??'')==='update'){ update_main(); exit; }
if(($_GET['p']??'')==='api'){ api_main(); exit; }

// ===== web dashboard =====
$isHttps=(!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off')||(($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https');
session_set_cookie_params(['secure'=>$isHttps,'httponly'=>true,'samesite'=>'Strict']); ini_set('session.use_strict_mode','1'); ini_set('session.gc_maxlifetime','1800'); session_start();
$nonce=base64_encode(random_bytes(16)); header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff'); if($isHttps) header('Strict-Transport-Security: max-age=31536000'); header('Referrer-Policy: same-origin'); header('Cache-Control: no-store');
function h($s): string { return htmlspecialchars((string)$s,ENT_QUOTES); }
if(isset($_SESSION['user'])&&time()-($_SESSION['t']??0)>1800){ $_SESSION=[]; session_regenerate_id(true); }
$_SESSION['t']=time();
$_SESSION['csrf']??=bin2hex(random_bytes(32));
$page=(string)($_GET['p']??'home'); $id=(int)($_GET['id']??0); $error='';
function token(): string { return '<input type="hidden" name="csrf" value="'.h($_SESSION['csrf']).'">'; }
function go(string $u) { header("Location: $u",true,303); exit; }
try {
if($_SERVER['REQUEST_METHOD']==='POST'){
  if(!hash_equals($_SESSION['csrf'],(string)($_POST['csrf']??''))) throw new RuntimeException('Session expired. Reload and try again.');
  $do=(string)($_POST['do']??'');
  if($do==='setup'){
    if(q('SELECT COUNT(*) FROM admin_users')->fetchColumn()>0) throw new RuntimeException('Setup is already done');
    $em=(string)$_POST['email']; $pw=(string)$_POST['password'];
    if(!filter_var($em,FILTER_VALIDATE_EMAIL)||strlen($pw)<12) throw new RuntimeException('A valid email and a password of 12+ characters are required');
    q('INSERT INTO admin_users(email,password_hash) VALUES(?,?)',[$em,password_hash($pw,PASSWORD_DEFAULT)]); go('?');
  }
  if($do==='login'){
    $ip=$_SERVER['REMOTE_ADDR'];
    if(q('SELECT COUNT(*) FROM activity_logs WHERE action=? AND created_at>NOW()-INTERVAL 15 MINUTE',["fail $ip"])->fetchColumn()>=5) throw new RuntimeException('Too many attempts. Wait 15 minutes.');
    $u=q('SELECT * FROM admin_users WHERE email=?',[(string)$_POST['email']])->fetch();
    $okpw=password_verify((string)$_POST['password'],$u?$u['password_hash']:password_hash('x',PASSWORD_DEFAULT));
    if(!$u||!$okpw){ q('INSERT INTO activity_logs(action) VALUES(?)',["fail $ip"]); throw new RuntimeException('Wrong email or password'); }
    session_regenerate_id(true); $_SESSION['user']=$u['id']; go('?');
  }
  if(empty($_SESSION['user'])) go('?');
  if($do==='logout'){ session_destroy(); go('?'); }
  if($do==='key'){ newKey((string)($_POST['label']??'')); go('?p=certs&added=1'); }
  if($do==='keystore'){ $f=$_FILES['ks']??null; uploadCheck($f,1048576,'keystore'); $nid=addKeystore($f['tmp_name'],(string)($_POST['label']??''),(string)($_POST['pass']??''),(string)($_POST['alias']??'')); $pend=str_starts_with((string)q('SELECT sha256 FROM signing_certificates WHERE id=?',[$nid])->fetchColumn(),'pending:'); go('?p=certs&added='.($pend?'pending':'1')); }
  if($do==='delcert'){ if(($_POST['confirm']??'')!=='DELETE') throw new RuntimeException('Type DELETE in the box to confirm.'); deleteCert((int)$_POST['cid']); go('?p=certs'); }
  if(in_array($do,['archive','unarchive'],true)){ q('UPDATE projects SET archived_at='.($do==='archive'?'NOW()':'NULL').' WHERE id=?',[(int)($_POST['pid']??0)]); go('?'); }
  if($do==='delproject'){
    $pid=(int)($_POST['pid']??0); if(($_POST['confirm']??'')!=='DELETE') throw new RuntimeException('Type DELETE in the box to confirm.');
    if(q("SELECT 1 FROM build_jobs WHERE project_id=? AND status IN('queued','preparing','compiling','signing','verifying')",[$pid])->fetch()) throw new RuntimeException('Cancel the running builds of this project first.');
    foreach(['apk_files','aab_files'] as $tb2) foreach(q("SELECT a.file FROM $tb2 a JOIN build_jobs j ON j.id=a.build_id WHERE j.project_id=?",[$pid])->fetchAll() as $fl) if(is_file($fl['file'])) @unlink($fl['file']);
    q('DELETE FROM projects WHERE id=?',[$pid]); go('?');
  }
  if($do==='testcert'){ testCert((int)$_POST['cid']); go('?p=certs&ok=1'); }
  if(in_array($do,['publish','unpublish','archive'],true)){
    $bid=(int)($_POST['bid']??0); $b=q("SELECT j.project_id,j.config FROM build_jobs j JOIN apk_files a ON a.build_id=j.id WHERE j.id=? AND j.status='completed' AND a.verified=1",[$bid])->fetch();
    if(!$b) throw new RuntimeException('Only completed, verified builds can be released'); $cf=json_decode($b['config'],true);
    if($do==='unpublish') q('DELETE FROM releases WHERE build_id=?',[$bid]); else q('REPLACE INTO releases(build_id,status,name,notes,published_at) VALUES(?,?,?,?,NOW())',[$bid,$do==='publish'?'published':'archived',$cf['releaseName']??'',$cf['notes']??'']);
    q('INSERT INTO activity_logs(user_id,action) VALUES(?,?)',[$_SESSION['user'],"$do build $bid"]); go('?p=releases&id='.$b['project_id']);
  }
  if($do==='verifylinks'){ verifyAssetLinks($id); go("?p=applinks&id=$id"); }
  if($do==='build'){
    $c=[]; foreach(['name','url','package','versionName','color'] as $k) $c[$k]=trim((string)($_POST[$k]??''));
    $c['versionCode']=(int)$_POST['versionCode']; $c['target']=in_array($_POST['target']??'',['apk','aab','both'],true)?$_POST['target']:'apk'; $c['notes']=mb_substr(trim((string)($_POST['notes']??'')),0,2000); $c['releaseName']=mb_substr(trim((string)($_POST['releaseName']??'')),0,100); foreach(['camera','mic','location'] as $k) $c[$k]=isset($_POST[$k]); $c['certificateId']=(int)($_POST['certificateId']??0);
    $f=$_FILES['icon']??null; if($f&&in_array($f['error'],[UPLOAD_ERR_INI_SIZE,UPLOAD_ERR_FORM_SIZE],true)) throw new RuntimeException('The icon file is larger than this server allows. Use a smaller PNG (under 2 MB).');
    if($f&&$f['error']===UPLOAD_ERR_OK&&is_uploaded_file($f['tmp_name'])) $c['icon']=$f['tmp_name'];
    else $c['icon']=json_decode((string)q('SELECT j.config FROM build_jobs j JOIN projects p ON p.id=j.project_id WHERE p.package_name=? ORDER BY j.id DESC LIMIT 1',[$c['package']])->fetchColumn(),true)['icon']??'';
    go('?p=build&id='.queueBuild($c));
  }
  if(in_array($do,['settings','reset','restore'],true)){
    if(!q('SELECT 1 FROM projects WHERE id=?',[$id])->fetch()) throw new RuntimeException('Project not found');
    if($do==='settings'){ $in=$_POST; foreach(BOOLS as $k) $in[$k]=isset($_POST[$k]); $s=sanitizeSettings($in); }
    elseif($do==='reset') $s=defaults();
    else { $r=q('SELECT config FROM config_history WHERE id=? AND project_id=?',[(int)($_POST['hid']??0),$id])->fetchColumn(); if(!$r) throw new RuntimeException('Version not found'); $s=json_decode($r,true); }
    saveSettings($id,$s); go("?p=settings&id=$id&saved=1");
  }
  if($do==='cancel'){ q("UPDATE build_jobs SET status='cancelled',finished_at=NOW() WHERE id=? AND status NOT IN('completed','failed')",[$id]); go("?p=build&id=$id"); }
  if($do==='retry'){
    $o=q("SELECT * FROM build_jobs WHERE id=? AND status IN('failed','cancelled')",[$id])->fetch(); if(!$o) throw new RuntimeException('Only failed or cancelled builds can be retried');
    if(q("SELECT 1 FROM build_jobs WHERE project_id=? AND version_code>=? AND status NOT IN('failed','cancelled')",[$o['project_id'],$o['version_code']])->fetch()) throw new RuntimeException('This version code (or a higher one) is already used. Create a new build with a higher version code.');
    q('INSERT INTO build_jobs(project_id,version_name,version_code,config) VALUES(?,?,?,?)',[$o['project_id'],$o['version_name'],$o['version_code'],$o['config']]);
    go('?p=build&id='.db()->lastInsertId());
  }
}
if($page==='download'&&!empty($_SESSION['user'])){
  $tb=($_GET['t']??'')==='aab'?'aab_files':'apk_files'; $a=q("SELECT a.*,j.version_name,p.package_name FROM $tb a JOIN build_jobs j ON j.id=a.build_id JOIN projects p ON p.id=j.project_id WHERE j.id=? AND a.verified=1",[$id])->fetch();
  if(!$a||!is_file($a['file'])||!hash_equals($a['sha256'],hash_file('sha256',$a['file']))) throw new RuntimeException('APK is missing or has changed on disk. Build again.');
  header('Content-Type: '.($tb==='aab_files'?'application/octet-stream':'application/vnd.android.package-archive')); header('Content-Length: '.filesize($a['file']));
  header('Content-Disposition: attachment; filename="'.$a['package_name'].'-'.$a['version_name'].($tb==='aab_files'?'.aab':'.apk').'"'); session_write_close(); readfile($a['file']); exit;
}
} catch(Throwable $e){
  if(db()->inTransaction()) db()->rollBack();
  $safe=$e instanceof RuntimeException&&!($e instanceof PDOException); $error=$safe?$e->getMessage():'Unexpected error. Details are in the server log.'; if(!$safe) logEvent('error','web',get_class($e).': '.$e->getMessage());
}
$in=!empty($_SESSION['user']);
$job=$in&&$page==='build'?q('SELECT j.*,p.name,p.package_name,a.size,TIMESTAMPDIFF(SECOND,j.started_at,j.finished_at) secs FROM build_jobs j JOIN projects p ON p.id=j.project_id LEFT JOIN apk_files a ON a.build_id=j.id WHERE j.id=?',[$id])->fetch():null;
$active=$job&&!in_array($job['status'],['completed','failed','cancelled']);
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><?php if($active) echo '<meta http-equiv="refresh" content="5">'; ?><title>APK Builder</title>
<style>body{font:16px system-ui,sans-serif;background:#f6f7f9;color:#17202a;max-width:760px;margin:auto;padding:16px}nav{display:flex;gap:16px;align-items:center}a{color:#1d4ed8}.card{background:#fff;border:1px solid #dde1e6;border-radius:10px;padding:16px;margin:12px 0}input,select,button,.btn{font:inherit;padding:10px;border-radius:8px;border:1px solid #c5ccd3;box-sizing:border-box}label input,label select{display:block;width:100%;margin:4px 0 12px}button,.btn{background:#1d4ed8;color:#fff;border:0;display:inline-block;text-decoration:none}pre{overflow:auto;max-height:400px;font-size:12px}.err{color:#b00020}label.c input{display:inline;width:auto;margin:0 8px 0 0}summary{font-weight:600;margin:8px 0}</style></head><body>
<?php if($error) echo '<p class="card err" role="alert">'.h($error).'</p>';
if(!$in): if((int)q('SELECT COUNT(*) FROM admin_users')->fetchColumn()===0): ?><form method="post" class="card"><h1>Create the admin account</h1><?=token()?><input type="hidden" name="do" value="setup"><label>Email<input name="email" type="email" required></label><label>Password (12+ characters)<input name="password" type="password" minlength="12" required></label><button>Create account</button></form>
<?php else: ?><form method="post" class="card"><h1>Sign in</h1><?=token()?><input type="hidden" name="do" value="login"><label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" required></label><button>Sign in</button></form><?php endif; ?>
<?php else: ?><nav><a href="?">Dashboard</a><a href="?p=new">New APK</a><a href="?p=certs">Certificates</a><a href="?p=diag">Diagnostics</a><form method="post"><?=token()?><button name="do" value="logout">Sign out</button></form></nav>
<?php if($page==='new'):
  $p=q('SELECT p.*,(SELECT MAX(version_code) FROM build_jobs WHERE project_id=p.id) vc FROM projects p WHERE id=?',[$id])->fetch()?:[]; ?>
<form method="post" enctype="multipart/form-data" class="card" action="?p=new&id=<?=$id?>"><h1>Generate APK</h1><?=token()?>
<label>App name<input name="name" maxlength="50" required value="<?=h($p['name']??'')?>"></label>
<label>Website URL<input name="url" type="url" placeholder="https://" required value="<?=h($p['url']??'')?>"></label>
<label>Package name<input name="package" placeholder="com.company.app" required value="<?=h($p['package_name']??'')?>" <?=$p?'readonly':''?>></label>
<label>Version name<input name="versionName" value="1.<?=(int)($p['vc']??0)?>" required></label>
<label>Version code<input name="versionCode" type="number" min="1" value="<?=(int)($p['vc']??0)+1?>" required></label>
<label>Brand color<input name="color" type="color" value="#1d4ed8"></label>
<label>Icon (square PNG, 512+ px<?=$p?', empty keeps current':''?>)<input name="icon" type="file" accept="image/png" <?=$p?'':'required'?>></label>
<?php if(!$p): if(!q('SELECT 1 FROM signing_certificates LIMIT 1')->fetch()) echo '<p class="err">Create or upload a signing certificate first (Certificates page).</p>'; ?><label>Signing certificate<select name="certificateId" required><?php foreach(q('SELECT id,label FROM signing_certificates') as $c) echo '<option value="'.$c['id'].'">'.h($c['label']).'</option>'; ?></select></label><?php endif; ?>
<label>Build type<select name="target"><option value="apk">APK (install on a phone)</option><option value="aab">AAB (Google Play upload)</option><option value="both">Both</option></select></label>
<label>Release name (optional)<input name="releaseName" maxlength="100"></label><label>Release notes (shown in update prompts)<textarea name="notes" maxlength="2000" rows="3" style="width:100%;font:inherit"></textarea></label>
<p>Device access the website may request:</p><label><input type="checkbox" name="camera" style="display:inline;width:auto"> Camera</label><label><input type="checkbox" name="mic" style="display:inline;width:auto"> Microphone</label><label><input type="checkbox" name="location" style="display:inline;width:auto"> Location</label>
<button name="do" value="build">Generate APK</button></form>
<form method="post" class="card"><h2>New signing certificate</h2><?=token()?><label>Label<input name="label" required></label><button name="do" value="key">Create certificate</button></form>
<?php elseif($page==='settings'): view_settings($id,$nonce); elseif($page==='diag'): view_diag(); elseif($page==='applinks'): view_applinks($id); elseif($page==='certs'): view_certs(); elseif($page==='releases'): view_releases($id); elseif($job): ?><div class="card"><h1><?=h($job['name'])?></h1><p><?=h($job['package_name'])?> · <?=h($job['version_name'])?> (<?=(int)$job['version_code']?>)</p>
<p>Status: <strong><?=h($job['status'])?></strong><?=$job['secs']!==null?' · '.(int)$job['secs'].' s':''?><?=$job['size']?' · '.round($job['size']/1048576,2).' MB':''?></p>
<ul><?php foreach(q('SELECT stage,created_at FROM build_events WHERE build_id=? ORDER BY id',[$id]) as $e) echo '<li>'.h($e['stage']).' — '.h($e['created_at']).'</li>'; ?></ul>
<?php if($job['error']) echo '<p class="err">'.h($job['error']).'</p>';
if($job['status']==='completed'){
  if(q('SELECT 1 FROM apk_files WHERE build_id=?',[$id])->fetch()) echo "<a class=\"btn\" href=\"?p=download&id=$id\">Download APK</a> ";
  if(q('SELECT 1 FROM aab_files WHERE build_id=?',[$id])->fetch()) echo "<a class=\"btn\" href=\"?p=download&id=$id&t=aab\">Download AAB</a><p><small>An AAB cannot be installed on a phone. It is for uploading to Google Play. Use the APK to test.</small></p>";
}
else echo '<form method="post" action="?p=build&id='.$id.'">'.token().'<button name="do" value="'.($active?'cancel">Cancel':'retry">Retry').'</button></form>'; ?></div>
<?php $log=q('SELECT log FROM build_logs WHERE build_id=? ORDER BY id DESC LIMIT 1',[$id])->fetchColumn(); if($log) echo '<div class="card"><h2>Build log</h2><pre>'.h($log).'</pre></div>'; ?>
<?php else: $n=q("SELECT COUNT(*) total,COALESCE(SUM(status='completed'),0) ok,COALESCE(SUM(status='failed'),0) bad FROM build_jobs")->fetch();
$w=q('SELECT COUNT(*) n,MIN(disk_free) d FROM worker_status WHERE last_seen>NOW()-INTERVAL 20 MINUTE')->fetch(); ?>
<?php try{ storageDir(); }catch(RuntimeException $e){ echo '<p class="card err">'.h($e->getMessage()).'</p>'; }
if(!(int)q("SELECT COUNT(*) FROM worker_status WHERE last_seen>NOW()-INTERVAL 2 MINUTE")->fetchColumn()) echo '<p class="card err">No build worker is connected. You can create projects and certificates, but builds stay "queued" until <code>php index.php worker</code> runs on a server that has Java, Gradle and the Android SDK. Free or shared hosting cannot do this itself: connect a remote worker instead (see config.php, section REMOTE BUILD WORKER).</p>'; ?>
<div class="card">Builds: <?=(int)$n['total']?> · Successful: <?=(int)$n['ok']?> · Failed: <?=(int)$n['bad']?><br>Workers seen in last 20 min: <?=(int)$w['n']?><?=$w['d']?' · Free disk: '.round($w['d']/1e9,1).' GB':''?></div>
<div class="card"><h2>Projects</h2><?php $pl=q('SELECT id,name,archived_at FROM projects ORDER BY archived_at IS NOT NULL,id DESC LIMIT 200')->fetchAll(); if(!$pl) echo '<p>No projects yet. Open <a href="?p=new">New APK</a> to create the first one.</p>';
foreach($pl as $p){ echo '<div style="margin:12px 0"><strong>'.h($p['name']).'</strong>'.($p['archived_at']?' (archived)':'').' — '.(!$p['archived_at']?'<a href="?p=new&id='.$p['id'].'">New version</a> · ':'').'<a href="?p=settings&id='.$p['id'].'">Customize</a> · <a href="?p=releases&id='.$p['id'].'">Releases</a>'
 .'<form method="post" action="?">'.token().'<input type="hidden" name="pid" value="'.(int)$p['id'].'"><button name="do" value="'.($p['archived_at']?'unarchive">Unarchive':'archive">Archive').'</button> <input name="confirm" placeholder="Type DELETE" style="width:auto"> <button name="do" value="delproject">Delete project</button></form></div>'; } ?></div>
<div class="card"><h2>Build history</h2><?php foreach(q('SELECT j.id,j.status,j.version_name,p.name FROM build_jobs j JOIN projects p ON p.id=j.project_id ORDER BY j.id DESC LIMIT 50') as $b) echo '<p><a href="?p=build&id='.$b['id'].'">#'.$b['id'].' '.h($b['name']).' '.h($b['version_name']).'</a> — '.h($b['status']).'</p>'; ?></div>
<?php endif; endif; ?></body></html>
