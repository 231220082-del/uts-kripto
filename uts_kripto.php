<?php
session_start();

if (!isset($_SESSION['rsa_priv'])) $_SESSION['rsa_priv'] = '';
if (!isset($_SESSION['rsa_pub']))  $_SESSION['rsa_pub']  = '';
if (!isset($_SESSION['sig_priv'])) $_SESSION['sig_priv'] = '';
if (!isset($_SESSION['sig_pub']))  $_SESSION['sig_pub']  = '';
if (!isset($_SESSION['sig_val']))  $_SESSION['sig_val']  = '';

 $page = isset($_GET['page']) ? $_GET['page'] : 'home';
 $valid_pages = ['home','caesar','xor','sha256','rsa','signature'];
if (!in_array($page, $valid_pages)) $page = 'home';

function e($s) { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }

 $notif = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = $_POST['action'] ?? '';

    switch ($act) {

        case 'caesar_enc': {
            $txt   = $_POST['c_text'] ?? '';
            $shift = intval($_POST['c_shift'] ?? 3);
            $shift = (($shift % 26) + 26) % 26;
            $out   = '';
            for ($i = 0; $i < strlen($txt); $i++) {
                $ch = $txt[$i];
                if (ctype_upper($ch))
                    $out .= chr((ord($ch) - 65 + $shift) % 26 + 65);
                elseif (ctype_lower($ch))
                    $out .= chr((ord($ch) - 97 + $shift) % 26 + 97);
                else
                    $out .= $ch;
            }
            $notif = ['type'=>'success','msg'=>'Enkripsi Caesar berhasil!','result'=>$out];
            break;
        }
        case 'caesar_dec': {
            $txt   = $_POST['c_text'] ?? '';
            $shift = intval($_POST['c_shift'] ?? 3);
            $shift = (($shift % 26) + 26) % 26;
            $out   = '';
            for ($i = 0; $i < strlen($txt); $i++) {
                $ch = $txt[$i];
                if (ctype_upper($ch))
                    $out .= chr((ord($ch) - 65 - $shift + 26) % 26 + 65);
                elseif (ctype_lower($ch))
                    $out .= chr((ord($ch) - 97 - $shift + 26) % 26 + 97);
                else
                    $out .= $ch;
            }
            $notif = ['type'=>'success','msg'=>'Dekripsi Caesar berhasil!','result'=>$out];
            break;
        }

        case 'xor_enc': {
            $pt  = $_POST['x_plain'] ?? '';
            $key = $_POST['x_key'] ?? '';
            if ($key === '') { $notif = ['type'=>'error','msg'=>'Kunci XOR wajib diisi!']; break; }
            $res  = '';
            $klen = strlen($key);
            for ($i = 0; $i < strlen($pt); $i++) {
                $res .= $pt[$i] ^ $key[$i % $klen];
            }
            $hex = bin2hex($res);
            $notif = ['type'=>'success','msg'=>'Enkripsi XOR berhasil!','result'=>$hex];
            break;
        }
        case 'xor_dec': {
            $hex = $_POST['x_hex'] ?? '';
            $key = $_POST['x_key2'] ?? '';
            if ($key === '') { $notif = ['type'=>'error','msg'=>'Kunci XOR wajib diisi!']; break; }
            $bin = @hex2bin($hex);
            if ($bin === false) { $notif = ['type'=>'error','msg'=>'Format Hex tidak valid!']; break; }
            $res  = '';
            $klen = strlen($key);
            for ($i = 0; $i < strlen($bin); $i++) {
                $res .= $bin[$i] ^ $key[$i % $klen];
            }
            $notif = ['type'=>'success','msg'=>'Dekripsi XOR berhasil!','result'=>$res];
            break;
        }

        case 'sha256_text': {
            $txt = $_POST['s_text'] ?? '';
            $h   = hash('sha256', $txt);
            $notif = ['type'=>'success','msg'=>'SHA-256 Hash berhasil!','result'=>$h];
            break;
        }
        case 'sha256_file': {
            if (!isset($_FILES['s_file']) || $_FILES['s_file']['error'] !== UPLOAD_ERR_OK) {
                $notif = ['type'=>'error','msg'=>'Gagal mengunggah file!']; break;
            }
            $h = hash_file('sha256', $_FILES['s_file']['tmp_name']);
            $notif = ['type'=>'success','msg'=>'SHA-256 Hash file: '.e($_FILES['s_file']['name']),'result'=>$h];
            break;
        }
        case 'sha256_hmac': {
            $txt = $_POST['h_text'] ?? '';
            $key = $_POST['h_key'] ?? '';
            $h   = hash_hmac('sha256', $txt, $key);
            $notif = ['type'=>'success','msg'=>'HMAC-SHA256 berhasil!','result'=>$h];
            break;
        }

        case 'rsa_gen': {
            $cfg = ["digest_alg"=>"sha256","private_key_bits"=>2048,"private_key_type"=>OPENSSL_KEYTYPE_RSA];
            $kp  = openssl_pkey_new($cfg);
            if (!$kp) { $notif = ['type'=>'error','msg'=>'Gagal generate RSA. Pastikan OpenSSL aktif di PHP.']; break; }
            openssl_pkey_export($kp, $priv);
            $det = openssl_pkey_get_details($kp);
            $pub = $det['key'];
            $_SESSION['rsa_priv'] = $priv;
            $_SESSION['rsa_pub']  = $pub;
            $notif = ['type'=>'success','msg'=>'RSA 2048-bit Key Pair berhasil dihasilkan!'];
            break;
        }
        case 'rsa_enc': {
            $pt  = $_POST['r_pt'] ?? '';
            $pub = $_POST['r_pub_in'] ?? $_SESSION['rsa_pub'];
            if (!$pub) { $notif = ['type'=>'error','msg'=>'Public Key belum ada. Generate dulu!']; break; }
            $pk = openssl_pkey_get_public($pub);
            if (!$pk) { $notif = ['type'=>'error','msg'=>'Public Key tidak valid!']; break; }
            $enc = '';
            if (openssl_public_encrypt($pt, $enc, $pk, OPENSSL_PKCS1_OAEP_PADDING)) {
                $b64 = base64_encode($enc);
                $notif = ['type'=>'success','msg'=>'Enkripsi RSA berhasil!','result'=>$b64];
            } else {
                $notif = ['type'=>'error','msg'=>'Enkripsi gagal. Teks terlalu panjang untuk RSA 2048-bit (maks ~190 byte).'];
            }
            break;
        }
        case 'rsa_dec': {
            $b64  = $_POST['r_ct'] ?? '';
            $priv = $_POST['r_priv_in'] ?? $_SESSION['rsa_priv'];
            if (!$priv) { $notif = ['type'=>'error','msg'=>'Private Key belum ada. Generate dulu!']; break; }
            $pk = openssl_pkey_get_private($priv);
            if (!$pk) { $notif = ['type'=>'error','msg'=>'Private Key tidak valid!']; break; }
            $ct  = base64_decode($b64);
            $dec = '';
            if (openssl_private_decrypt($ct, $dec, $pk, OPENSSL_PKCS1_OAEP_PADDING)) {
                $notif = ['type'=>'success','msg'=>'Dekripsi RSA berhasil!','result'=>$dec];
            } else {
                $notif = ['type'=>'error','msg'=>'Dekripsi gagal. Pastikan Private Key & Ciphertext cocok.'];
            }
            break;
        }

        case 'sig_gen': {
            $cfg = ["digest_alg"=>"sha256","private_key_bits"=>2048,"private_key_type"=>OPENSSL_KEYTYPE_RSA];
            $kp  = openssl_pkey_new($cfg);
            if (!$kp) { $notif = ['type'=>'error','msg'=>'Gagal generate key pair.']; break; }
            openssl_pkey_export($kp, $priv);
            $det = openssl_pkey_get_details($kp);
            $pub = $det['key'];
            $_SESSION['sig_priv'] = $priv;
            $_SESSION['sig_pub']  = $pub;
            $_SESSION['sig_val']  = '';
            $notif = ['type'=>'success','msg'=>'Key Pair untuk Digital Signature berhasil dihasilkan!'];
            break;
        }
        case 'sig_sign': {
            $doc  = $_POST['d_doc'] ?? '';
            $priv = $_POST['d_priv_in'] ?? $_SESSION['sig_priv'];
            if (!$priv) { $notif = ['type'=>'error','msg'=>'Private Key belum ada!']; break; }
            $pk = openssl_pkey_get_private($priv);
            if (!$pk) { $notif = ['type'=>'error','msg'=>'Private Key tidak valid!']; break; }
            $sig = '';
            if (openssl_sign($doc, $sig, $pk, OPENSSL_ALGO_SHA256)) {
                $b64 = base64_encode($sig);
                $_SESSION['sig_val'] = $b64;
                $notif = ['type'=>'success','msg'=>'Dokumen berhasil ditandatangani!','result'=>$b64];
            } else {
                $notif = ['type'=>'error','msg'=>'Gagal menandatangani dokumen.'];
            }
            break;
        }
        case 'sig_verify': {
            $doc    = $_POST['d_doc_v'] ?? '';
            $sigB64 = $_POST['d_sig_in'] ?? $_SESSION['sig_val'];
            $pub    = $_POST['d_pub_in'] ?? $_SESSION['sig_pub'];
            if (!$pub || !$sigB64) { $notif = ['type'=>'error','msg'=>'Public Key / Signature belum tersedia!']; break; }
            $pk = openssl_pkey_get_public($pub);
            if (!$pk) { $notif = ['type'=>'error','msg'=>'Public Key tidak valid!']; break; }
            $sig = base64_decode($sigB64);
            $v   = openssl_verify($doc, $sig, $pk, OPENSSL_ALGO_SHA256);
            if ($v === 1)
                $notif = ['type'=>'success','msg'=>'TANDA TANGAN VALID — Dokumen terverifikasi!'];
            elseif ($v === 0)
                $notif = ['type'=>'error','msg'=>'TANDA TANGAN TIDAK VALID — Verifikasi gagal!'];
            else
                $notif = ['type'=>'error','msg'=>'Error verifikasi: '.openssl_error_string()];
            break;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>KriptoApp — Super App Kriptografi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
:root {
    --bg-body:#060b14;--bg-sidebar:#0a1120;--bg-card:#0f1a2e;--bg-card-alt:#132240;
    --bg-input:#0c1527;--border:#1e3050;--border-focus:#00e68a;--accent:#00e68a;
    --accent-glow:rgba(0,230,138,0.15);--accent2:#00bcd4;
    --text:#e5eaf0;--text-dim:#7b8ea6;--error:#ff4757;--error-bg:rgba(255,71,87,0.1);
    --success-bg:rgba(0,230,138,0.08);--radius:10px;--radius-sm:6px;
    --font-ui:'Plus Jakarta Sans',sans-serif;--font-mono:'JetBrains Mono',monospace;
    --sidebar-w:260px;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:var(--font-ui);background:var(--bg-body);color:var(--text);min-height:100vh;display:flex;line-height:1.6;overflow-x:hidden}
body::before{content:'';position:fixed;top:0;left:0;width:100%;height:100%;background:radial-gradient(ellipse 600px 400px at 10% 20%,rgba(0,230,138,0.04) 0%,transparent 70%),radial-gradient(ellipse 500px 500px at 90% 80%,rgba(0,188,212,0.03) 0%,transparent 70%);pointer-events:none;z-index:0}
.sidebar{position:fixed;top:0;left:0;width:var(--sidebar-w);height:100vh;background:var(--bg-sidebar);border-right:1px solid var(--border);display:flex;flex-direction:column;z-index:100;transition:transform 0.3s ease}
.sidebar-brand{padding:28px 24px 20px;border-bottom:1px solid var(--border)}
.sidebar-brand h1{font-family:var(--font-mono);font-size:22px;font-weight:700;color:var(--accent);letter-spacing:2px}
.sidebar-brand p{font-size:11px;color:var(--text-dim);letter-spacing:1px;text-transform:uppercase;margin-top:2px}
.sidebar-nav{flex:1;padding:12px 0;overflow-y:auto}

.nav-item{
    display:flex;align-items:center;gap:12px;
    padding:12px 24px;color:var(--text-dim);text-decoration:none;
    font-size:14px;font-weight:500;position:relative;
    transition:all 0.2s ease;
}
.nav-item::before{
    content:'';position:absolute;left:0;top:0;bottom:0;
    width:3px;background:transparent;
    transition:all 0.2s ease;
}
.nav-item:hover{color:var(--text);background:rgba(0,230,138,0.04)}
.nav-item.active{color:var(--accent);background:var(--accent-glow)}
.nav-item.active::before{background:var(--accent)}

.nav-item i{width:20px;text-align:center;font-size:15px}
.main{margin-left:var(--sidebar-w);flex:1;min-height:100vh;position:relative;z-index:1}
.topbar{padding:24px 36px;border-bottom:1px solid var(--border);background:rgba(10,17,32,0.85);backdrop-filter:blur(10px);position:sticky;top:0;z-index:50}
.topbar h2{font-size:24px;font-weight:800;color:var(--text)}
.topbar p{font-size:13px;color:var(--text-dim);margin-top:2px}
.content{padding:28px 36px 60px;max-width:960px}
.mobile-toggle{display:none;position:fixed;top:16px;left:16px;z-index:200;background:var(--bg-card);border:1px solid var(--border);color:var(--accent);width:42px;height:42px;border-radius:var(--radius-sm);font-size:18px;cursor:pointer;align-items:center;justify-content:center}
.card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:24px;margin-bottom:20px}
.card-title{font-size:15px;font-weight:700;color:var(--accent);margin-bottom:14px;display:flex;align-items:center;gap:8px}
label{display:block;font-size:12px;font-weight:600;color:var(--text-dim);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px}
textarea,input[type="text"],input[type="number"]{width:100%;background:var(--bg-input);border:1px solid var(--border);border-radius:var(--radius-sm);color:var(--text);font-family:var(--font-mono);font-size:13px;padding:10px 14px;outline:none;transition:border-color 0.2s;resize:vertical}
textarea:focus,input:focus{border-color:var(--border-focus);box-shadow:0 0 0 2px var(--accent-glow)}
textarea{min-height:90px}
input[type="file"]{font-size:13px;color:var(--text-dim);margin-top:4px}
input[type="file"]::file-selector-button{background:var(--bg-card-alt);border:1px solid var(--border);color:var(--text);padding:6px 14px;border-radius:var(--radius-sm);cursor:pointer;font-family:var(--font-ui);font-size:12px;margin-right:10px}
.btn-row{display:flex;gap:10px;margin-top:16px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;gap:6px;padding:10px 22px;border:none;border-radius:var(--radius-sm);font-family:var(--font-ui);font-size:13px;font-weight:600;cursor:pointer;transition:all 0.2s;text-transform:uppercase;letter-spacing:0.3px}
.btn-primary{background:var(--accent);color:#060b14}
.btn-primary:hover{background:#00ff99;transform:translateY(-1px);box-shadow:0 4px 15px rgba(0,230,138,0.3)}
.btn-secondary{background:var(--bg-card-alt);color:var(--text);border:1px solid var(--border)}
.btn-secondary:hover{border-color:var(--accent);color:var(--accent)}
.notif{padding:14px 18px;border-radius:var(--radius-sm);margin-bottom:20px;font-size:13px;font-weight:500;animation:slideDown 0.3s ease;display:flex;align-items:flex-start;gap:10px}
.notif i{margin-top:2px}
.notif-success{background:var(--success-bg);border:1px solid rgba(0,230,138,0.25);color:var(--accent)}
.notif-error{background:var(--error-bg);border:1px solid rgba(255,71,87,0.25);color:var(--error)}
@keyframes slideDown{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}
.result-box{background:#081018;border:1px solid var(--border);border-radius:var(--radius-sm);padding:14px 16px;font-family:var(--font-mono);font-size:13px;color:var(--accent);word-break:break-all;white-space:pre-wrap;margin-top:10px;position:relative;max-height:200px;overflow-y:auto}
.copy-btn{position:absolute;top:8px;right:8px;background:var(--bg-card);border:1px solid var(--border);color:var(--text-dim);padding:4px 10px;border-radius:4px;font-size:11px;cursor:pointer;font-family:var(--font-ui);transition:all 0.2s}
.copy-btn:hover{color:var(--accent);border-color:var(--accent)}
.home-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:16px;margin-top:20px}
.home-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:24px;text-decoration:none;color:var(--text);transition:all 0.25s;display:flex;flex-direction:column;gap:12px}
.home-card:hover{border-color:var(--accent);transform:translateY(-3px);box-shadow:0 8px 30px rgba(0,230,138,0.08)}
.home-card .icon-circle{width:48px;height:48px;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:20px}
.home-card h3{font-size:16px;font-weight:700}
.home-card p{font-size:12px;color:var(--text-dim);line-height:1.5}
.ic-caesar{background:rgba(0,230,138,0.12);color:#00e68a}
.ic-xor{background:rgba(0,188,212,0.12);color:#00bcd4}
.ic-sha{background:rgba(255,165,2,0.12);color:#ffa502}
.ic-rsa{background:rgba(155,89,182,0.12);color:#9b59b6}
.ic-sig{background:rgba(231,76,60,0.12);color:#e74c3c}
.key-display{background:#081018;border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px 14px;font-family:var(--font-mono);font-size:11px;color:var(--text-dim);word-break:break-all;white-space:pre-wrap;max-height:160px;overflow-y:auto;margin-top:6px}
.field-group{margin-bottom:16px}
.divider{border:none;border-top:1px solid var(--border);margin:24px 0}
.badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px}
.badge-green{background:rgba(0,230,138,0.12);color:#00e68a}
.badge-cyan{background:rgba(0,188,212,0.12);color:#00bcd4}
.badge-amber{background:rgba(255,165,2,0.12);color:#ffa502}
.badge-purple{background:rgba(155,89,182,0.12);color:#9b59b6}
.badge-red{background:rgba(231,76,60,0.12);color:#e74c3c}
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
@media(max-width:768px){
    .sidebar{transform:translateX(-100%)}.sidebar.open{transform:translateX(0)}.main{margin-left:0}.mobile-toggle{display:flex}.topbar{padding:18px 20px 18px 64px}.content{padding:20px 18px 40px}.home-grid{grid-template-columns:1fr}.btn-row{flex-direction:column}.btn{width:100%;justify-content:center}
}
@keyframes fadeIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}
.fade-in{animation:fadeIn 0.35s ease}
.overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:90}
.overlay.show{display:block}
</style>
</head>
<body>

<button class="mobile-toggle" onclick="toggleSidebar()" aria-label="Toggle Menu"><i class="fas fa-bars"></i></button>
<div class="overlay" id="overlay" onclick="toggleSidebar()"></div>

<aside class="sidebar" id="sidebar">
    <div class="sidebar-brand">
        <h1>KRIPTO</h1>
        <p>Super App</p>
    </div>
    <nav class="sidebar-nav">
        <a href="?page=home" class="nav-item <?= $page==='home'?'active':'' ?>"><i class="fas fa-th-large"></i> Dashboard</a>
        <a href="?page=caesar" class="nav-item <?= $page==='caesar'?'active':'' ?>"><i class="fas fa-lock"></i> Caesar Cipher</a>
        <a href="?page=xor" class="nav-item <?= $page==='xor'?'active':'' ?>"><i class="fas fa-shuffle"></i> XOR Cipher</a>
        <a href="?page=sha256" class="nav-item <?= $page==='sha256'?'active':'' ?>"><i class="fas fa-fingerprint"></i> SHA-256 Hash</a>
        <a href="?page=rsa" class="nav-item <?= $page==='rsa'?'active':'' ?>"><i class="fas fa-shield-halved"></i> RSA Engine</a>
        <a href="?page=signature" class="nav-item <?= $page==='signature'?'active':'' ?>"><i class="fas fa-file-signature"></i> Digital Signature</a>
    </nav>
</aside>

<main class="main">

<?php
switch ($page):

case 'home':
?>
<div class="topbar">
    <h2>Dashboard</h2>
    <p>Selamat datang di KriptoApp — Pilih alat kriptografi yang ingin digunakan</p>
</div>
<div class="content fade-in">
    <div class="home-grid">
        <a href="?page=caesar" class="home-card">
            <div class="icon-circle ic-caesar"><i class="fas fa-lock"></i></div>
            <h3>Caesar Cipher</h3>
            <p>Enkripsi &amp; dekripsi substitusi dengan pergeseran alfabet (shift).</p>
            <span class="badge badge-green">Symmetric</span>
        </a>
        <a href="?page=xor" class="home-card">
            <div class="icon-circle ic-xor"><i class="fas fa-shuffle"></i></div>
            <h3>XOR Cipher</h3>
            <p>Operasi XOR bit-wise dengan kunci berulang. Output Bin2Hex.</p>
            <span class="badge badge-cyan">Symmetric</span>
        </a>
        <a href="?page=sha256" class="home-card">
            <div class="icon-circle ic-sha"><i class="fas fa-fingerprint"></i></div>
            <h3>SHA-256 Hash</h3>
            <p>Fungsi hash satu arah SHA-256 untuk teks, file, dan HMAC.</p>
            <span class="badge badge-amber">One-Way</span>
        </a>
        <a href="?page=rsa" class="home-card">
            <div class="icon-circle ic-rsa"><i class="fas fa-shield-halved"></i></div>
            <h3>RSA Engine</h3>
            <p>Enkripsi asimetris RSA 2048-bit via OpenSSL.</p>
            <span class="badge badge-purple">Asymmetric</span>
        </a>
        <a href="?page=signature" class="home-card">
            <div class="icon-circle ic-sig"><i class="fas fa-file-signature"></i></div>
            <h3>Digital Signature</h3>
            <p>Tanda tangan digital RSA-SHA256: Sign &amp; Verify.</p>
            <span class="badge badge-red">Authentication</span>
        </a>
    </div>
</div>
<?php break; ?>

<?php case 'caesar': ?>
<div class="topbar">
    <h2>Caesar Cipher</h2>
    <p>Algoritma substitusi alfabet dengan pergeseran (shift)</p>
</div>
<div class="content fade-in">
    <?php if ($notif && ($notif['msg'] ?? '') !== ''): ?>
    <div class="notif notif-<?= $notif['type'] ?>"><i class="fas fa-<?= $notif['type']==='success'?'check-circle':'exclamation-circle' ?>"></i><span><?= e($notif['msg']) ?></span></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-keyboard"></i> Input Teks</div>
        <form method="POST">
            <div class="field-group">
                <label>Teks (Plaintext / Ciphertext)</label>
                <textarea name="c_text" placeholder="Masukkan teks..."><?= e($_POST['c_text'] ?? '') ?></textarea>
            </div>
            <div class="field-group">
                <label>Nilai Shift (0-25)</label>
                <input type="number" name="c_shift" min="0" max="25" value="<?= e($_POST['c_shift'] ?? '3') ?>" style="max-width:160px">
            </div>
            <div class="btn-row">
                <button type="submit" name="action" value="caesar_enc" class="btn btn-primary"><i class="fas fa-lock"></i> Enkripsi</button>
                <button type="submit" name="action" value="caesar_dec" class="btn btn-secondary"><i class="fas fa-unlock"></i> Dekripsi</button>
            </div>
        </form>
    </div>
    <?php if ($notif && isset($notif['result'])): ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-terminal"></i> Hasil</div>
        <div class="result-box" id="res-box"><?= e($notif['result']) ?></div>
        <button class="copy-btn" onclick="copyResult('res-box')"><i class="fas fa-copy"></i> Copy</button>
    </div>
    <?php endif; ?>
</div>
<?php break; ?>

<?php case 'xor': ?>
<div class="topbar">
    <h2>XOR Cipher</h2>
    <p>Operasi XOR bit-wise dengan kunci berulang — Output Bin2Hex</p>
</div>
<div class="content fade-in">
    <?php if ($notif && ($notif['msg'] ?? '') !== ''): ?>
    <div class="notif notif-<?= $notif['type'] ?>"><i class="fas fa-<?= $notif['type']==='success'?'check-circle':'exclamation-circle' ?>"></i><span><?= e($notif['msg']) ?></span></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-lock"></i> Enkripsi XOR</div>
        <form method="POST">
            <div class="field-group"><label>Plaintext</label><textarea name="x_plain" placeholder="Masukkan plaintext..."><?= e($_POST['x_plain'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Kunci (Key)</label><input type="text" name="x_key" placeholder="Masukkan kunci rahasia..." value="<?= e($_POST['x_key'] ?? '') ?>"></div>
            <button type="submit" name="action" value="xor_enc" class="btn btn-primary"><i class="fas fa-lock"></i> Enkripsi ke Hex</button>
        </form>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-unlock"></i> Dekripsi XOR</div>
        <form method="POST">
            <div class="field-group"><label>Ciphertext (Hexadesimal)</label><textarea name="x_hex" placeholder="Masukkan ciphertext hex..."><?= e($_POST['x_hex'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Kunci (Key) — harus sama</label><input type="text" name="x_key2" placeholder="Masukkan kunci yang sama..." value="<?= e($_POST['x_key2'] ?? '') ?>"></div>
            <button type="submit" name="action" value="xor_dec" class="btn btn-secondary"><i class="fas fa-unlock"></i> Dekripsi dari Hex</button>
        </form>
    </div>
    <?php if ($notif && isset($notif['result'])): ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-terminal"></i> Hasil</div>
        <div class="result-box" id="res-box"><?= e($notif['result']) ?></div>
        <button class="copy-btn" onclick="copyResult('res-box')"><i class="fas fa-copy"></i> Copy</button>
    </div>
    <?php endif; ?>
</div>
<?php break; ?>

<?php case 'sha256': ?>
<div class="topbar">
    <h2>SHA-256 Hash Generator</h2>
    <p>Fungsi hash kriptografis satu arah — Irreversible</p>
</div>
<div class="content fade-in">
    <?php if ($notif && ($notif['msg'] ?? '') !== ''): ?>
    <div class="notif notif-<?= $notif['type'] ?>"><i class="fas fa-<?= $notif['type']==='success'?'check-circle':'exclamation-circle' ?>"></i><span><?= e($notif['msg']) ?></span></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-font"></i> Hash Teks</div>
        <form method="POST">
            <div class="field-group"><label>Teks Input</label><textarea name="s_text" placeholder="Masukkan teks untuk di-hash..."><?= e($_POST['s_text'] ?? '') ?></textarea></div>
            <button type="submit" name="action" value="sha256_text" class="btn btn-primary"><i class="fas fa-fingerprint"></i> Generate SHA-256</button>
        </form>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-file"></i> Hash File</div>
        <form method="POST" enctype="multipart/form-data">
            <div class="field-group"><label>Pilih File</label><input type="file" name="s_file"></div>
            <button type="submit" name="action" value="sha256_file" class="btn btn-primary"><i class="fas fa-fingerprint"></i> Hash File</button>
        </form>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-key"></i> HMAC-SHA256</div>
        <form method="POST">
            <div class="field-group"><label>Teks Input</label><textarea name="h_text" placeholder="Masukkan teks..."><?= e($_POST['h_text'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Secret Key</label><input type="text" name="h_key" placeholder="Masukkan secret key..." value="<?= e($_POST['h_key'] ?? '') ?>"></div>
            <button type="submit" name="action" value="sha256_hmac" class="btn btn-primary"><i class="fas fa-fingerprint"></i> Generate HMAC-SHA256</button>
        </form>
    </div>
    <?php if ($notif && isset($notif['result'])): ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-terminal"></i> Hasil Hash</div>
        <div class="result-box" id="res-box"><?= e($notif['result']) ?></div>
        <button class="copy-btn" onclick="copyResult('res-box')"><i class="fas fa-copy"></i> Copy</button>
    </div>
    <?php endif; ?>
</div>
<?php break; ?>

<?php case 'rsa': ?>
<div class="topbar">
    <h2>RSA Engine</h2>
    <p>Enkripsi asimetris RSA 2048-bit menggunakan OpenSSL</p>
</div>
<div class="content fade-in">
    <?php if ($notif && ($notif['msg'] ?? '') !== ''): ?>
    <div class="notif notif-<?= $notif['type'] ?>"><i class="fas fa-<?= $notif['type']==='success'?'check-circle':'exclamation-circle' ?>"></i><span><?= e($notif['msg']) ?></span></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-key"></i> Generate RSA Key Pair</div>
        <form method="POST">
            <button type="submit" name="action" value="rsa_gen" class="btn btn-primary"><i class="fas fa-cogs"></i> Generate 2048-bit Key Pair</button>
        </form>
        <?php if ($_SESSION['rsa_pub']): ?>
        <div style="margin-top:16px"><label>Public Key</label><div class="key-display"><?= e($_SESSION['rsa_pub']) ?></div></div>
        <div style="margin-top:12px"><label>Private Key <span style="color:var(--error)">(Rahasia)</span></label><div class="key-display"><?= e($_SESSION['rsa_priv']) ?></div></div>
        <?php endif; ?>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-lock"></i> Enkripsi RSA</div>
        <form method="POST">
            <div class="field-group"><label>Plaintext (maks ~190 byte)</label><textarea name="r_pt" placeholder="Masukkan plaintext..."><?= e($_POST['r_pt'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Public Key (opsional jika sudah generate)</label><textarea name="r_pub_in" placeholder="Paste Public Key jika berbeda..." style="min-height:60px"><?= e($_POST['r_pub_in'] ?? '') ?></textarea></div>
            <button type="submit" name="action" value="rsa_enc" class="btn btn-primary"><i class="fas fa-lock"></i> Enkripsi</button>
        </form>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-unlock"></i> Dekripsi RSA</div>
        <form method="POST">
            <div class="field-group"><label>Ciphertext (Base64)</label><textarea name="r_ct" placeholder="Paste ciphertext Base64..."><?= e($_POST['r_ct'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Private Key (opsional jika sudah generate)</label><textarea name="r_priv_in" placeholder="Paste Private Key jika berbeda..." style="min-height:60px"><?= e($_POST['r_priv_in'] ?? '') ?></textarea></div>
            <button type="submit" name="action" value="rsa_dec" class="btn btn-secondary"><i class="fas fa-unlock"></i> Dekripsi</button>
        </form>
    </div>
    <?php if ($notif && isset($notif['result'])): ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-terminal"></i> Hasil</div>
        <div class="result-box" id="res-box"><?= e($notif['result']) ?></div>
        <button class="copy-btn" onclick="copyResult('res-box')"><i class="fas fa-copy"></i> Copy</button>
    </div>
    <?php endif; ?>
</div>
<?php break; ?>

<?php case 'signature': ?>
<div class="topbar">
    <h2>Digital Signature</h2>
    <p>Tanda tangan digital RSA-SHA256 — Sign &amp; Verify</p>
</div>
<div class="content fade-in">
    <?php if ($notif && ($notif['msg'] ?? '') !== ''): ?>
    <div class="notif notif-<?= $notif['type'] ?>"><i class="fas fa-<?= $notif['type']==='success'?'check-circle':'exclamation-circle' ?>"></i><span><?= e($notif['msg']) ?></span></div>
    <?php endif; ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-key"></i> Generate Key Pair untuk Signature</div>
        <form method="POST">
            <button type="submit" name="action" value="sig_gen" class="btn btn-primary"><i class="fas fa-cogs"></i> Generate Key Pair</button>
        </form>
        <?php if ($_SESSION['sig_pub']): ?>
        <div style="margin-top:16px"><label>Public Key (Untuk Verify)</label><div class="key-display"><?= e($_SESSION['sig_pub']) ?></div></div>
        <div style="margin-top:12px"><label>Private Key (Untuk Sign - Rahasia)</label><div class="key-display"><?= e($_SESSION['sig_priv']) ?></div></div>
        <?php if ($_SESSION['sig_val']): ?>
        <div style="margin-top:12px"><label>Signature Terakhir</label><div class="key-display"><?= e($_SESSION['sig_val']) ?></div></div>
        <?php endif; ?>
        <?php endif; ?>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-pen-nib"></i> Sign Dokumen</div>
        <form method="POST">
            <div class="field-group"><label>Dokumen / Pesan</label><textarea name="d_doc" placeholder="Masukkan dokumen yang ingin ditandatangani..."><?= e($_POST['d_doc'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Private Key (opsional jika sudah generate)</label><textarea name="d_priv_in" placeholder="Paste Private Key..." style="min-height:60px"><?= e($_POST['d_priv_in'] ?? '') ?></textarea></div>
            <button type="submit" name="action" value="sig_sign" class="btn btn-primary"><i class="fas fa-pen-nib"></i> Tandatangani</button>
        </form>
    </div>
    <hr class="divider">
    <div class="card">
        <div class="card-title"><i class="fas fa-check-double"></i> Verify Dokumen</div>
        <form method="POST">
            <div class="field-group"><label>Dokumen / Pesan (harus sama persis)</label><textarea name="d_doc_v" placeholder="Masukkan dokumen yang ingin diverifikasi..."><?= e($_POST['d_doc_v'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Signature (Base64)</label><textarea name="d_sig_in" placeholder="Paste signature Base64..."><?= e($_POST['d_sig_in'] ?? '') ?></textarea></div>
            <div class="field-group"><label>Public Key (opsional jika sudah generate)</label><textarea name="d_pub_in" placeholder="Paste Public Key..." style="min-height:60px"><?= e($_POST['d_pub_in'] ?? '') ?></textarea></div>
            <button type="submit" name="action" value="sig_verify" class="btn btn-secondary"><i class="fas fa-check-double"></i> Verifikasi</button>
        </form>
    </div>
    <?php if ($notif && isset($notif['result'])): ?>
    <div class="card">
        <div class="card-title"><i class="fas fa-terminal"></i> Hasil</div>
        <div class="result-box" id="res-box"><?= e($notif['result']) ?></div>
        <button class="copy-btn" onclick="copyResult('res-box')"><i class="fas fa-copy"></i> Copy</button>
    </div>
    <?php endif; ?>
</div>
<?php break; ?>

<?php endswitch; ?>
</main>

<script>
function copyResult(id) {
    var el = document.getElementById(id);
    if (!el) return;
    var text = el.innerText || el.textContent;
    navigator.clipboard.writeText(text).then(function() {
        var btn = el.parentElement.querySelector('.copy-btn');
        if (btn) { var orig = btn.innerHTML; btn.innerHTML = '<i class="fas fa-check"></i> Copied!'; btn.style.color = 'var(--accent)'; setTimeout(function() { btn.innerHTML = orig; btn.style.color = ''; }, 1500); }
    });
}
function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
    document.getElementById('overlay').classList.toggle('show');
}
document.querySelectorAll('.nav-item').forEach(function(item) {
    item.addEventListener('click', function() {
        if (window.innerWidth <= 768) { document.getElementById('sidebar').classList.remove('open'); document.getElementById('overlay').classList.remove('show'); }
    });
});
</script>
</body>
</html>