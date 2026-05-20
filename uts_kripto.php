<?php
// ==================== 1. CAESAR CIPHER LOGIC ====================
$caesar_result = "";
$caesar_result_type = "normal";

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['caesar_action'])) {
    $text = $_POST['caesar_text'] ?? '';
    $shift = intval($_POST['shift'] ?? 3);
    $action = $_POST['caesar_action'];
    
    if (!empty($text)) {
        if ($action == 'encrypt') {
            $result = "";
            for ($i = 0; $i < strlen($text); $i++) {
                $ch = $text[$i];
                if (ctype_upper($ch)) {
                    $result .= chr((ord($ch) + $shift - 65) % 26 + 65);
                } elseif (ctype_lower($ch)) {
                    $result .= chr((ord($ch) + $shift - 97) % 26 + 97);
                } else {
                    $result .= $ch;
                }
            }
            $caesar_result = "🔐 Hasil Enkripsi Caesar:\n" . $result;
            $caesar_result_type = "success";
        } else {
            $result = "";
            for ($i = 0; $i < strlen($text); $i++) {
                $ch = $text[$i];
                if (ctype_upper($ch)) {
                    $result .= chr((ord($ch) - $shift - 65 + 26) % 26 + 65);
                } elseif (ctype_lower($ch)) {
                    $result .= chr((ord($ch) - $shift - 97 + 26) % 26 + 97);
                } else {
                    $result .= $ch;
                }
            }
            $caesar_result = "🔓 Hasil Dekripsi Caesar:\n" . $result;
            $caesar_result_type = "success";
        }
    } else {
        $caesar_result = "❌ Teks tidak boleh kosong!";
        $caesar_result_type = "error";
    }
}

// ==================== 2. XOR CIPHER LOGIC ====================
$xor_result = "";
$xor_result_type = "normal";

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['xor_action'])) {
    $text = $_POST['xor_text'] ?? '';
    $key = $_POST['xor_key'] ?? '';
    $action = $_POST['xor_action'];
    
    if (empty($key)) {
        $xor_result = "❌ Key tidak boleh kosong!";
        $xor_result_type = "error";
    } elseif (empty($text)) {
        $xor_result = "❌ Teks tidak boleh kosong!";
        $xor_result_type = "error";
    } else {
        if ($action == 'encrypt') {
            $result = "";
            for ($i = 0; $i < strlen($text); $i++) {
                $result .= $text[$i] ^ $key[$i % strlen($key)];
            }
            $hex_result = bin2hex($result);
            $xor_result = "🔐 Hasil Enkripsi XOR (Hex):\n" . $hex_result;
            $xor_result_type = "success";
        } else {
            $decoded = hex2bin($text);
            if ($decoded === false) {
                $xor_result = "❌ Format Hex tidak valid!";
                $xor_result_type = "error";
            } else {
                $result = "";
                for ($i = 0; $i < strlen($decoded); $i++) {
                    $result .= $decoded[$i] ^ $key[$i % strlen($key)];
                }
                $xor_result = "🔓 Hasil Dekripsi XOR:\n" . $result;
                $xor_result_type = "success";
            }
        }
    }
}

// ==================== 3. SHA-256 HASHING LOGIC ====================
$hash_result = "";
$hash_result_type = "normal";

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['hash_action'])) {
    $text = $_POST['hash_text'] ?? '';
    if (!empty($text)) {
        $hash_result = "🔒 Hash SHA-256:\n" . hash('sha256', $text);
        $hash_result_type = "success";
    } else {
        $hash_result = "❌ Teks tidak boleh kosong!";
        $hash_result_type = "error";
    }
}

// ==================== 4. RSA GENERATOR & ENCRYPT LOGIC ====================
$rsa_private_key = "";
$rsa_public_key = "";
$rsa_encrypt_result = "";
$rsa_decrypt_result = "";
$rsa_message = "";
$rsa_result_type = "normal";

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    if (isset($_POST['rsa_generate'])) {
        $config = [
            "digest_alg" => "sha256",
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
        ];
        $res = openssl_pkey_new($config);
        if ($res) {
            openssl_pkey_export($res, $rsa_private_key);
            $key_details = openssl_pkey_get_details($res);
            $rsa_public_key = $key_details['key'];
            $rsa_message = "✅ RSA Key pair 2048-bit berhasil dibuat!";
            $rsa_result_type = "success";
        } else {
            $rsa_message = "❌ Gagal membuat key pair RSA";
            $rsa_result_type = "error";
        }
    }
    
    if (isset($_POST['rsa_encrypt'])) {
        $plaintext = $_POST['rsa_plaintext'] ?? '';
        $public_key_input = $_POST['rsa_public_key'] ?? '';
        
        if (!empty($plaintext) && !empty($public_key_input)) {
            $pubkey = openssl_pkey_get_public($public_key_input);
            if ($pubkey) {
                if (openssl_public_encrypt($plaintext, $encrypted, $pubkey)) {
                    $rsa_encrypt_result = "🔐 Hasil Enkripsi RSA (Base64):\n" . base64_encode($encrypted);
                    $rsa_result_type = "success";
                } else {
                    $rsa_encrypt_result = "❌ Gagal mengenkripsi! Teks terlalu panjang (max 245 bytes untuk RSA 2048).";
                    $rsa_result_type = "error";
                }
                openssl_free_key($pubkey);
            } else {
                $rsa_encrypt_result = "❌ Public key tidak valid!";
                $rsa_result_type = "error";
            }
        } else {
            $rsa_encrypt_result = "❌ Plaintext dan Public Key harus diisi!";
            $rsa_result_type = "error";
        }
    }
    
    if (isset($_POST['rsa_decrypt'])) {
        $ciphertext_b64 = $_POST['rsa_ciphertext'] ?? '';
        $private_key_input = $_POST['rsa_private_key_decrypt'] ?? '';
        
        if (!empty($ciphertext_b64) && !empty($private_key_input)) {
            $privkey = openssl_pkey_get_private($private_key_input);
            if ($privkey) {
                $ciphertext = base64_decode($ciphertext_b64);
                if (openssl_private_decrypt($ciphertext, $decrypted, $privkey)) {
                    $rsa_decrypt_result = "🔓 Hasil Dekripsi RSA:\n" . $decrypted;
                    $rsa_result_type = "success";
                } else {
                    $rsa_decrypt_result = "❌ Gagal mendekripsi! Cek ciphertext dan private key.";
                    $rsa_result_type = "error";
                }
                openssl_free_key($privkey);
            } else {
                $rsa_decrypt_result = "❌ Private key tidak valid!";
                $rsa_result_type = "error";
            }
        } else {
            $rsa_decrypt_result = "❌ Ciphertext dan Private Key harus diisi!";
            $rsa_result_type = "error";
        }
    }
}

// ==================== 5. DIGITAL SIGNATURE LOGIC ====================
$ds_result = "";
$ds_result_type = "normal";
$ds_private_key = "";
$ds_public_key = "";
$ds_signature_base64 = "";

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['ds_action'])) {
    $action = $_POST['ds_action'];
    $document = $_POST['dokumen'] ?? '';
    $signature_input = $_POST['signature'] ?? '';
    $key_input = $_POST['kunci'] ?? '';

    switch($action) {
        case 'generate':
            $config = [
                "digest_alg" => "sha256",
                "private_key_bits" => 2048,
                "private_key_type" => OPENSSL_KEYTYPE_RSA,
            ];
            $res = openssl_pkey_new($config);
            if ($res) {
                openssl_pkey_export($res, $ds_private_key);
                $key_details = openssl_pkey_get_details($res);
                $ds_public_key = $key_details['key'];
                $ds_result = "✅ Key pair RSA 2048-bit berhasil dibuat! Simpan private key Anda dengan aman.";
                $ds_result_type = "success";
            } else {
                $ds_result = "❌ Gagal membuat key pair";
                $ds_result_type = "error";
            }
            break;
            
        case 'sign':
            if (!empty($key_input) && !empty($document)) {
                $privkey = openssl_pkey_get_private($key_input);
                if ($privkey) {
                    openssl_sign($document, $signature, $privkey, OPENSSL_ALGO_SHA256);
                    $ds_signature_base64 = base64_encode($signature);
                    $ds_result = "📝 Tanda tangan digital berhasil dibuat!\n\nSignature (Base64):\n" . $ds_signature_base64;
                    $ds_result_type = "success";
                    openssl_free_key($privkey);
                } else {
                    $ds_result = "❌ Gagal membaca private key. Pastikan format key benar.";
                    $ds_result_type = "error";
                }
            } else {
                $ds_result = "❌ Private key dan dokumen harus diisi.";
                $ds_result_type = "error";
            }
            break;
            
        case 'verify':
            if (!empty($key_input) && !empty($document) && !empty($signature_input)) {
                $pubkey = openssl_pkey_get_public($key_input);
                if ($pubkey) {
                    $signature_decoded = base64_decode($signature_input);
                    $result = openssl_verify($document, $signature_decoded, $pubkey, OPENSSL_ALGO_SHA256);
                    if ($result == 1) {
                        $ds_result = "✅ Verifikasi BERHASIL! Dokumen asli dan tanda tangan digital valid.";
                        $ds_result_type = "success";
                    } elseif ($result == 0) {
                        $ds_result = "❌ Verifikasi GAGAL! Dokumen telah diubah atau tanda tangan tidak valid.";
                        $ds_result_type = "error";
                    } else {
                        $ds_result = "❌ Error saat verifikasi.";
                        $ds_result_type = "error";
                    }
                    openssl_free_key($pubkey);
                } else {
                    $ds_result = "❌ Gagal membaca public key. Pastikan format key benar.";
                    $ds_result_type = "error";
                }
            } else {
                $ds_result = "❌ Public key, dokumen, dan signature harus diisi.";
                $ds_result_type = "error";
            }
            break;
    }
}

// ==================== 6. SSL CERTIFICATE LOGIC ====================
$ssl_privateKey = "";
$ssl_certificate = "";
$ssl_message = "";
$ssl_result_type = "normal";

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['ssl_action'])) {
    $country = strtoupper(trim($_POST['country'] ?? 'ID'));
    $state   = trim($_POST['state'] ?? '');
    $city    = trim($_POST['city'] ?? '');
    $org     = trim($_POST['org'] ?? '');
    $domain  = trim($_POST['domain'] ?? '');

    if (strlen($country) != 2 || !ctype_alpha($country)) {
        $ssl_message = "❌ Country harus 2 huruf!";
        $ssl_result_type = "error";
    } elseif (empty($domain)) {
        $ssl_message = "❌ Domain/Common Name harus diisi!";
        $ssl_result_type = "error";
    } else {
        $dn = [
            "countryName"            => $country,
            "stateOrProvinceName"    => $state,
            "localityName"           => $city,
            "organizationName"       => $org,
            "commonName"             => $domain
        ];

        $config = [
            "digest_alg"       => "sha256",
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
            "x509_extensions"  => "v3_ca"
        ];

        $privkey = openssl_pkey_new($config);

        if (!$privkey) {
            $ssl_message = "❌ Gagal membuat private key";
            $ssl_result_type = "error";
        } else {
            $csr = openssl_csr_new($dn, $privkey, $config);
            if (!$csr) {
                $ssl_message = "❌ Gagal membuat CSR";
                $ssl_result_type = "error";
            } else {
                $x509 = openssl_csr_sign($csr, null, $privkey, 365, $config);
                if (!$x509) {
                    $ssl_message = "❌ Gagal membuat sertifikat";
                    $ssl_result_type = "error";
                } else {
                    openssl_pkey_export($privkey, $ssl_privateKey, null, $config);
                    openssl_x509_export($x509, $ssl_certificate);
                    openssl_free_key($privkey);
                    $ssl_message = "✅ SSL Certificate berhasil dibuat!";
                    $ssl_result_type = "success";
                }
            }
        }
    }
}

$active_page = isset($_GET['page']) ? $_GET['page'] : 'caesar';
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=yes, viewport-fit=cover">
    <title>Super App Kriptografi - 6 Tools Lengkap</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css"/>
    <style>
        :root{
            --bg:#0b1120;
            --primary:#6366f1;
            --primary2:#8b5cf6;
        }

        *{
            margin:0;
            padding:0;
            box-sizing:border-box;
        }

        body{
            font-family:'Inter',sans-serif;
            min-height:100vh;
            background:
                radial-gradient(circle at top left,#312e81 0%,transparent 30%),
                radial-gradient(circle at bottom right,#581c87 0%,transparent 30%),
                #0b1120;
            color:white;
            padding:12px;
        }

        @media (min-width: 480px) {
            body{
                padding:16px;
            }
        }

        @media (min-width: 768px) {
            body{
                padding:25px;
            }
        }

        .container{
            max-width:1400px;
            margin:auto;
        }

        /* HEADER RESPONSIVE */
        .header{
            display:flex;
            flex-direction: column;
            justify-content:space-between;
            align-items:center;
            gap:15px;
            margin-bottom:25px;
            text-align: center;
        }

        @media (min-width: 768px) {
            .header{
                flex-direction: row;
                text-align: left;
                gap:20px;
                margin-bottom:30px;
            }
        }

        .logo{
            display:flex;
            align-items:center;
            gap:15px;
            flex-direction: column;
        }

        @media (min-width: 480px) {
            .logo{
                flex-direction: row;
                gap:18px;
            }
        }

        .logo-icon{
            width:50px;
            height:50px;
            border-radius:18px;
            display:flex;
            align-items:center;
            justify-content:center;
            background: linear-gradient(135deg, var(--primary), var(--primary2));
            font-size:22px;
        }

        @media (min-width: 480px) {
            .logo-icon{
                width:55px;
                height:55px;
                font-size:24px;
            }
        }

        @media (min-width: 768px) {
            .logo-icon{
                width:65px;
                height:65px;
                font-size:28px;
            }
        }

        .logo h1{
            font-size:clamp(20px,5vw,42px);
            font-weight:800;
            text-align: center;
        }

        .logo p{
            color:#9ca3af;
            margin-top:4px;
            font-size: clamp(11px,3vw,14px);
            text-align: center;
        }

        .status{
            background:rgba(16,185,129,0.15);
            color:#6ee7b7;
            padding:8px 14px;
            border-radius:12px;
            font-weight:600;
            font-size: clamp(11px,3vw,14px);
        }

        @media (min-width: 768px) {
            .status{
                padding:10px 16px;
                border-radius:14px;
            }
        }

        /* TABS - Fully Responsive */
        .tabs-wrapper{
            overflow-x:auto;
            margin-bottom:25px;
            -webkit-overflow-scrolling:touch;
            scrollbar-width: thin;
        }
        
        .tabs{
            display:flex;
            gap:6px;
            background:rgba(255,255,255,0.05);
            padding:6px;
            border-radius:18px;
            border:1px solid rgba(255,255,255,0.08);
            min-width:min-content;
        }

        @media (min-width: 480px) {
            .tabs{
                gap:8px;
                padding:8px;
                border-radius:20px;
            }
        }

        @media (min-width: 768px) {
            .tabs{
                gap:12px;
            }
        }

        .tab-btn{
            padding:8px 12px;
            border:none;
            border-radius:14px;
            font-size:11px;
            font-weight:700;
            cursor:pointer;
            transition:all 0.3s ease;
            background:transparent;
            color:#9ca3af;
            display:flex;
            align-items:center;
            justify-content:center;
            gap:5px;
            white-space:nowrap;
            min-height:44px;
            min-width:44px;
        }

        @media (min-width: 480px) {
            .tab-btn{
                padding:10px 16px;
                font-size:12px;
                gap:6px;
                border-radius:16px;
            }
        }

        @media (min-width: 640px) {
            .tab-btn{
                padding:12px 18px;
                font-size:13px;
                gap:8px;
            }
        }

        @media (min-width: 768px) {
            .tab-btn{
                padding:12px 20px;
                font-size:14px;
            }
        }

        .tab-btn i{
            font-size:12px;
        }

        @media (min-width: 480px) {
            .tab-btn i{
                font-size:14px;
            }
        }

        @media (min-width: 768px) {
            .tab-btn i{
                font-size:16px;
            }
        }

        .tab-btn.active{
            background:linear-gradient(135deg, var(--primary), var(--primary2));
            color:white;
        }

        .tab-btn:hover:not(.active){
            background:rgba(255,255,255,0.1);
            color:white;
        }

        .tab-content{
            display:none;
            animation: fadeIn 0.3s ease;
        }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }

        .tab-content.active{
            display:block;
        }

        /* Layout Grids - Responsive */
        .two-columns{
            display:grid;
            grid-template-columns:1fr;
            gap:20px;
        }

        @media (min-width: 768px) and (max-width: 991px) {
            .two-columns{
                grid-template-columns:1fr;
                gap:20px;
            }
        }

        @media (min-width: 992px){
            .two-columns{
                grid-template-columns:1fr 1fr;
                gap:24px;
            }
        }

        .card{
            background:rgba(255,255,255,0.05);
            border:1px solid rgba(255,255,255,0.08);
            border-radius:20px;
            padding:16px;
            backdrop-filter:blur(20px);
            transition:all 0.3s ease;
        }

        @media (min-width: 480px) {
            .card{
                border-radius:22px;
                padding:20px;
            }
        }

        @media (min-width: 768px) {
            .card{
                border-radius:28px;
                padding:28px;
            }
        }

        .card-title{
            display:flex;
            align-items:center;
            gap:10px;
            margin-bottom:18px;
        }

        @media (min-width: 768px) {
            .card-title{
                gap:12px;
                margin-bottom:20px;
            }
        }

        .card-title h2{
            font-size:18px;
        }

        @media (min-width: 480px) {
            .card-title h2{
                font-size:20px;
            }
        }

        @media (min-width: 768px) {
            .card-title h2{
                font-size:24px;
            }
        }

        .terminal-bg{
            background:linear-gradient(180deg, rgba(15,23,42,0.95), rgba(2,6,23,1));
            border-radius:20px;
            overflow:hidden;
            border:1px solid rgba(255,255,255,0.08);
            height:100%;
        }

        @media (min-width: 480px) {
            .terminal-bg{
                border-radius:24px;
            }
        }

        @media (min-width: 768px) {
            .terminal-bg{
                border-radius:28px;
            }
        }

        .terminal-header{
            padding:10px 14px;
            border-bottom:1px solid rgba(255,255,255,0.08);
            background:rgba(0,0,0,0.3);
            display:flex;
            align-items:center;
            justify-content:space-between;
            flex-wrap:wrap;
            gap:8px;
        }

        @media (min-width: 480px) {
            .terminal-header{
                padding:12px 16px;
            }
        }

        @media (min-width: 768px) {
            .terminal-header{
                padding:16px 20px;
            }
        }

        .terminal-dots{
            display:flex;
            gap:5px;
        }

        .terminal-dot{
            width:8px;
            height:8px;
            border-radius:50%;
        }

        @media (min-width: 480px) {
            .terminal-dot{
                width:10px;
                height:10px;
                gap:6px;
            }
        }

        @media (min-width: 768px) {
            .terminal-dot{
                width:12px;
                height:12px;
            }
        }

        .terminal-dot.red{ background:#ff5f56; }
        .terminal-dot.yellow{ background:#ffbd2e; }
        .terminal-dot.green{ background:#27c93f; }

        .terminal-title{
            font-family:'JetBrains Mono', monospace;
            font-size:9px;
            color:#6b7280;
        }

        @media (min-width: 480px) {
            .terminal-title{
                font-size:10px;
            }
        }

        @media (min-width: 768px) {
            .terminal-title{
                font-size:12px;
            }
        }

        .terminal-content{
            padding:12px;
            min-height:300px;
        }

        @media (min-width: 480px) {
            .terminal-content{
                padding:16px;
                min-height:320px;
            }
        }

        @media (min-width: 768px) {
            .terminal-content{
                padding:24px;
                min-height:400px;
            }
        }

        .form-group{
            margin-bottom:14px;
        }

        @media (min-width: 480px) {
            .form-group{
                margin-bottom:16px;
            }
        }

        @media (min-width: 768px) {
            .form-group{
                margin-bottom:20px;
            }
        }

        label.title{
            display:block;
            margin-bottom:6px;
            font-weight:600;
            font-size:13px;
        }

        @media (min-width: 480px) {
            label.title{
                margin-bottom:8px;
                font-size:14px;
            }
        }

        @media (min-width: 768px) {
            label.title{
                margin-bottom:10px;
                font-size:15px;
            }
        }

        .input-box{
            position:relative;
        }

        .input-box i{
            position:absolute;
            top:50%;
            transform:translateY(-50%);
            left:12px;
            color:#9ca3af;
            font-size:12px;
        }

        @media (min-width: 480px) {
            .input-box i{
                left:14px;
                font-size:13px;
            }
        }

        @media (min-width: 768px) {
            .input-box i{
                left:16px;
                font-size:14px;
            }
        }

        textarea, input[type="text"], input[type="number"]{
            width:100%;
            border:none;
            outline:none;
            border-radius:14px;
            background:rgba(255,255,255,0.05);
            border:1px solid rgba(255,255,255,0.08);
            color:white;
            padding:12px 12px 12px 38px;
            font-size:14px;
            font-family:Consolas, monospace;
            transition:all 0.3s ease;
        }

        @media (min-width: 480px) {
            textarea, input[type="text"], input[type="number"]{
                padding:14px 14px 14px 42px;
                font-size:14px;
                border-radius:16px;
            }
        }

        @media (min-width: 768px) {
            textarea, input[type="text"], input[type="number"]{
                padding:16px 16px 16px 50px;
                border-radius:18px;
            }
            textarea{
                min-height:120px;
            }
            input[type="text"], input[type="number"]{
                height:55px;
            }
        }

        textarea{
            resize:vertical;
            min-height:90px;
            line-height:1.5;
        }

        textarea:focus, input:focus{
            border-color:#818cf8;
            outline:none;
        }

        .btn{
            width:100%;
            border:none;
            padding:12px;
            border-radius:14px;
            font-size:13px;
            font-weight:700;
            cursor:pointer;
            color:white;
            background:linear-gradient(135deg, var(--primary), var(--primary2));
            transition:all 0.3s ease;
            min-height:44px;
        }

        @media (min-width: 480px) {
            .btn{
                padding:14px;
                border-radius:16px;
                font-size:14px;
            }
        }

        @media (min-width: 768px) {
            .btn{
                padding:16px;
                border-radius:18px;
                font-size:16px;
            }
        }

        .btn:hover{
            transform:translateY(-2px);
            opacity:0.9;
        }

        @media (hover: none) {
            .btn:hover {
                transform: none;
            }
            .action-card:hover {
                transform: none;
            }
        }

        .result{
            margin-top:18px;
            padding:14px;
            border-radius:16px;
            white-space:pre-wrap;
            word-break:break-word;
            line-height:1.5;
            font-family:Consolas, monospace;
            overflow:auto;
            max-height:280px;
            font-size:11px;
        }

        @media (min-width: 480px) {
            .result{
                margin-top:20px;
                padding:16px;
                border-radius:18px;
                max-height:300px;
                font-size:12px;
            }
        }

        @media (min-width: 768px) {
            .result{
                margin-top:25px;
                padding:20px;
                border-radius:20px;
                max-height:350px;
                font-size:13px;
            }
        }

        .result.success{
            background:rgba(16,185,129,0.12);
            color:#6ee7b7;
        }

        .result.error{
            background:rgba(239,68,68,0.12);
            color:#fca5a5;
        }

        .result.normal{
            background:rgba(255,255,255,0.05);
        }

        .info-box{
            display:flex;
            flex-direction:column;
            gap:14px;
        }

        @media (min-width: 480px) {
            .info-box{
                gap:16px;
            }
        }

        @media (min-width: 768px) {
            .info-box{
                gap:18px;
            }
        }

        .feature{
            padding:14px;
            border-radius:16px;
            background:rgba(255,255,255,0.05);
            border:1px solid rgba(255,255,255,0.08);
            transition:all 0.3s ease;
        }

        @media (min-width: 480px) {
            .feature{
                padding:16px;
                border-radius:18px;
            }
        }

        @media (min-width: 768px) {
            .feature{
                padding:20px;
                border-radius:22px;
            }
        }

        .feature i{
            font-size:18px;
            margin-bottom:8px;
            color:#a5b4fc;
        }

        @media (min-width: 480px) {
            .feature i{
                font-size:20px;
                margin-bottom:10px;
            }
        }

        @media (min-width: 768px) {
            .feature i{
                font-size:24px;
                margin-bottom:12px;
            }
        }

        .feature h3{
            margin-bottom:5px;
            font-size:15px;
        }

        @media (min-width: 480px) {
            .feature h3{
                margin-bottom:6px;
                font-size:16px;
            }
        }

        @media (min-width: 768px) {
            .feature h3{
                margin-bottom:8px;
                font-size:18px;
            }
        }

        .feature p{
            color:#9ca3af;
            line-height:1.5;
            font-size:11px;
        }

        @media (min-width: 480px) {
            .feature p{
                font-size:12px;
            }
        }

        @media (min-width: 768px) {
            .feature p{
                font-size:14px;
            }
        }

        .key-output{
            background:rgba(0,0,0,0.3);
            padding:10px;
            border-radius:12px;
            margin-top:10px;
        }
        
        .key-output pre{
            white-space:pre-wrap;
            word-break:break-all;
            font-size:9px;
            color:#a5b4fc;
            margin-top:5px;
        }

        @media (min-width: 480px) {
            .key-output{
                padding:12px;
                border-radius:14px;
                margin-top:12px;
            }
            .key-output pre{
                font-size:10px;
            }
        }

        @media (min-width: 768px) {
            .key-output{
                padding:15px;
                border-radius:16px;
                margin-top:15px;
            }
            .key-output pre{
                font-size:11px;
            }
        }

        .output-textarea{
            width:100%;
            background:rgba(0,0,0,0.5);
            border:1px solid rgba(255,255,255,0.08);
            border-radius:12px;
            color:#a5b4fc;
            padding:10px;
            font-family:'JetBrains Mono', monospace;
            font-size:9px;
            margin-top:8px;
        }

        @media (min-width: 480px) {
            .output-textarea{
                border-radius:14px;
                padding:12px;
                font-size:10px;
                margin-top:10px;
            }
        }

        @media (min-width: 768px) {
            .output-textarea{
                border-radius:16px;
                padding:16px;
                font-size:12px;
                margin-top:12px;
            }
        }

        .footer-glass{
            background:rgba(255,255,255,0.05);
            backdrop-filter:blur(18px);
            border:1px solid rgba(255,255,255,0.08);
            padding:10px 14px;
            border-radius:18px;
            display:inline-flex;
            flex-direction:column;
            align-items:center;
            gap:6px;
        }

        @media (min-width: 480px) {
            .footer-glass{
                padding:12px 16px;
                gap:8px;
            }
        }

        @media (min-width: 640px) {
            .footer-glass{
                flex-direction:row;
                gap:16px;
                padding:12px 20px;
            }
        }

        /* Digital Signature Action Cards - Responsive */
        .action-selector{
            display:grid;
            grid-template-columns:1fr;
            gap:10px;
            margin-bottom:18px;
        }

        @media (min-width: 480px) {
            .action-selector{
                gap:12px;
                margin-bottom:20px;
            }
        }

        @media (min-width: 640px) {
            .action-selector{
                grid-template-columns:repeat(3,1fr);
                gap:16px;
                margin-bottom:24px;
            }
        }

        .action-card{
            display:flex;
            align-items:center;
            gap:10px;
            padding:12px;
            border-radius:16px;
            background:rgba(255,255,255,0.04);
            border:1px solid rgba(255,255,255,0.08);
            cursor:pointer;
            transition:all 0.3s ease;
            min-height:70px;
        }

        @media (min-width: 480px) {
            .action-card{
                gap:12px;
                padding:14px;
                border-radius:18px;
                min-height:75px;
            }
        }

        @media (min-width: 768px) {
            .action-card{
                gap:16px;
                padding:18px;
                border-radius:20px;
                min-height:80px;
            }
        }

        .action-card.active{
            background:linear-gradient(135deg, rgba(99,102,241,0.18), rgba(139,92,246,0.15));
            border-color:#6366f1;
        }

        .action-card input{
            display:none;
        }

        .action-card .icon{
            width:40px;
            height:40px;
            border-radius:12px;
            display:flex;
            align-items:center;
            justify-content:center;
            font-size:16px;
            background:rgba(99,102,241,0.15);
            color:#a5b4fc;
            flex-shrink:0;
        }

        @media (min-width: 480px) {
            .action-card .icon{
                width:45px;
                height:45px;
                border-radius:14px;
                font-size:18px;
            }
        }

        @media (min-width: 768px) {
            .action-card .icon{
                width:50px;
                height:50px;
                border-radius:16px;
                font-size:20px;
            }
        }

        .action-card.active .icon{
            background:linear-gradient(135deg, #6366f1, #8b5cf6);
            color:white;
        }

        .action-card h4{
            font-size:13px;
            margin-bottom:2px;
        }

        .action-card p{
            font-size:10px;
            color:#9ca3af;
        }

        @media (min-width: 480px) {
            .action-card h4{
                font-size:14px;
                margin-bottom:2px;
            }
            .action-card p{
                font-size:11px;
            }
        }

        @media (min-width: 768px) {
            .action-card h4{
                font-size:16px;
                margin-bottom:2px;
            }
            .action-card p{
                font-size:12px;
            }
        }

        .hidden{
            display:none;
        }

        hr{
            margin:16px 0;
            border-color:rgba(255,255,255,0.08);
        }

        @media (min-width: 768px) {
            hr{
                margin:20px 0;
            }
        }

        .text-center{
            text-align:center;
        }

        .mt-10{
            margin-top:25px;
        }

        @media (min-width: 768px) {
            .mt-10{
                margin-top:30px;
            }
        }

        .inline-flex{
            display:inline-flex;
        }

        .flex-col{
            flex-direction:column;
        }

        .items-center{
            align-items:center;
        }

        .gap-2{
            gap:6px;
        }

        @media (min-width: 480px) {
            .gap-2{
                gap:8px;
            }
        }

        .text-slate-500{
            color:#9ca3af;
        }

        .text-xs{
            font-size:10px;
        }

        @media (min-width: 480px) {
            .text-xs{
                font-size:11px;
            }
        }

        @media (min-width: 640px) {
            .sm\:flex-row{
                flex-direction:row;
            }
            .sm\:text-sm{
                font-size:13px;
            }
            .sm\:block{
                display:block;
            }
        }

        .rounded-2xl{
            border-radius:18px;
        }

        @media (min-width: 768px) {
            .rounded-2xl{
                border-radius:20px;
            }
        }

        .px-5{
            padding-left:16px;
            padding-right:16px;
        }

        @media (min-width: 768px) {
            .px-5{
                padding-left:20px;
                padding-right:20px;
            }
        }

        .py-3{
            padding-top:10px;
            padding-bottom:10px;
        }

        @media (min-width: 768px) {
            .py-3{
                padding-top:12px;
                padding-bottom:12px;
            }
        }
    </style>
</head>
<body>
<div class="container">
    <!-- HEADER -->
    <div class="header">
        <div class="logo">
            <div class="logo-icon">
                <i class="fa-solid fa-shield-halved"></i>
            </div>
            <div>
                <h1>Tools Kriptografi</h1>
                <p>Super App - Proyek PJBL (OBE)</p>
            </div>
        </div>
        <div class="status">
            🔒 Secure Encryption Active
        </div>
    </div>

    <!-- TABS - 6 Menu -->
    <div class="tabs-wrapper">
        <div class="tabs">
            <button class="tab-btn <?= $active_page == 'caesar' ? 'active' : '' ?>" onclick="switchPage('caesar')">
                <i class="fa-solid fa-arrow-right-arrow-left"></i> Caesar
            </button>
            <button class="tab-btn <?= $active_page == 'xor' ? 'active' : '' ?>" onclick="switchPage('xor')">
                <i class="fa-solid fa-circle-notch"></i> XOR
            </button>
            <button class="tab-btn <?= $active_page == 'hash' ? 'active' : '' ?>" onclick="switchPage('hash')">
                <i class="fa-solid fa-fingerprint"></i> SHA-256
            </button>
            <button class="tab-btn <?= $active_page == 'rsa' ? 'active' : '' ?>" onclick="switchPage('rsa')">
                <i class="fa-solid fa-key"></i> RSA
            </button>
            <button class="tab-btn <?= $active_page == 'signature' ? 'active' : '' ?>" onclick="switchPage('signature')">
                <i class="fa-solid fa-signature"></i> Signature
            </button>
            <button class="tab-btn <?= $active_page == 'ssl' ? 'active' : '' ?>" onclick="switchPage('ssl')">
                <i class="fa-solid fa-lock"></i> SSL
            </button>
        </div>
    </div>

    <!-- ==================== 1. CAESAR CIPHER ==================== -->
    <div id="caesar-page" class="tab-content <?= $active_page == 'caesar' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-arrow-right-arrow-left"></i>
                    <h2>Caesar Cipher</h2>
                </div>
                <form method="POST">
                    <div class="form-group">
                        <label class="title">Teks</label>
                        <div class="input-box">
                            <i class="fa-solid fa-file-lines"></i>
                            <textarea name="caesar_text" placeholder="Masukkan teks yang akan diproses..."><?= htmlspecialchars($_POST['caesar_text'] ?? '') ?></textarea>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="title">Shift (1-25)</label>
                        <div class="input-box">
                            <i class="fa-solid fa-arrow-right"></i>
                            <input type="number" name="shift" value="<?= htmlspecialchars($_POST['shift'] ?? 3) ?>" min="1" max="25">
                        </div>
                    </div>
                    <button type="submit" name="caesar_action" value="encrypt" class="btn">🔐 Enkripsi</button>
                    <button type="submit" name="caesar_action" value="decrypt" class="btn" style="margin-top:12px; background:linear-gradient(135deg,#8b5cf6,#6366f1)">🔓 Dekripsi</button>
                </form>
            </div>
            <div class="info-box">
                <div class="feature">
                    <i class="fa-solid fa-info-circle"></i>
                    <h3>Apa itu Caesar Cipher?</h3>
                    <p>Caesar Cipher adalah teknik enkripsi tertua yang menggeser setiap huruf sebanyak nilai shift tertentu.</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-lightbulb"></i>
                    <h3>Cara Penggunaan</h3>
                    <p>Masukkan teks, atur shift (1-25), lalu klik Enkripsi atau Dekripsi.</p>
                </div>
            </div>
        </div>
        <?php if($caesar_result): ?>
        <div class="result <?= $caesar_result_type ?>"><?= htmlspecialchars($caesar_result) ?></div>
        <?php endif; ?>
    </div>

    <!-- ==================== 2. XOR CIPHER ==================== -->
    <div id="xor-page" class="tab-content <?= $active_page == 'xor' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-circle-notch"></i>
                    <h2>XOR Cipher</h2>
                </div>
                <form method="POST">
                    <div class="form-group">
                        <label class="title">Teks</label>
                        <div class="input-box">
                            <i class="fa-solid fa-file-lines"></i>
                            <textarea name="xor_text" placeholder="Masukkan teks (enkripsi) atau Hex (dekripsi)..."><?= htmlspecialchars($_POST['xor_text'] ?? '') ?></textarea>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="title">Key</label>
                        <div class="input-box">
                            <i class="fa-solid fa-key"></i>
                            <input type="text" name="xor_key" placeholder="Masukkan kunci XOR..." value="<?= htmlspecialchars($_POST['xor_key'] ?? '') ?>">
                        </div>
                    </div>
                    <button type="submit" name="xor_action" value="encrypt" class="btn">🔐 Enkripsi (ke Hex)</button>
                    <button type="submit" name="xor_action" value="decrypt" class="btn" style="margin-top:12px; background:linear-gradient(135deg,#8b5cf6,#6366f1)">🔓 Dekripsi (dari Hex)</button>
                </form>
            </div>
            <div class="info-box">
                <div class="feature">
                    <i class="fa-solid fa-info-circle"></i>
                    <h3>Apa itu XOR Cipher?</h3>
                    <p>XOR Cipher menggunakan operasi XOR bitwise antara teks dan kunci. Hasil enkripsi ditampilkan dalam format Hex.</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-lightbulb"></i>
                    <h3>Cara Penggunaan</h3>
                    <p>Enkripsi: teks biasa + key → output Hex. Dekripsi: Hex + key → teks asli.</p>
                </div>
            </div>
        </div>
        <?php if($xor_result): ?>
        <div class="result <?= $xor_result_type ?>"><?= nl2br(htmlspecialchars($xor_result)) ?></div>
        <?php endif; ?>
    </div>

    <!-- ==================== 3. SHA-256 HASHING ==================== -->
    <div id="hash-page" class="tab-content <?= $active_page == 'hash' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-fingerprint"></i>
                    <h2>SHA-256 Hashing</h2>
                </div>
                <form method="POST">
                    <div class="form-group">
                        <label class="title">Teks</label>
                        <div class="input-box">
                            <i class="fa-solid fa-file-lines"></i>
                            <textarea name="hash_text" placeholder="Masukkan teks yang akan di-hash..."><?= htmlspecialchars($_POST['hash_text'] ?? '') ?></textarea>
                        </div>
                    </div>
                    <button type="submit" name="hash_action" value="hash" class="btn">🔒 Generate SHA-256 Hash</button>
                </form>
            </div>
            <div class="info-box">
                <div class="feature">
                    <i class="fa-solid fa-info-circle"></i>
                    <h3>Apa itu SHA-256?</h3>
                    <p>SHA-256 adalah fungsi hash kriptografi yang menghasilkan output 64 karakter hexadecimal (256 bit).</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-lightbulb"></i>
                    <h3>Kegunaan</h3>
                    <p>Verifikasi integritas data, penyimpanan password, dan digital signature.</p>
                </div>
            </div>
        </div>
        <?php if($hash_result): ?>
        <div class="result <?= $hash_result_type ?>"><?= htmlspecialchars($hash_result) ?></div>
        <?php endif; ?>
    </div>

    <!-- ==================== 4. RSA GENERATOR & ENCRYPT ==================== -->
    <div id="rsa-page" class="tab-content <?= $active_page == 'rsa' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-key"></i>
                    <h2>RSA Generator & Encrypt</h2>
                </div>
                <form method="POST">
                    <button type="submit" name="rsa_generate" class="btn">🔑 Generate RSA Key Pair (2048-bit)</button>
                </form>
                
                <?php if($rsa_private_key): ?>
                <div class="key-output" style="margin-top:20px">
                    <strong>🔐 Private Key:</strong>
                    <pre><?= htmlspecialchars($rsa_private_key) ?></pre>
                    <strong>🔓 Public Key:</strong>
                    <pre><?= htmlspecialchars($rsa_public_key) ?></pre>
                </div>
                <?php endif; ?>
                
                <hr>
                
                <form method="POST">
                    <div class="form-group">
                        <label class="title">Plaintext</label>
                        <div class="input-box">
                            <i class="fa-solid fa-file-lines"></i>
                            <textarea name="rsa_plaintext" placeholder="Masukkan teks yang akan dienkripsi (max 245 bytes)..."><?= htmlspecialchars($_POST['rsa_plaintext'] ?? '') ?></textarea>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="title">Public Key</label>
                        <div class="input-box">
                            <i class="fa-solid fa-key"></i>
                            <textarea name="rsa_public_key" rows="4" placeholder="Tempel Public Key di sini..."><?= htmlspecialchars($_POST['rsa_public_key'] ?? $rsa_public_key) ?></textarea>
                        </div>
                    </div>
                    <button type="submit" name="rsa_encrypt" class="btn">🔐 Enkripsi dengan RSA</button>
                </form>
                
                <hr>
                
                <form method="POST">
                    <div class="form-group">
                        <label class="title">Ciphertext (Base64)</label>
                        <div class="input-box">
                            <i class="fa-solid fa-lock"></i>
                            <textarea name="rsa_ciphertext" placeholder="Masukkan ciphertext Base64..."><?= htmlspecialchars($_POST['rsa_ciphertext'] ?? '') ?></textarea>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="title">Private Key</label>
                        <div class="input-box">
                            <i class="fa-solid fa-key"></i>
                            <textarea name="rsa_private_key_decrypt" rows="4" placeholder="Tempel Private Key di sini..."><?= htmlspecialchars($_POST['rsa_private_key_decrypt'] ?? $rsa_private_key) ?></textarea>
                        </div>
                    </div>
                    <button type="submit" name="rsa_decrypt" class="btn" style="background:linear-gradient(135deg,#8b5cf6,#6366f1)">🔓 Dekripsi dengan RSA</button>
                </form>
                
                <?php if($rsa_encrypt_result): ?>
                <div class="result <?= $rsa_result_type ?>"><?= htmlspecialchars($rsa_encrypt_result) ?></div>
                <?php endif; ?>
                
                <?php if($rsa_decrypt_result): ?>
                <div class="result <?= $rsa_result_type ?>"><?= htmlspecialchars($rsa_decrypt_result) ?></div>
                <?php endif; ?>
                
                <?php if($rsa_message && !$rsa_encrypt_result && !$rsa_decrypt_result): ?>
                <div class="result <?= $rsa_result_type ?>"><?= htmlspecialchars($rsa_message) ?></div>
                <?php endif; ?>
            </div>
            
            <div class="info-box">
                <div class="feature">
                    <i class="fa-solid fa-info-circle"></i>
                    <h3>Apa itu RSA?</h3>
                    <p>RSA adalah algoritma kriptografi asimetris yang menggunakan sepasang kunci (public & private).</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-lightbulb"></i>
                    <h3>Catatan</h3>
                    <p>RSA 2048-bit hanya bisa mengenkripsi maksimal 245 bytes. Untuk teks panjang, gunakan hybrid encryption.</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-shield"></i>
                    <h3>Keamanan</h3>
                    <p>Kunci privat tidak boleh dibagikan. Simpan dengan aman!</p>
                </div>
            </div>
        </div>
    </div>

    <!-- ==================== 5. DIGITAL SIGNATURE ==================== -->
    <div id="signature-page" class="tab-content <?= $active_page == 'signature' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-pen-nib"></i>
                    <h2>Crypto Operations</h2>
                </div>
                <form method="POST">
                    <input type="hidden" name="ds_action" id="ds_action" value="generate">
                    
                    <div class="action-selector">
                        <label class="action-card active" onclick="setAction('generate')">
                            <input type="radio" name="aksi" value="generate" checked>
                            <div class="icon"><i class="fa-solid fa-key"></i></div>
                            <div><h4>Generate</h4><p>Buat RSA Keypair</p></div>
                        </label>
                        <label class="action-card" onclick="setAction('sign')">
                            <input type="radio" name="aksi" value="sign">
                            <div class="icon"><i class="fa-solid fa-signature"></i></div>
                            <div><h4>Sign</h4><p>Tandatangani dokumen</p></div>
                        </label>
                        <label class="action-card" onclick="setAction('verify')">
                            <input type="radio" name="aksi" value="verify">
                            <div class="icon"><i class="fa-solid fa-shield-halved"></i></div>
                            <div><h4>Verify</h4><p>Periksa keaslian</p></div>
                        </label>
                    </div>

                    <div id="dokumen-group" class="form-group hidden">
                        <label class="title">Dokumen</label>
                        <div class="input-box">
                            <i class="fa-solid fa-file-lines"></i>
                            <textarea name="dokumen" placeholder="Masukkan teks dokumen..."><?= htmlspecialchars($_POST['dokumen'] ?? '') ?></textarea>
                        </div>
                    </div>

                    <div id="signature-group" class="form-group hidden">
                        <label class="title">Signature</label>
                        <div class="input-box">
                            <i class="fa-solid fa-signature"></i>
                            <textarea name="signature" placeholder="Paste digital signature (Base64)..."><?= htmlspecialchars($_POST['signature'] ?? '') ?></textarea>
                        </div>
                    </div>

                    <div id="key-group" class="form-group hidden">
                        <label class="title">Private/Public Key</label>
                        <div class="input-box">
                            <i class="fa-solid fa-key"></i>
                            <textarea name="kunci" placeholder="Private Key untuk Sign atau Public Key untuk Verify"><?= htmlspecialchars($_POST['kunci'] ?? '') ?></textarea>
                        </div>
                    </div>

                    <button type="submit" class="btn">🚀 Jalankan Proses</button>
                </form>
            </div>

            <div class="info-box">
                <div class="feature">
                    <i class="fa-solid fa-key"></i>
                    <h3>RSA 2048 Encryption</h3>
                    <p>Sistem menggunakan RSA 2048-bit untuk keamanan tinggi.</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-fingerprint"></i>
                    <h3>SHA-256 Signature</h3>
                    <p>Dokumen diamankan menggunakan hashing SHA-256.</p>
                </div>
                <div class="feature">
                    <i class="fa-solid fa-shield"></i>
                    <h3>Integrity Verification</h3>
                    <p>Sistem mendeteksi perubahan dokumen secara otomatis.</p>
                </div>
                
                <?php if($ds_private_key): ?>
                <div class="feature">
                    <i class="fa-solid fa-key"></i>
                    <h3>Generated Key Pair</h3>
                    <div class="key-output">
                        <strong>Private Key:</strong>
                        <pre><?= htmlspecialchars($ds_private_key) ?></pre>
                        <strong>Public Key:</strong>
                        <pre><?= htmlspecialchars($ds_public_key) ?></pre>
                    </div>
                </div>
                <?php endif; ?>
            </div>
        </div>
        
        <?php if($ds_result): ?>
        <div class="result <?= $ds_result_type ?>">
            <?= nl2br(htmlspecialchars($ds_result)) ?>
        </div>
        <?php endif; ?>
    </div>

    <!-- ==================== 6. SSL CERTIFICATE ==================== -->
    <div id="ssl-page" class="tab-content <?= $active_page == 'ssl' ? 'active' : '' ?>">
        <div class="two-columns">
            <div class="card">
                <div class="card-title">
                    <i class="fa-solid fa-lock"></i>
                    <h2>CSR Identity Form</h2>
                </div>
                <p style="color:#9ca3af; margin-bottom:16px; font-size:12px">Isi data identitas sertifikat SSL</p>
                <form method="POST">
                    <input type="hidden" name="ssl_action" value="generate">
                    
                    <div class="form-group">
                        <label class="title">Country (2 Huruf)</label>
                        <div class="input-box">
                            <i class="fa-solid fa-flag"></i>
                            <input type="text" name="country" value="<?= htmlspecialchars($_POST['country'] ?? 'ID') ?>" placeholder="ID" maxlength="2">
                        </div>
                    </div>
                    
                    <div class="form-group">
                        <label class="title">State / Provinsi</label>
                        <div class="input-box">
                            <i class="fa-solid fa-building"></i>
                            <input type="text" name="state" value="<?= htmlspecialchars($_POST['state'] ?? '') ?>" placeholder="Kalimantan Barat">
                        </div>
                    </div>
                    
                    <div class="form-group">
                        <label class="title">Locality / Kota</label>
                        <div class="input-box">
                            <i class="fa-solid fa-city"></i>
                            <input type="text" name="city" value="<?= htmlspecialchars($_POST['city'] ?? '') ?>" placeholder="Pontianak">
                        </div>
                    </div>
                    
                    <div class="form-group">
                        <label class="title">Organization Name</label>
                        <div class="input-box">
                            <i class="fa-solid fa-building"></i>
                            <input type="text" name="org" value="<?= htmlspecialchars($_POST['org'] ?? '') ?>" placeholder="Universitas / Company">
                        </div>
                    </div>
                    
                    <div class="form-group">
                        <label class="title">Common Name / Domain</label>
                        <div class="input-box">
                            <i class="fa-solid fa-globe"></i>
                            <input type="text" name="domain" value="<?= htmlspecialchars($_POST['domain'] ?? '') ?>" placeholder="www.namaku.com">
                        </div>
                    </div>
                    
                    <button type="submit" class="btn">🔒 Generate SSL Certificate</button>
                </form>
            </div>

            <div class="terminal-bg">
                <div class="terminal-header">
                    <div class="terminal-dots">
                        <div class="terminal-dot red"></div>
                        <div class="terminal-dot yellow"></div>
                        <div class="terminal-dot green"></div>
                    </div>
                    <div class="terminal-title">X.509 Output Terminal</div>
                </div>
                <div class="terminal-content">
                    <?php if($ssl_message): ?>
                        <div class="result <?= $ssl_result_type ?>" style="margin-top:0"><?= htmlspecialchars($ssl_message) ?></div>
                    <?php endif; ?>
                    
                    <?php if($ssl_privateKey && $ssl_certificate): ?>
                        <div style="margin-bottom:14px">
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; flex-wrap:wrap; gap:6px">
                                <h3 style="font-size:13px; font-weight:bold">Private Key</h3>
                                <span style="font-size:8px; padding:2px 8px; border-radius:16px; background:rgba(99,102,241,0.2); color:#a5b4fc">RSA PRIVATE KEY</span>
                            </div>
                            <textarea readonly rows="6" class="output-textarea" style="font-size:8px"><?= htmlspecialchars($ssl_privateKey) ?></textarea>
                        </div>
                        <div>
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; flex-wrap:wrap; gap:6px">
                                <h3 style="font-size:13px; font-weight:bold">SSL Certificate</h3>
                                <span style="font-size:8px; padding:2px 8px; border-radius:16px; background:rgba(99,102,241,0.2); color:#a5b4fc">X.509 CRT</span>
                            </div>
                            <textarea readonly rows="6" class="output-textarea" style="font-size:8px"><?= htmlspecialchars($ssl_certificate) ?></textarea>
                        </div>
                    <?php else: ?>
                        <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; min-height:250px; text-align:center">
                            <div style="width:60px; height:60px; border-radius:50%; background:rgba(99,102,241,0.15); display:flex; align-items:center; justify-content:center; margin-bottom:14px">
                                <i class="fa-solid fa-lock" style="font-size:26px; color:#818cf8"></i>
                            </div>
                            <h3 style="font-size:16px; font-weight:bold; margin-bottom:6px">Ready to Generate</h3>
                            <p style="color:#9ca3af; font-size:12px">Isi form identitas sertifikat lalu klik tombol generate.</p>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>

    <!-- FOOTER -->
    <div class="mt-10 text-center">
        <div class="inline-flex flex-col sm:flex-row items-center gap-2 sm:gap-4 text-slate-500 text-xs sm:text-sm footer-glass">
            <span>Fahrul Ikhsan Saputra (231220073)</span>
            <span class="hidden sm:block">•</span>
            <span>UTS</span>
            <span class="hidden sm:block">•</span>
            <span>Pertemuan 8 - Proyek PJBL (OBE)</span>
        </div>
    </div>
</div>

<script>
function switchPage(page) {
    window.location.href = '?page=' + page;
}

function setAction(action) {
    var dsAction = document.getElementById('ds_action');
    if(dsAction) dsAction.value = action;
    
    var dokumenGroup = document.getElementById('dokumen-group');
    var signatureGroup = document.getElementById('signature-group');
    var keyGroup = document.getElementById('key-group');
    
    if(dokumenGroup && signatureGroup && keyGroup) {
        if(action === 'generate') {
            dokumenGroup.classList.add('hidden');
            signatureGroup.classList.add('hidden');
            keyGroup.classList.add('hidden');
        } else if(action === 'sign') {
            dokumenGroup.classList.remove('hidden');
            signatureGroup.classList.add('hidden');
            keyGroup.classList.remove('hidden');
        } else {
            dokumenGroup.classList.remove('hidden');
            signatureGroup.classList.remove('hidden');
            keyGroup.classList.remove('hidden');
        }
    }
}

// Action card click handlers
document.querySelectorAll('.action-card').forEach(function(card) {
    card.addEventListener('click', function() {
        document.querySelectorAll('.action-card').forEach(function(c) {
            c.classList.remove('active');
        });
        card.classList.add('active');
        var radio = card.querySelector('input');
        if(radio) setAction(radio.value);
    });
});

// Initialize form visibility on load
var checked = document.querySelector('input[name="aksi"]:checked');
if(checked) setAction(checked.value);
</script>
</body>
</html>