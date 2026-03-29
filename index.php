<?php
/**
 * Web DonghuaNjir - Single File PWA Streaming Donghua
 * Fitur: SSR, SEO Dinamis, SQLite, Security, Responsive, PWA
 * All-in-One: Backend + Frontend + Database Auto-Create
 */

// ============================================
// KONFIGURASI & KEAMANAN
// ============================================
error_reporting(0);
ini_set('display_errors', 0);
session_start();

define('APP_NAME', 'Web DonghuaNjir');
define('DB_FILE', __DIR__ . '/donghanjir.db');
define('UPLOAD_DIR', __DIR__ . '/uploads/');
define('SECRET_KEY', hash('sha256', $_SERVER['HTTP_HOST'] . __FILE__));

// Security Headers
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");

// Sanitasi Input
function sanitize($data) {
    return htmlspecialchars(strip_tags(trim($data)), ENT_QUOTES, 'UTF-8');
}

function validateInput($data, $type = 'string') {
    $data = trim($data);
    if ($type === 'email') return filter_var($data, FILTER_VALIDATE_EMAIL);
    if ($type === 'url') return filter_var($data, FILTER_VALIDATE_URL);
    return preg_match('/^[a-zA-Z0-9\s\-_]+$/', $data) ? $data : false;
}

// CSRF Protection
function generateCSRF() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCSRF($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

// Rate Limiting
function rateLimit($action, $limit = 5, $time = 300) {
    $key = 'ratelimit_' . $action . '_' . $_SERVER['REMOTE_ADDR'];
    $attempts = intval($_SESSION[$key] ?? 0);
    $lastTime = intval($_SESSION[$key . '_time'] ?? 0);
    
    if (time() - $lastTime > $time) {
        $_SESSION[$key] = 1;
        $_SESSION[$key . '_time'] = time();
        return true;
    }
    
    if ($attempts >= $limit) return false;
    
    $_SESSION[$key] = $attempts + 1;
    return true;
}

// ============================================
// DATABASE SQLITE AUTO-CREATE
// ============================================
function getDB() {
    try {
        $db = new PDO('sqlite:' . DB_FILE);
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        
        // Create tables if not exists
        $db->exec("
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT DEFAULT 'admin',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ");
        
        $db->exec("
            CREATE TABLE IF NOT EXISTS donghua (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                judul TEXT NOT NULL,
                slug TEXT UNIQUE NOT NULL,
                poster TEXT,
                sinopsis TEXT,
                genre TEXT,
                status TEXT DEFAULT 'Ongoing',
                rating REAL DEFAULT 0,
                views INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ");
        
        $db->exec("
            CREATE TABLE IF NOT EXISTS episodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                donghua_id INTEGER NOT NULL,
                episode_number INTEGER NOT NULL,
                judul_episode TEXT,
                video_url TEXT NOT NULL,
                thumbnail TEXT,
                duration TEXT,
                views INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (donghua_id) REFERENCES donghua(id) ON DELETE CASCADE
            )
        ");
        
        $db->exec("CREATE INDEX IF NOT EXISTS idx_donghua_slug ON donghua(slug)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_episodes_donghua ON episodes(donghua_id)");
        
        // Default admin user
        $stmt = $db->prepare("SELECT COUNT(*) FROM users WHERE role = 'superadmin'");
        $stmt->execute();
        if ($stmt->fetchColumn() == 0) {
            $defaultPass = password_hash('admin123', PASSWORD_BCRYPT);
            $db->exec("INSERT INTO users (username, password, role) VALUES ('admin', '$defaultPass', 'superadmin')");
        }
        
        return $db;
    } catch (PDOException $e) {
        die("Database error: " . $e->getMessage());
    }
}

$db = getDB();

// ============================================
// HELPER FUNCTIONS
// ============================================
function createSlug($text) {
    $text = strtolower(trim($text));
    $text = preg_replace('/[^a-z0-9\s\-]/', '', $text);
    $text = preg_replace('/[\s\-]+/', '-', $text);
    return $text;
}

function redirect($url) {
    header("Location: $url");
    exit;
}

function isLoggedIn() {
    return isset($_SESSION['user_id']) && $_SESSION['role'] === 'superadmin';
}

function requireLogin() {
    if (!isLoggedIn()) redirect('/?login');
}

// ============================================
// ROUTING & CONTROLLER
// ============================================
$page = $_GET['page'] ?? 'index';
$judul = $_GET['judul'] ?? '';
$action = $_GET['action'] ?? '';

// Handle POST requests
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');
    
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        echo json_encode(['success' => false, 'message' => 'Invalid CSRF token']);
        exit;
    }
    
    switch ($action) {
        case 'login':
            if (!rateLimit('login', 5, 300)) {
                echo json_encode(['success' => false, 'message' => 'Terlalu banyak percobaan login']);
                exit;
            }
            
            $username = sanitize($_POST['username'] ?? '');
            $password = $_POST['password'] ?? '';
            
            $stmt = $db->prepare("SELECT * FROM users WHERE username = ? AND role = 'superadmin'");
            $stmt->execute([$username]);
            $user = $stmt->fetch();
            
            if ($user && password_verify($password, $user['password'])) {
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['username'] = $user['username'];
                $_SESSION['role'] = $user['role'];
                echo json_encode(['success' => true, 'redirect' => '/?admin']);
            } else {
                echo json_encode(['success' => false, 'message' => 'Username atau password salah']);
            }
            exit;
            
        case 'logout':
            session_destroy();
            echo json_encode(['success' => true, 'redirect' => '/']);
            exit;
            
        case 'add_donghua':
            requireLogin();
            $judul = sanitize($_POST['judul'] ?? '');
            $sinopsis = sanitize($_POST['sinopsis'] ?? '');
            $genre = sanitize($_POST['genre'] ?? '');
            $status = sanitize($_POST['status'] ?? 'Ongoing');
            $poster = '';
            
            if (!empty($_FILES['poster']['name'])) {
                if (!is_dir(UPLOAD_DIR)) mkdir(UPLOAD_DIR, 0755, true);
                $ext = pathinfo($_FILES['poster']['name'], PATHINFO_EXTENSION);
                $allowed = ['jpg', 'jpeg', 'png', 'webp'];
                if (in_array(strtolower($ext), $allowed) && $_FILES['poster']['size'] < 5000000) {
                    $poster = 'uploads/' . uniqid() . '.' . $ext;
                    move_uploaded_file($_FILES['poster']['tmp_name'], __DIR__ . '/' . $poster);
                }
            }
            
            $slug = createSlug($judul) . '-' . time();
            $stmt = $db->prepare("INSERT INTO donghua (judul, slug, poster, sinopsis, genre, status) VALUES (?, ?, ?, ?, ?, ?)");
            $stmt->execute([$judul, $slug, $poster, $sinopsis, $genre, $status]);
            
            echo json_encode(['success' => true, 'message' => 'Donghua berhasil ditambahkan']);
            exit;
            
        case 'add_episode':
            requireLogin();
            $donghua_id = intval($_POST['donghua_id'] ?? 0);
            $episode_number = intval($_POST['episode_number'] ?? 0);
            $judul_episode = sanitize($_POST['judul_episode'] ?? '');
            $video_url = sanitize($_POST['video_url'] ?? '');
            
            $stmt = $db->prepare("INSERT INTO episodes (donghua_id, episode_number, judul_episode, video_url) VALUES (?, ?, ?, ?)");
            $stmt->execute([$donghua_id, $episode_number, $judul_episode, $video_url]);
            
            echo json_encode(['success' => true, 'message' => 'Episode berhasil ditambahkan']);
            exit;
            
        case 'delete_donghua':
            requireLogin();
            $id = intval($_POST['id'] ?? 0);
            $stmt = $db->prepare("DELETE FROM donghua WHERE id = ?");
            $stmt->execute([$id]);
            echo json_encode(['success' => true]);
            exit;
            
        case 'search':
            $query = sanitize($_POST['q'] ?? '');
            $stmt = $db->prepare("SELECT id, judul, slug, poster, rating FROM donghua WHERE judul LIKE ? LIMIT 10");
            $stmt->execute(["%$query%"]);
            $results = $stmt->fetchAll();
            echo json_encode(['success' => true, 'results' => $results]);
            exit;
    }
}

// ============================================
// DATA FETCHING FOR SSR
// ============================================
$donghuaData = null;
$episodeData = null;
$popularList = [];
$searchResults = [];
$pageTitle = APP_NAME;
$pageDescription = 'Nonton Donghua Subtitle Indonesia Gratis';
$canonicalUrl = 'https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];

switch ($page) {
    case 'sinopsis':
        if ($judul) {
            $stmt = $db->prepare("SELECT * FROM donghua WHERE slug = ?");
            $stmt->execute([$judul]);
            $donghuaData = $stmt->fetch();
            if ($donghuaData) {
                $pageTitle = $donghuaData['judul'] . ' - ' . APP_NAME;
                $pageDescription = substr($donghuaData['sinopsis'], 0, 160);
                
                $stmt = $db->prepare("SELECT * FROM episodes WHERE donghua_id = ? ORDER BY episode_number ASC");
                $stmt->execute([$donghuaData['id']]);
                $episodes = $stmt->fetchAll();
                
                $db->exec("UPDATE donghua SET views = views + 1 WHERE id = {$donghuaData['id']}");
            }
        }
        break;
        
    case 'episode':
        if ($judul) {
            $parts = explode('-episode-', $judul);
            if (count($parts) == 2) {
                $slug = $parts[0];
                $epNum = intval($parts[1]);
                
                $stmt = $db->prepare("SELECT * FROM donghua WHERE slug = ?");
                $stmt->execute([$slug]);
                $donghuaData = $stmt->fetch();
                
                if ($donghuaData) {
                    $stmt = $db->prepare("SELECT * FROM episodes WHERE donghua_id = ? AND episode_number = ?");
                    $stmt->execute([$donghuaData['id'], $epNum]);
                    $episodeData = $stmt->fetch();
                    
                    if ($episodeData) {
                        $pageTitle = $donghuaData['judul'] . " Episode $epNum - " . APP_NAME;
                        $pageDescription = "Nonton " . $donghuaData['judul'] . " Episode $epNum";
                        
                        $db->exec("UPDATE episodes SET views = views + 1 WHERE id = {$episodeData['id']}");
                        
                        $stmt = $db->prepare("SELECT * FROM episodes WHERE donghua_id = ? ORDER BY episode_number ASC");
                        $stmt->execute([$donghuaData['id']]);
                        $episodes = $stmt->fetchAll();
                    }
                }
            }
        }
        break;
        
    case 'login':
        $pageTitle = 'Login Admin - ' . APP_NAME;
        break;
        
    case 'admin':
        requireLogin();
        $pageTitle = 'Dashboard Admin - ' . APP_NAME;
        break;
}

// Popular 10 List (for sidebar)
$stmt = $db->query("SELECT id, judul, slug, poster, rating, views FROM donghua ORDER BY views DESC LIMIT 10");
$popularList = $stmt->fetchAll();

// ============================================
// HTML OUTPUT WITH SSR & SEO
// ============================================
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= sanitize($pageTitle) ?></title>
    <meta name="description" content="<?= sanitize($pageDescription) ?>">
    <link rel="canonical" href="<?= $canonicalUrl ?>">
    <meta name="theme-color" content="#1a1a2e">
    
    <!-- PWA Manifest -->
    <link rel="manifest" href="data:application/manifest+json;base64,<?= base64_encode(json_encode([
        'name' => APP_NAME,
        'short_name' => 'DonghuaNjir',
        'start_url' => '/',
        'display' => 'standalone',
        'background_color' => '#1a1a2e',
        'theme_color' => '#1a1a2e',
        'icons' => [[
            'src' => 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect fill="%234a4a8a" width="512" height="512"/><text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" font-size="200" fill="white">DN</text></svg>',
            'sizes' => '512x512',
            'type' => 'image/svg+xml'
        ]]
    ])) ?>">
    
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0f0f1a; color: #fff; min-height: 100vh; }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        
        /* Header */
        header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); padding: 15px 0; position: sticky; top: 0; z-index: 100; box-shadow: 0 2px 10px rgba(0,0,0,0.3); }
        .header-content { display: flex; justify-content: space-between; align-items: center; gap: 20px; flex-wrap: wrap; }
        .logo { font-size: 28px; font-weight: bold; color: #4a4a8a; text-decoration: none; }
        .logo span { color: #fff; }
        
        /* Search */
        .search-container { position: relative; flex: 1; max-width: 400px; }
        .search-input { width: 100%; padding: 10px 15px; border: none; border-radius: 25px; background: #2a2a4a; color: #fff; font-size: 14px; }
        .search-input:focus { outline: 2px solid #4a4a8a; }
        .search-dropdown { position: absolute; top: 100%; left: 0; right: 0; background: #1a1a2e; border-radius: 10px; margin-top: 5px; max-height: 300px; overflow-y: auto; display: none; z-index: 1000; box-shadow: 0 5px 20px rgba(0,0,0,0.5); }
        .search-dropdown.active { display: block; }
        .search-item { padding: 12px 15px; border-bottom: 1px solid #2a2a4a; cursor: pointer; display: flex; align-items: center; gap: 10px; }
        .search-item:hover { background: #2a2a4a; }
        .search-item img { width: 40px; height: 60px; object-fit: cover; border-radius: 5px; }
        .search-item-info h4 { font-size: 14px; margin-bottom: 3px; }
        .search-item-info span { font-size: 12px; color: #888; }
        
        /* Nav */
        nav { display: flex; gap: 15px; }
        nav a { color: #fff; text-decoration: none; padding: 8px 15px; border-radius: 5px; transition: 0.3s; }
        nav a:hover { background: #4a4a8a; }
        
        /* Main Content */
        .main-content { display: grid; grid-template-columns: 1fr 300px; gap: 30px; margin-top: 30px; }
        @media (max-width: 900px) { .main-content { grid-template-columns: 1fr; } }
        
        /* Cards */
        .card { background: #1a1a2e; border-radius: 15px; padding: 20px; margin-bottom: 20px; box-shadow: 0 4px 15px rgba(0,0,0,0.3); }
        .poster-large { width: 100%; max-width: 300px; height: 450px; object-fit: cover; border-radius: 10px; margin-bottom: 20px; }
        .donghua-title { font-size: 32px; margin-bottom: 10px; color: #4a4a8a; }
        .donghua-meta { display: flex; gap: 15px; margin-bottom: 20px; flex-wrap: wrap; }
        .meta-item { background: #2a2a4a; padding: 5px 12px; border-radius: 20px; font-size: 14px; }
        .sinopsis { line-height: 1.8; color: #ccc; margin-bottom: 20px; }
        
        /* Episodes */
        .episodes-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 15px; }
        .episode-card { background: #2a2a4a; padding: 15px; border-radius: 10px; text-align: center; cursor: pointer; transition: 0.3s; text-decoration: none; color: #fff; display: block; }
        .episode-card:hover { background: #4a4a8a; transform: translateY(-5px); }
        .episode-number { font-size: 18px; font-weight: bold; margin-bottom: 5px; }
        .episode-title { font-size: 14px; color: #aaa; }
        
        /* Player */
        .video-player { width: 100%; aspect-ratio: 16/9; background: #000; border-radius: 10px; margin-bottom: 20px; }
        .video-player iframe { width: 100%; height: 100%; border: none; }
        
        /* Sidebar */
        .sidebar-section { margin-bottom: 30px; }
        .section-title { font-size: 20px; margin-bottom: 15px; color: #4a4a8a; border-left: 4px solid #4a4a8a; padding-left: 10px; }
        .popular-list { list-style: none; }
        .popular-item { display: flex; gap: 10px; margin-bottom: 15px; cursor: pointer; }
        .popular-item img { width: 60px; height: 90px; object-fit: cover; border-radius: 5px; }
        .popular-info h4 { font-size: 14px; margin-bottom: 5px; line-height: 1.4; }
        .popular-info span { font-size: 12px; color: #888; }
        
        /* Login Form */
        .login-form { max-width: 400px; margin: 50px auto; }
        .form-group { margin-bottom: 20px; }
        .form-group label { display: block; margin-bottom: 8px; font-weight: 500; }
        .form-group input, .form-group select, .form-group textarea { width: 100%; padding: 12px; border: none; border-radius: 8px; background: #2a2a4a; color: #fff; font-size: 14px; }
        .form-group textarea { min-height: 150px; resize: vertical; }
        .btn { background: #4a4a8a; color: #fff; border: none; padding: 12px 25px; border-radius: 8px; cursor: pointer; font-size: 16px; transition: 0.3s; width: 100%; }
        .btn:hover { background: #5a5a9a; }
        
        /* Admin Dashboard */
        .admin-panel { background: #1a1a2e; border-radius: 15px; padding: 30px; }
        .admin-tabs { display: flex; gap: 10px; margin-bottom: 20px; border-bottom: 2px solid #2a2a4a; padding-bottom: 10px; }
        .admin-tab { padding: 10px 20px; background: #2a2a4a; border-radius: 8px; cursor: pointer; }
        .admin-tab.active { background: #4a4a8a; }
        .admin-content { display: none; }
        .admin-content.active { display: block; }
        
        /* Responsive */
        @media (max-width: 768px) {
            .header-content { flex-direction: column; }
            .search-container { max-width: 100%; }
            .donghua-title { font-size: 24px; }
            .poster-large { max-width: 200px; height: 300px; }
        }
        
        /* Loading */
        .loading { text-align: center; padding: 40px; color: #888; }
        
        /* Alert */
        .alert { padding: 15px; border-radius: 8px; margin-bottom: 20px; }
        .alert-success { background: #1b4332; color: #95d5b2; }
        .alert-error { background: #5c1a1a; color: #f5a5a5; }
    </style>
</head>
<body>
    <!-- Header -->
    <header>
        <div class="container header-content">
            <a href="/" class="logo">Donghua<span>Njir</span></a>
            
            <div class="search-container">
                <input type="text" class="search-input" placeholder="Cari donghua..." id="searchInput">
                <div class="search-dropdown" id="searchDropdown"></div>
            </div>
            
            <nav>
                <a href="/">Home</a>
                <?php if (isLoggedIn()): ?>
                    <a href="/?admin">Dashboard</a>
                    <a href="#" onclick="doLogout()">Logout</a>
                <?php else: ?>
                    <a href="/?login">Login</a>
                <?php endif; ?>
            </nav>
        </div>
    </header>
    
    <!-- Main Content -->
    <div class="container">
        <?php if ($page === 'index'): ?>
            <!-- Homepage -->
            <h2 style="margin: 30px 0 20px; color: #4a4a8a;">Popular Donghua</h2>
            <div class="episodes-grid">
                <?php foreach ($popularList as $item): ?>
                    <a href="/?page=sinopsis&judul=<?= $item['slug'] ?>" class="episode-card">
                        <img src="<?= $item['poster'] ?: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 300"><rect fill="%232a2a4a" width="200" height="300"/><text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" fill="%23888">No Image</text></svg>' ?>" 
                             alt="<?= sanitize($item['judul']) ?>" 
                             style="width:100%;height:225px;object-fit:cover;border-radius:8px;margin-bottom:10px;">
                        <div class="episode-number"><?= sanitize($item['judul']) ?></div>
                        <div class="episode-title">⭐ <?= number_format($item['rating'], 1) ?> | 👁 <?= number_format($item['views']) ?></div>
                    </a>
                <?php endforeach; ?>
            </div>
            
        <?php elseif ($page === 'sinopsis' && $donghuaData): ?>
            <!-- Sinopsis Page -->
            <div class="main-content">
                <div>
                    <div class="card">
                        <img src="<?= $donghuaData['poster'] ?: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 300"><rect fill="%232a2a4a" width="200" height="300"/><text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" fill="%23888">No Image</text></svg>' ?>" 
                             alt="<?= sanitize($donghuaData['judul']) ?>" 
                             class="poster-large">
                        <h1 class="donghua-title"><?= sanitize($donghuaData['judul']) ?></h1>
                        <div class="donghua-meta">
                            <span class="meta-item">⭐ <?= number_format($donghuaData['rating'], 1) ?></span>
                            <span class="meta-item">👁 <?= number_format($donghuaData['views']) ?> views</span>
                            <span class="meta-item">📅 <?= $donghuaData['status'] ?></span>
                            <span class="meta-item">🎭 <?= sanitize($donghuaData['genre']) ?></span>
                        </div>
                        <div class="sinopsis">
                            <h3 style="margin-bottom:10px;color:#4a4a8a;">Sinopsis</h3>
                            <?= nl2br(sanitize($donghuaData['sinopsis'])) ?>
                        </div>
                    </div>
                    
                    <div class="card">
                        <h3 style="margin-bottom:20px;color:#4a4a8a;">Daftar Episode</h3>
                        <div class="episodes-grid">
                            <?php if (isset($episodes) && count($episodes) > 0): ?>
                                <?php foreach ($episodes as $ep): ?>
                                    <a href="/?page=episode&judul=<?= $donghuaData['slug'] ?>-episode-<?= $ep['episode_number'] ?>" class="episode-card">
                                        <div class="episode-number">Episode <?= $ep['episode_number'] ?></div>
                                        <div class="episode-title"><?= sanitize($ep['judul_episode'] ?: 'Episode ' . $ep['episode_number']) ?></div>
                                    </a>
                                <?php endforeach; ?>
                            <?php else: ?>
                                <p style="color:#888;grid-column:1/-1;text-align:center;">Belum ada episode</p>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
                
                <!-- Sidebar -->
                <aside>
                    <div class="card sidebar-section">
                        <h3 class="section-title">🔥 Populer</h3>
                        <ul class="popular-list">
                            <?php foreach ($popularList as $i => $item): ?>
                                <li class="popular-item" onclick="window.location.href='/?page=sinopsis&judul=<?= $item['slug'] ?>'">
                                    <span style="font-size:20px;font-weight:bold;color:#4a4a8a;width:25px;"><?= $i + 1 ?></span>
                                    <img src="<?= $item['poster'] ?: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 90"><rect fill="%232a2a4a" width="60" height="90"/></svg>' ?>" alt="<?= sanitize($item['judul']) ?>">
                                    <div class="popular-info">
                                        <h4><?= sanitize($item['judul']) ?></h4>
                                        <span>⭐ <?= number_format($item['rating'], 1) ?></span>
                                    </div>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                </aside>
            </div>
            
        <?php elseif ($page === 'episode' && $episodeData && $donghuaData): ?>
            <!-- Episode/Player Page -->
            <div class="main-content">
                <div>
                    <div class="card">
                        <h1 style="margin-bottom:20px;color:#4a4a8a;"><?= sanitize($donghuaData['judul']) ?> - Episode <?= $episodeData['episode_number'] ?></h1>
                        <div class="video-player">
                            <iframe src="<?= sanitize($episodeData['video_url']) ?>" allowfullscreen></iframe>
                        </div>
                        <p style="color:#888;margin-bottom:20px;"><?= sanitize($episodeData['judul_episode'] ?: 'Episode ' . $episodeData['episode_number']) ?></p>
                    </div>
                    
                    <div class="card">
                        <h3 style="margin-bottom:20px;color:#4a4a8a;">Daftar Episode</h3>
                        <div class="episodes-grid">
                            <?php if (isset($episodes) && count($episodes) > 0): ?>
                                <?php foreach ($episodes as $ep): ?>
                                    <a href="/?page=episode&judul=<?= $donghuaData['slug'] ?>-episode-<?= $ep['episode_number'] ?>" 
                                       class="episode-card" 
                                       style="<?= $ep['episode_number'] == $episodeData['episode_number'] ? 'background:#4a4a8a;' : '' ?>">
                                        <div class="episode-number">Episode <?= $ep['episode_number'] ?></div>
                                        <div class="episode-title"><?= sanitize($ep['judul_episode'] ?: 'Episode ' . $ep['episode_number']) ?></div>
                                    </a>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
                
                <!-- Sidebar -->
                <aside>
                    <div class="card sidebar-section">
                        <h3 class="section-title">🔥 Populer</h3>
                        <ul class="popular-list">
                            <?php foreach ($popularList as $i => $item): ?>
                                <li class="popular-item" onclick="window.location.href='/?page=sinopsis&judul=<?= $item['slug'] ?>'">
                                    <span style="font-size:20px;font-weight:bold;color:#4a4a8a;width:25px;"><?= $i + 1 ?></span>
                                    <img src="<?= $item['poster'] ?: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 90"><rect fill="%232a2a4a" width="60" height="90"/></svg>' ?>" alt="<?= sanitize($item['judul']) ?>">
                                    <div class="popular-info">
                                        <h4><?= sanitize($item['judul']) ?></h4>
                                        <span>⭐ <?= number_format($item['rating'], 1) ?></span>
                                    </div>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                </aside>
            </div>
            
        <?php elseif ($page === 'login'): ?>
            <!-- Login Page -->
            <div class="card login-form">
                <h2 style="text-align:center;margin-bottom:30px;color:#4a4a8a;">Login SuperAdmin</h2>
                <div id="loginAlert"></div>
                <form id="loginForm">
                    <input type="hidden" name="csrf_token" value="<?= generateCSRF() ?>">
                    <input type="hidden" name="action" value="login">
                    <div class="form-group">
                        <label>Username</label>
                        <input type="text" name="username" required>
                    </div>
                    <div class="form-group">
                        <label>Password</label>
                        <input type="password" name="password" required>
                    </div>
                    <button type="submit" class="btn">Login</button>
                </form>
                <p style="margin-top:20px;text-align:center;color:#888;font-size:14px;">Default: admin / admin123</p>
            </div>
            
        <?php elseif ($page === 'admin'): ?>
            <!-- Admin Dashboard -->
            <div class="admin-panel">
                <h2 style="margin-bottom:30px;color:#4a4a8a;">Dashboard SuperAdmin</h2>
                
                <div class="admin-tabs">
                    <div class="admin-tab active" onclick="showAdminTab('add-donghua')">Tambah Donghua</div>
                    <div class="admin-tab" onclick="showAdminTab('add-episode')">Tambah Episode</div>
                    <div class="admin-tab" onclick="showAdminTab('manage')">Kelola Konten</div>
                </div>
                
                <div id="add-donghua" class="admin-content active">
                    <div id="addDonghuaAlert"></div>
                    <form id="addDonghuaForm">
                        <input type="hidden" name="csrf_token" value="<?= generateCSRF() ?>">
                        <input type="hidden" name="action" value="add_donghua">
                        <div class="form-group">
                            <label>Judul Donghua</label>
                            <input type="text" name="judul" required>
                        </div>
                        <div class="form-group">
                            <label>Sinopsis</label>
                            <textarea name="sinopsis" required></textarea>
                        </div>
                        <div class="form-group">
                            <label>Genre</label>
                            <input type="text" name="genre" placeholder="Action, Fantasy, etc.">
                        </div>
                        <div class="form-group">
                            <label>Status</label>
                            <select name="status">
                                <option>Ongoing</option>
                                <option>Completed</option>
                                <option>Hiatus</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>Poster</label>
                            <input type="file" name="poster" accept="image/*">
                        </div>
                        <button type="submit" class="btn">Simpan</button>
                    </form>
                </div>
                
                <div id="add-episode" class="admin-content">
                    <div id="addEpisodeAlert"></div>
                    <form id="addEpisodeForm">
                        <input type="hidden" name="csrf_token" value="<?= generateCSRF() ?>">
                        <input type="hidden" name="action" value="add_episode">
                        <div class="form-group">
                            <label>Pilih Donghua</label>
                            <select name="donghua_id" required>
                                <option value="">-- Pilih --</option>
                                <?php
                                $stmt = $db->query("SELECT id, judul FROM donghua ORDER BY judul");
                                while ($d = $stmt->fetch()):
                                ?>
                                    <option value="<?= $d['id'] ?>"><?= sanitize($d['judul']) ?></option>
                                <?php endwhile; ?>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>Nomor Episode</label>
                            <input type="number" name="episode_number" min="1" required>
                        </div>
                        <div class="form-group">
                            <label>Judul Episode (Opsional)</label>
                            <input type="text" name="judul_episode">
                        </div>
                        <div class="form-group">
                            <label>URL Video (Embed)</label>
                            <input type="url" name="video_url" placeholder="https://..." required>
                        </div>
                        <button type="submit" class="btn">Simpan</button>
                    </form>
                </div>
                
                <div id="manage" class="admin-content">
                    <h3 style="margin-bottom:20px;">Daftar Donghua</h3>
                    <?php
                    $stmt = $db->query("SELECT * FROM donghua ORDER BY created_at DESC");
                    $allDonghua = $stmt->fetchAll();
                    ?>
                    <div style="overflow-x:auto;">
                        <table style="width:100%;border-collapse:collapse;">
                            <thead>
                                <tr style="background:#2a2a4a;">
                                    <th style="padding:12px;text-align:left;">Judul</th>
                                    <th style="padding:12px;">Episode</th>
                                    <th style="padding:12px;">Views</th>
                                    <th style="padding:12px;">Aksi</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($allDonghua as $d): 
                                    $stmt = $db->prepare("SELECT COUNT(*) FROM episodes WHERE donghua_id = ?");
                                    $stmt->execute([$d['id']]);
                                    $epCount = $stmt->fetchColumn();
                                ?>
                                    <tr style="border-bottom:1px solid #2a2a4a;">
                                        <td style="padding:12px;"><?= sanitize($d['judul']) ?></td>
                                        <td style="padding:12px;text-align:center;"><?= $epCount ?></td>
                                        <td style="padding:12px;text-align:center;"><?= number_format($d['views']) ?></td>
                                        <td style="padding:12px;text-align:center;">
                                            <button onclick="deleteDonghua(<?= $d['id'] ?>)" style="background:#5c1a1a;color:#fff;border:none;padding:8px 15px;border-radius:5px;cursor:pointer;">Hapus</button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        <?php else: ?>
            <!-- 404 -->
            <div class="card" style="text-align:center;padding:50px;">
                <h2 style="color:#4a4a8a;margin-bottom:20px;">404 - Halaman Tidak Ditemukan</h2>
                <a href="/" class="btn" style="display:inline-block;width:auto;">Kembali ke Home</a>
            </div>
        <?php endif; ?>
    </div>
    
    <!-- JavaScript -->
    <script>
        // Search Functionality
        const searchInput = document.getElementById('searchInput');
        const searchDropdown = document.getElementById('searchDropdown');
        let searchTimeout;
        
        searchInput.addEventListener('input', function() {
            clearTimeout(searchTimeout);
            const query = this.value.trim();
            
            if (query.length < 2) {
                searchDropdown.classList.remove('active');
                return;
            }
            
            searchTimeout = setTimeout(() => {
                fetch('/', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                    body: 'action=search&q=' + encodeURIComponent(query)
                })
                .then(res => res.json())
                .then(data => {
                    if (data.success && data.results.length > 0) {
                        searchDropdown.innerHTML = data.results.map(item => `
                            <div class="search-item" onclick="location.href='/?page=sinopsis&judul=${item.slug}'">
                                <img src="${item.poster || 'data:image/svg+xml,<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 40 60\"><rect fill=\"%232a2a4a\" width=\"40\" height=\"60\"/></svg>'}" alt="${item.judul}">
                                <div class="search-item-info">
                                    <h4>${item.judul}</h4>
                                    <span>⭐ ${item.rating}</span>
                                </div>
                            </div>
                        `).join('');
                        searchDropdown.classList.add('active');
                    } else {
                        searchDropdown.classList.remove('active');
                    }
                });
            }, 300);
        });
        
        // Close dropdown when clicking outside
        document.addEventListener('click', function(e) {
            if (!searchInput.contains(e.target) && !searchDropdown.contains(e.target)) {
                searchDropdown.classList.remove('active');
            }
        });
        
        // Login Form
        const loginForm = document.getElementById('loginForm');
        if (loginForm) {
            loginForm.addEventListener('submit', function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                
                fetch('/', {
                    method: 'POST',
                    body: formData
                })
                .then(res => res.json())
                .then(data => {
                    const alertDiv = document.getElementById('loginAlert');
                    if (data.success) {
                        window.location.href = data.redirect;
                    } else {
                        alertDiv.innerHTML = `<div class="alert alert-error">${data.message}</div>`;
                    }
                });
            });
        }
        
        // Add Donghua Form
        const addDonghuaForm = document.getElementById('addDonghuaForm');
        if (addDonghuaForm) {
            addDonghuaForm.addEventListener('submit', function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                
                fetch('/', {
                    method: 'POST',
                    body: formData
                })
                .then(res => res.json())
                .then(data => {
                    const alertDiv = document.getElementById('addDonghuaAlert');
                    alertDiv.innerHTML = `<div class="alert ${data.success ? 'alert-success' : 'alert-error'}">${data.message}</div>`;
                    if (data.success) this.reset();
                });
            });
        }
        
        // Add Episode Form
        const addEpisodeForm = document.getElementById('addEpisodeForm');
        if (addEpisodeForm) {
            addEpisodeForm.addEventListener('submit', function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                
                fetch('/', {
                    method: 'POST',
                    body: formData
                })
                .then(res => res.json())
                .then(data => {
                    const alertDiv = document.getElementById('addEpisodeAlert');
                    alertDiv.innerHTML = `<div class="alert ${data.success ? 'alert-success' : 'alert-error'}">${data.message}</div>`;
                    if (data.success) this.reset();
                });
            });
        }
        
        // Admin Tabs
        function showAdminTab(tabId) {
            document.querySelectorAll('.admin-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.admin-tab').forEach(el => el.classList.remove('active'));
            document.getElementById(tabId).classList.add('active');
            event.target.classList.add('active');
        }
        
        // Delete Donghua
        function deleteDonghua(id) {
            if (!confirm('Yakin ingin menghapus donghua ini?')) return;
            
            const formData = new FormData();
            formData.append('csrf_token', '<?= generateCSRF() ?>');
            formData.append('action', 'delete_donghua');
            formData.append('id', id);
            
            fetch('/', {
                method: 'POST',
                body: formData
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) location.reload();
            });
        }
        
        // Logout
        function doLogout() {
            const formData = new FormData();
            formData.append('csrf_token', '<?= generateCSRF() ?>');
            formData.append('action', 'logout');
            
            fetch('/', {
                method: 'POST',
                body: formData
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) window.location.href = data.redirect;
            });
        }
        
        // PWA Service Worker Registration
        if ('serviceWorker' in navigator) {
            const swCode = `
                self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
                self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
                self.addEventListener('fetch', e => {
                    e.respondWith(
                        caches.match(e.request).then(res => res || fetch(e.request))
                    );
                });
            `;
            const blob = new Blob([swCode], {type: 'application/javascript'});
            const swUrl = URL.createObjectURL(blob);
            navigator.serviceWorker.register(swUrl)
                .then(() => console.log('Service Worker registered'))
                .catch(err => console.error('SW registration failed:', err));
        }
    </script>
</body>
</html>
