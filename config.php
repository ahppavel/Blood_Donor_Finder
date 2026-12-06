<?php
declare(strict_types=1);
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
try {
    $conn = new mysqli('localhost', 'root', '', 'blood_donor');
    $conn->set_charset('utf8mb4');
} catch (Throwable $e) {
    http_response_code(500);
    exit('Database connection failed. Check that MySQL is running and config.php has the correct database settings.');
}
const BLOOD_GROUPS = ['A+','A-','B+','B-','AB+','AB-','O+','O-'];
function h(?string $value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}
function verify_csrf(): void {
    $sent = (string)($_POST['csrf_token'] ?? '');
    if ($sent === '' || !hash_equals(csrf_token(), $sent)) {
        http_response_code(403); exit('Security check failed. Please go back, refresh the page, and try again.');
    }
}
function verify_private_code(string $storedHash, string $code): bool {
    if ($storedHash === '') return false;
    // Support old SHA-256 hashes during migration; new codes use password_hash().
    if (str_starts_with($storedHash, '$2y$') || str_starts_with($storedHash, '$argon2')) return password_verify($code, $storedHash);
    return hash_equals($storedHash, hash('sha256', $code));
}
function set_flash(string $message, string $type = 'info'): void { $_SESSION['flash'] = ['message'=>$message, 'type'=>$type]; }
function get_flash(): ?array { $f = $_SESSION['flash'] ?? null; unset($_SESSION['flash']); return $f; }
function redirect(string $url): never { header('Location: '.$url); exit; }
function valid_location(mysqli $conn, int $divisionId, int $districtId): bool {
    $s = $conn->prepare('SELECT 1 FROM districts WHERE id=? AND division_id=? LIMIT 1');
    $s->bind_param('ii', $districtId, $divisionId); $s->execute(); $s->store_result();
    $ok = $s->num_rows === 1; $s->close(); return $ok;
}
function render_location_picker(mysqli $conn, int $divisionId = 0, int $districtId = 0): void {
    $divisions = $conn->query('SELECT id,name FROM divisions ORDER BY name');
    $districts = $conn->query('SELECT id,division_id,name FROM districts ORDER BY name');
    ?>
    <div class="row g-2 location-picker">
      <div class="col-md-6"><label class="form-label">Division *</label><select name="division_id" class="form-select location-division" required><option value="">Select Division</option>
      <?php while ($d=$divisions->fetch_assoc()): ?><option value="<?= (int)$d['id'] ?>" <?= $divisionId===(int)$d['id']?'selected':'' ?>><?= h($d['name']) ?></option><?php endwhile; ?>
      </select></div>
      <div class="col-md-6"><label class="form-label">District *</label><select name="district_id" class="form-select location-district" required><option value="">Select District</option>
      <?php while ($d=$districts->fetch_assoc()): ?><option value="<?= (int)$d['id'] ?>" data-division="<?= (int)$d['division_id'] ?>" <?= $districtId===(int)$d['id']?'selected':'' ?>><?= h($d['name']) ?></option><?php endwhile; ?>
      </select></div>
    </div>
    <script>
    document.querySelectorAll('.location-picker').forEach(root=>{const div=root.querySelector('.location-division'),dist=root.querySelector('.location-district');const filter=()=>{[...dist.options].forEach((o,i)=>{if(i)o.hidden=!!div.value&&o.dataset.division!==div.value;});if(dist.selectedOptions[0]?.hidden)dist.value='';};div.addEventListener('change',filter);filter();});
    </script>
    <?php
}
function require_admin(): void { if (empty($_SESSION['admin_id'])) redirect('login.php'); }
?>
