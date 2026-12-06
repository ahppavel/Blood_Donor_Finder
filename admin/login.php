<?php
require_once __DIR__.'/../config.php';
if (!empty($_SESSION['admin_id'])) redirect('dashboard.php');
$error='';
if ($_SERVER['REQUEST_METHOD']==='POST') { verify_csrf(); $username=trim($_POST['username']??''); $password=(string)($_POST['password']??''); $s=$conn->prepare('SELECT id,password FROM admins WHERE username=? LIMIT 1'); $s->bind_param('s',$username); $s->execute(); $a=$s->get_result()->fetch_assoc(); $s->close(); if($a && password_verify($password,$a['password'])) { session_regenerate_id(true); $_SESSION['admin_id']=(int)$a['id']; redirect('dashboard.php'); } $error='Incorrect username or password.'; }
$page_title='Admin Login'; include __DIR__.'/../header.php';
?>
<div class="row justify-content-center"><div class="col-md-5"><h2 class="mb-3">Admin Login</h2><?php if($error): ?><div class="alert alert-danger"><?= h($error) ?></div><?php endif; ?><form method="post"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>"><div class="mb-3"><label class="form-label">Username</label><input class="form-control" name="username" autocomplete="username" required></div><div class="mb-3"><label class="form-label">Password</label><input class="form-control" type="password" name="password" autocomplete="current-password" required></div><button class="btn btn-danger w-100">Login</button></form><p class="mt-3"><a href="setup_admin.php">Create first admin (new installation only)</a></p></div></div>
<?php include __DIR__.'/../footer.php'; ?>
