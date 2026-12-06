<?php
require_once __DIR__.'/../config.php';
$count=(int)$conn->query('SELECT COUNT(*) FROM admins')->fetch_row()[0];
if ($count>0) { http_response_code(403); exit('An admin account already exists. Setup is locked.'); }
$error='';
if ($_SERVER['REQUEST_METHOD']==='POST') {
    verify_csrf(); $username=trim($_POST['username']??''); $password=(string)($_POST['password']??''); $confirm=(string)($_POST['confirm_password']??'');
    if (!preg_match('/^[A-Za-z0-9_.-]{4,40}$/',$username) || strlen($password)<10 || $password!==$confirm) $error='Use a 4–40 character username, a password of at least 10 characters, and matching passwords.';
    else { $hash=password_hash($password,PASSWORD_DEFAULT); $s=$conn->prepare('INSERT INTO admins(username,password) VALUES(?,?)'); $s->bind_param('ss',$username,$hash); $s->execute(); $s->close(); set_flash('Admin account created. Please log in.','success'); redirect('login.php'); }
}
$page_title='Create First Admin'; include __DIR__.'/../header.php';
?>
<h2>Create the first admin account</h2><div class="alert alert-warning">This page works only while the admins table is empty. After creating an account, setup locks automatically.</div><?php if($error): ?><div class="alert alert-danger"><?= h($error) ?></div><?php endif; ?>
<form method="post" class="col-md-6"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>"><div class="mb-3"><label class="form-label">Username</label><input class="form-control" name="username" minlength="4" maxlength="40" required></div><div class="mb-3"><label class="form-label">Password (minimum 10 characters)</label><input class="form-control" type="password" name="password" minlength="10" required></div><div class="mb-3"><label class="form-label">Confirm password</label><input class="form-control" type="password" name="confirm_password" minlength="10" required></div><button class="btn btn-danger">Create admin</button></form>
<?php include __DIR__.'/../footer.php'; ?>
