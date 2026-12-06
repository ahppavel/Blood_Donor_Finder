<?php
require_once __DIR__.'/config.php';
$page_title='Become a Donor';
$privateDonorCode=''; $donorId=0; $error='';
if ($_SERVER['REQUEST_METHOD']==='POST') {
    verify_csrf();
    $name=trim($_POST['name']??''); $phone=trim($_POST['phone']??''); $group=$_POST['blood_group']??'';
    $division=(int)($_POST['division_id']??0); $district=(int)($_POST['district_id']??0);
    $donatedBefore=$_POST['donated_before']??''; $lastDonationDate=null;
    if ($name==='' || $phone==='' || !preg_match('/^[0-9+()\-\s]{7,20}$/',$phone) || !in_array($group,BLOOD_GROUPS,true) || !valid_location($conn,$division,$district)) {
        $error='Please enter valid details and select a matching division and district.';
    } elseif (!in_array($donatedBefore,['yes','no'],true)) {
        $error='Please tell us whether you have donated blood before.';
    } elseif ($donatedBefore==='yes') {
        $dateInput=trim($_POST['last_donation_date']??'');
        $dateObject=DateTime::createFromFormat('!Y-m-d',$dateInput); $dateErrors=DateTime::getLastErrors();
        $validDate=$dateObject && $dateObject->format('Y-m-d')===$dateInput && ($dateErrors===false || ($dateErrors['warning_count']===0 && $dateErrors['error_count']===0));
        if (!$validDate) $error='Please select a valid last donation date.';
        elseif ($dateInput>date('Y-m-d')) $error='Last donation date cannot be in the future.';
        else $lastDonationDate=$dateInput;
    }
    if ($error==='') {
        $privateDonorCode=sprintf('%06d',random_int(0,999999));
        $hash=password_hash($privateDonorCode,PASSWORD_DEFAULT);
        $stmt=$conn->prepare("INSERT INTO donors (name,phone,blood_group,division_id,district_id,last_donation_date,status,acceptance_code_hash) VALUES (?,?,?,?,?,?, 'Pending',?)");
        $stmt->bind_param('sssiiss',$name,$phone,$group,$division,$district,$lastDonationDate,$hash);
        try { $stmt->execute(); $donorId=$conn->insert_id; }
        catch(Throwable $e) { $error='Registration could not be saved. Please check your database update and try again.'; $privateDonorCode=''; }
        $stmt->close();
    }
}
include __DIR__.'/header.php';
?>
<h2 class="mb-3">Register as a Blood Donor</h2>
<?php if ($error): ?><div class="alert alert-danger"><?= h($error) ?></div><?php endif; ?>
<?php if ($donorId): ?>
<div class="alert alert-success"><h4>Registration submitted!</h4><p>Your donor ID is <strong>#<?= $donorId ?></strong>. Admin approval is required before you appear in donor search.</p><p><strong>Your private 6-digit donor acceptance code:</strong></p><div class="fs-3 fw-bold" style="letter-spacing:5px"><?= h($privateDonorCode) ?></div><p class="mb-0">Save this code privately. You need it with your donor ID to accept a blood request. It will not be shown again. Do not share it.</p></div>
<?php else: ?>
<form method="post"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
<div class="mb-3"><label class="form-label">Full name *</label><input class="form-control" name="name" maxlength="150" value="<?= h($_POST['name']??'') ?>" required></div>
<div class="mb-3"><label class="form-label">Phone number *</label><input class="form-control" type="tel" name="phone" maxlength="20" value="<?= h($_POST['phone']??'') ?>" required></div>
<div class="mb-3"><label class="form-label">Blood group *</label><select class="form-select" name="blood_group" required><option value="">Choose blood group</option><?php foreach(BLOOD_GROUPS as $g): ?><option value="<?= h($g) ?>" <?= (($_POST['blood_group']??'')===$g)?'selected':'' ?>><?= h($g) ?></option><?php endforeach; ?></select></div>
<div class="mb-3"><?php render_location_picker($conn,(int)($_POST['division_id']??0),(int)($_POST['district_id']??0)); ?></div>
<hr>
<div class="mb-3"><label class="form-label">Have you donated blood before? *</label>
<div class="form-check"><input class="form-check-input" type="radio" name="donated_before" id="donated_yes" value="yes" <?= (($_POST['donated_before']??'')==='yes')?'checked':'' ?> required><label class="form-check-label" for="donated_yes">Yes, I have donated blood before.</label></div>
<div class="form-check"><input class="form-check-input" type="radio" name="donated_before" id="donated_no" value="no" <?= (($_POST['donated_before']??'')==='no')?'checked':'' ?> required><label class="form-check-label" for="donated_no">No, I have never donated blood.</label></div></div>
<div class="mb-3" id="lastDonationBox" style="display:none"><label class="form-label">When did you donate blood last time? *</label><input class="form-control" type="date" name="last_donation_date" id="last_donation_date" max="<?= date('Y-m-d') ?>" value="<?= h($_POST['last_donation_date']??'') ?>"><small class="text-muted">Select your most recent donation date.</small></div>
<div class="alert alert-info">Your phone number will be visible publicly so people needing blood can contact you. Your registration must be approved by an admin.</div>
<button class="btn btn-danger">Register as donor</button></form>
<script>document.addEventListener('DOMContentLoaded',function(){const yes=document.getElementById('donated_yes'),no=document.getElementById('donated_no'),box=document.getElementById('lastDonationBox'),date=document.getElementById('last_donation_date');function update(){box.style.display=yes.checked?'block':'none';date.required=yes.checked;if(!yes.checked)date.value='';}yes.addEventListener('change',update);no.addEventListener('change',update);update();});</script>
<?php endif; ?>
<?php include __DIR__.'/footer.php'; ?>
