<?php
require_once __DIR__.'/config.php';
$page_title='Request Blood'; $error=''; $privateCode=''; $savedId=0;
if ($_SERVER['REQUEST_METHOD']==='POST') {
    verify_csrf();
    $requester=trim($_POST['requester_name']??''); $phone=trim($_POST['requester_phone']??'');
    $patient=trim($_POST['patient_name']??''); $group=$_POST['blood_group']??''; $hospital=trim($_POST['hospital']??'');
    $division=(int)($_POST['division_id']??0); $district=(int)($_POST['district_id']??0);
    $units=(int)($_POST['units_needed']??1); $date=$_POST['needed_date']??''; $priority=$_POST['priority']??'Normal'; $details=trim($_POST['details']??'');
    if ($requester===''||$phone===''||$patient===''||$hospital===''||!preg_match('/^[0-9+()\-\s]{7,20}$/',$phone)||!in_array($group,BLOOD_GROUPS,true)||!valid_location($conn,$division,$district)||$units<1||$units>20||!in_array($priority,['Normal','Urgent'],true)||!preg_match('/^\d{4}-\d{2}-\d{2}$/',$date)||$date<date('Y-m-d')) {
        $error='Please complete all required fields correctly. The required date cannot be in the past.';
    } else {
        $privateCode=sprintf('%06d',random_int(0,999999)); $hash=password_hash($privateCode,PASSWORD_DEFAULT);
        $stmt=$conn->prepare("INSERT INTO blood_requests (requester_name,requester_phone,patient_name,blood_group,hospital,division_id,district_id,units_needed,needed_date,priority,details,confirmation_code_hash,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'Pending')");
        $stmt->bind_param('sssssiiissss',$requester,$phone,$patient,$group,$hospital,$division,$district,$units,$date,$priority,$details,$hash);
        try { $stmt->execute(); $savedId=$conn->insert_id; } catch(Throwable $e) { $error='Could not save the request. Please check the database columns and try again.'; $privateCode=''; }
        $stmt->close();
    }
}
include __DIR__.'/header.php';
?>
<h2 class="mb-3">Request Blood</h2>
<?php if($error): ?><div class="alert alert-danger"><?= h($error) ?></div><?php endif; ?>
<?php if($savedId): ?>
<div class="alert alert-success"><h4>Blood request posted!</h4><p>Your request number is <strong>#<?= $savedId ?></strong>.</p><p><strong>Your private 6-digit confirmation code:</strong></p><div class="fs-3 fw-bold" style="letter-spacing:3px"><?= h($privateCode) ?></div><p class="mb-0">Save this 6-digit code privately. After the donor gives blood, enter it beside your request on the home page to confirm that you received it. It will not be shown again.</p></div>
<?php else: ?>
<form method="post"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
<div class="mb-3"><label class="form-label">Requester name *</label><input class="form-control" name="requester_name" maxlength="150" required></div>
<div class="mb-3"><label class="form-label">Requester phone *</label><input class="form-control" type="tel" name="requester_phone" maxlength="20" required></div>
<div class="mb-3"><label class="form-label">Patient name *</label><input class="form-control" name="patient_name" maxlength="150" required></div>
<div class="mb-3"><label class="form-label">Blood group needed *</label><select class="form-select" name="blood_group" required><option value="">Choose blood group</option><?php foreach(BLOOD_GROUPS as $g): ?><option><?= h($g) ?></option><?php endforeach; ?></select></div>
<div class="mb-3"><label class="form-label">Hospital *</label><input class="form-control" name="hospital" maxlength="200" required></div>
<div class="mb-3"><?php render_location_picker($conn); ?></div>
<div class="mb-3"><label class="form-label">Units needed *</label><input class="form-control" type="number" name="units_needed" min="1" max="20" value="1" required></div>
<div class="mb-3"><label class="form-label">Request priority *</label><div class="d-flex flex-wrap gap-3"><div class="form-check"><input class="form-check-input" type="radio" name="priority" id="priority_normal" value="Normal" checked required><label class="form-check-label" for="priority_normal">Normal</label></div><div class="form-check"><input class="form-check-input" type="radio" name="priority" id="priority_urgent" value="Urgent" required><label class="form-check-label text-danger fw-bold" for="priority_urgent">Urgent</label></div></div><small class="text-muted">Choose Urgent only when the request is time-sensitive. This label does not replace medical assessment or emergency care.</small></div>
<div class="mb-3"><label class="form-label">Required date *</label><input class="form-control" type="date" name="needed_date" min="<?= date('Y-m-d') ?>" required></div>
<div class="mb-3"><label class="form-label">Additional details</label><textarea class="form-control" name="details" rows="3" maxlength="2000"></textarea></div>
<div class="alert alert-info">Your name and phone number will be displayed publicly with this request so donors can contact you. Submit only if you agree.</div>
<button class="btn btn-danger">Post blood request</button></form>
<?php endif; include __DIR__.'/footer.php'; ?>
