<?php
require_once __DIR__.'/config.php';
$page_title='Find Blood Donors';
if ($_SERVER['REQUEST_METHOD']==='POST') {
    verify_csrf();
    $action=$_POST['action']??''; $requestId=(int)($_POST['request_id']??0);
    if ($requestId<1) { set_flash('Invalid request.','danger'); redirect('index.php'); }
    try {
        if ($action==='accept_request') {
            $donorId=(int)($_POST['donor_id']??0); $donorCode=trim($_POST['donor_code']??'');
            if ($donorId<1 || !preg_match('/^(?:\d{6}|[A-Fa-f0-9]{16})$/',$donorCode)) throw new RuntimeException('Enter your donor ID and 6-digit private donor code.');
            $conn->begin_transaction();
            $rs=$conn->prepare("SELECT id,blood_group,status FROM blood_requests WHERE id=? AND status='Pending' FOR UPDATE");
            $rs->bind_param('i',$requestId); $rs->execute(); $request=$rs->get_result()->fetch_assoc(); $rs->close();
            if (!$request) throw new RuntimeException('This request is no longer waiting for a donor.');
            $ds=$conn->prepare("SELECT id,blood_group,last_donation_date,acceptance_code_hash,acceptance_code_attempts,acceptance_code_locked_until FROM donors WHERE id=? AND status='Approved' FOR UPDATE");
            $ds->bind_param('i',$donorId); $ds->execute(); $donor=$ds->get_result()->fetch_assoc(); $ds->close();
            if (!$donor) throw new RuntimeException('Donor details are incorrect or the donor is not approved.');
            if (!empty($donor['acceptance_code_locked_until']) && strtotime($donor['acceptance_code_locked_until'])>time()) throw new RuntimeException('Too many incorrect attempts. Please try again after 15 minutes.');
            if (!verify_private_code((string)$donor['acceptance_code_hash'],$donorCode)) {
                $bad=$conn->prepare("UPDATE donors SET acceptance_code_locked_until=IF(acceptance_code_attempts+1>=5,DATE_ADD(NOW(),INTERVAL 15 MINUTE),NULL), acceptance_code_attempts=acceptance_code_attempts+1 WHERE id=?");
                $bad->bind_param('i',$donorId); $bad->execute(); $bad->close(); $conn->commit();
                throw new RuntimeException('The donor ID or private code is incorrect. After 5 incorrect attempts, code entry is temporarily locked.');
            }
            $reset=$conn->prepare('UPDATE donors SET acceptance_code_attempts=0,acceptance_code_locked_until=NULL WHERE id=?');
            $reset->bind_param('i',$donorId); $reset->execute(); $reset->close();
            // Upgrade a legacy SHA-256 hash to a password hash after a successful check.
            if (!str_starts_with((string)$donor['acceptance_code_hash'],'$2y$') && !str_starts_with((string)$donor['acceptance_code_hash'],'$argon2')) {
                $newHash=password_hash($donorCode,PASSWORD_DEFAULT); $uh=$conn->prepare('UPDATE donors SET acceptance_code_hash=? WHERE id=?'); $uh->bind_param('si',$newHash,$donorId); $uh->execute(); $uh->close();
            }
            if ($donor['blood_group']!==$request['blood_group']) throw new RuntimeException('The donor blood group does not match this request.');
            if (!empty($donor['last_donation_date']) && $donor['last_donation_date']>date('Y-m-d',strtotime('-3 months'))) throw new RuntimeException('You donated blood less than 3 months ago, so you cannot accept a new request yet.');
            $active=$conn->prepare("SELECT id FROM blood_requests WHERE accepted_donor_id=? AND status='Accepted' LIMIT 1 FOR UPDATE");
            $active->bind_param('i',$donorId); $active->execute(); $busy=$active->get_result()->fetch_assoc(); $active->close();
            if ($busy) throw new RuntimeException('This donor already has another active accepted request.');
            $up=$conn->prepare("UPDATE blood_requests SET accepted_donor_id=?,accepted_at=NOW(),status='Accepted' WHERE id=? AND status='Pending'");
            $up->bind_param('ii',$donorId,$requestId); $up->execute();
            if ($up->affected_rows!==1) throw new RuntimeException('The request was accepted by someone else. Refresh and check.');
            $up->close(); $conn->commit(); set_flash('You accepted this request. Contact the requester using the phone number shown.','success');
        } elseif ($action==='confirm_received') {
            $code=trim($_POST['confirmation_code']??'');
            if (!preg_match('/^(?:\d{6}|[A-Fa-f0-9]{16})$/',$code)) throw new RuntimeException('Enter the 6-digit requester confirmation code.');
            $conn->begin_transaction();
            $s=$conn->prepare("SELECT id,accepted_donor_id,confirmation_code_hash,confirmation_code_attempts,confirmation_code_locked_until,status FROM blood_requests WHERE id=? FOR UPDATE");
            $s->bind_param('i',$requestId); $s->execute(); $r=$s->get_result()->fetch_assoc(); $s->close();
            if (!$r || $r['status']!=='Accepted' || empty($r['accepted_donor_id'])) throw new RuntimeException('Only an accepted request can be completed.');
            if (!empty($r['confirmation_code_locked_until']) && strtotime($r['confirmation_code_locked_until'])>time()) throw new RuntimeException('Too many incorrect attempts. Please try again after 15 minutes.');
            if (!verify_private_code((string)$r['confirmation_code_hash'],$code)) {
                $bad=$conn->prepare("UPDATE blood_requests SET confirmation_code_locked_until=IF(confirmation_code_attempts+1>=5,DATE_ADD(NOW(),INTERVAL 15 MINUTE),NULL), confirmation_code_attempts=confirmation_code_attempts+1 WHERE id=?");
                $bad->bind_param('i',$requestId); $bad->execute(); $bad->close(); $conn->commit();
                throw new RuntimeException('The private confirmation code is incorrect. After 5 incorrect attempts, code entry is temporarily locked.');
            }
            $done=$conn->prepare("UPDATE blood_requests SET status='Completed',completed_at=NOW(),confirmation_code_attempts=0,confirmation_code_locked_until=NULL WHERE id=? AND status='Accepted'");
            $done->bind_param('i',$requestId); $done->execute();
            if ($done->affected_rows!==1) throw new RuntimeException('This request has already been completed.');
            $done->close();
            $donorUpdate=$conn->prepare('UPDATE donors SET last_donation_date=CURDATE() WHERE id=?');
            $donorUpdate->bind_param('i',$r['accepted_donor_id']); $donorUpdate->execute(); $donorUpdate->close();
            // Upgrade a legacy SHA-256 hash after a successful check.
            if (!str_starts_with((string)$r['confirmation_code_hash'],'$2y$') && !str_starts_with((string)$r['confirmation_code_hash'],'$argon2')) {
                $newHash=password_hash($code,PASSWORD_DEFAULT); $uh=$conn->prepare('UPDATE blood_requests SET confirmation_code_hash=? WHERE id=?'); $uh->bind_param('si',$newHash,$requestId); $uh->execute(); $uh->close();
            }
            $conn->commit(); set_flash('Blood receipt confirmed. The accepted donor’s last donation date has been updated automatically.','success');
        } else { throw new RuntimeException('Unknown action.'); }
    } catch (Throwable $e) {
        try { $conn->rollback(); } catch(Throwable $ignored) {}
        set_flash($e instanceof RuntimeException ? $e->getMessage() : 'The action could not be completed. Please check the database update.','danger');
    }
    redirect('index.php');
}
$group=$_GET['blood_group']??''; $division=(int)($_GET['division_id']??0); $district=(int)($_GET['district_id']??0);
$donors=null;
if (in_array($group,BLOOD_GROUPS,true) && valid_location($conn,$division,$district)) {
    $s=$conn->prepare("SELECT d.id,d.name,d.phone,d.blood_group,d.last_donation_date,v.name division,t.name district FROM donors d JOIN divisions v ON v.id=d.division_id JOIN districts t ON t.id=d.district_id WHERE d.blood_group=? AND d.division_id=? AND d.district_id=? AND d.status='Approved' AND (d.last_donation_date IS NULL OR d.last_donation_date<=DATE_SUB(CURDATE(),INTERVAL 3 MONTH)) ORDER BY d.last_donation_date IS NOT NULL,d.name");
    $s->bind_param('sii',$group,$division,$district); $s->execute(); $donors=$s->get_result();
}
$requests=$conn->query("SELECT r.id,r.requester_name,r.requester_phone,r.patient_name,r.blood_group,r.hospital,r.units_needed,r.needed_date,r.priority,r.details,r.status,r.accepted_donor_id,d.name donor_name,d.phone donor_phone,v.name division,t.name district FROM blood_requests r JOIN divisions v ON v.id=r.division_id JOIN districts t ON t.id=r.district_id LEFT JOIN donors d ON d.id=r.accepted_donor_id WHERE r.status IN ('Pending','Accepted') ORDER BY (r.priority='Urgent') DESC,r.id DESC LIMIT 30");
include __DIR__.'/header.php';
?>
<section class="finder">
  <h1>Find a blood donor</h1>
  <p>Choose a blood group and location to find approved donors who may be able to help.</p>
  <form method="get">
    <span class="field-label">Blood group</span>
    <div class="bg-grid">
      <?php foreach (BLOOD_GROUPS as $i => $g): ?>
        <input type="radio" name="blood_group" id="bg<?= $i ?>" value="<?= h($g) ?>" <?= $group===$g?'checked':'' ?> required>
        <label for="bg<?= $i ?>"><?= h($g) ?></label>
      <?php endforeach; ?>
    </div>
    <div class="finder-row">
      <?php render_location_picker($conn,$division,$district); ?>
      <button class="btn-search" type="submit">Search donors</button>
    </div>
  </form>
</section>
<?php if($donors): ?><h2 class="section-title">Available donors</h2><div class="table-responsive"><table class="table table-striped"><thead><tr><th>Name</th><th>Blood</th><th>Location</th><th>Phone</th></tr></thead><tbody>
<?php if($donors->num_rows): while($d=$donors->fetch_assoc()): ?><tr><td><?= h($d['name']) ?></td><td><?= h($d['blood_group']) ?></td><td><?= h($d['division'].' / '.$d['district']) ?></td><td><a href="tel:<?= h($d['phone']) ?>"><?= h($d['phone']) ?></a></td></tr><?php endwhile; else: ?><tr><td colspan="4">No approved donors found for this search.</td></tr><?php endif; ?></tbody></table></div><?php endif; ?>
<h2 class="section-title">Latest blood requests</h2><p class="text-muted">Donors can accept a matching request using their private 6-digit donor code. Requesters can confirm receipt only after a donor has accepted.</p>
<div class="table-responsive"><table class="table table-striped align-middle"><thead><tr><th>Patient / Blood</th><th>Hospital / Location</th><th>Requester contact</th><th>Status / Action</th></tr></thead><tbody>
<?php if($requests->num_rows): while($r=$requests->fetch_assoc()): ?><tr><td><small class="text-muted">Request #<?= (int)$r['id'] ?></small><br><strong><?= h($r['patient_name']) ?></strong><br><span class="bg-pill"><?= h($r['blood_group']) ?></span><br><small><?= (int)$r['units_needed'] ?> unit(s) · <?= h($r['needed_date']) ?></small><?php if(($r['priority']??'Normal')==='Urgent'): ?><br><span class="tag-urgent">URGENT</span><?php endif; ?></td><td><?= h($r['hospital']) ?><br><small><?= h($r['division'].' / '.$r['district']) ?></small></td><td><?= h($r['requester_name']) ?><br><a href="tel:<?= h($r['requester_phone']) ?>"><?= h($r['requester_phone']) ?></a></td><td><strong><?= h($r['status']) ?></strong>
<?php if($r['status']==='Pending'): ?><details class="mt-2"><summary class="btn btn-outline-danger btn-sm">Accept this request</summary><form method="post" class="mt-2"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>"><input type="hidden" name="action" value="accept_request"><input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>"><input class="form-control form-control-sm mb-1" type="number" name="donor_id" placeholder="Your donor ID" required><input class="form-control form-control-sm mb-1" name="donor_code" maxlength="16" pattern="([0-9]{6}|[A-Fa-f0-9]{16})" inputmode="numeric" placeholder="Your 6-digit donor code" required><button class="btn btn-danger btn-sm">Confirm acceptance</button></form></details>
<?php elseif($r['status']==='Accepted'): ?><br><small>Accepted donor: <?= h($r['donor_name']??'') ?></small><?php if(!empty($r['donor_phone'])): ?><br><a href="tel:<?= h($r['donor_phone']) ?>"><?= h($r['donor_phone']) ?></a><?php endif; ?><details class="mt-2"><summary class="btn btn-success btn-sm">I received blood</summary><form method="post" class="mt-2"><input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>"><input type="hidden" name="action" value="confirm_received"><input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>"><input class="form-control form-control-sm mb-1" type="password" name="confirmation_code" maxlength="16" pattern="([0-9]{6}|[A-Fa-f0-9]{16})" inputmode="numeric" placeholder="Requester 6-digit code" required><button class="btn btn-success btn-sm">Confirm receipt</button></form></details><?php endif; ?></td></tr><?php endwhile; else: ?><tr><td colspan="4">No active blood requests right now.</td></tr><?php endif; ?></tbody></table></div>
<?php include __DIR__.'/footer.php'; ?>
