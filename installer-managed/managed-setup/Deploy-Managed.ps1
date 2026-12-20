# Copyright 2026 VTM Labs. SPDX-License-Identifier: Apache-2.0
# Consumer deployment candidate. No disk creation, formatting or partition changes.
[CmdletBinding()]
param([ValidateSet('Install','Status','Retire')][string]$Action='Status', [string]$ApplicationSID='', [string]$InstallConsent='')
$ErrorActionPreference='Stop'
$trusted=@('S-1-5-18','S-1-5-32-544')
$service='EvaFk1HyperManagedCandidate'
$task='EvaFk1HyperSignerCandidate'
$source=Split-Path -Parent $PSScriptRoot
$payload=Join-Path $source 'payload'
$phase='preflight'
$password=$null;$appPassword=$null;$appCreated=$false;$appName=$null
$programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$systemDrive=[IO.Path]::GetPathRoot([Environment]::SystemDirectory)
$ti=[Security.Principal.NTAccount]::new('NT SERVICE','TrustedInstaller').Translate([Security.Principal.SecurityIdentifier]).Value
$createdService=$false;$createdTask=$false;$createdAccount=$false;$accountName=$null;$madeRoot=$false
$hashes=[ordered]@{
 'Setup.exe'='ce2e2cfa4524665d58e06cab444b3fc8b5619f58ea0391ee450e136892c71007'
 'eva-signerd.exe'='fd6293950a7cb655465aa6df3a5c0b5603201d1b02736e250f09cf01dc8f55a9'
 'hvflushservice.exe'='b9d0ad9691a50b69b8cfe6e75cbcac7675bdc244a1db8884f452cca0e3d9bd94'
 'hvsignerbridge.exe'='720e7362aff1f0f101358060d15625d4e3d3dee8a0593c58f73e2f00282061db'
 'hvstagebarrier.exe'='8ffe1c7d07ce34c756d8cb31955b201b439f0e7568d1b4e80b46a528d15c1b93'
 'hypervelocity.exe'='eceb37a41372328bdec35bf96a8f739ca161185662efd0853fcf726fed3060b9'
 'Launch-Fk1-Hyper.exe'='2457c7a090e5883a075ce0a3f405716b40fa4a0cf594f8338622ff555b09b754'
}
function Require-TrustedPath([string]$Path) {
  # Only accept local existing paths whose entire ancestry is non-reparse and
  # not modifiable by untrusted principals. Intentionally conservative.
  $current=Get-Item -LiteralPath $Path -Force
  while($null -ne $current){
    if(($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Reparse path refused: $($current.FullName)"}
    $acl=Get-Acl -LiteralPath $current.FullName
    $boundary=($current.FullName -ieq $programFiles -or $current.FullName -ieq $systemDrive)
    $owners=@($trusted);if($boundary){$owners+=@($ti)}
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners){throw "Untrusted owner: $($current.FullName)"}
    $mask=0x000D0156;if($current.FullName -ieq $systemDrive){$mask=0x000D0040}
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
      if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $owners -and (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) -and (([int64]$ace.FileSystemRights -band $mask) -ne 0)){throw "Untrusted write access: $($current.FullName)"}
    }
    if($current -is [IO.FileInfo]){$current=$current.Directory}else{$current=$current.Parent}
  }
}
function New-Directory([string]$Path,[string[]]$Readers,[string[]]$Writers){
  if(Test-Path -LiteralPath $Path){throw "Existing path refused: $Path"}
  # The protected parent cannot be modified by an ordinary account. Create
  # with the final ACL, rather than granting inherited access before tightening.
  Require-TrustedPath (Split-Path -Parent $Path)
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  $acl.SetAccessRuleProtection($true,$false)
  foreach($sid in $trusted){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
  foreach($sid in $Readers){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))}
  foreach($sid in $Writers){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'Modify','ContainerInherit,ObjectInherit','None','Allow'))}
  $null=[IO.Directory]::CreateDirectory($Path,$acl)
}
function Set-TrustedFileOwner([string]$Path){
  Require-TrustedPath (Split-Path -Parent $Path)
  $item=Get-Item -LiteralPath $Path -Force
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Expected a regular file'}
  $acl=Get-Acl -LiteralPath $Path
  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) -and (([int64]$ace.FileSystemRights -band 0x000D0156) -ne 0)){throw 'Untrusted file write access'}
  }
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  Set-Acl -LiteralPath $Path -AclObject $acl
  Require-TrustedPath $Path
}
function Pin([string]$Path,[string]$Name){if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $hashes[$Name]){throw "Hash mismatch: $Name"}}
function Write-Text([string]$Path,[string]$Value){if(Test-Path -LiteralPath $Path){throw "Existing file refused: $Path"};[IO.File]::WriteAllText($Path,$Value,[Text.UTF8Encoding]::new($false));Set-TrustedFileOwner $Path}
function Q([string]$s){if($s.Contains('"') -or $s.EndsWith('\')){throw 'Invalid argument path'};return '"'+$s+'"'}
function Invoke-Checked([string]$Exe,[string[]]$Arguments,[string]$Work){
  $si=New-Object Diagnostics.ProcessStartInfo
  $si.FileName=$Exe;$si.Arguments=($Arguments -join ' ');$si.WorkingDirectory=$Work;$si.UseShellExecute=$false;$si.CreateNoWindow=$true
  $si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
  $p=New-Object Diagnostics.Process;$p.StartInfo=$si
  try{
    if(-not $p.Start()){throw 'Installer process refused'}
    $null=$p.Handle;$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
    if(-not $p.WaitForExit(240000)){try{$p.Kill();$null=$p.WaitForExit(5000)}catch{};throw 'Installer process timeout'}
    if(-not $stdout.Wait(10000) -or -not $stderr.Wait(10000)){throw 'Installer output drain timeout'}
    $code=$p.ExitCode
    if($null -eq $code -or $code -ne 0){throw "$([IO.Path]::GetFileName($Exe)) failed: $code; $($stderr.GetAwaiter().GetResult()) $($stdout.GetAwaiter().GetResult())"}
  }finally{$p.Dispose()}
}
function Invoke-Signer([string]$Exe,[string]$Arguments,[string]$Work){
  $si=New-Object Diagnostics.ProcessStartInfo
  $si.FileName=$Exe;$si.Arguments=$Arguments;$si.WorkingDirectory=$Work
  $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.UserName=$accountName;$si.Domain=[Environment]::MachineName
  $si.Password=$password;$si.LoadUserProfile=$true
  $si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
  $si.EnvironmentVariables['TEMP']=$Work;$si.EnvironmentVariables['TMP']=$Work
  $p=New-Object Diagnostics.Process;$p.StartInfo=$si
  try{if(-not $p.Start()){throw 'Could not start signer account process'};$null=$p.Handle;$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync();if(-not $p.WaitForExit(180000)){try{$p.Kill();$null=$p.WaitForExit(5000)}catch{};throw 'Signer operation timed out'};if(-not $stdout.Wait(10000) -or -not $stderr.Wait(10000)){throw 'Signer output drain timed out'};if($p.ExitCode -ne 0){throw "Signer operation failed: $($stderr.GetAwaiter().GetResult())"};return $stdout.GetAwaiter().GetResult()}finally{$p.Dispose()}
}
# Consumer deployment uses the existing system NTFS volume. No disk is created or reformatted.
# The broker still binds the exact immutable volume GUID and two distinct local SIDs.
$who=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator approval required'}
if(-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Windows x64 required'}
if(-not $programFiles -or [IO.Path]::GetPathRoot($programFiles) -ine $systemDrive -or $programFiles -ieq $systemDrive){throw 'Protected Program Files location on system drive required'}
$driveLetter=$systemDrive.TrimEnd('\')
$vols=@(Get-CimInstance Win32_Volume | Where-Object {$_.DriveLetter -ieq $driveLetter -and $_.DriveType -eq 3 -and $_.FileSystem -eq 'NTFS'})
if($vols.Count -ne 1){throw 'A fixed local NTFS system volume is required'}
$volume=$vols[0];$guid=$volume.DeviceID
if($guid -notmatch '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\$'){throw 'Invalid volume GUID'}
Require-TrustedPath $programFiles
$root=Join-Path $programFiles 'Eva-Galaxy Fk1-Hyper'
$bin=Join-Path $root 'bin';$bridge=Join-Path $root 'bridge';$work=Join-Path $root 'signer-work';$appWork=Join-Path $root 'app-work';$installed=Join-Path $root 'installed';$complete=Join-Path $root 'deployment.complete'
if($Action -eq 'Status'){
  Write-Host 'Candidate deployment status (not an acceptance verdict)'
  Get-Service -Name $service -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType
  Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue | Select-Object TaskName,State
  Write-Host ('Deployment root exists: '+(Test-Path -LiteralPath $root))
  Write-Host ('Deployment completion marker exists: '+(Test-Path -LiteralPath $complete));return
}
if($InstallConsent -cne 'INSTALL FK1 HYPER'){throw 'Installation consent not supplied'}
if($Action -eq 'Retire'){
  # Never delete credentials, account, installed files, or a foreign service.
  Require-TrustedPath $root
  Require-TrustedPath (Join-Path $root 'lifecycle.json')
  $record=Get-Content -Raw -LiteralPath (Join-Path $root 'lifecycle.json') | ConvertFrom-Json
  if($record.service -cne $service -or $record.task -cne $task -or $record.root -cne $root){throw 'Deployment ownership record mismatch'}
  $svc=Get-CimInstance Win32_Service -Filter ("Name='"+$service+"'")
  $tsk=Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue
  if($null -ne $svc -and ($svc.StartName -ne 'LocalSystem' -or $svc.PathName -cne $record.command)){throw 'Foreign service refused'}
  if($null -ne $tsk){if(@($tsk.Actions).Count -ne 1 -or $tsk.Actions[0].Execute -cne (Join-Path $bridge 'hvsignerbridge.exe') -or $tsk.Actions[0].Arguments -cne '--serve' -or $tsk.Actions[0].WorkingDirectory -cne $work -or $tsk.Principal.UserId -cne $record.taskPrincipal -or $tsk.Principal.LogonType -ne 'S4U' -or $tsk.Principal.RunLevel -ne 'Limited'){throw 'Foreign task refused'}}
  # Refuse new launches before stopping either verified registration.
  if(Test-Path -LiteralPath $complete){Require-TrustedPath $complete;Remove-Item -LiteralPath $complete -ErrorAction Stop}
  if($null -ne $tsk){Stop-ScheduledTask -InputObject $tsk;Unregister-ScheduledTask -InputObject $tsk -Confirm:$false}
  if($null -ne $svc){Stop-Service -Name $service -ErrorAction Stop;(Get-Service -Name $service).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30));$r=Invoke-CimMethod -InputObject $svc -MethodName Delete;if($r.ReturnValue -ne 0){throw "Service deletion failed: $($r.ReturnValue)"}}
  Write-Host 'Startup registrations retired. Identity, account and all files retained; no automatic deletion.';return
}
# Source and payload must be staged in an administrator-controlled directory
# on the trusted volume before this script is executed. Do not elevate from Downloads.
Require-TrustedPath $PSCommandPath
foreach($n in $hashes.Keys){$p=Join-Path $payload $n;Require-TrustedPath $p;Pin $p $n}
if((Test-Path -LiteralPath $root) -or (Get-Service -Name $service -ErrorAction SilentlyContinue) -or (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue)){throw 'Existing deployment/service/task refused; no overwrite'}
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
if($ApplicationSID -notmatch '^S-1-5-21-(\d{1,10}-){3}\d{1,10}$'){throw 'A local Windows user SID is required'}
$matchesAccount=@(Get-LocalUser | Where-Object {$_.SID.Value -ceq $ApplicationSID})
if($matchesAccount.Count -ne 1){throw 'Sign in with a local Windows account to install'}
$app=$matchesAccount[0]
if(-not $app.Enabled){throw 'Application account disabled'}
$users=Get-LocalGroup -SID 'S-1-5-32-545';$admins=Get-LocalGroup -SID 'S-1-5-32-544'
$callerIsAdmin=@(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -ceq $app.SID.Value}).Count -gt 0
function Get-AppPassword {
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing
  $form=New-Object System.Windows.Forms.Form
  $form.Text='Eva-Galaxy Fk1-Hyper 1.0';$form.ClientSize=New-Object System.Drawing.Size(430,210);$form.StartPosition='CenterScreen';$form.FormBorderStyle='FixedDialog';$form.MaximizeBox=$false;$form.MinimizeBox=$false;$form.TopMost=$true
  $label=New-Object System.Windows.Forms.Label;$label.Location=New-Object System.Drawing.Point(16,14);$label.Size=New-Object System.Drawing.Size(398,55);$label.Text='Your Windows login is an administrator. Choose a password for the separate standard application account (at least 12 characters).'
  $first=New-Object System.Windows.Forms.TextBox;$first.Location=New-Object System.Drawing.Point(16,76);$first.Width=398;$first.UseSystemPasswordChar=$true;$first.MaxLength=128
  $second=New-Object System.Windows.Forms.TextBox;$second.Location=New-Object System.Drawing.Point(16,110);$second.Width=398;$second.UseSystemPasswordChar=$true;$second.MaxLength=128
  $ok=New-Object System.Windows.Forms.Button;$ok.Text='Continue';$ok.Location=New-Object System.Drawing.Point(228,155);$ok.Size=New-Object System.Drawing.Size(90,32)
  $cancel=New-Object System.Windows.Forms.Button;$cancel.Text='Cancel';$cancel.Location=New-Object System.Drawing.Point(324,155);$cancel.Size=New-Object System.Drawing.Size(90,32);$cancel.DialogResult=[System.Windows.Forms.DialogResult]::Cancel
  $ok.Add_Click({if($first.Text.Length -lt 12 -or $first.Text -cne $second.Text){[System.Windows.Forms.MessageBox]::Show('Use matching passwords of at least 12 characters.','Eva-Galaxy Fk1-Hyper')|Out-Null;return};$form.DialogResult=[System.Windows.Forms.DialogResult]::OK;$form.Close()})
  $form.Controls.AddRange(@($label,$first,$second,$ok,$cancel));$form.AcceptButton=$ok;$form.CancelButton=$cancel
  try{if($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK){throw 'Application account setup cancelled'};return (ConvertTo-SecureString $first.Text -AsPlainText -Force)}finally{$first.Clear();$second.Clear();$form.Dispose()}
}
try{
  if($callerIsAdmin){
    $phase='create-application-account';Write-Host ('Deployment phase: '+$phase)
    $appPassword=Get-AppPassword
    $appName='fka'+[guid]::NewGuid().ToString('N').Substring(0,12)
    $app=New-LocalUser -Name $appName -Password $appPassword -Description 'Eva-Galaxy application account'
    $appCreated=$true
    if(-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $app.SID.Value})){Add-LocalGroupMember -Group $users.Name -Member $app}
  }
  if(-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $app.SID.Value}) -or (Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $app.SID.Value})){throw 'A genuine standard application account is required'}
  $phase='create-signer-account';Write-Host ('Deployment phase: '+$phase)
  $accountName='fkh'+[guid]::NewGuid().ToString('N').Substring(0,12)
  $password=ConvertTo-SecureString ('Aa1!'+[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')+'zZ!') -AsPlainText -Force
  $signer=New-LocalUser -Name $accountName -Password $password -Description 'Eva-Galaxy isolated signer' -PasswordNeverExpires -UserMayNotChangePassword
  $createdAccount=$true
  if(-not (Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $signer.SID.Value})){Add-LocalGroupMember -Group $users.Name -Member $signer}
  if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $signer.SID.Value}){throw 'Signer unexpectedly administrator'}
  $a=$app.SID.Value;$s=$signer.SID.Value
  $phase='create-protected-directories';Write-Host ('Deployment phase: '+$phase)
  New-Directory $root @(@($a,$s,$ApplicationSID)|Select-Object -Unique) @();$madeRoot=$true;Require-TrustedPath $root
  New-Directory $bin @($a,$s) @();New-Directory $bridge @($a,$s) @()
  New-Directory $appWork @() @($a);New-Directory $work @() @($s)
  $phase='copy-pinned-binaries';Write-Host ('Deployment phase: '+$phase)
  foreach($n in @('Setup.exe','Launch-Fk1-Hyper.exe')){Copy-Item -LiteralPath (Join-Path $payload $n) -Destination (Join-Path $root $n);Pin (Join-Path $root $n) $n;Set-TrustedFileOwner (Join-Path $root $n)}
  foreach($n in @('hypervelocity.exe','hvflushservice.exe','hvstagebarrier.exe','eva-signerd.exe')){Copy-Item -LiteralPath (Join-Path $payload $n) -Destination (Join-Path $bin $n);Pin (Join-Path $bin $n) $n;Set-TrustedFileOwner (Join-Path $bin $n)}
  $bridgeExe=Join-Path $bridge 'hvsignerbridge.exe';Copy-Item -LiteralPath (Join-Path $payload 'hvsignerbridge.exe') -Destination $bridgeExe;Pin $bridgeExe 'hvsignerbridge.exe';Set-TrustedFileOwner $bridgeExe
  $phase='register-broker';Write-Host ('Deployment phase: '+$phase)
  $command=(Q (Join-Path $bin 'hvflushservice.exe'))+' '+$service+' '+$guid+' '+$a+' '+$s
  New-Service -Name $service -BinaryPathName $command -StartupType Manual -DisplayName 'Eva-Galaxy Fk1-Hyper durability'|Out-Null;$createdService=$true
  $svc=Get-CimInstance Win32_Service -Filter ("Name='"+$service+"'")
  if($svc.StartName -ne 'LocalSystem' -or $svc.PathName -cne $command){throw 'Unexpected service identity/configuration'}
  Start-Service -Name $service;(Get-Service -Name $service).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
  $engine=Join-Path $bin 'hypervelocity.exe';$signerExe=Join-Path $bin 'eva-signerd.exe'
  $phase='create-identity';Write-Host ('Deployment phase: '+$phase)
  $private=Join-Path $work 'identity';$audit=Join-Path $private 'audit';$prefix=Join-Path $private 'identity';$unlock=$prefix+'.unlock'
  $null=Invoke-Signer $engine ('init-credential-dir -dir '+(Q $private)) $work
  $null=Invoke-Signer $engine ('init-credential-dir -dir '+(Q $audit)) $work
  $fingerprints=(Invoke-Signer $signerExe ('hv-keygen -name '+(Q $prefix)+' -unlock-key '+(Q $unlock)+' -new-unlock') $work).Trim()
  if($fingerprints -notmatch '\AEd25519 SHA-256 [0-9a-f]{64}\r?\nML-DSA-65 SHA-256 [0-9a-f]{64}\z'){throw 'Unexpected generated public fingerprints'}
  # Export only the public identity under its owning account over stdout.
  # The elevated controller never follows paths in the writable signer directory.
  $phase='export-public-identity';Write-Host ('Deployment phase: '+$phase)
  $exportScript=Join-Path $root 'Export-Public.ps1'
  Write-Text $exportScript 'param([string]$From);$ErrorActionPreference="Stop";$item=Get-Item -LiteralPath $From;if($item.Length -gt 8192 -or $item.Length -lt 1 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Invalid public identity file"};[Convert]::ToBase64String([IO.File]::ReadAllBytes($From))'
  Require-TrustedPath $exportScript
  $ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
  $encoded=(Invoke-Signer $ps ('-NoProfile -NonInteractive -File '+(Q $exportScript)+' '+(Q ($prefix+'.pub'))) $work).Trim()
  if($encoded.Length -gt 10924 -or $encoded -notmatch '\A[A-Za-z0-9+/]+={0,2}\z'){throw 'Invalid public export encoding'}
  $publicBytes=[Convert]::FromBase64String($encoded)
  if($publicBytes.Length -lt 1 -or $publicBytes.Length -gt 8192){throw 'Invalid public export length'}
  $public=Join-Path $root 'identity.pub'
  if(Test-Path -LiteralPath $public){throw 'Existing public identity refused'}
  [IO.File]::WriteAllBytes($public,$publicBytes);Set-TrustedFileOwner $public
  $exportedFingerprints=(Invoke-Signer $engine ('fingerprint -pub '+(Q $public)) $work).Trim()
  if(($exportedFingerprints -replace '\r\n',"`n") -cne ($fingerprints -replace '\r\n',"`n")){throw 'Public fingerprint mismatch'}
  $publicHash=(Get-FileHash -LiteralPath $public).Hash
  Write-Text (Join-Path $root 'app.sid') $a;Write-Text (Join-Path $root 'signer.sid') $s
  $cfg=[ordered]@{instance='fk1hyper-managed';app_sid=$a;signer_sid=$s;binary=$signerExe;key=$prefix+'.key';unlock=$unlock;audit=$audit}
  Write-Text (Join-Path $bridge 'hvsignerbridge.json') ($cfg|ConvertTo-Json -Compress)
  Require-TrustedPath (Join-Path $bridge 'hvsignerbridge.json')
  # Run unchanged native installer in its existing noninteractive install mode.
  # This is a new privileged use of its installer core in a trusted root only.
  $phase='install-bundled-desktop';Write-Host ('Deployment phase: '+$phase)
  Invoke-Checked (Join-Path $root 'Setup.exe') @('--test-install',(Q $installed)) $root
  Invoke-Checked (Join-Path $root 'Setup.exe') @('--test-verify',(Q $installed)) $root
  # The verified installer creates this fresh tree under the protected root.
  # Normalise only its own directory/file owners, top-down, rejecting reparse
  # points and untrusted write ACLs before changing any owner.
  $phase='normalise-installed-ownership';Write-Host ('Deployment phase: '+$phase)
  $pending=New-Object 'System.Collections.Generic.Queue[string]'
  $pending.Enqueue($installed)
  while($pending.Count -gt 0){
    $dir=$pending.Dequeue()
    Require-TrustedPath (Split-Path -Parent $dir)
    $item=Get-Item -LiteralPath $dir -Force
    if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Unexpected installed directory'}
    $acl=Get-Acl -LiteralPath $dir
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
      if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) -and (([int64]$ace.FileSystemRights -band 0x000D0156) -ne 0)){throw 'Untrusted installed directory write access'}
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $dir -AclObject $acl
    Require-TrustedPath $dir
    foreach($child in Get-ChildItem -LiteralPath $dir -Force){
      if(($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse installed entry refused'}
      if($child.PSIsContainer){$pending.Enqueue($child.FullName)}else{Set-TrustedFileOwner $child.FullName}
    }
  }
  Require-TrustedPath (Join-Path $installed 'EVA-HYPERVELOCITY\EVA-HYPERVELOCITY.exe')
  # Candidate persistence: a standard-user S4U task, no password in task or
  # command line, no network credential, no elevation. Native S4U qualification
  # (including startup ordering, logon rights, reboots) is still required.
  $phase='register-signer-task';Write-Host ('Deployment phase: '+$phase)
  $principal=New-ScheduledTaskPrincipal -UserId ([Environment]::MachineName+'\'+$accountName) -LogonType S4U -RunLevel Limited
  $trigger=New-ScheduledTaskTrigger -AtStartup
  $taskAction=New-ScheduledTaskAction -Execute $bridgeExe -Argument '--serve' -WorkingDirectory $work
  $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  $registered=Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $taskAction -Trigger $trigger -Settings $settings -Principal $principal -Description 'Eva-Galaxy Fk1-Hyper isolated signer'
  $createdTask=$true
  if($registered.Principal.LogonType -ne 'S4U' -or $registered.Principal.RunLevel -ne 'Limited' -or @($registered.Actions).Count -ne 1 -or $registered.Actions[0].Execute -cne $bridgeExe -or $registered.Actions[0].Arguments -cne '--serve' -or $registered.Actions[0].WorkingDirectory -cne $work){throw 'Task registration mismatch'}
  $principalText=[string]$registered.Principal.UserId
  if($principalText -match '^S-1-'){$actualSID=[Security.Principal.SecurityIdentifier]::new($principalText).Value}else{$actualSID=[Security.Principal.NTAccount]::new($principalText).Translate([Security.Principal.SecurityIdentifier]).Value}
  if($actualSID -cne $s){throw 'Scheduled task principal SID mismatch'}
  Write-Text (Join-Path $root 'lifecycle.json') (([ordered]@{root=$root;service=$service;command=$command;task=$task;taskPrincipal=$registered.Principal.UserId;signerAccount=$accountName;appSID=$a;signerSID=$s;publicSHA256=$publicHash})|ConvertTo-Json -Compress)
  $phase='start-persistent-components';Write-Host ('Deployment phase: '+$phase)
  Set-Service -Name $service -StartupType Automatic
  Start-ScheduledTask -TaskName $task -TaskPath '\'
  $deadline=[DateTime]::UtcNow.AddSeconds(30)
  do {
    $taskState=(Get-ScheduledTask -TaskName $task -TaskPath '\').State
    $serviceState=(Get-Service -Name $service).Status
    if($taskState -eq 'Running' -and $serviceState -eq 'Running'){break}
    Start-Sleep -Milliseconds 500
  } while([DateTime]::UtcNow -lt $deadline)
  if($taskState -ne 'Running' -or $serviceState -ne 'Running'){throw 'Broker or signer startup not running'}
  foreach($n in @('lifecycle.json','app.sid','signer.sid','identity.pub')){Require-TrustedPath (Join-Path $root $n)}
  $phase='commit-deployment';Write-Host ('Deployment phase: '+$phase)
  Write-Text $complete 'FK1-HYPER-DEPLOYMENT-COMPLETE-v1'
  Require-TrustedPath $complete
  # The marker is not an acceptance verdict. When the installer created the application account,
  # use its password only in memory to verify the actual non-elevated launcher before making a shortcut.
  if($appCreated){
    $phase='application-preflight';Write-Host ('Deployment phase: '+$phase)
    $savedName=$accountName;$savedPassword=$password
    try{$accountName=$app.Name;$password=$appPassword;$null=Invoke-Signer (Join-Path $root 'Launch-Fk1-Hyper.exe') '--preflight' $appWork}finally{$accountName=$savedName;$password=$savedPassword}
  }
  $phase='record-launch-target';Write-Host ('Deployment phase: '+$phase)
  # The original user can read only this public launch record and public application
  # files. Private app-work and signer-work have independently protected ACLs.
  $launchName='direct'
  if($appCreated){$launchName=[Environment]::MachineName+'\'+$app.Name}
  Write-Text (Join-Path $root 'launch-account.txt') $launchName
  Write-Host 'Installation controller completed.'
  if($appCreated){Write-Host 'The application uses the separate standard account and the password chosen during setup.'}
  Write-Host 'Native end-to-end and restart acceptance remain separate.'
}catch{
  Write-Warning ('Provisioning stopped in phase '+$phase+': '+$_.Exception.Message)
  if($madeRoot -and (Test-Path -LiteralPath $complete)){try{Require-TrustedPath $complete;Remove-Item -LiteralPath $complete -ErrorAction Stop}catch{Write-Warning 'Completion marker cleanup requires administrator inspection'}}
  if($createdTask){try{Stop-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false}catch{Write-Warning 'Task cleanup requires administrator inspection'}}
  if($createdService){try{Stop-Service -Name $service -ErrorAction SilentlyContinue;$svc=Get-CimInstance Win32_Service -Filter ("Name='"+$service+"'");if($svc){$r=Invoke-CimMethod -InputObject $svc -MethodName Delete;if($r.ReturnValue -ne 0){throw 'Service deletion failed'}}}catch{Write-Warning 'Service cleanup requires administrator inspection'}}
  # Never delete possibly generated credentials or their owning account.
  if($appCreated){Write-Warning "Application account $($app.Name) retained for inspection"}
  if($createdAccount){Write-Warning "Signer account $accountName retained for inspection; do not delete data blindly"}
  if($madeRoot){Write-Warning "Partial root retained: $root"}
  throw
}finally{if($null -ne $password){$password.Dispose()};if($null -ne $appPassword){$appPassword.Dispose()}}
