# SPDX-License-Identifier: Apache-2.0
# A disposable GitHub-hosted VM only. Never run this harness on a personal host.
param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'GitHub-hosted Windows runner required'}
$evidencePath=[IO.Path]::GetFullPath($Evidence)
New-Item -ItemType Directory -Force $evidencePath | Out-Null
$root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Eva-Galaxy Fk1-Hyper'
$svc='EvaFk1HyperManagedCandidate'
$task='EvaFk1HyperSignerCandidate'
$setup=Join-Path ([IO.Path]::GetFullPath($Package)) 'Eva-Galaxy-Fk1-Hyper-1.0-Managed-Setup-CANDIDATE.exe'
$installerDir=Split-Path -Parent $setup
$report=[ordered]@{source_commit='bab4f4864618d75e7779b2e6a1f13f0f244570e2';build_run=51393302433;runner=$env:ImageOS;scope='exact outer managed installer, approved elevated operation on disposable runner; not manual UAC/desktop acceptance or physical reboot';installer_sha256=(Get-FileHash $setup).Hash.ToLowerInvariant();checks=[ordered]@{};certificates=@();blocked=@('independent security review','physical hosts and power-loss','redistribution entitlement','manual UAC and complete graphical installer interaction')}
function Save-Report {
  $report | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $evidencePath 'windows-deployment.json') -Encoding utf8
}
function Require([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Pass([string]$Name){$report.checks[$Name]='PASS';Save-Report;Write-Host "PASS: $Name"}
function Sig([string]$p,[string]$n){
  $s=Get-AuthenticodeSignature -LiteralPath $p
  $report.certificates+=@([ordered]@{file=$n;sha256=(Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant();status=[string]$s.Status;subject=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null};thumbprint=if($s.SignerCertificate){$s.SignerCertificate.Thumbprint}else{$null};timestamped=[bool]$s.TimeStamperCertificate})
}
function Get-Phase {
  # Only phase labels from the protected staging logs; never upload credentials, keys, or raw logs.
  $stages=@(Get-ChildItem -LiteralPath (Split-Path -Parent $root) -Directory -Filter 'FK1Setup-*' -ErrorAction SilentlyContinue | Sort-Object CreationTimeUtc -Descending)
  foreach($st in $stages){
    $log=Join-Path $st.FullName 'installation.log'
    if(Test-Path -LiteralPath $log){
      $phase=@([regex]::Matches([IO.File]::ReadAllText($log),'Deployment phase: ([a-z-]+)') | ForEach-Object {$_.Groups[1].Value})
      if($phase.Count){return ($phase -join ', ')}
    }
  }
  return 'no protected deployment phase recorded'
}
function Operate([string]$Action,[string]$Sid){
  # This is the same elevated GUI child that the outer Install/Remove buttons
  # launch after consent. Runner is already elevated; no UAC policy is altered.
  $p=Start-Process -FilePath $setup -ArgumentList @('--approved-operation',$Action,$Sid) -PassThru
  try{
    if(-not $p.WaitForExit(480000)){
      throw ("$Action timed out in elevated GUI operation; "+(Get-Phase))
    }
    if($p.ExitCode -ne 0){throw ("$Action failed (exit "+$p.ExitCode+"); "+(Get-Phase))}
  }finally{if(-not $p.HasExited){$p.Kill();$null=$p.WaitForExit(10000)};$p.Dispose()}
}
function Start-Ordinary([string]$File,[string[]]$Arguments,[string]$Working){
  $si=New-Object Diagnostics.ProcessStartInfo
  $si.FileName=$File;$si.Arguments=($Arguments -join ' ');$si.WorkingDirectory=$Working
  $si.UseShellExecute=$false;$si.UserName=$app.Name;$si.Domain=[Environment]::MachineName
  $si.Password=$pass;$si.LoadUserProfile=$true
  $si.EnvironmentVariables['TEMP']=$Working;$si.EnvironmentVariables['TMP']=$Working
  $p=New-Object Diagnostics.Process;$p.StartInfo=$si
  if(-not $p.Start()){throw 'Ordinary process creation failed'};return $p
}
function Wait-Ordinary([string]$File,[string[]]$Arguments,[string]$Working,[bool]$ExpectSuccess){
  $p=Start-Ordinary $File $Arguments $Working
  try{
    Require ($p.WaitForExit(210000)) 'Ordinary-user process timed out'
    Require (($p.ExitCode -eq 0) -eq $ExpectSuccess) ("Unexpected ordinary-user exit: "+$p.ExitCode)
  }finally{if(-not $p.HasExited){$p.Kill()};$p.Dispose()}
}
$pass=$null;$app=$null;$installed=$false;$retired=$false
try {
  Sig $setup 'outer managed Setup.exe'
  Sig (Join-Path $installerDir 'Launch-Fk1-Hyper.exe') 'managed launcher'
  Sig (Join-Path $installerDir 'desktop-only\Setup.exe') 'inner desktop Setup.exe'
  $report.checks['trusted_code_signing']=if(@($report.certificates|Where-Object status -ne 'Valid').Count){'OPEN: one or more exact installer executables lack a valid signature'}else{'Authenticode Valid on inspected installers; publisher and timestamp policy review required'}
  Save-Report
  $who=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
  Require ($who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'VM administrator required'
  Require (-not (Test-Path -LiteralPath $root)) 'Existing deployment refused'
  Require (-not (Get-Service $svc -ErrorAction SilentlyContinue)) 'Existing service refused'
  Require (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) 'Existing task refused'
  $pass=ConvertTo-SecureString ('Aa1!'+[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')) -AsPlainText -Force
  $name='fkt'+[guid]::NewGuid().ToString('N').Substring(0,12)
  $app=New-LocalUser -Name $name -Password $pass -Description 'Disposable FK1 Actions test account'
  $users=Get-LocalGroup -SID 'S-1-5-32-545';$admins=Get-LocalGroup -SID 'S-1-5-32-544'
  if(-not (Get-LocalGroupMember $users.Name | Where-Object SID -eq $app.SID)){Add-LocalGroupMember $users.Name -Member $app}
  Require (-not (Get-LocalGroupMember $admins.Name | Where-Object SID -eq $app.SID)) 'Application account administrator'
  $sid=$app.SID.Value
  Pass 'ordinary_test_account'
  Operate 'Install' $sid
  $installed=$true
  Require (Test-Path -LiteralPath (Join-Path $root 'deployment.complete')) 'Completion marker absent'
  $record=Get-Content -Raw -LiteralPath (Join-Path $root 'lifecycle.json') | ConvertFrom-Json
  Require ($record.appSID -ceq $sid -and $record.signerSID -cne $sid) 'Distinct application and signer SIDs required'
  $signer=Get-LocalUser -SID $record.signerSID
  Require ($signer.Enabled -and -not (Get-LocalGroupMember $admins.Name | Where-Object SID -eq $signer.SID)) 'Signer must be nonadministrator'
  $s=Get-CimInstance Win32_Service -Filter "Name='$svc'"
  $t=Get-ScheduledTask -TaskName $task
  Require ($s.State -eq 'Running' -and $s.StartName -eq 'LocalSystem' -and $s.StartMode -eq 'Auto') 'Broker not running as persistent System service'
  Require ($t.State -eq 'Running' -and $t.Principal.LogonType -eq 'S4U' -and $t.Principal.RunLevel -eq 'Limited') 'Signer task not running under limited S4U'
  Pass 'actual_privileged_deployment_and_distinct_signer'
  $launch=Join-Path $root 'Launch-Fk1-Hyper.exe'
  $work=Join-Path $root 'app-work'
  Wait-Ordinary $launch @('--preflight') $work $true
  Pass 'ordinary_user_broker_signer_and_package_preflight'
  # Re-read exact deployed native binaries and signature status, not vendor claims.
  foreach($f in Get-ChildItem -LiteralPath (Join-Path $root 'bin') -Filter '*.exe' -File){Sig $f.FullName ('bin/'+$f.Name)}
  Sig (Join-Path $root 'bridge\hvsignerbridge.exe') 'bridge/hvsignerbridge.exe'
  Sig (Join-Path $root 'installed\EVA-HYPERVELOCITY\EVA-HYPERVELOCITY.exe') 'installed desktop'
  Save-Report
  $ordinary=Start-Ordinary $launch @() $work
  try{
    Require ($ordinary.WaitForExit(210000) -and $ordinary.ExitCode -eq 0) 'Ordinary-user desktop launcher failed'
    $deadline=[DateTime]::UtcNow.AddSeconds(40);$found=$null
    do{
      foreach($candidate in Get-CimInstance Win32_Process -Filter "Name='EVA-HYPERVELOCITY.exe'"){
        if($candidate.ExecutablePath -ieq (Join-Path $root 'installed\EVA-HYPERVELOCITY\EVA-HYPERVELOCITY.exe')){
          $owner=Invoke-CimMethod -InputObject $candidate -MethodName GetOwnerSid
          if($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $sid){$found=$candidate;break}
        }
      }
      if($found){break};Start-Sleep -Seconds 1
    }while([DateTime]::UtcNow -lt $deadline)
    Require ([bool]$found) 'No exact desktop process under ordinary SID'
    Pass 'first_launch_process_under_ordinary_sid'
    # Process evidence does not prove a rendered interactive window.
    $report.checks['interactive_GUI']='NOT CLAIMED: managed first-launch process verified; interactive desktop/UAC still requires separate acceptance'
    Save-Report
  }finally{
    if(-not $ordinary.HasExited){$ordinary.Kill()};$ordinary.Dispose()
    # Close only exact candidate processes belonging to the disposable test account.
    foreach($p in Get-CimInstance Win32_Process -Filter "Name='EVA-HYPERVELOCITY.exe'"){
      if($p.ExecutablePath -ieq (Join-Path $root 'installed\EVA-HYPERVELOCITY\EVA-HYPERVELOCITY.exe')){
        $owner=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
        if($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $sid){Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue}
      }
    }
  }
  Operate 'Retire' $sid
  $retired=$true
  Require (-not (Test-Path -LiteralPath (Join-Path $root 'deployment.complete'))) 'Completion marker retained'
  Require (-not (Get-Service $svc -ErrorAction SilentlyContinue)) 'Service retained'
  Require (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) 'Task retained'
  Require (Test-Path -LiteralPath (Join-Path $root 'identity.pub')) 'Public identity unexpectedly deleted'
  Wait-Ordinary $launch @('--preflight') $work $false
  Pass 'retirement_preserves_identity_and_refuses_launch'
  $report.checks['trusted_code_signing']=if(@($report.certificates|Where-Object status -ne 'Valid').Count){'OPEN: one or more exact executables lack a valid signature'}else{'Authenticode Valid on inspected objects; publisher and timestamp policy review required'}
  $report.result='PASS: scoped hosted managed lifecycle; external gates remain open'
}catch{
  $report.result='FAIL: managed lifecycle not accepted'
  $report.error=$_.Exception.Message
  $report.last_deployment_phases=Get-Phase
  Save-Report
  throw
}finally{
  if($installed -and -not $retired -and $app){try{Operate 'Retire' $app.SID.Value}catch{Write-Warning 'Retirement not verified; disposable VM will be discarded'}}
  if($pass){$pass.Dispose()}
  Save-Report
}
