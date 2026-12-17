# HyperX Help for Windows: the notification-area app where people ask IT for help and read the answers. HX HELP 1.0.0
#
# Installed by the HyperX RMM agent as "C:\Program Files\HyperX RMM\Help\HyperXHelp.ps1" and started at every sign-in
# (scheduled task "HyperX Help", group Users, no elevation), only while an administrator has turned the app on. It runs
# as the signed-in person and needs no rights: a request is written to C:\ProgramData\HyperXHelp\outbox, where people
# may add files but cannot list or read anyone else's. The agent (SYSTEM) sends it to HyperX RMM within a minute and
# names the account from the file's owner. Answers come back to status\<SID>.json, readable by that account alone.
# Nothing here changes the computer.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$script:root=Join-Path $env:ProgramData 'HyperXHelp'
$script:sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$script:self=$PSCommandPath
$script:selfStamp=(Get-Item -LiteralPath $PSCommandPath).LastWriteTimeUtc
$mutex=New-Object Threading.Mutex($false,'Local\HyperXHelpTray')
if(-not $mutex.WaitOne(0)){exit 0}

function Read-HxJson([string]$path){try{return ([IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)|ConvertFrom-Json)}catch{return $null}}
function Get-HxCfg{$c=Read-HxJson (Join-Path $script:root 'settings.json');if($null -eq $c -or $c.enabled -ne $true){return $null};return $c}
function Get-HxMine{$m=Read-HxJson (Join-Path $script:root ('status\'+$script:sid+'.json'));if($null -eq $m){return @()};return @($m.requests|Where-Object{$null -ne $_})}
function Get-HxTitle($c){$n=([string]$c.company).Trim();if($n){return "$n IT support"};return 'IT support'}
function Write-HxDrop($obj,[string]$prefix){
    $out=Join-Path $script:root 'outbox'
    $json=$obj|ConvertTo-Json -Depth 6 -Compress
    $tmp=Join-Path $out ('.new-'+[guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($tmp,$json,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::Move($tmp,(Join-Path $out ($prefix+[guid]::NewGuid().ToString('N')+'.json')))
}
function Request-HxRefresh{try{Write-HxDrop @{refresh=$true} 'refresh-'}catch{}}
function Get-HxDevice{
    $d=[ordered]@{Computer=$env:COMPUTERNAME;User=[Security.Principal.WindowsIdentity]::GetCurrent().Name}
    try{$os=Get-CimInstance Win32_OperatingSystem;$d['Windows']=([string]$os.Caption).Trim()+' ('+[string]$os.BuildNumber+')';$d['Up since']=$os.LastBootUpTime.ToString('g')}catch{}
    try{$d['Addresses']=(@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop|Where-Object{$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'}|ForEach-Object{$_.IPAddress}) -join ', ')}catch{}
    return $d
}
function New-HxIcon{
    $bmp=New-Object Drawing.Bitmap 32,32;$g=[Drawing.Graphics]::FromImage($bmp);$g.SmoothingMode='AntiAlias'
    $g.FillEllipse((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255,29,79,143))),1,1,30,30)
    $f=New-Object Drawing.Font('Segoe UI',17,[Drawing.FontStyle]::Bold,[Drawing.GraphicsUnit]::Pixel)
    $fmt=New-Object Drawing.StringFormat;$fmt.Alignment='Center';$fmt.LineAlignment='Center'
    $g.DrawString('?',$f,[Drawing.Brushes]::White,(New-Object Drawing.RectangleF(0,1,32,32)),$fmt);$g.Dispose()
    return [Drawing.Icon]::FromHandle($bmp.GetHicon())
}
# The whole screen (every monitor), at most 1600 pixels wide, as JPEG under 650 KB; $null when it cannot be taken.
function Get-HxScreenshot{
    try{
        $v=[Windows.Forms.SystemInformation]::VirtualScreen
        $full=New-Object Drawing.Bitmap $v.Width,$v.Height;$g=[Drawing.Graphics]::FromImage($full);$g.CopyFromScreen($v.Left,$v.Top,0,0,$full.Size);$g.Dispose()
        $codec=[Drawing.Imaging.ImageCodecInfo]::GetImageEncoders()|Where-Object{$_.MimeType -eq 'image/jpeg'}
        foreach($step in @(@(1600,70),@(1280,60),@(1024,50))){
            $w=[Math]::Min($step[0],$full.Width);$h=[int]($full.Height*$w/$full.Width)
            $small=New-Object Drawing.Bitmap $w,$h;$g=[Drawing.Graphics]::FromImage($small);$g.InterpolationMode='HighQualityBicubic';$g.DrawImage($full,0,0,$w,$h);$g.Dispose()
            $p=New-Object Drawing.Imaging.EncoderParameters 1;$p.Param[0]=New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality,[long]$step[1])
            $ms=New-Object IO.MemoryStream;$small.Save($ms,$codec,$p);$bytes=$ms.ToArray();$ms.Dispose()
            if($bytes.Length -le 665600){$full.Dispose();return @{bytes=$bytes;image=$small}}
            $small.Dispose()
        }
        $full.Dispose()
    }catch{}
    return $null
}
function New-HxLabel([string]$text,[int]$x,[int]$y,[int]$w){$l=New-Object Windows.Forms.Label;$l.Text=$text;$l.Left=$x;$l.Top=$y;$l.Width=$w;$l.AutoSize=$false;$l.Height=18;return $l}

function Show-HxRequest{
    $c=Get-HxCfg;if($null -eq $c){return}
    $shot=$null;if($c.screenshots -ne $false){$shot=Get-HxScreenshot}
    $f=New-Object Windows.Forms.Form;$f.Text=(Get-HxTitle $c)+': request help';$f.Width=560;$f.Height=$(if($shot){720}else{500});$f.StartPosition='CenterScreen';$f.FormBorderStyle='FixedDialog';$f.MaximizeBox=$false;$f.Font=New-Object Drawing.Font('Segoe UI',9);$f.TopMost=$true
    $f.Controls.Add((New-HxLabel 'What is wrong? (a few words)' 14 12 520))
    $subject=New-Object Windows.Forms.TextBox;$subject.Left=14;$subject.Top=32;$subject.Width=516;$subject.MaxLength=120;$f.Controls.Add($subject)
    $f.Controls.Add((New-HxLabel 'Describe the problem: what you were doing, any error message' 14 62 520))
    $msg=New-Object Windows.Forms.TextBox;$msg.Left=14;$msg.Top=82;$msg.Width=516;$msg.Height=130;$msg.Multiline=$true;$msg.ScrollBars='Vertical';$msg.MaxLength=4000;$f.Controls.Add($msg)
    $f.Controls.Add((New-HxLabel 'How urgent is it?' 14 222 250))
    $urg=New-Object Windows.Forms.ComboBox;$urg.DropDownStyle='DropDownList';$urg.Left=14;$urg.Top=242;$urg.Width=250
    [void]$urg.Items.AddRange(@('Normal','Low: whenever you have time','High: I cannot work'));$urg.SelectedIndex=0;$f.Controls.Add($urg)
    $f.Controls.Add((New-HxLabel 'Phone (optional)' 14 276 250));$f.Controls.Add((New-HxLabel 'E-mail (optional)' 280 276 250))
    $phone=New-Object Windows.Forms.TextBox;$phone.Left=14;$phone.Top=296;$phone.Width=250;$phone.MaxLength=40;$f.Controls.Add($phone)
    $mail=New-Object Windows.Forms.TextBox;$mail.Left=280;$mail.Top=296;$mail.Width=250;$mail.MaxLength=120;$f.Controls.Add($mail)
    $top=332;$include=$null
    if($shot){
        $include=New-Object Windows.Forms.CheckBox;$include.Text='Include this picture of my screen (close anything private first)';$include.Left=14;$include.Top=$top;$include.Width=516;$include.Checked=$true;$f.Controls.Add($include)
        $pic=New-Object Windows.Forms.PictureBox;$pic.Left=14;$pic.Top=$top+26;$pic.Width=516;$pic.Height=220;$pic.SizeMode='Zoom';$pic.Image=$shot.image;$pic.BorderStyle='FixedSingle';$f.Controls.Add($pic)
        $top+=256
    }
    $status=New-HxLabel '' 14 ($top+8) 300;$status.ForeColor=[Drawing.Color]::Firebrick;$f.Controls.Add($status)
    $send=New-Object Windows.Forms.Button;$send.Text='Send';$send.Left=360;$send.Top=$top+4;$send.Width=80;$f.Controls.Add($send);$f.AcceptButton=$null
    $cancel=New-Object Windows.Forms.Button;$cancel.Text='Cancel';$cancel.Left=450;$cancel.Top=$top+4;$cancel.Width=80;$cancel.DialogResult='Cancel';$f.Controls.Add($cancel);$f.CancelButton=$cancel
    $send.Add_Click({
        if(-not $subject.Text.Trim()){$status.Text='Please say in a few words what is wrong.';return}
        $u=@('normal','low','high')[$urg.SelectedIndex]
        $r=@{subject=$subject.Text.Trim();message=$msg.Text.Trim();urgency=$u;contact=@{};session=[string]$env:SESSIONNAME;created=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}
        if($phone.Text.Trim()){$r.contact.phone=$phone.Text.Trim()};if($mail.Text.Trim()){$r.contact.email=$mail.Text.Trim()}
        if($include -and $include.Checked){$r.screenshot=@{type='jpeg';data=[Convert]::ToBase64String($shot.bytes)}}
        try{Write-HxDrop $r '';$f.DialogResult='OK';$f.Close()}catch{$status.Text='The request could not be saved. Please call IT support.'}
    })   # runs while ShowDialog below is on the stack, so this function's variables are in reach
    $result=$f.ShowDialog();$f.Dispose();if($shot){$shot.image.Dispose()}
    if($result -eq 'OK'){$script:tray.ShowBalloonTip(8000,(Get-HxTitle $c),'Your request is on its way. IT support will see it within a minute. Answers appear under My requests.','Info')}
}

function Show-HxPortal{
    $c=Get-HxCfg;if($null -eq $c){return}
    if($script:portal -and -not $script:portal.IsDisposed){$script:portal.Activate();return}
    Request-HxRefresh
    $f=New-Object Windows.Forms.Form;$f.Text=(Get-HxTitle $c);$f.Width=760;$f.Height=600;$f.StartPosition='CenterScreen';$f.Font=New-Object Drawing.Font('Segoe UI',9);$f.Icon=$script:icon
    $head=New-Object Windows.Forms.Label;$head.Text=(Get-HxTitle $c);$head.Font=New-Object Drawing.Font('Segoe UI',14,[Drawing.FontStyle]::Bold);$head.Left=14;$head.Top=10;$head.Width=720;$head.Height=30;$f.Controls.Add($head)
    $welcome=New-HxLabel ([string]$c.welcome) 14 42 720;$f.Controls.Add($welcome)
    $contact=@();foreach($k in @(@('phone','Phone'),@('email','E-mail'),@('hours','Hours'))){if([string]$c.($k[0])){$contact+=$k[1]+': '+[string]$c.($k[0])}}
    $f.Controls.Add((New-HxLabel ($contact -join '    ') 14 62 720))
    # The portal stays open after this function returns: its event handlers use $script: variables only.
    $script:portalUrl=if(([string]$c.url) -match '^https://[^\s"<>]+$'){[string]$c.url}else{''}
    if($script:portalUrl){$link=New-Object Windows.Forms.LinkLabel;$link.Text=$script:portalUrl;$link.Left=14;$link.Top=82;$link.Width=720;$link.Add_LinkClicked({Start-Process $script:portalUrl});$f.Controls.Add($link)}
    $ask=New-Object Windows.Forms.Button;$ask.Text='Request help...';$ask.Left=14;$ask.Top=108;$ask.Width=140;$ask.Height=30;$ask.Add_Click({Show-HxRequest;Update-HxPortal});$f.Controls.Add($ask)
    $refresh=New-Object Windows.Forms.Button;$refresh.Text='Check for answers';$refresh.Left=164;$refresh.Top=108;$refresh.Width=140;$refresh.Height=30;$refresh.Add_Click({Request-HxRefresh;$script:portalNote.Text='Asked for new answers. They arrive within a minute or two.'});$f.Controls.Add($refresh)
    $script:portalNote=New-HxLabel '' 314 116 420;$f.Controls.Add($script:portalNote)
    $f.Controls.Add((New-HxLabel 'My requests' 14 148 300))
    $list=New-Object Windows.Forms.ListView;$list.View='Details';$list.FullRowSelect=$true;$list.HideSelection=$false;$list.Left=14;$list.Top=168;$list.Width=716;$list.Height=150
    [void]$list.Columns.Add('Sent',130);[void]$list.Columns.Add('Request',420);[void]$list.Columns.Add('State',140);$f.Controls.Add($list)
    $script:portalDetail=$detail=New-Object Windows.Forms.TextBox;$detail.Multiline=$true;$detail.ReadOnly=$true;$detail.ScrollBars='Vertical';$detail.Left=14;$detail.Top=326;$detail.Width=716;$detail.Height=130;$f.Controls.Add($detail)
    $f.Controls.Add((New-HxLabel 'This computer' 14 464 300))
    $dev=Get-HxDevice;$script:portalInfo=$info=($dev.GetEnumerator()|ForEach-Object{$_.Key+': '+$_.Value}) -join "`r`n"
    $box=New-Object Windows.Forms.TextBox;$box.Multiline=$true;$box.ReadOnly=$true;$box.Left=14;$box.Top=484;$box.Width=600;$box.Height=70;$box.Text=$info;$f.Controls.Add($box)
    $copy=New-Object Windows.Forms.Button;$copy.Text='Copy';$copy.Left=624;$copy.Top=484;$copy.Width=106;$copy.Add_Click({[Windows.Forms.Clipboard]::SetText($script:portalInfo)});$f.Controls.Add($copy)
    $list.Add_SelectedIndexChanged({
        $list=$script:portalList;$detail=$script:portalDetail
        if($list.SelectedItems.Count -ne 1 -or $null -eq $list.SelectedItems[0].Tag){$detail.Text='';return}
        $q=$list.SelectedItems[0].Tag;$lines=@([string]$q.subject,'')
        $replies=@($q.replies|Where-Object{$null -ne $_})
        if(-not $replies.Count){$lines+='No answer yet.'}
        foreach($m in $replies){$lines+=([DateTimeOffset]::FromUnixTimeSeconds([long]$m.at).LocalDateTime.ToString('g')+'  '+[string]$m.by+':');$lines+=([string]$m.text -split "`n");$lines+=''}
        $detail.Text=($lines -join "`r`n")
    })
    $script:portal=$f;$script:portalList=$list
    Update-HxPortal
    $f.Show()
}
function Update-HxPortal{
    if(-not $script:portal -or $script:portal.IsDisposed){return}
    $list=$script:portalList;$keep=if($list.SelectedItems.Count -eq 1 -and $list.SelectedItems[0].Tag){[string]$list.SelectedItems[0].Tag.id}else{''}
    $list.BeginUpdate();$list.Items.Clear()
    foreach($q in Get-HxMine){
        $it=New-Object Windows.Forms.ListViewItem([DateTimeOffset]::FromUnixTimeSeconds([long]$q.created).LocalDateTime.ToString('g'))
        [void]$it.SubItems.Add([string]$q.subject);[void]$it.SubItems.Add([string]$q.state_label+$(if(@($q.replies).Count){'  ('+@($q.replies).Count+' answer'+$(if(@($q.replies).Count -ne 1){'s'})+')'}));$it.Tag=$q
        [void]$list.Items.Add($it);if([string]$q.id -eq $keep){$it.Selected=$true}
    }
    if(-not $list.Items.Count){$it=New-Object Windows.Forms.ListViewItem('');[void]$it.SubItems.Add('You have not sent a request from this computer yet.');[void]$list.Items.Add($it)}
    $list.EndUpdate()
}

# HX HELP 1.0.0: a remote PowerShell session waits for this person's Allow when the policy asks for consent
# (hxremote-session consent windows-terminal on). The agent writes the question to status\consent-<SID>.json, which only
# this account can read; the answer goes back as a file this account owns. No answer before the deadline refuses.
$script:consentPath=Join-Path $script:root ('status\consent-'+$script:sid+'.json');$script:consentSeen=''
function Show-HxConsent($q){
    $left=[int]([long]$q.expires-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds());if($left -le 1){return}
    $f=New-Object Windows.Forms.Form;$f.Text='HyperX remote session request';$f.Width=520;$f.Height=250;$f.StartPosition='CenterScreen';$f.FormBorderStyle='FixedDialog';$f.MaximizeBox=$false;$f.MinimizeBox=$false;$f.TopMost=$true;$f.Font=New-Object Drawing.Font('Segoe UI',10);$f.Icon=$script:icon
    $text=New-Object Windows.Forms.Label;$text.Left=16;$text.Top=14;$text.Width=480;$text.Height=110
    $text.Text=[string]$q.who+' from IT support (HyperX RMM) wants to open a PowerShell window on this computer, with administrator rights.'+$(if($q.recorded -eq $true){' The session will be recorded.'})+"`r`n`r`nAllow the remote session?"
    $f.Controls.Add($text)
    $script:consentLeft=$left;$count=New-HxLabel '' 16 132 300;$f.Controls.Add($count)
    $allow=New-Object Windows.Forms.Button;$allow.Text='Allow';$allow.Left=300;$allow.Top=166;$allow.Width=90;$allow.DialogResult='Yes';$f.Controls.Add($allow)
    $deny=New-Object Windows.Forms.Button;$deny.Text='Deny';$deny.Left=400;$deny.Top=166;$deny.Width=90;$deny.DialogResult='No';$f.Controls.Add($deny)
    $f.AcceptButton=$deny;$f.CancelButton=$deny;$f.ActiveControl=$deny   # Enter or Esc never allows by accident
    $tick=New-Object Windows.Forms.Timer;$tick.Interval=1000
    $tick.Add_Tick({$script:consentLeft--;$count.Text='Closes in '+$script:consentLeft+' s (no answer: not allowed)';if($script:consentLeft -le 0){$f.DialogResult='Cancel';$f.Close()}})
    $count.Text='Closes in '+$left+' s (no answer: not allowed)';$tick.Start()
    $res=$f.ShowDialog();$tick.Stop();$tick.Dispose();$f.Dispose()
    $a=if($res -eq 'Yes'){'allowed'}elseif($res -eq 'No'){'declined'}else{''}
    if($a){try{Write-HxDrop @{consent=[string]$q.id;answer=$a} 'consent-'}catch{}}
}
$fast=New-Object Windows.Forms.Timer;$fast.Interval=1000
$fast.Add_Tick({
    try{
        if(-not [IO.File]::Exists($script:consentPath)){return}
        $q=Read-HxJson $script:consentPath
        if($null -eq $q -or [string]$q.id -eq $script:consentSeen -or [long]$q.expires -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()){return}
        $script:consentSeen=[string]$q.id;$fast.Stop()
        try{Show-HxConsent $q}finally{$fast.Start()}
    }catch{}
})
$fast.Start()

# Tray icon, menu, and a 30-second check for answers, settings and a newer version of this app.
$script:icon=New-HxIcon
$script:tray=New-Object Windows.Forms.NotifyIcon;$script:tray.Icon=$script:icon;$script:tray.Visible=$true
$menu=New-Object Windows.Forms.ContextMenuStrip
[void]$menu.Items.Add('Request help...',$null,{Show-HxRequest})
[void]$menu.Items.Add('My requests and answers',$null,{Show-HxPortal})
[void]$menu.Items.Add('-')
[void]$menu.Items.Add('Hide until next sign-in',$null,{$script:tray.Visible=$false;[Windows.Forms.Application]::Exit()})
$script:tray.ContextMenuStrip=$menu
$script:tray.Add_MouseClick({param($s,$e)if($e.Button -eq 'Left'){Show-HxPortal}})
$script:tray.Add_BalloonTipClicked({Show-HxPortal})
function Get-HxSeen{$h=@{};foreach($q in Get-HxMine){$h[[string]$q.id]=@($q.replies).Count};return $h}
$script:seen=Get-HxSeen
$c0=Get-HxCfg;$script:tray.Text=if($c0){(Get-HxTitle $c0)+': HyperX Help'}else{'HyperX Help'}
$timer=New-Object Windows.Forms.Timer;$timer.Interval=30000
$timer.Add_Tick({
    try{
        $c=Get-HxCfg
        if($null -eq $c){$script:tray.Visible=$false;[Windows.Forms.Application]::Exit();return}   # turned off: the agent removes the app
        if((Test-Path -LiteralPath $script:self) -and (Get-Item -LiteralPath $script:self).LastWriteTimeUtc -ne $script:selfStamp){
            $script:tray.Visible=$false;$mutex.ReleaseMutex()
            Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -STA -File "'+$script:self+'"') -WindowStyle Hidden
            [Windows.Forms.Application]::Exit();return
        }
        $now=Get-HxSeen
        foreach($q in Get-HxMine){$n=@($q.replies).Count;if($n -gt [int]$script:seen[[string]$q.id]){$script:tray.ShowBalloonTip(10000,(Get-HxTitle $c),'New answer: '+[string]$q.subject,'Info')}}
        $script:seen=$now
        Update-HxPortal
    }catch{}
})
$timer.Start()
[Windows.Forms.Application]::Run()
$script:tray.Visible=$false;$script:tray.Dispose()
