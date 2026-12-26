# Tries the installer on a throwaway computer of GitHub, never on one that somebody uses: it installs, updates, fails on purpose
# and uninstalls. Made-up data only.   test.ps1 -Setup <KeyKnock-Setup-x.exe> -Files <the folder it was built from>
param([Parameter(Mandatory)] [string] $Setup, [Parameter(Mandatory)] [string] $Files)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) { throw 'Only on GitHub: this installs and removes KeyKnock' }

$app = "$env:ProgramFiles\KeyKnock"
$data = "$env:USERPROFILE\.keyknock"
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$work = New-Item -ItemType Directory "$env:RUNNER_TEMP\installer-test"
$programs = 'KeyKnock.exe', 'kk.exe', 'bao.exe'

function Check([string] $what, $is) { if ($is) { "ok    $what" } else { throw "FAILED $what" } }
function Install([int] $expected) {
    $log = "$work\setup-$(Get-Random).log"
    $code = (Start-Process $Setup "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$log`"" -Wait -PassThru).ExitCode
    if ($code -ne $expected) { Get-Content $log -Tail 40 }
    Check "the installer ends with $expected" ($code -eq $expected)
}
function Hashes { ($programs | ForEach-Object { (Get-FileHash "$app\$_").Hash }) -join ' ' }
function MachinePath { [Environment]::GetEnvironmentVariable('Path', 'Machine') }
function Running { @(Get-Process KeyKnock -ErrorAction SilentlyContinue) }
function WaitRunning([string] $folder = $app) {
    foreach ($i in 1..60) {
        $text = & "$folder\kk.exe" status 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep 1
    }
    $text
    Get-Process | Where-Object MainWindowTitle | Format-Table Id, ProcessName, MainWindowTitle | Out-String
    Get-Content "$data\keyknock.log" -Tail 30
    throw 'FAILED KeyKnock runs'
}

'== a store of a copy that was not installed, which started with Windows'
$env:KEYKNOCK_PHRASE = 'made up words for tests'
& "$Files\kk.exe" setup | Select-Object -Last 2
Check 'the store is made' ($LASTEXITCODE -eq 0)
Remove-Item Env:KEYKNOCK_PHRASE
Set-ItemProperty $run KeyKnock "`"$Files\KeyKnock.exe`""
$path = MachinePath

Start-Process "$Files\KeyKnock.exe"
WaitRunning $Files

'== install while that copy runs'
Install 0
WaitRunning
Check 'KeyKnock runs from Program Files, and only there' ((Running).Path -eq "$app\KeyKnock.exe")
Check 'with its own OpenBao' ((Get-Process bao).Path -eq "$app\bao.exe")
Check 'and starts with Windows from there' ((Get-ItemProperty $run).KeyKnock -eq "`"$app\KeyKnock.exe`"")
Check 'PATH has it at the end' ((MachinePath) -eq ($path.TrimEnd(';') + ";$app"))
Check 'all files are there' (-not (Compare-Object (Get-ChildItem $app -Name) ($programs + 'LICENSE.txt', 'OpenBao-LICENSE.txt', 'OpenBao-SOURCE.txt', 'unins000.dat', 'unins000.exe')))
$write = 'Write|Modify|FullControl|Delete|CreateFiles|AppendData'
$others = (Get-Acl "$app\KeyKnock.exe").Access | Where-Object { "$($_.FileSystemRights)" -match $write -and "$($_.IdentityReference)" -notmatch 'SYSTEM|Administrators|TrustedInstaller' }
Check 'only administrators may replace the programs' (-not $others)

'== update while KeyKnock runs and a program that kk has started'
Set-Content "$work\keyknock.env" 'REPORT_DAYS=7'
$long = Start-Process "$app\kk.exe" 'run -- ping -n 300 127.0.0.1' -WorkingDirectory $work -PassThru -WindowStyle Hidden
Start-Sleep 2
$before = (Running).Id
Install 0
WaitRunning
Check 'another KeyKnock runs now' ((Running).Count -eq 1 -and (Running).Id -ne $before)
Check 'the one of before ended in its own way' ((Get-Content "$data\keyknock.log" -Raw) -match 'Asked to close[\s\S]*KeyKnock exits')
Check 'the program of kk goes on' (-not $long.HasExited)
Check 'PATH has it once' ((MachinePath) -eq ($path.TrimEnd(';') + ";$app"))
Stop-Process $long

'== an update that can not go through changes nothing'
$hashes = Hashes
$held = [IO.File]::Open("$app\kk.exe", 'Open', 'Read', 'Read') # no sharing for a new name
Install 7
$held.Close()
Check 'the programs are those of before' ((Hashes) -eq $hashes)
WaitRunning
Check 'no KeyKnock is left without its files' ((Running).Count -eq 1)

'== uninstall'
$code = (Start-Process "$app\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -PassThru).ExitCode
foreach ($i in 1..20) { if (-not (Test-Path $app)) { break }; Start-Sleep 1 }
Check 'the uninstaller ends with 0' ($code -eq 0)
Check 'KeyKnock and OpenBao are closed' (-not (Get-Process KeyKnock, bao -ErrorAction SilentlyContinue))
if (Test-Path $app) { Get-ChildItem $app }
Check 'the folder is gone' (-not (Test-Path $app))
Check 'PATH is as before' ((MachinePath).TrimEnd(';') -eq $path.TrimEnd(';'))
Check 'nothing starts with Windows' (-not (Get-ItemProperty $run).KeyKnock)
Check 'the store is still there' (Test-Path "$data\keys\lock.bin")
