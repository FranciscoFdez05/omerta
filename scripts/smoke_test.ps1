# Try the Windows files of a release: smoke_test.ps1 -Folder dist
# Installs into a temporary folder and uninstalls. Do not run it on a computer
# where Omerta is installed: it stops instead of touching that installation.
param([Parameter(Mandatory)][string]$Folder)

$ErrorActionPreference = 'Stop'
$Folder = (Resolve-Path $Folder).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ('omerta-smoke-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null

function Get-Installation {
    $list = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    if (-not (Test-Path $list)) { return } # New user profile.
    Get-ItemProperty "$list\*" |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'Omert*' }
}

function Assert-That($condition, [string]$message) {
    if (-not $condition) { throw "Failed: $message" }
    Write-Host "ok  $message"
}

function Test-Window([string]$exe, [string]$name) {
    $app = Start-Process $exe -PassThru
    try {
        $deadline = (Get-Date).AddSeconds(40)
        do {
            Start-Sleep -Milliseconds 500
            $app.Refresh()
        } until ($app.HasExited -or $app.MainWindowTitle -or (Get-Date) -gt $deadline)
        Assert-That (-not $app.HasExited -and $app.MainWindowTitle -like 'Omert*') "$name opens its window"
    } finally {
        if (-not $app.HasExited) { Stop-Process -Id $app.Id; $app.WaitForExit() }
    }
}

# Left by the uninstaller: the last folder and the extension of the files.
$leftovers = @("HKCU:\Software\FranciscoFdez05\Omert$([char]0xE0)", 'HKCU:\Software\Classes\.omerta') |
    Where-Object { -not (Test-Path $_) }

try {
    $setup = Get-Item "$Folder\Omerta-*-setup.exe"
    $portable = Get-Item "$Folder\Omerta-*-portable.exe"
    $cli = Get-Item "$Folder\omerta-cli-*.exe"
    $version = [regex]::Match($setup.Name, '^Omerta-(\d+\.\d+\.\d+)-').Groups[1].Value

    foreach ($file in $setup, $portable, $cli) {
        $info = $file.VersionInfo
        Assert-That ($info.ProductName -like 'Omert*' -and $info.FileDescription) "$($file.Name): name and description"
        Assert-That ($info.ProductVersion.Trim() -eq $version) "$($file.Name): version $version"
        Assert-That ($info.CompanyName -eq 'FranciscoFdez05') "$($file.Name): publisher"
        Assert-That ($info.LegalCopyright -like '* 20?? FranciscoFdez05') "$($file.Name): copyright"
    }

    # Command line: every format, there and back.
    $env:OMERTA_TEST_PW = 'smoke test password'
    $plain = Join-Path $work 'plain.txt'
    Set-Content $plain 'hello from omerta'
    foreach ($format in 'omerta', 'age', 'zip') {
        $encrypted = Join-Path $work "enc.$format"
        $output = Join-Path $work "out-$format"
        & $cli encrypt -q --format $format --password-env OMERTA_TEST_PW -o $encrypted $plain
        Assert-That ($LASTEXITCODE -eq 0) "CLI encrypts $format"
        & $cli verify -q --password-env OMERTA_TEST_PW $encrypted
        Assert-That ($LASTEXITCODE -eq 0) "CLI verifies $format"
        & $cli decrypt -q --password-env OMERTA_TEST_PW -o $output $encrypted
        $file = Get-ChildItem $output -Recurse -File | Select-Object -First 1
        Assert-That ((Get-FileHash $file.FullName).Hash -eq (Get-FileHash $plain).Hash) "CLI decrypts $format"
    }

    Test-Window $portable.FullName 'Portable'

    if (Get-Installation) { throw 'Omerta is already installed: the installer was not tried' }
    $target = Join-Path $work 'install'
    Start-Process $setup.FullName -ArgumentList '/S', "/D=$target" -Wait
    $entry = Get-Installation
    Assert-That (@($entry).Count -eq 1 -and $entry.DisplayVersion -eq $version) 'Installer registers one installation'
    Assert-That ($entry.Publisher -eq 'FranciscoFdez05') 'Installer: publisher'
    Assert-That ($entry.HelpLink -like '*/omerta/issues' -and $entry.URLInfoAbout -eq 'https://github.com/FranciscoFdez05') 'Installer: links'
    $shortcuts = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs"
    Assert-That (Get-ChildItem $shortcuts -Recurse -Filter 'Omert*.lnk') 'Installer: Start menu shortcut'
    Test-Window "$target\omerta-desktop.exe" 'Installed app'

    Start-Process "$target\uninstall.exe" -ArgumentList '/S', "_?=$target" -Wait
    Assert-That (-not (Get-Installation)) 'Uninstaller removes the registration'
    Assert-That (-not (Test-Path "$target\omerta-desktop.exe")) 'Uninstaller removes the app'
    Assert-That (-not (Get-ChildItem $shortcuts -Recurse -Filter 'Omert*.lnk')) 'Uninstaller removes the shortcut'
    Write-Host 'Package OK'
} finally {
    if (-not (Get-Installation)) { $leftovers | Remove-Item -Recurse -ErrorAction SilentlyContinue }
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
