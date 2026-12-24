# Build AssetScope executables.
# Usage: .\build_exe.ps1
# Output: dist\AssetScope.exe (GUI) and dist\AssetScopeCLI.exe (CLI). Keep both in the same folder.

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root "dist"
$work = Join-Path $env:TEMP "assetscope_build"
$spec = Join-Path $env:TEMP "assetscope_spec"

Remove-Item $work, $spec -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $work, (Join-Path $work "gui"), $spec, (Join-Path $spec "gui") | Out-Null

# PyInstaller writes INFO logs to stderr; keep ErrorActionPreference at Continue
# so native stderr output does not abort the script, then check exit codes.
$ErrorActionPreference = "Continue"

python -m pip install --quiet --disable-pip-version-check pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install pyinstaller failed" }

# CLI build: rules.json must be bundled, scanner looks it up next to __file__
$rulesArg = (Join-Path $root "rules.json") + ";."
python -m PyInstaller --noconfirm --onefile --console --name AssetScopeCLI --add-data $rulesArg --distpath $dist --workpath $work --specpath $spec --log-level WARN (Join-Path $root "asset_scanner.py")
if ($LASTEXITCODE -ne 0) { throw "CLI build failed" }

# GUI build: calls AssetScopeCLI.exe next to itself
python -m PyInstaller --noconfirm --onefile --windowed --name AssetScope --distpath $dist --workpath (Join-Path $work "gui") --specpath (Join-Path $spec "gui") --log-level WARN (Join-Path $root "gui_app.py")
if ($LASTEXITCODE -ne 0) { throw "GUI build failed" }

Write-Host "Build finished: $dist"
Get-ChildItem $dist -Filter *.exe | Select-Object Name, @{n = "SizeMB"; e = { [math]::Round($_.Length / 1MB, 1) } }
