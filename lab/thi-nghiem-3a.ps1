# Thi nghiem 3A: chi bat R2. Ba nhanh pass / pops / drop tren cung duong di (moi nhanh tao lai
# toan bo container de cache, EDNS va ket noi TCP giong nhau), roi thu dung tien trinh POPS.
# Chay tu bat ky dau: powershell -ExecutionPolicy Bypass -File lab\thi-nghiem-3a.ps1
Set-Location (Split-Path $PSScriptRoot)
$compose = "lab/compose.yml"
$failed = @()

function Start-Lab {
    docker compose -f $compose up -d --wait --force-recreate *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host "LOI: khong dung duoc lab (xem docker compose -f $compose logs)"; exit 1 }
}

function Invoke-Check($mode) {
    docker compose -f $compose run --rm --no-deps demo python lab/check_3a.py $mode 2> $null
    if ($LASTEXITCODE -ne 0) { $script:failed += $mode }
}

docker compose -f $compose build *> $null
if ($LASTEXITCODE -ne 0) { Write-Host "LOI: build that bai (chay docker compose -f $compose build de xem)"; exit 1 }

$env:POPS_RULES = "R2"
foreach ($mode in "pass", "pops", "drop") {
    $env:POPS_MODE = $mode
    Start-Lab
    Invoke-Check $mode
}

# Dung tien trinh POPS: luat nft van con, response UDP vao POPS nhung khong toi resolver
$env:POPS_MODE = "pops"
Start-Lab
docker compose -f $compose exec pops sh -c 'kill $(cat /tmp/pops.pid)'
Invoke-Check "stopped"

# Tra lab ve cau hinh mac dinh (du ba luat)
Remove-Item Env:POPS_RULES, Env:POPS_MODE
Start-Lab

if ($failed) { Write-Host "`n3A: KHONG DAT ($($failed -join ', '))"; exit 1 }
Write-Host "`n3A: DAT (4/4)"
exit 0
