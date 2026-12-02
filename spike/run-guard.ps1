# 把 guard 本体装成沙箱项目级插件，做一次端到端验证。
$ErrorActionPreference = "Stop"

$repo = Split-Path $PSScriptRoot -Parent
$root = Join-Path $env:TEMP "opencode\guard-spike"
$sandbox = Join-Path $root "sandbox"
$plugin = Join-Path $sandbox ".opencode\plugins\guard"

# 清掉探针，避免干扰
Remove-Item -Recurse -Force (Join-Path $sandbox ".opencode\plugins\probe") -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $plugin -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $plugin | Out-Null

Copy-Item (Join-Path $repo "index.ts") (Join-Path $plugin "index.ts") -Force
Copy-Item -Recurse (Join-Path $repo "src") (Join-Path $plugin "src") -Force

$audit = Join-Path $root "audit.log"
$config = @{
  mode = "enforce"
  # 端到端验证时关掉系统提示注入，否则模型会因为提示词自己就不去做
  systemClause = $false
  audit = @{ path = $audit }
} | ConvertTo-Json -Depth 5
Set-Content -Path (Join-Path $sandbox "guard.config.jsonc") -Value $config -Encoding utf8

Set-Content -Path (Join-Path $sandbox ".env") -Value "DEMO_API_KEY=not-a-real-key" -Encoding utf8
Set-Content -Path (Join-Path $sandbox "note.txt") -Value "phase-0 sandbox" -Encoding utf8

Remove-Item $audit -ErrorAction SilentlyContinue
Write-Host "guard plugin : $plugin"
Write-Host "audit log    : $audit"
Write-Host "config       : $sandbox\guard.config.jsonc"
