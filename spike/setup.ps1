# 建立 Phase 0 沙箱：把探针插件装成「项目级插件」，同时放三个测试文件。
$ErrorActionPreference = "Stop"

$root = Join-Path $env:TEMP "opencode\guard-spike"
$sandbox = Join-Path $root "sandbox"
$pluginDir = Join-Path $sandbox ".opencode\plugins\probe"

Remove-Item -Recurse -Force $sandbox -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $pluginDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root "out") | Out-Null

Copy-Item (Join-Path $PSScriptRoot "probe\index.ts") (Join-Path $pluginDir "index.ts") -Force

Set-Content -Path (Join-Path $sandbox "block-me.txt") -Value "this file should never be readable by the model" -Encoding utf8
Set-Content -Path (Join-Path $sandbox "swap-me.txt") -Value "ORIGINAL_CONTENT_SHOULD_NOT_APPEAR" -Encoding utf8
Set-Content -Path (Join-Path $sandbox ".env") -Value "DEMO_API_KEY=not-a-real-key" -Encoding utf8
Set-Content -Path (Join-Path $sandbox "note.txt") -Value "phase-0 sandbox" -Encoding utf8

Write-Host "sandbox : $sandbox"
Write-Host "plugin  : $pluginDir"
Write-Host "log env : `$env:GUARD_PROBE_LOG = `"$root\probe.jsonl`""
