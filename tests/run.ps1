# Docker Desktop / Linux containers. All traffic and test accounts stay in a
# temporary internal network. Only tests/ is mounted, read-only.
param(
    [string] $ServerImage,
    [ValidateRange(1, 10)] [int] $Rounds = 1,
    [switch] $SkipBrowser
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$network = 'scramjet-check-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$db = $null
$server = $null
$peer = $null

function Invoke-TestDocker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker failed with exit code $LASTEXITCODE" }
}

function Invoke-NodeCheck {
    Invoke-TestDocker run --rm --network "container:$server" --pid "container:$server" `
        --mount "type=bind,source=$PSScriptRoot,target=/tests,readonly" `
        -e SERVER_PID=1 -e CHECK_BASE=http://peer:8080 node:24-alpine node @args
}

if (!$ServerImage) {
    $ServerImage = Invoke-TestDocker build --quiet $root
}
if (!$SkipBrowser) {
    $browser = Invoke-TestDocker build --quiet -f (Join-Path $PSScriptRoot 'browser.Dockerfile') $root
}
Invoke-TestDocker network create --internal $network | Out-Null
try {
    $db = Invoke-TestDocker run --rm -d --network $network --network-alias db `
        --tmpfs /var/lib/postgresql/data:rw -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16-alpine
    for ($i = 0; $i -lt 60; $i++) {
        docker exec $db pg_isready -h 127.0.0.1 -U postgres -q
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep -Milliseconds 500
    }
    if ($i -eq 60) { throw 'PostgreSQL did not start' }
    $common = @('run', '-d', '--rm', '--network', $network, '--memory', '512m', '--cpus', '1',
        '-e', 'DATABASE_URL=postgresql://postgres@db/postgres', '-e', 'COOKIE_SECURE=0',
        '-e', 'ALLOW_LOOPBACK_IPS=1', '-e', 'REGISTER_PER_IP_PER_HOUR=100')
    $hosts = foreach ($i in 0..63) { "--add-host=site$i.test:127.0.0.1" }
    $server = Invoke-TestDocker @common @hosts $ServerImage
    $peer = Invoke-TestDocker @common --network-alias peer $ServerImage
    Invoke-NodeCheck /tests/http.mjs
    if (!$SkipBrowser) {
        Invoke-TestDocker run --rm --network "container:$server" `
            --mount "type=bind,source=$PSScriptRoot,target=/opt/tests,readonly" `
            $browser node tests/browser.mjs
    }
    Invoke-NodeCheck /tests/multisite.mjs
    Invoke-TestDocker run --rm --network "container:$server" `
        --mount "type=bind,source=$PSScriptRoot,target=/tests,readonly" `
        -e ECHO_DELAY_MS=650 node:24-alpine node /tests/throughput.mjs 8080 32 1
    Invoke-NodeCheck /tests/throughput.mjs 8080 128 64
    Invoke-TestDocker update --cpus=0.1 $server | Out-Null
    for ($i = 0; $i -lt $Rounds; $i++) {
        Invoke-NodeCheck /tests/static_perf.mjs 8080 12 360
        Invoke-NodeCheck /tests/throughput.mjs 8080 64 16
        Invoke-NodeCheck /tests/multisite.mjs
    }
} finally {
    foreach ($id in @($peer, $server, $db)) {
        if ($id) { docker stop -t 5 $id | Out-Null }
    }
    docker network rm $network | Out-Null
}
