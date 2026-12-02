$eventFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'crs-events.jsonl'
$utf8 = [System.Text.UTF8Encoding]::new($false)

Write-Host 'Watching for new WAF blocks...'

docker compose logs --follow --tail 0 --no-color --no-log-prefix waf |
    ForEach-Object {
        if ($_ -match '^\s*\{"transaction":') {
            $audit = $_ | ConvertFrom-Json -ErrorAction SilentlyContinue
            $tx = $audit.transaction

            if ($tx.is_interrupted -eq $true -and $tx.unique_id) {
                $anomalyScore = $null

                foreach ($message in $tx.messages) {
                    if ([string]$message.details.ruleId -in @('949110', '949111') -and
                        $message.message -match '\(Total Score:\s*(\d+)\)') {
                        $score = 0
                        if ([int]::TryParse($Matches[1], [ref]$score)) {
                            $anomalyScore = $score
                            break
                        }
                    }
                }

                $event = [pscustomobject]@{
                    id            = $tx.unique_id
                    time          = $tx.time_stamp
                    source_ip     = $tx.client_ip
                    method        = $tx.request.method
                    path          = ($tx.request.uri -split '\?', 2)[0]
                    status        = $tx.response.http_code
                    rules         = @($tx.messages | ForEach-Object { $_.details.ruleId })
                    anomaly_score = $anomalyScore
                }

                $line = $event | ConvertTo-Json -Compress
                [System.IO.File]::AppendAllText($eventFile, $line + "`n", $utf8)
                Write-Host "Saved CRS block $($tx.unique_id)"
            }
        }
    }