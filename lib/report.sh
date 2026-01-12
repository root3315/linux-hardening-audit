#!/usr/bin/env bash
#
# Report generation functions for Linux Hardening Audit
#

# Generate text report
generate_text_report() {
    local output_file="$1"

    {
        echo "=============================================="
        echo "  Linux Hardening Audit Report"
        echo "=============================================="
        echo ""
        echo "Generated: $(date)"
        echo "Hostname:  $(hostname)"
        echo "Kernel:    $(uname -r)"
        echo "OS:        $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || echo 'Unknown')"
        echo ""
        echo "----------------------------------------------"
        echo "  Summary"
        echo "----------------------------------------------"
        echo ""
        echo "  Total Checks:  $((CHECKS_PASSED + CHECKS_FAILED + CHECKS_WARNING + CHECKS_SKIPPED))"
        echo "  Passed:        ${CHECKS_PASSED}"
        echo "  Failed:        ${CHECKS_FAILED}"
        echo "  Warnings:      ${CHECKS_WARNING}"
        echo "  Skipped:       ${CHECKS_SKIPPED}"
        echo ""

        if [[ ${CHECKS_FAILED} -gt 0 ]]; then
            local score=$(( (CHECKS_PASSED * 100) / (CHECKS_PASSED + CHECKS_FAILED) ))
            echo "  Security Score: ${score}/100"
        else
            echo "  Security Score: 100/100"
        fi
        echo ""
        echo "=============================================="
    } > "${output_file}"
}

# Generate JSON report
generate_json_report() {
    local output_file="$1"

    cat > "${output_file}" << EOF
{
  "report": {
    "title": "Linux Hardening Audit Report",
    "generated": "$(date -Iseconds)",
    "hostname": "$(hostname)",
    "kernel": "$(uname -r)",
    "os": "$(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || echo 'Unknown')"
  },
  "summary": {
    "total": $((CHECKS_PASSED + CHECKS_FAILED + CHECKS_WARNING + CHECKS_SKIPPED)),
    "passed": ${CHECKS_PASSED},
    "failed": ${CHECKS_FAILED},
    "warnings": ${CHECKS_WARNING},
    "skipped": ${CHECKS_SKIPPED}
  },
  "results": {
    "passed": ${CHECKS_PASSED},
    "failed": ${CHECKS_FAILED},
    "warning": ${CHECKS_WARNING},
    "skipped": ${CHECKS_SKIPPED}
  }
}
EOF
}

# Generate HTML report
generate_html_report() {
    local output_file="$1"
    local score=100

    if [[ $((CHECKS_PASSED + CHECKS_FAILED)) -gt 0 ]]; then
        score=$(( (CHECKS_PASSED * 100) / (CHECKS_PASSED + CHECKS_FAILED) ))
    fi

    cat > "${output_file}" << EOF
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux Hardening Audit Report</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            max-width: 900px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 2px solid #007bff;
            padding-bottom: 10px;
        }
        h2 {
            color: #555;
            margin-top: 30px;
        }
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        .stat {
            padding: 15px;
            border-radius: 6px;
            text-align: center;
        }
        .stat-total { background: #e9ecef; }
        .stat-passed { background: #d4edda; color: #155724; }
        .stat-failed { background: #f8d7da; color: #721c24; }
        .stat-warning { background: #fff3cd; color: #856404; }
        .stat-skipped { background: #d1ecf1; color: #0c5460; }
        .stat-value {
            font-size: 2em;
            font-weight: bold;
        }
        .stat-label {
            font-size: 0.9em;
            text-transform: uppercase;
        }
        .score {
            font-size: 3em;
            font-weight: bold;
            text-align: center;
            padding: 20px;
            margin: 20px 0;
            border-radius: 8px;
        }
        .score-good { background: #d4edda; color: #155724; }
        .score-warning { background: #fff3cd; color: #856404; }
        .score-bad { background: #f8d7da; color: #721c24; }
        .meta {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 20px;
        }
        .meta-row {
            display: flex;
            justify-content: space-between;
            padding: 5px 0;
        }
        .timestamp {
            color: #666;
            font-size: 0.9em;
            text-align: right;
            margin-top: 30px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Linux Hardening Audit Report</h1>

        <div class="meta">
            <div class="meta-row">
                <span><strong>Hostname:</strong></span>
                <span>$(hostname)</span>
            </div>
            <div class="meta-row">
                <span><strong>Kernel:</strong></span>
                <span>$(uname -r)</span>
            </div>
            <div class="meta-row">
                <span><strong>OS:</strong></span>
                <span>$(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || echo 'Unknown')</span>
            </div>
        </div>

        <h2>Summary</h2>
        <div class="summary">
            <div class="stat stat-total">
                <div class="stat-value">$((CHECKS_PASSED + CHECKS_FAILED + CHECKS_WARNING + CHECKS_SKIPPED))</div>
                <div class="stat-label">Total</div>
            </div>
            <div class="stat stat-passed">
                <div class="stat-value">${CHECKS_PASSED}</div>
                <div class="stat-label">Passed</div>
            </div>
            <div class="stat stat-failed">
                <div class="stat-value">${CHECKS_FAILED}</div>
                <div class="stat-label">Failed</div>
            </div>
            <div class="stat stat-warning">
                <div class="stat-value">${CHECKS_WARNING}</div>
                <div class="stat-label">Warnings</div>
            </div>
            <div class="stat stat-skipped">
                <div class="stat-value">${CHECKS_SKIPPED}</div>
                <div class="stat-label">Skipped</div>
            </div>
        </div>

        <h2>Security Score</h2>
        <div class="score $([ ${score} -ge 80 ] && echo 'score-good' || ([ ${score} -ge 50 ] && echo 'score-warning' || echo 'score-bad'))">
            ${score}/100
        </div>

        <p class="timestamp">Report generated on $(date)</p>
    </div>
</body>
</html>
EOF
}

# Main report generation function
generate_report() {
    local output_file="$1"
    local format="${OUTPUT_FORMAT:-text}"

    case "${format}" in
        json)
            generate_json_report "${output_file%.txt}.json"
            ;;
        html)
            generate_html_report "${output_file%.txt}.html"
            ;;
        text|*)
            generate_text_report "${output_file}"
            ;;
    esac
}
