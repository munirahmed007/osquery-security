# OSQuery Security Analysis Tool

A comprehensive security analysis tool built on top of OSQuery for system monitoring and threat detection.

![Build Status](https://github.com/yourusername/osquery-security/workflows/CI/badge.svg)
![Go Version](https://img.shields.io/badge/Go-1.21+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

- **Comprehensive Security Analysis**: Network connections, process monitoring, user analysis
- **Real-time Monitoring**: Continuous security scanning with configurable intervals
- **Threat Detection**: Identifies suspicious processes, network activity, and system anomalies
- **Multiple Output Formats**: JSON, YAML, Text, and CSV output formats
- **Configurable Rules**: Customizable security rules and whitelisting
- **Cross-platform**: Supports Linux, macOS, and Windows
- **CI/CD Ready**: Complete GitHub Actions workflows for testing and releases

## Quick Start

### Prerequisites

- Go 1.21 or later
- OSQuery installed on your system

#### Installing OSQuery

**Linux (Ubuntu/Debian):**
```bash
sudo apt-get update
sudo apt-get install osquery
```

**macOS:**
```bash
brew install osquery
```

**Windows:**
Download from [OSQuery Downloads](https://osquery.io/downloads/official)

### Installation

#### Option 1: Download Pre-built Binaries

Download the latest release from the [releases page](https://github.com/yourusername/osquery-security/releases).

#### Option 2: Build from Source

```bash
git clone https://github.com/yourusername/osquery-security.git
cd osquery-security
go build -o osquery-security ./cmd/osquery-security
```

### Basic Usage

1. **Initialize configuration:**
   ```bash
   ./osquery-security config init
   ```

2. **Run a security scan:**
   ```bash
   ./osquery-security scan
   ```

3. **Run as daemon (continuous monitoring):**
   ```bash
   ./osquery-security daemon -i 300 -d ./reports
   ```

## Commands

### `scan` - Perform Security Scan

Performs a comprehensive security scan of the system using osquery.

```bash
osquery-security scan [flags]

Flags:
  -o, --output string   output file (default: stdout)
  -f, --format string   output format (json, yaml, text) (default "json")
      --pretty          pretty print output (default true)
```

**Examples:**
```bash
# Basic scan with JSON output
osquery-security scan

# Scan with text output to file
osquery-security scan -f text -o security-report.txt

# Scan with YAML output
osquery-security scan -f yaml --pretty
```

### `daemon` - Continuous Monitoring

Run continuous security monitoring as a daemon process.

```bash
osquery-security daemon [flags]

Flags:
  -i, --interval int      scan interval in seconds (default 300)
  -d, --output-dir string output directory for reports (default "./reports")
```

**Examples:**
```bash
# Run daemon with 5-minute intervals
osquery-security daemon -i 300 -d /var/log/security

# Run daemon with 1-hour intervals
osquery-security daemon -i 3600 -d ./hourly-reports
```

### `config` - Configuration Management

Manage application configuration.

```bash
# Initialize default configuration
osquery-security config init [config-file]

# Show current configuration
osquery-security config show
```

## Configuration

The tool uses YAML configuration files. Generate a default configuration:

```bash
osquery-security config init osquery-security.yaml
```

### Configuration Structure

```yaml
osquery:
  socket_path: "/var/osquery/osquery.em"
  binary_path: "osqueryi"
  config_path: "/etc/osquery/osquery.conf"
  enable_extensions: false

security:
  suspicious_ports: [22, 23, 135, 139, 445, 1433, 3389, 5432, 6379]
  suspicious_processes:
    - "nc"
    - "netcat"
    - "wget"
    - "curl"
    - "python"
    - "bash"
  whitelisted_users: ["root", "daemon", "nobody"]
  whitelisted_ips: ["127.0.0.1", "::1"]
  max_connections: 100
  enable_realtime_monitoring: false
  monitoring_interval: 60

logging:
  level: "info"
  output: "stdout"
  format: "text"
  max_size: 100
  max_backups: 3
  max_age: 28

output:
  format: "json"
  output_file: ""
  pretty_print: true
  include_raw_data: false
```

### Environment Variables

Override configuration using environment variables with the `OSQUERY_SECURITY_` prefix:

```bash
export OSQUERY_SECURITY_LOGGING_LEVEL=debug
export OSQUERY_SECURITY_SECURITY_MAX_CONNECTIONS=200
export OSQUERY_SECURITY_OSQUERY_BINARY_PATH=/usr/local/bin/osqueryi
```

## Security Detections

The tool analyzes various aspects of system security:

### Network Security
- **Suspicious Port Connections**: Monitors connections to commonly targeted ports
- **External IP Connections**: Detects connections to external IP addresses
- **Excessive Connections**: Alerts on unusual number of network connections

### Process Security
- **Processes Not on Disk**: Identifies running processes with missing binaries
- **Suspicious Process Names**: Detects processes matching suspicious patterns
- **Temporary Directory Execution**: Flags processes running from temp directories
- **Suspicious Command Patterns**: Identifies potentially malicious command line patterns

### User Security
- **Privileged Users**: Detects non-root users with UID 0
- **User Shell Access**: Monitors user accounts with shell access
- **System User Anomalies**: Identifies unusual system user configurations

## Output Formats

### JSON Output
```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "summary": {
    "total_processes": 156,
    "total_connections": 23,
    "high_risk_findings": 2,
    "medium_risk_findings": 5,
    "low_risk_findings": 8
  },
  "suspicious_activity": [
    {
      "type": "SUSPICIOUS_PORT_CONNECTION",
      "severity": "HIGH",
      "description": "Connection to suspicious port 22",
      "evidence": "Process ssh (PID: 1234) connected to 192.168.1.100:22",
      "time": "2024-01-15T10:30:00Z"
    }
  ]
}
```

### Text Output
```
Security Report - 2024-01-15 10:30:00
===================================

SUMMARY:
  Total Processes: 156
  Total Connections: 23
  Total Users: 15
  High Risk Findings: 2
  Medium Risk Findings: 5
  Low Risk Findings: 8

SUSPICIOUS ACTIVITIES:
  1. [HIGH] Connection to suspicious port 22
     Evidence: Process ssh (PID: 1234) connected to 192.168.1.100:22
     Time: 2024-01-15 10:30:00
```

## Development

### Building

```bash
# Build for current platform
go build ./cmd/osquery-security

# Cross-compile for different platforms
GOOS=linux GOARCH=amd64 go build -o osquery-security-linux ./cmd/osquery-security
GOOS=darwin GOARCH=amd64 go build -o osquery-security-darwin ./cmd/osquery-security
GOOS=windows GOARCH=amd64 go build -o osquery-security.exe ./cmd/osquery-security
```

### Testing

```bash
# Run all tests
go test ./...

# Run tests with coverage
go test -race -coverprofile=coverage.out -covermode=atomic ./...

# View coverage report
go tool cover -html=coverage.out
```

### Project Structure

```
.
├── cmd/
│   └── osquery-security/     # Main application
├── pkg/
│   ├── config/              # Configuration management
│   ├── logger/              # Logging utilities
│   ├── osquery/             # OSQuery client
│   └── security/            # Security analysis
├── internal/
│   ├── models/              # Data models
│   └── utils/               # Internal utilities
├── scripts/                 # Build and utility scripts
├── docs/                    # Documentation
└── .github/workflows/       # CI/CD workflows
```

## Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Guidelines

- Write tests for new features
- Follow Go conventions and best practices
- Update documentation as needed
- Ensure all CI checks pass

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [OSQuery](https://osquery.io/) - The underlying query engine
- [Cobra](https://github.com/spf13/cobra) - CLI framework
- [Viper](https://github.com/spf13/viper) - Configuration management
- [Logrus](https://github.com/sirupsen/logrus) - Structured logging

## Support

- 📖 [Documentation](docs/)
- 🐛 [Issue Tracker](https://github.com/yourusername/osquery-security/issues)
- 💬 [Discussions](https://github.com/yourusername/osquery-security/discussions)

---

**Note**: This tool is designed for security monitoring and analysis. Always ensure you have proper authorization before running security scans on systems you don't own.
