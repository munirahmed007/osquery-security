package security

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"osquery-security/internal/models"
	"osquery-security/pkg/osquery"

	"github.com/sirupsen/logrus"
)

// Analyzer performs security analysis using osquery data
type Analyzer struct {
	client *osquery.Client
	logger *logrus.Logger
	config *Config
}

// Config contains security analysis configuration
type Config struct {
	SuspiciousPorts     []int
	SuspiciousProcesses []string
	WhitelistedUsers    []string
	WhitelistedIPs      []string
	MaxConnections      int
}

// NewAnalyzer creates a new security analyzer
func NewAnalyzer(client *osquery.Client, logger *logrus.Logger, config *Config) *Analyzer {
	if config == nil {
		config = getDefaultConfig()
	}

	return &Analyzer{
		client: client,
		logger: logger,
		config: config,
	}
}

// getDefaultConfig returns default security analysis configuration
func getDefaultConfig() *Config {
	return &Config{
		SuspiciousPorts: []int{22, 23, 135, 139, 445, 1433, 3389, 5432, 6379},
		SuspiciousProcesses: []string{
			"nc", "netcat", "ncat", "socat", "wget", "curl",
			"python", "perl", "ruby", "php", "bash", "sh",
			"powershell", "cmd", "nmap", "masscan",
		},
		WhitelistedUsers: []string{"root", "daemon", "nobody"},
		WhitelistedIPs:   []string{"127.0.0.1", "::1"},
		MaxConnections:   100,
	}
}

// GenerateSecurityReport creates a comprehensive security report
func (a *Analyzer) GenerateSecurityReport() (*models.SecurityReport, error) {
	a.logger.Info("Starting security analysis...")

	report := &models.SecurityReport{
		Timestamp: time.Now(),
	}

	// Get network connections
	connections, err := a.client.GetNetworkConnections()
	if err != nil {
		a.logger.Errorf("Failed to get network connections: %v", err)
		return nil, fmt.Errorf("failed to get network connections: %v", err)
	}
	report.NetworkConnections = connections

	// Get users
	users, err := a.client.GetUsers()
	if err != nil {
		a.logger.Errorf("Failed to get users: %v", err)
		return nil, fmt.Errorf("failed to get users: %v", err)
	}
	report.Users = users

	// Get processes
	processes, err := a.client.GetProcesses()
	if err != nil {
		a.logger.Errorf("Failed to get processes: %v", err)
		return nil, fmt.Errorf("failed to get processes: %v", err)
	}
	report.Processes = processes

	// Get open files
	openFiles, err := a.client.GetOpenFiles()
	if err != nil {
		a.logger.Errorf("Failed to get open files: %v", err)
		return nil, fmt.Errorf("failed to get open files: %v", err)
	}
	report.OpenFiles = openFiles

	// Analyze for suspicious activity
	suspicious := a.analyzeSuspiciousActivity(report)
	report.SuspiciousActivity = suspicious

	// Generate summary
	summary := a.generateSummary(report)
	report.Summary = summary

	a.logger.Info("Security analysis completed")
	return report, nil
}

// analyzeSuspiciousActivity identifies potential security threats
func (a *Analyzer) analyzeSuspiciousActivity(report *models.SecurityReport) []models.SuspiciousActivity {
	var suspicious []models.SuspiciousActivity

	// Analyze network connections
	suspicious = append(suspicious, a.analyzeNetworkConnections(report.NetworkConnections)...)

	// Analyze processes
	suspicious = append(suspicious, a.analyzeProcesses(report.Processes)...)

	// Analyze users
	suspicious = append(suspicious, a.analyzeUsers(report.Users)...)

	return suspicious
}

// analyzeNetworkConnections checks for suspicious network activity
func (a *Analyzer) analyzeNetworkConnections(connections []models.NetworkConnection) []models.SuspiciousActivity {
	var suspicious []models.SuspiciousActivity

	// Check for connections to suspicious ports
	for _, conn := range connections {
		for _, suspiciousPort := range a.config.SuspiciousPorts {
			if conn.RemotePort == suspiciousPort {
				suspicious = append(suspicious, models.SuspiciousActivity{
					Type:        "SUSPICIOUS_PORT_CONNECTION",
					Severity:    "HIGH",
					Description: fmt.Sprintf("Connection to suspicious port %d", suspiciousPort),
					Evidence: fmt.Sprintf("Process %s (PID: %d) connected to %s:%d",
						conn.Process, conn.PID, conn.RemoteAddr, conn.RemotePort),
					Time:    time.Now(),
					Network: &conn,
				})
			}
		}

		// Check for connections to external IPs
		if !a.isWhitelistedIP(conn.RemoteAddr) && conn.RemoteAddr != "0.0.0.0" && conn.RemoteAddr != "" {
			if strings.Contains(conn.RemoteAddr, ".") && !strings.HasPrefix(conn.RemoteAddr, "192.168.") &&
				!strings.HasPrefix(conn.RemoteAddr, "10.") && !strings.HasPrefix(conn.RemoteAddr, "172.") {
				suspicious = append(suspicious, models.SuspiciousActivity{
					Type:        "EXTERNAL_CONNECTION",
					Severity:    "MEDIUM",
					Description: "Connection to external IP address",
					Evidence: fmt.Sprintf("Process %s (PID: %d) connected to external IP %s:%d",
						conn.Process, conn.PID, conn.RemoteAddr, conn.RemotePort),
					Time:    time.Now(),
					Network: &conn,
				})
			}
		}
	}

	// Check for excessive connections
	if len(connections) > a.config.MaxConnections {
		suspicious = append(suspicious, models.SuspiciousActivity{
			Type:        "EXCESSIVE_CONNECTIONS",
			Severity:    "HIGH",
			Description: fmt.Sprintf("Excessive number of network connections: %d", len(connections)),
			Evidence: fmt.Sprintf("System has %d active connections (threshold: %d)",
				len(connections), a.config.MaxConnections),
			Time: time.Now(),
		})
	}

	return suspicious
}

// analyzeProcesses checks for suspicious process activity
func (a *Analyzer) analyzeProcesses(processes []models.Process) []models.SuspiciousActivity {
	var suspicious []models.SuspiciousActivity

	for _, proc := range processes {
		// Check for processes not on disk
		if proc.OnDisk == 0 {
			suspicious = append(suspicious, models.SuspiciousActivity{
				Type:        "PROCESS_NOT_ON_DISK",
				Severity:    "HIGH",
				Description: "Process binary not found on disk",
				Evidence: fmt.Sprintf("Process %s (PID: %d) binary not found at %s",
					proc.Name, proc.PID, proc.Path),
				Time:    time.Now(),
				Process: &proc,
			})
		}

		// Check for suspicious process names
		for _, suspiciousName := range a.config.SuspiciousProcesses {
			if strings.Contains(strings.ToLower(proc.Name), suspiciousName) ||
				strings.Contains(strings.ToLower(proc.Cmdline), suspiciousName) {
				suspicious = append(suspicious, models.SuspiciousActivity{
					Type:        "SUSPICIOUS_PROCESS",
					Severity:    "MEDIUM",
					Description: fmt.Sprintf("Potentially suspicious process: %s", suspiciousName),
					Evidence: fmt.Sprintf("Process %s (PID: %d) matches suspicious pattern: %s",
						proc.Name, proc.PID, proc.Cmdline),
					Time:    time.Now(),
					Process: &proc,
				})
			}
		}

		// Check for processes running from temp directories
		if strings.Contains(proc.Path, "/tmp/") || strings.Contains(proc.Path, "/var/tmp/") ||
			strings.Contains(proc.Path, "\\Temp\\") || strings.Contains(proc.Path, "\\tmp\\") {
			suspicious = append(suspicious, models.SuspiciousActivity{
				Type:        "TEMP_DIRECTORY_EXECUTION",
				Severity:    "HIGH",
				Description: "Process running from temporary directory",
				Evidence: fmt.Sprintf("Process %s (PID: %d) running from temp path: %s",
					proc.Name, proc.PID, proc.Path),
				Time:    time.Now(),
				Process: &proc,
			})
		}

		// Check for shell commands with suspicious patterns
		suspiciousPatterns := []string{
			`/dev/tcp/`,
			`nc -`,
			`wget `,
			`curl `,
			`python.*-c`,
			`perl.*-e`,
			`base64.*decode`,
		}

		for _, pattern := range suspiciousPatterns {
			matched, _ := regexp.MatchString(pattern, proc.Cmdline)
			if matched {
				suspicious = append(suspicious, models.SuspiciousActivity{
					Type:        "SUSPICIOUS_COMMAND_PATTERN",
					Severity:    "HIGH",
					Description: fmt.Sprintf("Suspicious command pattern detected: %s", pattern),
					Evidence: fmt.Sprintf("Process %s (PID: %d) command: %s",
						proc.Name, proc.PID, proc.Cmdline),
					Time:    time.Now(),
					Process: &proc,
				})
			}
		}
	}

	return suspicious
}

// analyzeUsers checks for suspicious user activity
func (a *Analyzer) analyzeUsers(users []models.User) []models.SuspiciousActivity {
	var suspicious []models.SuspiciousActivity

	for _, user := range users {
		// Check for users with UID 0 (root equivalent)
		if user.UID == 0 && user.Username != "root" {
			suspicious = append(suspicious, models.SuspiciousActivity{
				Type:        "PRIVILEGED_USER",
				Severity:    "HIGH",
				Description: "Non-root user with UID 0 (root privileges)",
				Evidence:    fmt.Sprintf("User %s has UID 0 (root privileges)", user.Username),
				Time:        time.Now(),
			})
		}

		// Check for users with suspicious shells
		suspiciousShells := []string{"/bin/sh", "/bin/bash", "/bin/zsh", "/bin/csh"}
		for _, shell := range suspiciousShells {
			if user.Shell == shell && user.UID > 1000 && user.Username != "" {
				// This might be normal for regular users, so mark as low severity
				suspicious = append(suspicious, models.SuspiciousActivity{
					Type:        "USER_WITH_SHELL",
					Severity:    "LOW",
					Description: "User account with shell access",
					Evidence: fmt.Sprintf("User %s (UID: %d) has shell: %s",
						user.Username, user.UID, user.Shell),
					Time: time.Now(),
				})
			}
		}

		// Check for users with empty passwords (if accessible)
		if user.Description == "" && user.UID > 0 && user.UID < 1000 {
			suspicious = append(suspicious, models.SuspiciousActivity{
				Type:        "SYSTEM_USER_ANOMALY",
				Severity:    "MEDIUM",
				Description: "System user with unusual configuration",
				Evidence: fmt.Sprintf("System user %s (UID: %d) has unusual configuration",
					user.Username, user.UID),
				Time: time.Now(),
			})
		}
	}

	return suspicious
}

// generateSummary creates a summary of the security analysis
func (a *Analyzer) generateSummary(report *models.SecurityReport) models.SecuritySummary {
	summary := models.SecuritySummary{
		TotalProcesses:   len(report.Processes),
		TotalConnections: len(report.NetworkConnections),
		TotalUsers:       len(report.Users),
	}

	// Count suspicious activities by severity
	for _, activity := range report.SuspiciousActivity {
		switch activity.Severity {
		case "HIGH":
			summary.HighRiskFindings++
		case "MEDIUM":
			summary.MediumRiskFindings++
		case "LOW":
			summary.LowRiskFindings++
		}

		// Count suspicious processes and connections
		if activity.Process != nil {
			summary.SuspiciousProcesses++
		}
		if activity.Network != nil {
			summary.SuspiciousConnections++
		}
	}

	return summary
}

// isWhitelistedIP checks if an IP address is in the whitelist
func (a *Analyzer) isWhitelistedIP(ip string) bool {
	for _, whitelistedIP := range a.config.WhitelistedIPs {
		if ip == whitelistedIP {
			return true
		}
	}
	return false
}
