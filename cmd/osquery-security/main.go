package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"osquery-security/internal/models"
	"osquery-security/pkg/config"
	"osquery-security/pkg/logger"
	"osquery-security/pkg/osquery"
	"osquery-security/pkg/security"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v2"
)

var (
	version = "1.0.0"
	cfgFile string
	cfg     *config.Config
	log     *logger.Logger
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:     "osquery-security",
	Short:   "OSQuery Security Analysis Tool",
	Long:    `A comprehensive security analysis tool built on top of OSQuery for system monitoring and threat detection.`,
	Version: version,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Skip initialization for config init command
		if cmd.Name() == "init" && cmd.Parent().Name() == "config" {
			return nil
		}
		return initializeApp()
	},
}

var (
	scanCmd       *cobra.Command
	configCmd     *cobra.Command
	initConfigCmd *cobra.Command
	showConfigCmd *cobra.Command
	daemonCmd     *cobra.Command
)

func init() {
	// Initialize commands
	scanCmd = &cobra.Command{
		Use:   "scan",
		Short: "Perform security scan",
		Long:  `Performs a comprehensive security scan of the system using osquery.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan()
		},
	}

	configCmd = &cobra.Command{
		Use:   "config",
		Short: "Configuration management",
		Long:  `Manage application configuration.`,
	}

	initConfigCmd = &cobra.Command{
		Use:   "init [config-file]",
		Short: "Initialize default configuration",
		Long:  `Creates a default configuration file.`,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath := "osquery-security.yaml"
			if len(args) > 0 {
				configPath = args[0]
			}
			return config.GenerateDefaultConfig(configPath)
		},
	}

	showConfigCmd = &cobra.Command{
		Use:   "show",
		Short: "Show current configuration",
		Long:  `Display the current configuration.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := yaml.Marshal(cfg)
			if err != nil {
				return err
			}
			fmt.Print(string(data))
			return nil
		},
	}

	daemonCmd = &cobra.Command{
		Use:   "daemon",
		Short: "Run as daemon",
		Long:  `Run continuous security monitoring as a daemon process.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemon()
		},
	}

	// Global flags
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file (default is ./osquery-security.yaml)")

	// Scan command flags
	scanCmd.Flags().StringP("output", "o", "", "output file (default: stdout)")
	scanCmd.Flags().StringP("format", "f", "json", "output format (json, yaml, text)")
	scanCmd.Flags().Bool("pretty", true, "pretty print output")

	// Daemon command flags
	daemonCmd.Flags().IntP("interval", "i", 300, "scan interval in seconds")
	daemonCmd.Flags().StringP("output-dir", "d", "./reports", "output directory for reports")

	// Add subcommands
	configCmd.AddCommand(initConfigCmd, showConfigCmd)
	rootCmd.AddCommand(scanCmd, configCmd, daemonCmd)
}

func initializeApp() error {
	var err error

	// Load configuration
	cfg, err = config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("failed to load config: %v", err)
	}

	// Initialize logger
	loggerConfig := logger.Config{
		Level:      cfg.Logging.Level,
		Output:     cfg.Logging.Output,
		Format:     cfg.Logging.Format,
		MaxSize:    cfg.Logging.MaxSize,
		MaxBackups: cfg.Logging.MaxBackups,
		MaxAge:     cfg.Logging.MaxAge,
	}

	log, err = logger.NewLogger(loggerConfig)
	if err != nil {
		return fmt.Errorf("failed to initialize logger: %v", err)
	}

	log.Info("OSQuery Security Tool initialized")
	return nil
}

func runScan() error {
	log.Info("Starting security scan...")

	// Initialize osquery client
	client := osquery.NewClient(log.Logger)
	client.SetBinaryPath(cfg.OSQuery.BinaryPath)
	client.SetSocketPath(cfg.OSQuery.SocketPath)

	// Initialize security analyzer
	securityConfig := &security.Config{
		SuspiciousPorts:     cfg.Security.SuspiciousPorts,
		SuspiciousProcesses: cfg.Security.SuspiciousProcesses,
		WhitelistedUsers:    cfg.Security.WhitelistedUsers,
		WhitelistedIPs:      cfg.Security.WhitelistedIPs,
		MaxConnections:      cfg.Security.MaxConnections,
	}

	analyzer := security.NewAnalyzer(client, log.Logger, securityConfig)

	// Generate security report
	report, err := analyzer.GenerateSecurityReport()
	if err != nil {
		return fmt.Errorf("failed to generate security report: %v", err)
	}

	// Output report
	return outputReport(report, scanCmd)
}

func runDaemon() error {
	interval, _ := daemonCmd.Flags().GetInt("interval")
	outputDir, _ := daemonCmd.Flags().GetString("output-dir")

	log.Infof("Starting daemon mode with %d second intervals", interval)

	// Create output directory
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %v", err)
	}

	// Initialize osquery client
	client := osquery.NewClient(log.Logger)
	client.SetBinaryPath(cfg.OSQuery.BinaryPath)
	client.SetSocketPath(cfg.OSQuery.SocketPath)

	// Initialize security analyzer
	securityConfig := &security.Config{
		SuspiciousPorts:     cfg.Security.SuspiciousPorts,
		SuspiciousProcesses: cfg.Security.SuspiciousProcesses,
		WhitelistedUsers:    cfg.Security.WhitelistedUsers,
		WhitelistedIPs:      cfg.Security.WhitelistedIPs,
		MaxConnections:      cfg.Security.MaxConnections,
	}

	analyzer := security.NewAnalyzer(client, log.Logger, securityConfig)

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	// Run initial scan
	if err := runDaemonScan(analyzer, outputDir); err != nil {
		log.Errorf("Initial scan failed: %v", err)
	}

	// Continue periodic scans
	for {
		select {
		case <-ticker.C:
			if err := runDaemonScan(analyzer, outputDir); err != nil {
				log.Errorf("Daemon scan failed: %v", err)
			}
		}
	}
}

func runDaemonScan(analyzer *security.Analyzer, outputDir string) error {
	log.Debug("Running daemon security scan...")

	// Generate security report
	report, err := analyzer.GenerateSecurityReport()
	if err != nil {
		return fmt.Errorf("failed to generate security report: %v", err)
	}

	// Generate filename with timestamp
	timestamp := time.Now().Format("2006-01-02_15-04-05")
	filename := fmt.Sprintf("%s/security-report_%s.json", outputDir, timestamp)

	// Write report to file
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create report file: %v", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("failed to write report: %v", err)
	}

	log.Infof("Security report written to: %s", filename)

	// Log summary
	summary := report.Summary
	log.Infof("Scan completed - Processes: %d, Connections: %d, High Risk: %d, Medium Risk: %d, Low Risk: %d",
		summary.TotalProcesses, summary.TotalConnections,
		summary.HighRiskFindings, summary.MediumRiskFindings, summary.LowRiskFindings)

	return nil
}

func outputReport(report *models.SecurityReport, cmd *cobra.Command) error {
	outputFile, _ := cmd.Flags().GetString("output")
	outputFormat, _ := cmd.Flags().GetString("format")
	prettyPrint, _ := cmd.Flags().GetBool("pretty")

	var output []byte
	var err error

	switch outputFormat {
	case "json":
		if prettyPrint {
			output, err = json.MarshalIndent(report, "", "  ")
		} else {
			output, err = json.Marshal(report)
		}
	case "yaml":
		output, err = yaml.Marshal(report)
	case "text":
		output = []byte(formatReportAsText(report))
	default:
		return fmt.Errorf("unsupported output format: %s", outputFormat)
	}

	if err != nil {
		return fmt.Errorf("failed to format output: %v", err)
	}

	if outputFile != "" {
		return os.WriteFile(outputFile, output, 0644)
	}

	fmt.Print(string(output))
	return nil
}

func formatReportAsText(report *models.SecurityReport) string {
	text := fmt.Sprintf("Security Report - %s\n", report.Timestamp.Format("2006-01-02 15:04:05"))
	text += "=" + fmt.Sprintf("%*s", len(text)-1, "") + "\n\n"

	// Summary
	text += "SUMMARY:\n"
	text += fmt.Sprintf("  Total Processes: %d\n", report.Summary.TotalProcesses)
	text += fmt.Sprintf("  Total Connections: %d\n", report.Summary.TotalConnections)
	text += fmt.Sprintf("  Total Users: %d\n", report.Summary.TotalUsers)
	text += fmt.Sprintf("  High Risk Findings: %d\n", report.Summary.HighRiskFindings)
	text += fmt.Sprintf("  Medium Risk Findings: %d\n", report.Summary.MediumRiskFindings)
	text += fmt.Sprintf("  Low Risk Findings: %d\n\n", report.Summary.LowRiskFindings)

	// Suspicious Activities
	if len(report.SuspiciousActivity) > 0 {
		text += "SUSPICIOUS ACTIVITIES:\n"
		for i, activity := range report.SuspiciousActivity {
			text += fmt.Sprintf("  %d. [%s] %s\n", i+1, activity.Severity, activity.Description)
			text += fmt.Sprintf("     Evidence: %s\n", activity.Evidence)
			text += fmt.Sprintf("     Time: %s\n", activity.Time.Format("2006-01-02 15:04:05"))
			text += "\n"
		}
	}

	return text
}
