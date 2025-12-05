package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v2"
)

// Config represents the application configuration
type Config struct {
	OSQuery  OSQueryConfig  `yaml:"osquery" mapstructure:"osquery"`
	Security SecurityConfig `yaml:"security" mapstructure:"security"`
	Logging  LoggingConfig  `yaml:"logging" mapstructure:"logging"`
	Output   OutputConfig   `yaml:"output" mapstructure:"output"`
}

// OSQueryConfig contains osquery-specific settings
type OSQueryConfig struct {
	SocketPath       string `yaml:"socket_path" mapstructure:"socket_path"`
	BinaryPath       string `yaml:"binary_path" mapstructure:"binary_path"`
	ConfigPath       string `yaml:"config_path" mapstructure:"config_path"`
	EnableExtensions bool   `yaml:"enable_extensions" mapstructure:"enable_extensions"`
}

// SecurityConfig contains security analysis settings
type SecurityConfig struct {
	SuspiciousPorts          []int    `yaml:"suspicious_ports" mapstructure:"suspicious_ports"`
	SuspiciousProcesses      []string `yaml:"suspicious_processes" mapstructure:"suspicious_processes"`
	WhitelistedUsers         []string `yaml:"whitelisted_users" mapstructure:"whitelisted_users"`
	WhitelistedIPs           []string `yaml:"whitelisted_ips" mapstructure:"whitelisted_ips"`
	MaxConnections           int      `yaml:"max_connections" mapstructure:"max_connections"`
	EnableRealTimeMonitoring bool     `yaml:"enable_realtime_monitoring" mapstructure:"enable_realtime_monitoring"`
	MonitoringInterval       int      `yaml:"monitoring_interval" mapstructure:"monitoring_interval"`
}

// LoggingConfig contains logging settings
type LoggingConfig struct {
	Level      string `yaml:"level" mapstructure:"level"`
	Output     string `yaml:"output" mapstructure:"output"`
	Format     string `yaml:"format" mapstructure:"format"`
	MaxSize    int    `yaml:"max_size" mapstructure:"max_size"`
	MaxBackups int    `yaml:"max_backups" mapstructure:"max_backups"`
	MaxAge     int    `yaml:"max_age" mapstructure:"max_age"`
}

// OutputConfig contains output format settings
type OutputConfig struct {
	Format         string `yaml:"format" mapstructure:"format"`
	OutputFile     string `yaml:"output_file" mapstructure:"output_file"`
	PrettyPrint    bool   `yaml:"pretty_print" mapstructure:"pretty_print"`
	IncludeRawData bool   `yaml:"include_raw_data" mapstructure:"include_raw_data"`
}

// Load loads configuration from file and environment variables
func Load(configPath string) (*Config, error) {
	config := getDefaultConfig()

	if configPath != "" {
		// Check if config file exists
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			return nil, fmt.Errorf("config file not found: %s", configPath)
		}

		viper.SetConfigFile(configPath)
	} else {
		// Set default config locations
		viper.SetConfigName("osquery-security")
		viper.SetConfigType("yaml")
		viper.AddConfigPath(".")
		viper.AddConfigPath("$HOME/.osquery-security")
		viper.AddConfigPath("/etc/osquery-security")
	}

	// Environment variable settings
	viper.SetEnvPrefix("OSQUERY_SECURITY")
	viper.AutomaticEnv()

	// Read config file
	if err := viper.ReadInConfig(); err != nil {
		// If no config file found, use defaults but don't error
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("failed to read config file: %v", err)
		}
	}

	// Unmarshal into config struct
	if err := viper.Unmarshal(config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %v", err)
	}

	// Validate configuration
	if err := validateConfig(config); err != nil {
		return nil, fmt.Errorf("invalid configuration: %v", err)
	}

	return config, nil
}

// getDefaultConfig returns default configuration
func getDefaultConfig() *Config {
	return &Config{
		OSQuery: OSQueryConfig{
			SocketPath:       "/var/osquery/osquery.em",
			BinaryPath:       "osqueryi",
			ConfigPath:       "/etc/osquery/osquery.conf",
			EnableExtensions: false,
		},
		Security: SecurityConfig{
			SuspiciousPorts: []int{22, 23, 135, 139, 445, 1433, 3389, 5432, 6379},
			SuspiciousProcesses: []string{
				"nc", "netcat", "ncat", "socat", "wget", "curl",
				"python", "perl", "ruby", "php", "bash", "sh",
				"powershell", "cmd", "nmap", "masscan",
			},
			WhitelistedUsers:         []string{"root", "daemon", "nobody"},
			WhitelistedIPs:           []string{"127.0.0.1", "::1"},
			MaxConnections:           100,
			EnableRealTimeMonitoring: false,
			MonitoringInterval:       60, // seconds
		},
		Logging: LoggingConfig{
			Level:      "info",
			Output:     "stdout",
			Format:     "text",
			MaxSize:    100, // MB
			MaxBackups: 3,
			MaxAge:     28, // days
		},
		Output: OutputConfig{
			Format:         "json",
			OutputFile:     "",
			PrettyPrint:    true,
			IncludeRawData: false,
		},
	}
}

// validateConfig validates the configuration
func validateConfig(config *Config) error {
	// Validate log level
	validLevels := []string{"debug", "info", "warn", "error", "fatal", "panic"}
	levelValid := false
	for _, level := range validLevels {
		if config.Logging.Level == level {
			levelValid = true
			break
		}
	}
	if !levelValid {
		return fmt.Errorf("invalid log level: %s", config.Logging.Level)
	}

	// Validate output format
	validFormats := []string{"json", "yaml", "text", "csv"}
	formatValid := false
	for _, format := range validFormats {
		if config.Output.Format == format {
			formatValid = true
			break
		}
	}
	if !formatValid {
		return fmt.Errorf("invalid output format: %s", config.Output.Format)
	}

	// Validate monitoring interval
	if config.Security.MonitoringInterval < 1 {
		return fmt.Errorf("monitoring interval must be at least 1 second")
	}

	return nil
}

// Save saves the configuration to a file
func (c *Config) Save(filePath string) error {
	// Create directory if it doesn't exist
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %v", err)
	}

	// Marshal to YAML
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %v", err)
	}

	// Write to file
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %v", err)
	}

	return nil
}

// GenerateDefaultConfig generates a default configuration file
func GenerateDefaultConfig(filePath string) error {
	config := getDefaultConfig()
	return config.Save(filePath)
}
