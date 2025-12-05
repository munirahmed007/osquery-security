package models

import "time"

// NetworkConnection represents active network connections
type NetworkConnection struct {
	PID        int    `json:"pid"`
	LocalAddr  string `json:"local_address"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_address"`
	RemotePort int    `json:"remote_port"`
	Protocol   string `json:"protocol"`
	State      string `json:"state"`
	Process    string `json:"process_name"`
	Command    string `json:"command_line"`
}

// User represents system users
type User struct {
	UID         int    `json:"uid"`
	GID         int    `json:"gid"`
	Username    string `json:"username"`
	Description string `json:"description"`
	Directory   string `json:"home_directory"`
	Shell       string `json:"shell"`
	Type        string `json:"type"`
}

// Process represents running processes
type Process struct {
	PID          int    `json:"pid"`
	PPID         int    `json:"ppid"`
	Name         string `json:"name"`
	Cmdline      string `json:"cmdline"`
	Path         string `json:"path"`
	Cwd          string `json:"cwd"`
	Root         string `json:"root"`
	UID          int    `json:"uid"`
	GID          int    `json:"gid"`
	StartTime    int64  `json:"start_time"`
	State        string `json:"state"`
	Nice         int    `json:"nice"`
	OnDisk       int    `json:"on_disk"`
	WiredSize    int64  `json:"wired_size"`
	ResidentSize int64  `json:"resident_size"`
	TotalSize    int64  `json:"total_size"`
}

// LoginEvent represents user login events
type LoginEvent struct {
	Username string    `json:"username"`
	TTY      string    `json:"tty"`
	PID      int       `json:"pid"`
	Type     int       `json:"type"`
	Time     time.Time `json:"time"`
	Host     string    `json:"host"`
}

// FileEvent represents file system events
type FileEvent struct {
	Action     string    `json:"action"`
	TargetPath string    `json:"target_path"`
	Category   string    `json:"category"`
	Time       time.Time `json:"time"`
	UID        int       `json:"uid"`
	GID        int       `json:"gid"`
	Mode       string    `json:"mode"`
}

// OpenFile represents open file descriptors
type OpenFile struct {
	PID  int    `json:"pid"`
	FD   int    `json:"fd"`
	Path string `json:"path"`
}

// SecurityReport represents the complete security analysis
type SecurityReport struct {
	Timestamp          time.Time            `json:"timestamp"`
	NetworkConnections []NetworkConnection  `json:"network_connections"`
	Users              []User               `json:"users"`
	Processes          []Process            `json:"processes"`
	LoginEvents        []LoginEvent         `json:"login_events"`
	FileEvents         []FileEvent          `json:"file_events"`
	OpenFiles          []OpenFile           `json:"open_files"`
	SuspiciousActivity []SuspiciousActivity `json:"suspicious_activity"`
	Summary            SecuritySummary      `json:"summary"`
}

// SuspiciousActivity represents detected security anomalies
type SuspiciousActivity struct {
	Type        string             `json:"type"`
	Severity    string             `json:"severity"`
	Description string             `json:"description"`
	Evidence    string             `json:"evidence"`
	Time        time.Time          `json:"time"`
	Process     *Process           `json:"process,omitempty"`
	Network     *NetworkConnection `json:"network,omitempty"`
}

// SecuritySummary provides high-level statistics
type SecuritySummary struct {
	TotalProcesses        int `json:"total_processes"`
	TotalConnections      int `json:"total_connections"`
	TotalUsers            int `json:"total_users"`
	SuspiciousProcesses   int `json:"suspicious_processes"`
	SuspiciousConnections int `json:"suspicious_connections"`
	HighRiskFindings      int `json:"high_risk_findings"`
	MediumRiskFindings    int `json:"medium_risk_findings"`
	LowRiskFindings       int `json:"low_risk_findings"`
}
