package models

import (
	"testing"
	"time"
)

func TestSecurityReport(t *testing.T) {
	// Test creating a security report
	report := &SecurityReport{
		Timestamp:          time.Now(),
		NetworkConnections: []NetworkConnection{},
		Users:              []User{},
		Processes:          []Process{},
		LoginEvents:        []LoginEvent{},
		FileEvents:         []FileEvent{},
		OpenFiles:          []OpenFile{},
		SuspiciousActivity: []SuspiciousActivity{},
		Summary: SecuritySummary{
			TotalProcesses:        10,
			TotalConnections:      5,
			TotalUsers:            3,
			SuspiciousProcesses:   2,
			SuspiciousConnections: 1,
			HighRiskFindings:      1,
			MediumRiskFindings:    2,
			LowRiskFindings:       3,
		},
	}

	if report.Summary.TotalProcesses != 10 {
		t.Errorf("Expected 10 total processes, got %d", report.Summary.TotalProcesses)
	}

	if report.Summary.HighRiskFindings != 1 {
		t.Errorf("Expected 1 high risk finding, got %d", report.Summary.HighRiskFindings)
	}
}

func TestNetworkConnection(t *testing.T) {
	conn := NetworkConnection{
		PID:        1234,
		LocalAddr:  "127.0.0.1",
		LocalPort:  8080,
		RemoteAddr: "192.168.1.1",
		RemotePort: 443,
		Protocol:   "TCP",
		State:      "ESTABLISHED",
		Process:    "test-process",
		Command:    "/usr/bin/test-process",
	}

	if conn.PID != 1234 {
		t.Errorf("Expected PID 1234, got %d", conn.PID)
	}

	if conn.Protocol != "TCP" {
		t.Errorf("Expected TCP protocol, got %s", conn.Protocol)
	}
}

func TestSuspiciousActivity(t *testing.T) {
	activity := SuspiciousActivity{
		Type:        "SUSPICIOUS_PROCESS",
		Severity:    "HIGH",
		Description: "Test suspicious activity",
		Evidence:    "Test evidence",
		Time:        time.Now(),
	}

	if activity.Severity != "HIGH" {
		t.Errorf("Expected HIGH severity, got %s", activity.Severity)
	}

	if activity.Type != "SUSPICIOUS_PROCESS" {
		t.Errorf("Expected SUSPICIOUS_PROCESS type, got %s", activity.Type)
	}
}
